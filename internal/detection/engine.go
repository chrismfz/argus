package detection

import (
	"argus/internal/enrich"
	"context"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	debugEngine   = false
	debugLog      *log.Logger
	debugLogOnce  sync.Once
	warnSlackOnce sync.Once
)

func InitDebugDetection(enabled bool) {
	debugEngine = enabled
	if enabled {
		debugLogOnce.Do(func() {
			f, err := os.OpenFile("detection.debug.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
			if err != nil {
				log.Printf("[WARN] Cannot open detection.debug.log: %v", err)
				return
			}
			debugLog = log.New(f, "", log.Ldate|log.Ltime)
		})
	}
}

func DlogEngine(msg string, args ...interface{}) {
	if debugEngine && debugLog != nil {
		debugLog.Printf("[DEBUG-ENGINE] "+msg, args...)
	}
}

type Flow struct {
	Timestamp time.Time
	SrcIP     string
	DstIP     string
	SrcPort   uint16
	DstPort   uint16
	Proto     string
	Bytes     uint64
	Packets   uint64
	TCPFlags  uint8
	// New (optional) signals
	Direction string // "ingress" | "egress" | ""
	// NAT (if your ingest populates them; safe to leave empty otherwise)
	PostNATSrcIP   string
	PostNATDstIP   string
	PostNATSrcPort uint16
	PostNATDstPort uint16
	// TTL (min/max seen on the flow if available)
	TTLMin uint8
	TTLMax uint8
}

type Engine struct {
	mu        sync.Mutex
	flows     []Flow
	rules     []DetectionRule
	myASN     uint32
	myNets    []*net.IPNet
	maxWindow time.Duration
	Geo       *enrich.GeoIP
	DNS       *enrich.DNSResolver
	store     DetectionStore
	reporter  Reporter
	anomaly   *Anomaly
	alerts    *alertDeduper
}

type Reporter interface {
	ReportBlock(ip, description string, ttlSec int) error
	ReportUnblock(ip, source, why string) error
}

func (e *Engine) SetReporter(r Reporter) { e.reporter = r }

// SetAlertCooldown sets how often a still-matching (rule, src) incident is
// re-logged by the "alert" action; <= 0 logs every match. See alertDeduper.
func (e *Engine) SetAlertCooldown(d time.Duration) { e.alerts = newAlertDeduper(d) }

func (e *Engine) SetAnomaly(a *Anomaly) {
	e.anomaly = a
	if a != nil {
		a.BindEngine(e)
	}
}

// ✅ Δημιουργία του detection engine
// Removed geo, resolver, ifnames parameters
func NewEngine(rules []DetectionRule, asn uint32, prefixes []*net.IPNet, maxWin time.Duration, geo *enrich.GeoIP, dns *enrich.DNSResolver, store DetectionStore) *Engine {
	DlogEngine("NewEngine created with %d rules, maxWindow: %s", len(rules), maxWin.String())
	return &Engine{
		rules:     rules,
		myASN:     asn,
		myNets:    prefixes,
		flows:     make([]Flow, 0),
		maxWindow: maxWin,
		Geo:       geo,
		DNS:       dns,
		store:     store,
		//		alertCount: make(map[string]map[string]int), //old RAM
	}
}

// ✅ Προσθήκη flow στο cache
func (e *Engine) AddFlow(f Flow) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.flows = append(e.flows, f)
	DlogEngine("Flow added. Current flow cache size: %d. Added: Src=%s, Dst=%s, DstPort=%d, Proto=%s, Timestamp=%s",
		len(e.flows), f.SrcIP, f.DstIP, f.DstPort, f.Proto, f.Timestamp.Format(time.RFC3339Nano))

	if e.anomaly != nil {
		e.anomaly.AddFlow(f)
	}

}

// ✅ Κύρια detection loop
func (e *Engine) Run(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	DlogEngine("Detection engine Run loop started.")
	for {
		select {
		case <-ctx.Done():
			DlogEngine("Detection engine Run loop stopped by context cancellation.")
			return
		case <-ticker.C:
			DlogEngine("Ticker fired, running detection.")
			e.runDetection()
		}
	}
}

// ✅ Εφαρμογή detection rules κάθε 1s
func (e *Engine) runDetection() {
	now := time.Now().UTC()
	cutoff := now.Add(-e.maxWindow)
	// Close deduplicated alert incidents that stopped matching — also on ticks
	// with an empty flow cache, which return early below.
	defer func() {
		for _, inc := range e.alerts.expire(now) {
			LogIncidentEnded(inc)
		}
	}()

	// Critical section kept as short as possible: prune the flow cache to the
	// window and take a private snapshot to evaluate. Everything below — rule
	// evaluation, IncrementCount (SQLite), LogDetection, and HandleBlackhole
	// (BGP announce + PTR DNS + SQLite + CFM API) — performs blocking I/O and
	// MUST run WITHOUT e.mu held. Holding the lock across those calls stalls
	// AddFlow on the ingest hot path — precisely under attack, when a blackhole
	// fires and its DNS/BGP work is slowest. The stores are internally
	// synchronised (MemoryStore mutex / SQLite serialisation), so the rule loop
	// is safe lock-free.
	e.mu.Lock()
	DlogEngine("runDetection started. Current raw flow cache size: %d", len(e.flows))
	kept := e.flows[:0]
	for _, f := range e.flows {
		if f.Timestamp.After(cutoff) {
			kept = append(kept, f)
		} else {
			DlogEngine("Flow %s -> %s (at %s) is older than cutoff %s, dropping.", f.SrcIP, f.DstIP, f.Timestamp.Format(time.RFC3339), cutoff.Format(time.RFC3339))
		}
	}
	e.flows = kept
	recent := make([]Flow, len(kept))
	copy(recent, kept)
	e.mu.Unlock()

	DlogEngine("Flow cache after cleanup (flows within %s window): %d", e.maxWindow.String(), len(recent))

	if len(recent) == 0 {
		DlogEngine("No recent flows to evaluate. Skipping rule evaluation.")
		return
	}

	var countryOf CountryFunc
	if e.Geo != nil {
		countryOf = e.Geo.GetCountry
	}
	for _, rule := range e.rules {
		DlogEngine("Evaluating rule: %s", rule.Name)
		matched, flows := evaluateRule(rule, recent, e.myNets, countryOf)
		if !matched {
			DlogEngine("Rule '%s' did not match.", rule.Name)
			continue
		}

		DlogEngine("Rule '%s' matched with %d flows. Actions: %s", rule.Name, len(flows), rule.Action)

		// Πάρε srcIP (χρησιμοποιούμε το πρώτο flow ως δείγμα)
		srcIP := flows[0].SrcIP

		// OLD fallback logic (in-memory):
		// if e.alertCount[rule.Name] == nil {
		// e.alertCount[rule.Name] = make(map[string]int)
		// }
		// e.alertCount[rule.Name][srcIP]++
		// count := e.alertCount[rule.Name][srcIP]
		count, err := e.store.IncrementCount(rule.Name, srcIP)
		if err != nil {
			log.Printf("[ERROR] Failed to increment detection count for %s/%s: %v", rule.Name, srcIP, err)
			continue
		}

		// ➕ Ενημέρωση log
		DlogEngine("IP %s triggered rule '%s' %d time(s)", srcIP, rule.Name, count)

		// Εκτέλεση actions
		for _, act := range parseActions(rule.Action) {
			switch act {
			case "alert":
				// A CDN edge (protection feed) is known-good: no alert either.
				if alertSuppressedByFeed(srcIP) {
					continue
				}
				if ok, suppressed := e.alerts.observe(rule.Name, srcIP, now); ok {
					LogDetection(rule, flows, e.Geo, e.DNS, count, suppressed)
				}

			case "slack":
				// Not implemented yet — see ROADMAP Phase 4 (Alerting v2).
				// Warn once so a rule configured with action: slack is not a
				// silent no-op, without spamming the log every tick.
				warnSlackOnce.Do(func() {
					log.Printf("[WARN] detection action 'slack' is not implemented yet (see ROADMAP Phase 4: Alerting v2); rules using it send no notification")
				})
			case "blackhole":
				if rule.BlackholeCount > 0 && count >= rule.BlackholeCount {
					e.HandleBlackhole(rule, flows, count)
				}
			default:
				log.Printf("[WARN] Unknown action: %s for rule %s", act, rule.Name)
			}
		}
	}
}

// ✅ Helper: διαχωρισμός action list (π.χ. "alert, slack")
func parseActions(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ✅ Helper για πρωτόκολλα
func ProtocolToString(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	default:
		return "unknown"
	}
}
