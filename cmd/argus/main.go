package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"argus/internal/maxmind"
	"github.com/fsnotify/fsnotify"
	_ "modernc.org/sqlite"

	"argus/internal/api"
	"argus/internal/bgp"
	"argus/internal/cfmapi"
	"argus/internal/collectors"
	"argus/internal/config"
	"argus/internal/debugcli"
	"argus/internal/detection"
	"argus/internal/enrich"
	"argus/internal/fields"
	"argus/internal/flow"
	"argus/internal/flowdir"
	"argus/internal/flowlog"
	"argus/internal/mailwatch"
	"argus/internal/protectfeed"
	"argus/internal/sqlite"
	"argus/internal/telemetry"

	"argus/internal/alerter"
	_ "argus/internal/alerter/backend/logbackend"
	_ "argus/internal/alerter/backend/slack"
	_ "argus/internal/alerter/backend/smtp"

	"argus/internal/bgpmon"
	"argus/internal/pathfinder"
	"argus/internal/rib"
	"argus/internal/routeros"

	"argus/internal/flowstore"
	"github.com/chrismfz/goauth"
	"github.com/yl2chen/cidranger"
)

var debug bool
var Version = "dev"
var BuildTime = "unknown"

func dlog(msg string, args ...interface{}) {
	if debug {
		log.Printf("[DEBUG] "+msg, args...)
	}
}

func printHelp() {
	fmt.Println(`Usage: ./argus [options]

Options:
  -h, --help           Show this help message
  -c, --config FILE    Path to config file (default: auto-detect)
  --debug              Enable debug output
  -v, --version        Show version

Subcommands:
  argus auth <cmd>     Manage dashboard users (see: argus auth help)
  argus debug          One-shot diagnostic bundle from the running daemon:
                       memory census + heap/goroutine profiles + summary
                       (argus debug -h for flags)`)
}

// logDiskBudget logs the current on-disk SQLite footprint at startup so
// operators can judge whether the configured retention windows fit their disk.
// (Effective retention/cap settings are logged by config.LogStartup.)
func logDiskBudget() {
	var total int64
	for _, f := range []string{"detections.sqlite", "detections.sqlite-wal", "detections.sqlite-shm"} {
		if st, err := os.Stat(f); err == nil {
			total += st.Size()
		}
	}
	if total > 0 {
		log.Printf("[CFG] storage: current SQLite footprint %.1f MB (grows with retention settings — see README § Storage)",
			float64(total)/(1024*1024))
	}
}

func handleSignals(cancel context.CancelFunc) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	<-sigChan
	log.Println("Interrupt received, exiting gracefully...")
	cancel()
}

// ── main ────────────────────────────────────────────────────────────────────

func main() {
	var (
		configPath     string
		listener       *bgp.BGPListener
		engine         *detection.Engine
		detectionRules []detection.DetectionRule
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go handleSignals(cancel)

	// ── Auth CLI — short-circuit before config/server init ───────────────────
	// Usage:  argus auth <command> [flags]
	// The server does not need to be running.
	if len(os.Args) > 1 && os.Args[1] == "auth" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
		runAuthCLI()
		return
	}

	// ── Debug CLI — one-shot diagnostic bundle from the running daemon ────────
	// Usage:  argus debug [flags]   (note: distinct from the --debug flag)
	if len(os.Args) > 1 && os.Args[1] == "debug" {
		os.Exit(debugcli.Run(os.Args[2:]))
	}

	// ── CLI flags ─────────────────────────────────────────────────────────────
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--help", "-h":
			printHelp()
			return
		case "--version", "-v":
			fmt.Printf("argus version %s (built at %s)\n", Version, BuildTime)
			return
		case "--debug":
			debug = true
		case "--config", "-c":
			if i+1 < len(os.Args) {
				configPath = os.Args[i+1]
				i++
			} else {
				log.Fatal("Missing value for --config")
			}
		default:
			if !strings.HasPrefix(os.Args[i], "-") && configPath == "" {
				configPath = os.Args[i]
			}
		}
	}

	fmt.Printf("Starting argus %s (built at %s)\n", Version, BuildTime)

	// ── Config ────────────────────────────────────────────────────────────────
	if configPath == "" {
		var err error
		configPath, err = config.GetDefaultConfigPath()
		if err != nil {
			log.Fatalf("Error locating default config: %v", err)
		}
	}
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		log.Fatalf("Error loading config: %v", err)
	}
	config.AppConfig = cfg
	debug = debug || cfg.Debug
	config.LogStartup(cfg)

	// ── CFM client ────────────────────────────────────────────────────────────
	var cfm *cfmapi.Client
	if cfg.CFM.Enabled && cfg.CFM.URL != "" && cfg.CFM.Token != "" {
		cfm = &cfmapi.Client{BaseURL: cfg.CFM.URL, Token: cfg.CFM.Token}
		log.Printf("[CFM] enabled url=%s", cfg.CFM.URL)
		if err := cfm.Heartbeat(ctx, Version, "argus"); err != nil {
			log.Printf("[CFM] heartbeat (startup) failed: %v", err)
		} else {
			log.Printf("[CFM] heartbeat (startup) ok")
		}
		go func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := cfm.Heartbeat(ctx, Version, "argus"); err != nil {
						log.Printf("[CFM] heartbeat failed: %v", err)
					}
				}
			}
		}()
	} else {
		log.Printf("[CFM] disabled or misconfigured (enabled=%v url=%q token_len=%d)",
			cfg.CFM.Enabled, cfg.CFM.URL, len(cfg.CFM.Token))
	}

	// ── SQLite ────────────────────────────────────────────────────────────────
	// WAL lets many readers run concurrently with a single writer, so the read
	// endpoints (e.g. /blackhole-list) no longer queue behind a busy writer.
	// NB: cache=shared is deliberately dropped — it forces a single shared-cache
	// lock that serialises every connection and reintroduces SQLITE_LOCKED under
	// concurrency. Each connection now keeps its own page cache; busy_timeout
	// makes a second writer wait instead of erroring immediately.
	dsn := "file:detections.sqlite?mode=rwc" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=busy_timeout(5000)" +
		// journal_size_limit is per connection: set via db.Exec below it only
		// reached one of the pool's 8 connections, so most checkpoints never
		// truncated the -wal. In the DSN it applies to every connection.
		"&_pragma=journal_size_limit(67108864)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Fatal("Failed to open DB:", err)
	}
	defer db.Close()
	// Allow concurrent readers; SQLite still serialises writes internally.
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
		log.Printf("[SQLite] set WAL failed: %v", err)
	}
	_, _ = db.Exec(`PRAGMA synchronous=NORMAL;`)
	_, _ = db.Exec(`PRAGMA busy_timeout=5000;`)
	// Cap the -wal file on disk. In WAL mode SQLite reuses WAL space after a
	// checkpoint but never shrinks the file back on its own, so a single burst
	// (or a checkpoint pinned by a slow reader across our 8 connections) can leave
	// a multi-GB -wal sitting on disk indefinitely. journal_size_limit tells
	// SQLite to truncate the WAL back to this bound after each checkpoint. 64 MiB
	// is comfortably above the autocheckpoint threshold, so steady-state writes
	// are unaffected — only the post-burst high-water mark is reclaimed. It is
	// set in the DSN so it applies to every pooled connection; the TRUNCATE
	// checkpoints in sqlite.StartMaintenance do the rest.
	if err := sqlite.InitSQLiteSchema(db); err != nil {
		log.Fatal("Failed to init schema:", err)
	}
	log.Println("[SQLite] schema initialized")
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS _healthcheck (k TEXT PRIMARY KEY, v TEXT);`); err != nil {
		log.Fatalf("[SQLite] healthcheck table create failed: %v", err)
	}
	// Expired blackholes are unblocked in CFM too; nil when CFM is disabled
	// (guarded so the interface is not a typed nil).
	var cleanupReporter detection.Reporter
	if cfm != nil {
		cleanupReporter = cfm
	}
	if err := detection.CleanupExpiredBlackholes(db, cleanupReporter); err != nil {
		log.Printf("[WARN] Failed to cleanup expired blackholes: %v", err)
	}
	sqlite.StartMaintenance(ctx, db, cfg.Storage.WALCheckpointInterval, cfg.Storage.IncrementalVacuumPages)
	go func() {
		t := time.NewTicker(1 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := detection.CleanupExpiredBlackholes(db, cleanupReporter); err != nil {
					log.Printf("[WARN] Periodic blackhole cleanup error: %v", err)
				}
				// Retention windows come from the `retention:` config section
				// (defaults preserve the historical values; negative = keep forever).
				if err := detection.PurgeOldRiskEvents(db, cfg.Retention.RiskEvents, cfg.Retention.RiskEventsMaxRow); err != nil {
					log.Printf("[WARN] Periodic risk_events purge error: %v", err)
				}
				if err := detection.PruneBlackholeEvents(db, cfg.Retention.BlackholeEvents, cfg.Retention.BlackholeEventsMaxRow); err != nil {
					log.Printf("[WARN] Periodic blackhole_events prune error: %v", err)
				}
				if err := detection.PruneDetections(db, cfg.Retention.Detections); err != nil {
					log.Printf("[WARN] Periodic detections prune error: %v", err)
				}
				if err := alerter.PruneEvents(db, cfg.Retention.AlertEvents); err != nil {
					log.Printf("[WARN] Periodic alert_events prune error: %v", err)
				}
				// Only 'daily' snapshots are pruned; weekly/monthly/yearly/manual are kept.
				if err := telemetry.PruneSnapshots(db, cfg.Retention.SnapshotsDaily); err != nil {
					log.Printf("[WARN] Periodic snapshots prune error: %v", err)
				}
				if cfg.MailWatchEnabled() {
					if err := mailwatch.Prune(db, cfg.Retention.MailEgress, cfg.Retention.MailEgressSenders); err != nil {
						log.Printf("[WARN] Periodic mail egress prune error: %v", err)
					}
					if err := mailwatch.PruneAlerts(db, cfg.Retention.MailEgressAlerts); err != nil {
						log.Printf("[WARN] Periodic mail egress alerts prune error: %v", err)
					}
				}

			}
		}
	}()

	// ── Alerter ───────────────────────────────────────────────────────────────
	if err := alerter.InitSchema(db); err != nil {
		log.Printf("[alerter] schema init failed: %v", err)
	} else {
		d := alerter.New(db)
		if err := d.Reload(); err != nil {
			log.Printf("[alerter] initial contact load failed: %v", err)
		}
		alerter.Global = d
		log.Printf("[alerter] ready (%d contacts loaded)", len(d.Snapshot()))
	}

	// ── MaxMind preflight ─────────────────────────────────────────────────────
	// Block until all .mmdb files exist. Downloads only what is missing.
	if cfg.MaxMind.Enabled {
		log.Printf("[maxmind] checking db files in %s ...", cfg.MaxMind.DBPath)
		if err := maxmind.EnsureDBs(maxmind.Config{
			AccountID:   cfg.MaxMind.AccountID,
			LicenseKey:  cfg.MaxMind.LicenseKey,
			Editions:    cfg.MaxMind.Editions,
			Dir:         cfg.MaxMind.DBPath,
			HTTPTimeout: cfg.MaxMind.HTTPTimeout,
		}); err != nil {
			log.Fatalf("[maxmind] preflight failed: %v", err)
		}
		log.Printf("[maxmind] db files ok")
	}

	// ── MaxMind background updater ────────────────────────────────────────────
	mmLifecycle := maxmind.NewLifecycle()
	mmLifecycle.ApplyConfig(ctx, &cfg.MaxMind)
	defer mmLifecycle.Stop()

	// ── Enrichment ────────────────────────────────────────────────────────────
	enrichers, err := enrich.Init(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize enrichment modules: %v", err)
	}
	geo := enrichers.Geo
	resolver := enrichers.DNS

	// ── My prefixes ───────────────────────────────────────────────────────────
	var myNets []*net.IPNet
	for _, s := range cfg.MyPrefixes {
		_, n, err := net.ParseCIDR(s)
		if err == nil {
			myNets = append(myNets, n)
		} else {
			log.Printf("[WARN] Invalid CIDR in my_prefixes: %s", s)
		}
	}
	log.Printf("[INFO] MyASN=%d, local prefixes=%d", cfg.MyASN, len(myNets))
	for _, n := range myNets {
		log.Printf("[INFO]   %s", n.String())
	}

	// ── Telemetry ─────────────────────────────────────────────────────────────
	// Must be after myNets is built (Init needs it) and after SQLite is ready.
	if err := telemetry.InitSchema(db); err != nil {
		log.Printf("[telemetry] schema init failed: %v", err)
	}

	// derive our own ASN name from MaxMind using first prefix IP
	myName := ""
	if len(myNets) > 0 {
		myName = geo.GetASNName(myNets[0].IP.String())
	}
	// One direction classifier for telemetry, flowstore and the batcher, so the
	// three can never disagree (CLAUDE.md rule 7).
	flowDir, err := flowdir.NewWithExporters(cfg.UpstreamInterfaces, cfg.UpstreamInterfacesByExporter, myNets)
	if err != nil {
		log.Fatalf("[config] %v", err)
	}
	telemetry.Init(uint32(cfg.MyASN), myName, myNets, flowDir)
	telemetry.Global.SetSpreadMaxMinutes(cfg.Ingest.SpreadMaxMinutes)

	if err := telemetry.InitRingSchema(db); err != nil {
		log.Printf("[telemetry] ring schema init failed: %v", err)
	} else {
		n, err := telemetry.WarmupRingFromDB(db)
		if err != nil {
			log.Printf("[telemetry] ring warmup failed: %v", err)
		} else if n > 0 {
			log.Printf("[telemetry] ring warmed up from DB: %d buckets (%.1f hours)",
				n, float64(n)/60.0)
		}
	}

	if err := telemetry.InitASNRingSchema(db); err != nil {
		log.Printf("[telemetry] ASN ring schema init failed: %v", err)
	} else {
		n, err := telemetry.WarmupASNRingFromDB(db)
		if err != nil {
			log.Printf("[telemetry] ASN ring warmup failed: %v", err)
		} else if n > 0 {
			log.Printf("[telemetry] ASN ring warmed up: %d slot×ASN entries", n)
		}
	}

	if err := telemetry.InitIfaceRingSchema(db); err != nil {
		log.Printf("[telemetry] iface ring schema init failed: %v", err)
	} else {
		n, err := telemetry.WarmupIfaceRingFromDB(db)
		if err != nil {
			log.Printf("[telemetry] iface ring warmup failed: %v", err)
		} else if n > 0 {
			log.Printf("[telemetry] iface ring warmed up: %d slot×iface entries", n)
		}
	}

	telemetry.StartScheduler(ctx, db, cfg.Telemetry.BucketRetentionDays, cfg.Storage.WriteBatchRows)
	log.Printf("[telemetry] aggregator ready (myASN=%d nets=%d)", cfg.MyASN, len(myNets))

	// ── FlowStore ─────────────────────────────────────────────────────────────
	fsSettings := flowstore.Settings{
		RetentionDays:         cfg.Flowstore.RetentionDays,
		TimelineRetentionDays: cfg.Flowstore.TimelineRetentionDays,
		DailyRetentionDays:    cfg.Flowstore.DailyRetentionDays,
		TopIPs:                cfg.Flowstore.TopIPs,
		TopPrefixes:           cfg.Flowstore.TopPrefixes,
		TopPorts:              cfg.Flowstore.TopPorts,
		MaxTrackedIPs:         cfg.Flowstore.MaxTrackedIPs,
		MaxTrackedPrefixes:    cfg.Flowstore.MaxTrackedPrefixes,
		MaxTrackedPorts:       cfg.Flowstore.MaxTrackedPorts,
		DailyASNIfaceMinShare: cfg.Flowstore.DailyASNIfaceMinShare,
		WriteBatchRows:        cfg.Storage.WriteBatchRows,
		SpreadMaxMinutes:      cfg.Ingest.SpreadMaxMinutes,
		FlushLagSeconds:       cfg.Flowstore.FlushLagSeconds,
	}
	var flowRanger cidranger.Ranger
	if listener != nil {
		flowRanger = listener.Ranger
	}
	if err := flowstore.Init(db, uint32(cfg.MyASN), myNets, flowDir, flowRanger, geo, fsSettings); err != nil {
		log.Printf("[flowstore] init failed: %v", err)
	} else {
		log.Printf("[flowstore] ready")
	}
	logDiskBudget()

	// ── Protection list ───────────────────────────────────────────────────────
	protPath := filepath.Join("etc", "exclude.detections.conf")
	if err := detection.LoadProtectedFromDB(db); err != nil {
		log.Printf("[SAFEGUARD] protection list not loaded (%s): %v", protPath, err)
	} else {
		log.Printf("[SAFEGUARD] protection list loaded from %s", protPath)
	}
	if cfg.SelfProtectionEnabled() {
		setSelfProtection(cfg)
	}
	// ── Protection feeds (CDN edge ranges) ───────────────────────────────────
	// The cache is applied synchronously, before blackholes are restored, so a
	// protected range is never re-announced; the 60s ticker below withdraws
	// any stored blackhole a feed now covers.
	if cfg.ProtectionFeedsEnabled() {
		pfc := cfg.ProtectionFeeds
		detection.SetFeedSkipInterval(max(pfc.SkipEventInterval, 0))
		detection.SetFeedSuppressAlerts(cfg.ProtectionFeedsSuppressAlerts())
		var feeds []protectfeed.Feed
		seen := map[string]bool{}
		for _, f := range pfc.Feeds {
			pf := protectfeed.Feed{Name: f.Name, URL: f.URL, Format: f.Format, MinPrefixes: f.MinPrefixes, MaxPrefixes: f.MaxPrefixes}
			if err := pf.Validate(); err != nil {
				log.Printf("[protectfeed] skipping feed: %v", err)
				continue
			}
			// Status, cache file and protection set are keyed by name.
			if seen[pf.Name] {
				log.Printf("[protectfeed] skipping feed %q: duplicate name", pf.Name)
				continue
			}
			seen[pf.Name] = true
			feeds = append(feeds, pf)
		}
		limits := protectfeed.Limits{
			MinIPv4PrefixLen: pfc.MinIPv4PrefixLen, MinIPv6PrefixLen: pfc.MinIPv6PrefixLen,
			MaxSpaceGrowth: pfc.MaxSpaceGrowth, MinShrink: pfc.MinShrink,
			FetchTimeout: pfc.FetchTimeout, MaxBodyBytes: pfc.MaxBodyBytes, RetryMin: pfc.RetryMin,
		}
		pm := protectfeed.New(feeds, pfc.CacheDir, pfc.Refresh, limits, detection.SetFeedProtected)
		pm.LoadCache()
		go pm.Run(ctx)
		api.ProtectionFeeds = pm
		log.Printf("[protectfeed] enabled: %d feed(s), refresh=%s cache=%s", len(feeds), pfc.Refresh, pfc.CacheDir)
	}

	go func() {
		w, err := fsnotify.NewWatcher()
		if err != nil {
			log.Printf("[SAFEGUARD] fsnotify init failed: %v", err)
			return
		}
		defer w.Close()
		_ = w.Add(protPath)
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-w.Events:
				if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 {
					time.Sleep(150 * time.Millisecond)
					if err := detection.LoadProtectedFromDB(db); err != nil {
						log.Printf("[SAFEGUARD] reload failed: %v", err)
					} else {
						log.Printf("[SAFEGUARD] reloaded protection list (%s)", protPath)
					}
				}
			case err := <-w.Errors:
				log.Printf("[SAFEGUARD] fsnotify error: %v", err)
			}
		}
	}()
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if detection.LoadProtectedFromDB(db) == nil {
					// Catches exclusions added outside the API (CLI, sqlite3).
					var rep detection.Reporter
					if cfm != nil { // avoid a typed-nil interface
						rep = cfm
					}
					if _, err := detection.WithdrawProtectedBlackholes(db, rep); err != nil {
						log.Printf("[SAFEGUARD] withdrawing excluded blackholes failed: %v", err)
					}
				}
			}
		}
	}()

	dlog("GeoIP ASN DB: %s", cfg.GeoIP.ASNDB)

	// ── Detection excludes DB (SQLite-backed, migrates from flat file) ────
	if db != nil {
		if err := detection.InitExcludesTable(db); err != nil {
			log.Printf("[SAFEGUARD] excludes table init failed: %v", err)
		} else {
			n, err := detection.MigrateExcludesFromFile(db, protPath)
			if err != nil {
				log.Printf("[SAFEGUARD] excludes migration error: %v", err)
			} else if n > 0 {
				log.Printf("[SAFEGUARD] migrated %d entries from %s into SQLite", n, protPath)
			}
			// Use DB as the live source going forward.
			if err := detection.LoadProtectedFromDB(db); err != nil {
				log.Printf("[SAFEGUARD] LoadProtectedFromDB failed: %v", err)
			} else {
				log.Printf("[SAFEGUARD] loaded exclusions from SQLite")
			}
			api.DetectionDB = db
		}
	}

	// ── SNMP ──────────────────────────────────────────────────────────────────
	var ifNameCache *enrich.IFNameCache
	if config.EnrichEnabled(cfg, "snmp") && cfg.SNMP.Enabled {
		log.Printf("[INFO] SNMP enrichment enabled (target=%s)", cfg.SNMP.Target)
		snmpClient, err := enrich.InitSNMPClient(cfg.SNMP)
		if err != nil {
			log.Printf("[WARN] SNMP connect failed: %v", err)
		} else {
			ifNameCache = enrich.NewIFNameCache()
			ifNameCache.StartRefreshLoop(snmpClient, 5*time.Minute)
			enrich.SNMPClient = snmpClient
			enrich.IFNames = ifNameCache
			enrich.StartSNMPStatsCollector()
		}
	} else {
		log.Printf("[INFO] SNMP enrichment disabled")
	}

	// ── BGP ───────────────────────────────────────────────────────────────────
	if config.EnrichEnabled(cfg, "bgp") && cfg.BGP.Listener.Enabled {
		listener = bgp.NewBGPListener(cfg.BGP.Listener)
		bgp.SetMyASN(cfg.BGP.Listener.ASN)
		if err := listener.Start(); err != nil {
			log.Fatalf("Failed to start BGP listener: %v", err)
		}
		bgp.SetAnnounceServer(listener.Server)
		bgp.LocalBGPAddress = cfg.BGP.Listener.ListenIP

		log.Print("[INFO] Warming up BGP session...")
		listener.WaitReady(ctx, 100_000, 60*time.Second)
		log.Printf("[INFO] BGP warm-up done. Known prefixes: %d", listener.PathCount)

		for _, n := range myNets {
			entry := bgp.BGPEnrichedEntry{
				Net:    *n,
				ASN:    cfg.MyASN,
				ASPath: []string{fmt.Sprintf("%d", cfg.MyASN)},
			}
			if err := listener.Ranger.Insert(entry); err != nil {
				log.Printf("[WARN] Failed to insert local prefix %s: %v", n.String(), err)
			} else {
				log.Printf("[INFO] Inserted local prefix %s into BGP Ranger (ASN %d)", n.String(), cfg.MyASN)
			}
		}
	}

	// ── PTR resolver ──────────────────────────────────────────────────────────
	if config.EnrichEnabled(cfg, "ptr") {
		log.Println("[INFO] PTR enrichment enabled")
		enrich.StartPTRResolver(cfg, geo, debug)
	}

	// ── Flow log (Phase 2 Tier 0, opt-in) ─────────────────────────────────────
	if cfg.FlowLog.Enabled {
		fl, err := flowlog.Init(ctx, flowlog.Config{
			DBPath:     cfg.FlowLog.DBPath,
			MaxBytes:   int64(cfg.FlowLog.MaxGB * (1 << 30)),
			SampleRate: cfg.FlowLog.SampleRate,
			BufferSize: cfg.FlowLog.BufferSize,
			BatchSize:  cfg.FlowLog.BatchSize,
		})
		if err != nil {
			log.Printf("[flowlog] init failed: %v", err)
		} else {
			defer fl.Close()
			log.Printf("[flowlog] enabled: db=%s cap=%.1fGB sample=1/%d",
				cfg.FlowLog.DBPath, cfg.FlowLog.MaxGB, cfg.FlowLog.SampleRate)
		}
	}

	// ── Flow pipeline ─────────────────────────────────────────────────────────
	batcher := flow.NewInsertFlowBatcher(
		nil,                   // no inserter needed
		200,                   // batch size (or cfg.Enrich.BatchSize)
		1000*time.Millisecond, // flush interval (or cfg.Enrich.FlushIntervalMs)
		listener.Ranger,
		ifNameCache,
		cfg.BGP.Listener.StoreASPath,
		geo,
		flowDir,
	)
	defer batcher.Close()

	// ── Mail egress memory ────────────────────────────────────────────────────
	if cfg.MailWatchEnabled() {
		if err := mailwatch.InitSchema(db); err != nil {
			log.Printf("[mailwatch] schema init failed: %v", err)
		} else {
			mw := mailwatch.New(mailwatch.Config{
				Ports:      cfg.MailWatch.Ports,
				Bucket:     cfg.MailWatch.Bucket,
				MaxSenders: cfg.MailWatch.MaxSenders,
				MaxDsts:    cfg.MailWatch.MaxDsts,
				TopN:       cfg.MailWatch.TopN,
			})
			if cfg.MailWatchAlertsEnabled() {
				ma := cfg.MailWatch.Alerts
				mw.SetAlerts(mailwatch.AlertConfig{
					Enabled:          true,
					LearningPeriod:   ma.LearningPeriod,
					NewSenderMinDsts: ma.NewSenderMinDsts,
					SpikeMinDsts:     ma.SpikeMinDsts,
					SpikeFactor:      ma.SpikeFactor,
					BaselineWindow:   ma.BaselineWindow,
					Cooldown:         ma.Cooldown,
				}, func(a mailwatch.Alert) {
					if alerter.Global == nil {
						return
					}
					ptr := ""
					if resolver != nil {
						ptr = resolver.LookupPTR(a.IP)
					}
					tags := map[string]string{
						"ip": a.IP, "port": strconv.Itoa(a.Port), "kind": a.Kind,
						"uniq_dsts": strconv.Itoa(a.UniqDsts), "flows": strconv.FormatUint(a.Flows, 10),
					}
					if ptr != "" {
						tags["ptr"] = ptr
					}
					if len(a.TopASNs) > 0 {
						tags["top_asn"] = fmt.Sprintf("AS%d %s", a.TopASNs[0].ASN, a.TopASNs[0].Name)
					}
					alerter.Global.SendAsync(alerter.Event{
						Title:    "Mail egress " + a.Kind + ": " + a.IP,
						Body:     a.Summary(),
						Severity: alerter.Severity(a.Severity),
						Source:   alerter.SourceDetection,
						Tags:     tags,
						Time:     time.Unix(a.Ts, 0),
					})
				})
			}
			mwDone := make(chan struct{})
			go func() { mw.Run(ctx, db); close(mwDone) }()
			// Let the final bucket flush before db.Close (deferred earlier).
			defer func() {
				select {
				case <-mwDone:
				case <-time.After(20 * time.Second): // covers the flush retries
				}
			}()
			batcher.SetMailWatch(mw)
			log.Printf("[mailwatch] enabled: ports=%v bucket=%s", cfg.MailWatch.Ports, cfg.MailWatch.Bucket)
		}
	}

	log.Print("[INFO] Starting NetFlow collectors...")
	flowCollectors := cfg.GetCollectors()
	if len(flowCollectors) == 0 {
		log.Print("[INFO] No NetFlow collectors configured")
	} else {
		for _, f := range flowCollectors {
			go f.Start()
		}
		log.Printf("[INFO] %d NetFlow collector(s) started", len(flowCollectors))
	}

	for _, f := range flowCollectors {
		if netflow, ok := f.(*collectors.Netflow); ok && netflow.FlowChannel != nil {
			go func(n *collectors.Netflow) {
				counter := 0
				for raw := range n.FlowChannel {
					dlog("Flow: Proto=%v Src=%v Dst=%v",
						raw[fields.PROTOCOL], raw[fields.IPV4_SRC_ADDR], raw[fields.IPV4_DST_ADDR])

					// publish raw record before any conversion
					telemetry.RawTap.Publish("mikrotik", func() map[uint16]string {
						m := make(map[uint16]string, len(raw))
						for k, v := range raw {
							m[k] = v.ToString()
						}
						return m
					}())

					fr := flow.ConvertToFlowRecord(raw)
					batcher.Add(fr)

					if engine != nil {
						engine.AddFlow(detection.Flow{
							Timestamp: fr.TimestampEnd,
							SrcIP:     fr.SrcHost,
							DstIP:     fr.DstHost,
							SrcPort:   fr.SrcPort,
							DstPort:   fr.DstPort,
							Proto:     detection.ProtocolToString(fr.Proto),
							TCPFlags:  fr.TCPFlags,
							Packets:   fr.Packets,
							Bytes:     fr.Bytes,
						})
					}

					counter++
					if counter%100000 == 0 {
						log.Printf("[NETFLOW] Processed %d flows", counter)
					}
				}
			}(netflow)
		}
	}

	// ── Detection engine ──────────────────────────────────────────────────────
	if cfg.Detection.Enabled {
		detection.InitDebugDetection(cfg.Detection.DebugDetection)
		log.Print("[INFO] Detection engine enabled")

		detectionRules, err = detection.LoadDetectionRules(cfg.Detection.RulesConfig)
		if err != nil {
			log.Fatalf("Failed to load detection rules: %v", err)
		}
		log.Printf("[INFO] Loaded %d detection rules", len(detectionRules))

		maxWin := 10 * time.Second
		if cfg.Detection.FlowCacheMaxWindow != "" {
			if d, err := time.ParseDuration(cfg.Detection.FlowCacheMaxWindow); err == nil {
				maxWin = d
			} else {
				log.Printf("[WARN] Invalid flow_cache_max_window: %v", err)
			}
		}

		var store detection.DetectionStore
		if db != nil {
			store = detection.NewSQLiteStore(db)
			log.Println("[INFO] Using SQLite detection store")
		} else {
			store = detection.NewMemoryStore()
			log.Println("[WARN] Using in-memory detection store")
		}

		engine = detection.NewEngine(detectionRules, cfg.MyASN, myNets, maxWin, enrichers.Geo, enrichers.DNS, store)
		if cfm != nil {
			engine.SetReporter(cfm)
		}
		engine.SetAlertCooldown(cfg.Detection.AlertCooldown)

		if cfg.Detection.Anomaly.Enabled {
			anom, _ := detection.StartAnomalyStack(ctx, cfg, engine, store, configPath)
			anom.SetDB(db)
		}

		go engine.Run(ctx)
		api.RegisterDebugComponent("detection", engine.DebugStats)
		log.Printf("[INFO] Detection engine started (maxWindow=%s)", maxWin)
	} else {
		log.Print("[INFO] Detection engine disabled")
	}

	// Re-announce unexpired blackholes once the rules are loaded, so each one
	// carries its rule's next-hop/communities (detectionRules is nil when the
	// engine is disabled; the restore then falls back to the defaults).
	if listener != nil && db != nil {
		if err := detection.RestoreActiveBlackholes(db, detectionRules); err != nil {
			log.Printf("[WARN] Failed to restore active blackholes: %v", err)
		}
	}

	// ── RouterOS API client ───────────────────────────────────────────────
	var rosClient *routeros.Client
	var um *pathfinder.UpstreamMap // <- add this here, outside the Pathfinder block

	if config.AppConfig.RouterOS.Enabled {
		rosCfg := routeros.Config{
			Address:        config.AppConfig.RouterOS.Address,
			Username:       config.AppConfig.RouterOS.Username,
			Password:       config.AppConfig.RouterOS.Password,
			InsecureTLS:    config.AppConfig.RouterOS.InsecureTLS,
			TimeoutSeconds: config.AppConfig.RouterOS.TimeoutSeconds,
		}
		rosClient, err = routeros.Dial(rosCfg)
		if err != nil {
			log.Printf("[RouterOS] REST connection failed (non-fatal): %v", err)
			rosClient = nil
		} else {
			log.Printf("[RouterOS] REST client ready (%s)", config.AppConfig.RouterOS.Address)
			api.PathfinderROSClient = rosClient
		}
	}

	// ── Pathfinder ────────────────────────────────────────────────────────
	{
		// remove: var um *pathfinder.UpstreamMap

		if rosClient != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			addrs, err := rosClient.ListIPAddresses(ctx)
			cancel()
			if err == nil {
				nextHopMap := routeros.BuildNextHopMap(addrs)
				log.Printf("[Pathfinder] auto-discovered %d interface subnets for upstream resolution", len(addrs))
				for k, v := range config.AppConfig.Pathfinder.NextHopMap {
					nextHopMap[k] = v
				}
				um = pathfinder.NewUpstreamMap(
					config.AppConfig.Pathfinder.CommunityMap,
					config.AppConfig.Pathfinder.TransitASNMap,
					nextHopMap,
					config.AppConfig.MyASN,
				)
			} else {
				log.Printf("[Pathfinder] RouterOS IP address fetch failed, using config only: %v", err)
			}
		}

		if um == nil {
			um = pathfinder.NewUpstreamMap(
				config.AppConfig.Pathfinder.CommunityMap,
				config.AppConfig.Pathfinder.TransitASNMap,
				config.AppConfig.Pathfinder.NextHopMap,
				config.AppConfig.MyASN,
			)
		}

		if listener != nil {
			api.PathfinderResolver = pathfinder.NewResolver(listener.Server, um)
		} else {
			log.Printf("[Pathfinder] BGP listener not ready, resolver unavailable")
		}

		api.PathfinderROSClient = rosClient
		log.Printf("[Pathfinder] resolver ready")
	}

	// ── RIB Watcher ──────────────────────────────────────────────────────────
	if listener != nil {
		ribWatcher := rib.New(listener.Server, um, enrichers.Geo) // <- pass um, not nil
		go ribWatcher.Run(ctx)
		api.RIB = ribWatcher
		api.RegisterDebugComponent("rib", ribWatcher.DebugStats)
		log.Printf("[rib] watcher started — adj-in polling active")
	}

	// ── BGP Monitor ──────────────────────────────────────────────────────────
	if rosClient != nil {
		if err := bgpmon.InitSchema(db); err != nil {
			log.Printf("[bgpmon] schema init failed: %v", err)
		} else {
			mon := bgpmon.New(db, rosClient, alerter.Global, enrichers.Geo)
			go mon.Run(ctx)
			api.BGPMon = mon
			log.Printf("[bgpmon] session monitor started")
		}
	} else {
		log.Printf("[bgpmon] disabled — RouterOS not connected")
	}

	// ── goauth ────────────────────────────────────────────────────────────────
	if cfg.Auth.DBPath != "" {
		cookieName := cfg.Auth.CookieName
		if cookieName == "" {
			cookieName = "__Host-argus-sid"
		}
		sessionTTL := cfg.Auth.SessionTTL
		if sessionTTL == 0 {
			sessionTTL = 8 * time.Hour
		}
		idleTimeout := cfg.Auth.IdleTimeout
		if idleTimeout == 0 {
			idleTimeout = 30 * time.Minute
		}
		authMgr, err := goauth.New(goauth.Config{
			DBPath:        cfg.Auth.DBPath,
			SessionDBPath: cfg.Auth.SessionDBPath,
			SessionTTL:    sessionTTL,
			IdleTimeout:   idleTimeout,
			CookieName:    cookieName,
			SecureCookie:  cfg.Auth.SecureCookie,

			// MFA / WebAuthn. MFAEncryptionKey is required by goauth; when
			// left empty here goauth falls back to GOAUTH_MFA_ENCRYPTION_KEY.
			MFAEncryptionKey:      cfg.Auth.MFAEncryptionKey,
			MFAIssuer:             cfg.Auth.MFAIssuer,
			WebAuthnRPID:          cfg.Auth.WebAuthnRPID,
			WebAuthnRPDisplayName: cfg.Auth.WebAuthnRPDisplayName,
			WebAuthnOrigins:       cfg.Auth.WebAuthnOrigins,
		})
		if err != nil {
			log.Fatalf("[AUTH] failed to init: %v", err)
		}
		api.Auth = authMgr
		defer authMgr.Close()
		if cfg.Auth.SessionDBPath != "" {
			log.Printf("[AUTH] session store: %s (auth db: %s)", cfg.Auth.SessionDBPath, cfg.Auth.DBPath)
		} else {
			log.Printf("[AUTH] session store: %s", cfg.Auth.DBPath)
		}
	} else {
		log.Printf("[AUTH] db_path not configured — browser auth disabled")
	}

	// ── API ───────────────────────────────────────────────────────────────────
	go func() {
		api.Geo = geo
		api.DB = db
		api.Resolver = resolver
		if listener != nil {
			api.Ranger = listener.Ranger
		}
		api.TelemetryDB = db
		api.CFM = cfm
		api.Version = Version
		api.Start()
	}()

	<-ctx.Done()
	log.Println("Shutdown complete.")
}
