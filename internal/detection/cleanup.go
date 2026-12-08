package detection

import (
	"database/sql"
	"fmt"
	"log"
	"time"

	"argus/internal/bgp"
)

// PruneDetections deletes rows from the detections table whose last_seen is
// older than maxAge. The table would otherwise grow without bound, one row per
// (ip, rule) ever seen (including the "bh-escalate:*" escalation counters).
// maxAge <= 0 disables pruning (keep forever). Comparison goes through SQLite's
// datetime() so it is correct across timezone offsets / DST.
func PruneDetections(db *sql.DB, maxAge time.Duration) error {
	if maxAge <= 0 {
		return nil
	}
	res, err := db.Exec(
		`DELETE FROM detections WHERE datetime(last_seen) < datetime('now', ?)`,
		fmt.Sprintf("-%d seconds", int64(maxAge.Seconds())),
	)
	if err != nil {
		return fmt.Errorf("prune detections: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		log.Printf("[detections] pruned %d rows older than %s", n, maxAge)
	}
	return nil
}

// expires_at is stored as RFC3339 with the local offset
// ("2026-10-27T23:30:37+02:00"). Comparing that string to datetime('now')
// ("2026-10-27 21:31:00", UTC, space separator) is wrong twice over: the 'T'
// sorts after ' ' so every same-UTC-day row looks unexpired, and the offset is
// ignored. julianday() parses both forms into an absolute instant. Rows whose
// expires_at does not parse (NULL julianday) are neither active nor expired.
const (
	activeBlackholeCond  = `julianday(expires_at) > julianday('now')`
	expiredBlackholeCond = `julianday(expires_at) <= julianday('now')`
)

// CleanupExpiredBlackholes withdraws and deletes every blackhole whose
// expires_at has passed, and tells CFM to unblock it. reporter may be nil
// (CFM disabled).
//
// HandleBlackhole's in-memory TTL timer also unblocks in CFM, but it is lost
// on restart, and rows whose expiry was set in the DB (e.g. permanent
// blackholes converted to a fixed expiry) never had one. Without the unblock
// here, such an IP leaves BGP but stays blacklisted in CFM forever — CFM got
// it with no TTL. A duplicate unblock after the timer already sent one is
// harmless.
func CleanupExpiredBlackholes(db *sql.DB, reporter Reporter) error {
	rows, err := db.Query(`
		SELECT prefix, rule FROM blackholes
		WHERE ` + expiredBlackholeCond)
	if err != nil {
		return fmt.Errorf("failed to query expired blackholes: %w", err)
	}
	defer rows.Close()

	type expiredRow struct {
		prefix string
		rule   string
	}
	var expired []expiredRow
	for rows.Next() {
		var r expiredRow
		var rule sql.NullString
		if err := rows.Scan(&r.prefix, &rule); err == nil {
			if rule.Valid {
				r.rule = rule.String
			}
			expired = append(expired, r)
		}
	}

	for _, r := range expired {
		prefix := r.prefix
		err := bgp.WithdrawPrefix(prefix)
		if err != nil {
			log.Printf("[WARN] Failed to withdraw expired prefix %s: %v", prefix, err)
		} else {
			log.Printf("[INFO] Withdrawn expired blackhole %s", prefix)
		}

		// Διαγραφή από SQLite
		_, err = db.Exec(`DELETE FROM blackholes WHERE prefix = ?`, prefix)
		if err != nil {
			log.Printf("[ERROR] Failed to delete expired prefix %s from DB: %v", prefix, err)
		}

		RecordBlackholeEvent(db, BlackholeEvent{
			Prefix: prefix,
			Event:  BHEventExpired,
			Source: BHSourceCleanup,
			Rule:   r.rule,
			Reason: "TTL expired (cleanup)",
		})

		if reporter != nil {
			ip := prefixIP(prefix)
			if err := reporter.ReportUnblock(ip, "auto", "TTL expired"); err != nil {
				log.Printf("[CFM] report unblock failed ip=%s err=%v", ip, err)
			}
		}
	}

	if len(expired) > 0 {
		log.Printf("[CLEANUP] Removed %d expired blackholes", len(expired))
	}

	return nil
}
