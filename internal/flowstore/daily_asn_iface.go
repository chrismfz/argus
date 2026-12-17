package flowstore

// daily_asn_iface.go — Tier-2 daily rollup of the per-upstream-interface
// timeline: bytes per (day, ASN, dir, iface), every ASN (no top-N, like its
// source flowstore_timeline_iface) except a tail folded into one "others" row
// per (dir, iface) — see Settings.DailyASNIfaceMinShare. It lets
// QueryASNUpstreamSplit answer month-long windows from ~8k rows per day
// instead of ~2M, and keeps the upstream split for daily_retention_days
// instead of the 30-day timeline.
//
// It has its own done-marker table rather than sharing flowstore_rollup_done,
// so days the detail rollup already marked are still backfilled here from
// whatever the timeline still holds. Unlike flowstore_rollup_done, a marker
// here is kept exactly as long as the day's rows (pruned together), so
// "marker present" always means "this day can be read from the rollup" — the
// query relies on that to decide which days come from the rollup and which
// from the timeline.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	"argus/internal/sqlite"
)

// ASNOthers is the asn of a flowstore_daily_asn_iface "others" row: the
// (dir, iface) sum of every ASN below daily_asn_iface_min_share that day.
// 4294967295 is reserved (RFC 7300) and never appears in flow data.
const ASNOthers uint32 = 4294967295

func initASNIfaceRollupSchema(db *sql.DB) error {
	_, err := db.Exec(`
	CREATE TABLE IF NOT EXISTS flowstore_daily_asn_iface (
		day   INTEGER NOT NULL,
		asn   INTEGER NOT NULL,
		dir   TEXT    NOT NULL,
		iface TEXT    NOT NULL,
		bytes INTEGER NOT NULL DEFAULT 0,
		-- ASNs this row stands for: 1, or how many tail ASNs an "others" row
		-- (asn = ASNOthers) folded together.
		asns  INTEGER NOT NULL DEFAULT 1
	);
	-- One covering index and no PRIMARY KEY: the whole-day range scan in
	-- QueryASNUpstreamSplit never touches the table b-tree, and ~8k rows/day
	-- kept for two years would make a second (PK) index cost gigabytes.
	-- (day, asn, dir, iface) is still unique by construction: a day is
	-- cleared before it is (re-)rolled from a GROUP BY on exactly those keys.
	CREATE INDEX IF NOT EXISTS idx_fsdasnif_day ON flowstore_daily_asn_iface(day, asn, dir, iface, bytes);

	-- Days rolled into flowstore_daily_asn_iface; pruned with the rows.
	CREATE TABLE IF NOT EXISTS flowstore_daily_asn_iface_done (day INTEGER PRIMARY KEY);
	`)
	return err
}

// asnIfaceOldestDay is the oldest day the ASN×iface rollup may hold: the scan
// window, further limited by daily retention so a pruned day is never re-rolled.
func (s *Store) asnIfaceOldestDay(today int64) int64 {
	oldest := today - int64(s.rollupWindowDays())*daySeconds
	if r := s.limits.DailyRetentionDays; r >= 0 {
		if c := today - int64(r)*daySeconds; c > oldest {
			oldest = c
		}
	}
	return oldest
}

// rollupASNIface rolls every settled, not-yet-rolled day of
// flowstore_timeline_iface into flowstore_daily_asn_iface. At first run this
// backfills every whole day the timeline still holds. A day that starts before
// the oldest timeline row is skipped: its start was already pruned (or argus
// was not yet running), so rolling it would store a partial day as complete.
//
// Like rollupDaily it must run before the timeline prune, and an error means
// the caller must skip that prune.
func (s *Store) rollupASNIface() error {
	return s.rollupASNIfaceAt(time.Now().UTC().Unix())
}

// rollupASNIfaceAt is rollupASNIface with the clock passed in (unix seconds),
// so tests can pin "now" instead of depending on the time of day.
func (s *Store) rollupASNIfaceAt(now int64) error {
	var minTS sql.NullInt64
	if err := s.db.QueryRow(`SELECT MIN(ts) FROM flowstore_timeline_iface`).Scan(&minTS); err != nil {
		return err
	}
	if !minTS.Valid {
		return nil // nothing to roll yet
	}
	for day := s.asnIfaceOldestDay(dayStart(now)); day+daySeconds <= now-rollupGraceSeconds; day += daySeconds {
		if day < minTS.Int64 {
			continue
		}
		var one int
		err := s.db.QueryRow(`SELECT 1 FROM flowstore_daily_asn_iface_done WHERE day = ?`, day).Scan(&one)
		if err == nil {
			continue
		}
		if err != sql.ErrNoRows {
			return err
		}
		if err := s.rollupASNIfaceDay(day); err != nil {
			return fmt.Errorf("asn×iface rollup day %d: %w", day, err)
		}
	}
	return nil
}

// rollupASNIfaceDay rolls one day: clear (idempotency), read the day's sums
// through a WAL read (~60k rows, buffered), fold the tail below
// DailyASNIfaceMinShare into one "others" row per (dir, iface), write in
// storage.write_batch_rows transactions, and set the done-marker last so a
// partial roll is redone on the next run.
func (s *Store) rollupASNIfaceDay(day int64) error {
	batch := s.limits.WriteBatchRows
	if _, err := sqlite.DeleteBatched(s.db, "flowstore_daily_asn_iface", "day = ?", batch, day); err != nil {
		return fmt.Errorf("clear: %w", err)
	}
	rows, err := s.db.Query(`
		SELECT asn, dir, iface, SUM(bytes)
		FROM flowstore_timeline_iface
		WHERE ts >= ? AND ts < ?
		GROUP BY asn, dir, iface`, day, day+daySeconds)
	if err != nil {
		return err
	}
	type cell struct {
		asn        uint32
		dir, iface string
		bytes      int64
	}
	var cells []cell
	var total int64
	for rows.Next() {
		var c cell
		if err := rows.Scan(&c.asn, &c.dir, &c.iface, &c.bytes); err != nil {
			rows.Close()
			return err
		}
		cells = append(cells, c)
		total += c.bytes
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	threshold := int64(-1) // keep every ASN
	if share := s.limits.DailyASNIfaceMinShare; share > 0 {
		threshold = int64(float64(total) * share)
	}
	type dirIface struct{ dir, iface string }
	type folded struct{ bytes, asns int64 }
	others := map[dirIface]*folded{}

	w := sqlite.NewBatchWriter(s.db, `
		INSERT INTO flowstore_daily_asn_iface (day, asn, dir, iface, bytes, asns)
		VALUES (?, ?, ?, ?, ?, ?)`, batch)
	for _, c := range cells {
		if c.bytes < threshold {
			k := dirIface{c.dir, c.iface}
			o := others[k]
			if o == nil {
				o = &folded{}
				others[k] = o
			}
			o.bytes += c.bytes
			o.asns++
			continue
		}
		if err := w.Add(day, c.asn, c.dir, c.iface, c.bytes, 1); err != nil {
			return err
		}
	}
	for k, o := range others {
		if err := w.Add(day, ASNOthers, k.dir, k.iface, o.bytes, o.asns); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR REPLACE INTO flowstore_daily_asn_iface_done (day) VALUES (?)`, day)
	return err
}

// pruneASNIface deletes ASN×iface rollup rows and their markers older than
// daily_retention_days (negative keeps forever). Markers go first so the query
// never reads a half-pruned day from the rollup.
func (s *Store) pruneASNIface() {
	s.pruneASNIfaceAt(time.Now().UTC().Unix())
}

// pruneASNIfaceAt is pruneASNIface with the clock passed in (unix seconds).
func (s *Store) pruneASNIfaceAt(now int64) {
	r := s.limits.DailyRetentionDays
	if r < 0 {
		return
	}
	cutoff := dayStart(now) - int64(r)*daySeconds
	if _, err := s.db.Exec(`DELETE FROM flowstore_daily_asn_iface_done WHERE day < ?`, cutoff); err != nil {
		log.Printf("[flowstore] prune flowstore_daily_asn_iface_done: %v", err)
		return
	}
	if _, err := sqlite.DeleteBatched(s.db, "flowstore_daily_asn_iface", "day < ?", s.limits.WriteBatchRows, cutoff); err != nil {
		log.Printf("[flowstore] prune flowstore_daily_asn_iface: %v", err)
	}
}

// asnIfaceRolledDays returns, ascending, the rolled days d with
// from <= d < to. A missing table (DB never opened by a writer with this
// schema) is not an error: the caller just reads everything from the timeline.
func asnIfaceRolledDays(ctx context.Context, db *sql.DB, from, to int64) ([]int64, error) {
	rows, err := db.QueryContext(ctx, `SELECT day FROM flowstore_daily_asn_iface_done
		WHERE day >= ? AND day < ? ORDER BY day`, from, to)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, nil
	}
	defer rows.Close()
	var days []int64
	for rows.Next() {
		var d int64
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		days = append(days, d)
	}
	return days, rows.Err()
}

// splitSource is one piece of a query window: either a [from, to) range of
// the 5-min timeline or a [from, to) run of whole rolled days.
type splitSource struct {
	rollup   bool
	from, to int64
}

// planSplitSources covers [since, until) with runs of rolled days (each fully
// inside the window) and timeline ranges for everything else — the partial
// first/last day, and any whole day not rolled yet.
func planSplitSources(since, until int64, rolled []int64) []splitSource {
	var out []splitSource
	cur := since
	for _, d := range rolled {
		if d < since || d+daySeconds > until {
			continue
		}
		if cur < d {
			out = append(out, splitSource{from: cur, to: d})
		}
		if n := len(out); n > 0 && out[n-1].rollup && out[n-1].to == d {
			out[n-1].to = d + daySeconds
		} else {
			out = append(out, splitSource{rollup: true, from: d, to: d + daySeconds})
		}
		cur = d + daySeconds
	}
	if cur < until {
		out = append(out, splitSource{from: cur, to: until})
	}
	return out
}

// ASNIfaceOldestWholeDay returns the start of the oldest UTC day the upstream
// split can answer completely: the oldest rolled day, or the first whole day
// still in flowstore_timeline_iface, whichever is older. ok is false when
// neither holds anything. Days before it are gone (pruned or never recorded);
// days partly before it would be read from a partly pruned timeline day, which
// is both incomplete and slow, so whole-day callers clamp their window to it.
func ASNIfaceOldestWholeDay(ctx context.Context, db *sql.DB) (day int64, ok bool, err error) {
	var rolled, minTS sql.NullInt64
	// A missing rollup table (older schema) just means "nothing rolled".
	if e := db.QueryRowContext(ctx, `SELECT MIN(day) FROM flowstore_daily_asn_iface_done`).Scan(&rolled); e != nil && ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	if err := db.QueryRowContext(ctx, `SELECT MIN(ts) FROM flowstore_timeline_iface`).Scan(&minTS); err != nil {
		return 0, false, err
	}
	if minTS.Valid {
		day = dayStart(minTS.Int64)
		if day < minTS.Int64 {
			day += daySeconds
		}
		ok = true
	}
	if rolled.Valid && (!ok || rolled.Int64 < day) {
		day, ok = rolled.Int64, true
	}
	return day, ok, nil
}

// IfaceDayBytes is one day's bytes on one upstream interface.
type IfaceDayBytes struct {
	Day      int64  `json:"day"` // unix seconds, 00:00 UTC
	Iface    string `json:"iface"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
}

// QueryIfaceDailyBytes returns per-day, per-interface byte totals for the
// rolled days in [since, until) (unix seconds; days not rolled yet are
// absent). Totals include the folded "others" rows, so they are exact. It
// reads only the covering index: ~8k entries per day.
func QueryIfaceDailyBytes(ctx context.Context, db *sql.DB, since, until int64) ([]IfaceDayBytes, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT day, iface, dir, SUM(bytes)
		FROM flowstore_daily_asn_iface
		WHERE day >= ? AND day < ?
		GROUP BY day, iface, dir
		ORDER BY day`, since, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type key struct {
		day   int64
		iface string
	}
	idx := map[key]int{}
	var out []IfaceDayBytes
	for rows.Next() {
		var day int64
		var iface, dir string
		var b uint64
		if err := rows.Scan(&day, &iface, &dir, &b); err != nil {
			return nil, err
		}
		k := key{day, iface}
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, IfaceDayBytes{Day: day, Iface: iface})
		}
		if dir == "in" {
			out[i].BytesIn += b
		} else {
			out[i].BytesOut += b
		}
	}
	return out, rows.Err()
}
