package flowstore

// upstream_split.go — network-wide "who do we exchange traffic with, and over
// which upstream" from the 5-min per-interface timeline. Unlike the per-host
// queries this counts every ASN (flowstore_timeline_iface has no top-N cut), so
// it is the right source for transit/peering decisions.

import (
	"context"
	"database/sql"
	"sort"
	"strings"
)

// ASNUpstreamBytes is one (ASN, upstream interface) cell of the split.
type ASNUpstreamBytes struct {
	Iface    string `json:"iface"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
}

// ASNUpstreamSplit is one remote ASN's traffic over the window, per upstream.
type ASNUpstreamSplit struct {
	ASN       uint32             `json:"asn"`
	Name      string             `json:"name,omitempty"`
	BytesIn   uint64             `json:"bytes_in"`
	BytesOut  uint64             `json:"bytes_out"`
	Upstreams []ASNUpstreamBytes `json:"upstreams"`
}

// Total returns the bytes ranked by dir ("in", "out", anything else = both).
func (s ASNUpstreamSplit) Total(dir string) uint64 {
	switch dir {
	case "in":
		return s.BytesIn
	case "out":
		return s.BytesOut
	}
	return s.BytesIn + s.BytesOut
}

// UpstreamSplitResult is the whole answer: ranked ASNs plus window totals.
type UpstreamSplitResult struct {
	Since       int64              `json:"since"`
	Until       int64              `json:"until"`
	TotalIn     uint64             `json:"total_in"`
	TotalOut    uint64             `json:"total_out"`
	ExcludedIn  uint64             `json:"excluded_in"`
	ExcludedOut uint64             `json:"excluded_out"`
	PerUpstream []ASNUpstreamBytes `json:"per_upstream"`
	ASNCount    int                `json:"asn_count"`
	ASNs        []ASNUpstreamSplit `json:"asns"`
}

// NormIfaceLabel lowercases and strips separators so "gr-ix", "GRIX" and
// "sfp2-GRIX" compare equal on substring match.
func NormIfaceLabel(s string) string {
	s = strings.ToLower(s)
	return strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(s)
}

// QueryASNUpstreamSplit sums flowstore_timeline_iface over [since, until) per
// (ASN, dir, iface), drops interfaces whose normalised name contains
// excludeIface (when set), ranks ASNs by dir and returns the top N with names.
// The range scan uses the (ts, …) primary-key index; ~2M rows per day, so
// callers should bound it with a ctx deadline (cancellation interrupts SQLite).
func QueryASNUpstreamSplit(ctx context.Context, db *sql.DB, since, until int64, topN int, dir, excludeIface string) (*UpstreamSplitResult, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT asn, dir, iface, SUM(bytes)
		FROM flowstore_timeline_iface
		WHERE ts >= ? AND ts < ?
		GROUP BY asn, dir, iface
	`, since, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	excl := NormIfaceLabel(strings.TrimSpace(excludeIface))
	res := &UpstreamSplitResult{Since: since, Until: until}
	byASN := map[uint32]*ASNUpstreamSplit{}
	ifIdx := map[uint32]map[string]int{}
	perUp := map[string]*ASNUpstreamBytes{}

	for rows.Next() {
		var (
			asn   uint32
			d     string
			iface string
			bytes int64
		)
		if err := rows.Scan(&asn, &d, &iface, &bytes); err != nil {
			continue
		}
		if bytes <= 0 {
			continue
		}
		b := uint64(bytes)
		in := d == "in"
		if excl != "" && strings.Contains(NormIfaceLabel(iface), excl) {
			if in {
				res.ExcludedIn += b
			} else {
				res.ExcludedOut += b
			}
			continue
		}
		s := byASN[asn]
		if s == nil {
			s = &ASNUpstreamSplit{ASN: asn}
			byASN[asn] = s
			ifIdx[asn] = map[string]int{}
		}
		i, ok := ifIdx[asn][iface]
		if !ok {
			i = len(s.Upstreams)
			ifIdx[asn][iface] = i
			s.Upstreams = append(s.Upstreams, ASNUpstreamBytes{Iface: iface})
		}
		pu := perUp[iface]
		if pu == nil {
			pu = &ASNUpstreamBytes{Iface: iface}
			perUp[iface] = pu
		}
		if in {
			s.BytesIn += b
			s.Upstreams[i].BytesIn += b
			pu.BytesIn += b
			res.TotalIn += b
		} else {
			s.BytesOut += b
			s.Upstreams[i].BytesOut += b
			pu.BytesOut += b
			res.TotalOut += b
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	all := make([]ASNUpstreamSplit, 0, len(byASN))
	for _, s := range byASN {
		sort.Slice(s.Upstreams, func(i, j int) bool {
			return s.Upstreams[i].BytesIn+s.Upstreams[i].BytesOut > s.Upstreams[j].BytesIn+s.Upstreams[j].BytesOut
		})
		all = append(all, *s)
	}
	sort.Slice(all, func(i, j int) bool {
		ti, tj := all[i].Total(dir), all[j].Total(dir)
		if ti != tj {
			return ti > tj
		}
		return all[i].ASN < all[j].ASN
	})
	res.ASNCount = len(all)
	if topN > 0 && len(all) > topN {
		all = all[:topN]
	}
	for _, pu := range perUp {
		res.PerUpstream = append(res.PerUpstream, *pu)
	}
	sort.Slice(res.PerUpstream, func(i, j int) bool {
		return res.PerUpstream[i].BytesIn+res.PerUpstream[i].BytesOut > res.PerUpstream[j].BytesIn+res.PerUpstream[j].BytesOut
	})

	// Names live on flowstore_timeline (the iface table has none). Look up only
	// the returned ASNs, via the (asn, ts) index.
	if len(all) > 0 {
		stmt, err := db.PrepareContext(ctx, `SELECT asn_name FROM flowstore_timeline
			WHERE asn = ? AND ts >= ? AND asn_name <> '' ORDER BY ts DESC LIMIT 1`)
		if err == nil {
			for i := range all {
				var name string
				if stmt.QueryRowContext(ctx, all[i].ASN, since).Scan(&name) == nil {
					all[i].Name = name
				}
			}
			stmt.Close()
		}
	}
	res.ASNs = all
	return res, nil
}
