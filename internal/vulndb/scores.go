package vulndb

import (
	"context"
	"slices"
	"strings"

	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/cvss"
)

// Score is how severe an advisory database says a vulnerability is. A vector
// is empty if the database gives none of that version.
type Score struct {
	AdvisoryID string
	V3         string // "CVSS:3.0/…" or "CVSS:3.1/…"
	V4         string // "CVSS:4.0/…"
}

// SpellID writes an ID as its source does. Findings have it in capitals, but
// GitHub's IDs are "GHSA-" and small letters.
func SpellID(id string) string {
	const ghsa = "GHSA-"
	if len(id) > len(ghsa) && strings.EqualFold(id[:len(ghsa)], ghsa) {
		return ghsa + strings.ToLower(id[len(ghsa):])
	}
	return id
}

// Scores returns the scores of vulnerabilities, by the ID asked for: a CVE, or
// the ID of an advisory, spelled as in a finding. An ID without a score is left out, and so is every ID
// while the database is off.
func (d *DB) Scores(ctx context.Context, ids []string) (map[string]Score, error) {
	out := map[string]Score{}
	if !d.Enabled() || len(ids) == 0 {
		return out, nil
	}
	spelled := make([]string, len(ids))
	for i, id := range ids {
		spelled[i] = SpellID(id)
	}
	rows, err := d.db.QueryContext(ctx, `
		SELECT advisory_id, aliases, cvss_v3_vector, CASE WHEN cvss_vector LIKE 'CVSS:4.%' THEN cvss_vector ELSE '' END
		FROM vulndb_advisories WHERE (advisory_id = ANY($1) OR aliases && $1) AND cvss_vector <> ''`, pq.Array(spelled))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s Score
		var aliases []string
		if err := rows.Scan(&s.AdvisoryID, pq.Array(&aliases), &s.V3, &s.V4); err != nil {
			return nil, err
		}
		for i, id := range spelled {
			if s.AdvisoryID != id && !slices.Contains(aliases, id) {
				continue
			}
			if old, ok := out[ids[i]]; !ok || s.before(old, id) {
				out[ids[i]] = s
			}
		}
	}
	return out, rows.Err()
}

// BaseScores returns the CVSS scores of vulnerabilities, by the ID asked for:
// version 3, or else 4. An ID without a score is left out.
func (d *DB) BaseScores(ctx context.Context, ids []string) (map[string]float64, error) {
	scores, err := d.Scores(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[string]float64, len(scores))
	for id, s := range scores {
		if score := cvss.Best(s.V3, s.V4); score > 0 {
			out[id] = score
		}
	}
	return out, nil
}

// before orders the advisories about one vulnerability, so that the answer is
// always the same: its own, then GitHub's, which are reviewed, then by ID.
func (s Score) before(o Score, id string) bool {
	rank := func(x Score) int {
		switch {
		case x.AdvisoryID == id:
			return 0
		case strings.HasPrefix(x.AdvisoryID, "GHSA-"):
			return 1
		}
		return 2
	}
	if a, b := rank(s), rank(o); a != b {
		return a < b
	}
	return s.AdvisoryID < o.AdvisoryID
}
