package findings

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestMissingScoresAreFilledIn(t *testing.T) {
	list := func() []Finding {
		return []Finding{{ID: "CVE-1", Score: 5}, {ID: "GHSA-2"}, {ID: "SECRET-AWS"}}
	}
	var asked []string
	s := &Store{}
	s.SetScores(func(_ context.Context, ids []string) (map[string]float64, error) {
		asked = ids
		return map[string]float64{"CVE-1": 9.8, "GHSA-2": 7.5}, nil
	})
	got := list()
	s.addScores(context.Background(), got)
	if got[0].Score != 5 || got[1].Score != 7.5 || got[2].Score != 0 || !slices.Equal(asked, []string{"GHSA-2", "SECRET-AWS"}) {
		t.Errorf("%+v, asked for %v", got, asked)
	}
	s.SetScores(func(context.Context, []string) (map[string]float64, error) { return nil, errors.New("down") })
	got = list()
	s.addScores(context.Background(), got)
	if got[0].Score != 5 || got[1].Score != 0 {
		t.Errorf("after a failure: %+v", got)
	}
}
