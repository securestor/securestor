package service

import (
	"context"
	"errors"
	"testing"

	"github.com/securestor/securestor/internal/models"
)

type fakeScores struct {
	VulnerabilityDatabase
	err error
}

func (f fakeScores) BaseScores(context.Context, []string) (map[string]float64, error) {
	return map[string]float64{"CVE-1": 9.8, "GHSA-2": 7.5}, f.err
}

func TestAddScores(t *testing.T) {
	scan := func() *models.SecurityScan {
		return &models.SecurityScan{Results: &models.ScanResults{VulnerabilityResults: &models.VulnerabilityResults{
			Vulnerabilities: []models.VulnerabilityItem{{ID: "GHSA-1", CVE: "CVE-1"}, {ID: "GHSA-2"}, {ID: "GHSA-2", Score: 3}, {ID: "SECRET"}}}}}
	}
	s := &ScanService{}
	s.AddScores(context.Background(), scan()) // without a database
	s.SetVulnerabilityDatabase(fakeScores{})
	s.AddScores(context.Background(), nil)
	s.AddScores(context.Background(), &models.SecurityScan{})
	got := scan()
	s.AddScores(context.Background(), got)
	for i, want := range []float64{9.8, 7.5, 3, 0} {
		if v := got.Results.VulnerabilityResults.Vulnerabilities[i]; v.Score != want {
			t.Errorf("%+v, want %v", v, want)
		}
	}
	s.SetVulnerabilityDatabase(fakeScores{err: errors.New("down")})
	s.AddScores(context.Background(), scan())
}
