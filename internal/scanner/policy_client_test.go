package scanner

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOPADecision(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want Decision
		err  error
	}{
		"complete":       {`{"result":{"allow":false,"action":"block","reason":"r","risk_score":110,"risk_level":"critical"}}`, Decision{Action: "block", Reason: "r", RiskScore: 110, RiskLevel: "critical"}, nil},
		"allow":          {`{"result":{"allow":true,"action":"allow"}}`, Decision{Allow: true, Action: "allow"}, nil},
		"undefined":      {`{}`, Decision{}, ErrNoDecision},
		"null":           {`{"result":null}`, Decision{}, ErrNoDecision},
		"no action":      {`{"result":{"allow":true}}`, Decision{}, ErrNoDecision},
		"no allow":       {`{"result":{"action":"allow"}}`, Decision{}, ErrNoDecision},
		"unknown action": {`{"result":{"allow":false,"action":"deny"}}`, Decision{}, ErrNoDecision},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.body)) }))
		got, err := NewOPAClient(srv.URL, "/v1/data/x").Evaluate(context.Background(), nil)
		srv.Close()
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}
