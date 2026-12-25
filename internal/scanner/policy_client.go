package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// ErrNoDecision means the policy gave no complete decision for the input.
var ErrNoDecision = errors.New("the policy gave no decision")

var policyActions = map[string]bool{"allow": true, "warn": true, "quarantine": true, "block": true}

// OPA client with configurable policy path
type OPAClient struct {
	URL        string // base URL, e.g. http://opa:8181
	PolicyPath string // e.g. /v1/data/securestor/policy/allow
	http       *http.Client
}

func NewOPAClient(baseURL, policyPath string) *OPAClient {
	return &OPAClient{URL: baseURL, PolicyPath: policyPath, http: &http.Client{Timeout: 10 * time.Second}}
}

func (o *OPAClient) Evaluate(ctx context.Context, artifactMeta map[string]interface{}) (Decision, error) {
	input := map[string]interface{}{"input": artifactMeta}
	b, _ := json.Marshal(input)
	req, err := http.NewRequestWithContext(ctx, "POST", o.URL+o.PolicyPath, bytes.NewReader(b))
	if err != nil {
		return Decision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.http.Do(req)
	if err != nil {
		return Decision{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return Decision{}, fmt.Errorf("opa error status: %d", resp.StatusCode)
	}
	var out struct {
		Result *struct {
			Allow     *bool   `json:"allow"`
			Action    string  `json:"action"`
			Reason    string  `json:"reason"`
			RiskScore float64 `json:"risk_score"`
			RiskLevel string  `json:"risk_level"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Decision{}, err
	}
	// OPA answers 200 without a result when the rules decide nothing. That is
	// not a permission.
	r := out.Result
	if r == nil || r.Allow == nil || !policyActions[r.Action] {
		return Decision{}, ErrNoDecision
	}
	return Decision{Allow: *r.Allow, Action: r.Action, Reason: r.Reason, RiskScore: int(r.RiskScore), RiskLevel: r.RiskLevel}, nil
}
