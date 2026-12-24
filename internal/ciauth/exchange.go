package ciauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/middleware"
)

// Exchange errors. The caller learns only ErrRejected, never why: the reason
// goes to the log, so a probe cannot tell which check failed.
var (
	ErrRejected = errors.New("the CI token was not accepted by any CI trust policy")
	// ErrReplayed: the token's id was already exchanged.
	ErrReplayed = errors.New("this CI token was already used")
)

// MaxTokenBytes bounds the identity token read from a request.
const MaxTokenBytes = 16 << 10

// Minter signs a SecureStor token for a CI service account.
type Minter func(userID, tenantID uuid.UUID, username string, ttl time.Duration, ci middleware.CIIdentity) (string, time.Time, error)

// KeySource returns the signing keys of an issuer.
type KeySource func(ctx context.Context, issuer string) (oidc.KeySet, error)

// Exchanger trades CI identity tokens for SecureStor tokens.
type Exchanger struct {
	Store *Store
	Keys  KeySource
	Mint  Minter
	Now   func() time.Time
}

// Result is a successful exchange.
type Result struct {
	Token      string    `json:"token"`
	ExpiresAt  time.Time `json:"expires_at"`
	Policy     string    `json:"policy"`
	Username   string    `json:"username"`
	Subject    string    `json:"subject"`
	ExchangeID uuid.UUID `json:"exchange_id"`
}

// Exchange verifies rawToken against the tenant's CI trust policies.
func (e *Exchanger) Exchange(ctx context.Context, tenantID uuid.UUID, rawToken string) (*Result, error) {
	ctx = database.WithTenantScope(ctx, tenantID)
	rawToken = strings.TrimSpace(rawToken)
	reject := func(reason string, args ...any) (*Result, error) {
		slog.WarnContext(ctx, "CI token rejected", append([]any{"component", "ci_auth", "tenant_id", tenantID, "reason", reason}, args...)...)
		return nil, ErrRejected
	}
	if rawToken == "" || len(rawToken) > MaxTokenBytes {
		return reject("missing or oversized token")
	}

	// The issuer picks the policies (and the keys); it is verified below.
	unverified := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(rawToken, unverified); err != nil {
		return reject("not a JWT")
	}
	issuer, _ := unverified["iss"].(string)
	if issuer == "" {
		return reject("no issuer")
	}
	policies, err := e.Store.forIssuer(ctx, tenantID, strings.TrimRight(issuer, "/"))
	if err != nil {
		return nil, err
	}
	if len(policies) == 0 {
		return reject("no enabled policy for the issuer", "issuer", issuer)
	}

	keys, err := e.Keys(ctx, issuer)
	if err != nil {
		slog.ErrorContext(ctx, "CI issuer keys unavailable", "component", "ci_auth", "issuer", issuer, "error", err)
		return nil, ErrRejected
	}
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	verifier := oidc.NewVerifier(issuer, keys, &oidc.Config{SkipClientIDCheck: true, Now: now})
	idToken, err := verifier.Verify(ctx, rawToken)
	if err != nil {
		return reject("signature, issuer or expiry", "issuer", issuer, "error", err.Error())
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return reject("unreadable claims")
	}
	claims["sub"] = idToken.Subject

	p, ok := choose(policies, idToken.Audience, claims)
	if !ok {
		return reject("no policy's audience and claim rules match", "issuer", issuer, "subject", idToken.Subject)
	}

	ttl := time.Duration(p.TokenTTLSeconds) * time.Second
	kept, _ := json.Marshal(keptClaims(claims))
	jti, _ := claims["jti"].(string)
	exchangeID := uuid.New()
	var res *Result
	err = e.Store.inTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO ci_token_exchanges (exchange_id, tenant_id, policy_id, issuer, subject, jti, claims, token_expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			exchangeID, tenantID, p.ID, issuer, idToken.Subject, nullString(jti), kept, now().Add(ttl))
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return ErrReplayed
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ci_trust_policies SET last_used_at = now() WHERE policy_id = $1`, p.ID); err != nil {
			return err
		}
		token, exp, err := e.Mint(p.ServiceUserID, tenantID, p.ServiceUsername, ttl,
			middleware.CIIdentity{PolicyID: p.ID, ExchangeID: exchangeID, Issuer: issuer, Subject: idToken.Subject})
		if err != nil {
			return err
		}
		res = &Result{Token: token, ExpiresAt: exp, Policy: p.Name, Username: p.ServiceUsername, Subject: idToken.Subject, ExchangeID: exchangeID}
		return nil
	})
	if errors.Is(err, ErrReplayed) {
		slog.WarnContext(ctx, "CI token replayed", "component", "ci_auth", "tenant_id", tenantID, "issuer", issuer, "subject", idToken.Subject)
		return nil, ErrReplayed
	}
	if err != nil {
		return nil, err
	}
	slog.InfoContext(ctx, "CI token exchanged", "component", "ci_auth", "tenant_id", tenantID, "policy", p.Name,
		"issuer", issuer, "subject", idToken.Subject, "exchange_id", exchangeID)
	return res, nil
}

// choose returns the first policy (by name) whose audience and rules match.
func choose(policies []Policy, audiences []string, claims map[string]any) (Policy, bool) {
	for _, p := range policies {
		if !contains(audiences, p.Audience) {
			continue
		}
		if Matches(p.ClaimRules, claims) {
			return p, true
		}
	}
	return Policy{}, false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// RunOf returns what an exchange recorded about the CI run.
func (s *Store) RunOf(ctx context.Context, tenantID, exchangeID uuid.UUID) (RunDetails, error) {
	var issuer, provider string
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `
		SELECT e.issuer, e.claims, COALESCE(p.provider, '')
		FROM ci_token_exchanges e LEFT JOIN ci_trust_policies p ON p.policy_id = e.policy_id
		WHERE e.tenant_id = $1 AND e.exchange_id = $2`,
		tenantID, exchangeID).Scan(&issuer, &raw, &provider)
	if err != nil {
		return RunDetails{}, err
	}
	claims := map[string]string{}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return RunDetails{}, err
	}
	return Run(provider, issuer, claims), nil
}

// DiscoveryKeys fetches issuers' keys through OIDC discovery, keeping each
// key set for an hour. discover is auth.NewOIDCProvider and guard is
// auth.GuardedContext: internal addresses are refused unless the operator
// mapped the issuer.
func DiscoveryKeys(discover func(ctx context.Context, issuer string) (*oidc.Provider, error),
	guard func(ctx context.Context, issuer string) context.Context) KeySource {
	type entry struct {
		keys oidc.KeySet
		at   time.Time
	}
	var mu sync.Mutex
	cache := map[string]entry{}
	return func(ctx context.Context, issuer string) (oidc.KeySet, error) {
		mu.Lock()
		e, ok := cache[issuer]
		mu.Unlock()
		if ok && time.Since(e.at) < time.Hour {
			return e.keys, nil
		}
		// The key set keeps this context for later key fetches: it must outlive the request.
		dctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		p, err := discover(dctx, issuer)
		if err != nil {
			return nil, err
		}
		var meta struct {
			JWKS string `json:"jwks_uri"`
		}
		if err := p.Claims(&meta); err != nil || meta.JWKS == "" {
			return nil, errors.New("the issuer publishes no jwks_uri")
		}
		keys := oidc.NewRemoteKeySet(guard(context.Background(), issuer), meta.JWKS)
		mu.Lock()
		if len(cache) > 100 {
			cache = map[string]entry{}
		}
		cache[issuer] = entry{keys: keys, at: time.Now()}
		mu.Unlock()
		return keys, nil
	}
}
