package promotion

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/pipelinegate"
	"github.com/securestor/securestor/internal/promotion/proof"
)

func (f *fixture) sign() {
	f.t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	f.must(err)
	f.e.Signer = auditchain.NewSigner(priv)
}

func (f *fixture) proofOf(pid uuid.UUID) (*proof.Proof, string) {
	f.t.Helper()
	doc, err := f.store.Proof(f.ctx, f.tenant, pid)
	f.must(err)
	p, err := proof.Verify(doc, f.e.ProofKeys())
	f.must(err)
	return p, proof.Digest(doc)
}

// Every way into a stage leaves a signed proof, and a build's proofs form a chain.
func TestPromotionsAreProved(t *testing.T) {
	boss := func(f *fixture) Actor { return Actor{UserID: f.user("boss"), Admin: true} }
	f := newFixture(t, StageInput{Name: "dev", AutoPromote: true}, StageInput{Name: "qa", Upstream: []string{"dev"}, Approvals: 1},
		StageInput{Name: "release", Upstream: []string{"qa"}})
	f.sign()
	b1, _ := f.build("payments", "1", "app.bin")
	f.must(f.e.Tick(context.Background()))
	asked, _, err := f.e.Request(f.ctx, f.tenant, Actor{UserID: f.dev}, b1, RequestInput{Stage: "qa"})
	f.must(err)
	if asked.HasProof {
		t.Fatal("a waiting promotion proves nothing")
	}
	if _, err := f.store.Proof(f.ctx, f.tenant, asked.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	approver := boss(f)
	asked, err = f.e.Decide(f.ctx, f.tenant, approver, asked.ID, "approve", "secret remark")
	f.must(err)
	f.promote(b1, "release")
	history, err := f.store.Promotions(f.ctx, f.tenant, PromotionFilter{BuildID: &b1})
	f.must(err)
	sum := sha256.Sum256([]byte("app.bin" + "payments-1"))
	before := ""
	for i, want := range []string{"dev auto 0", "qa promote 1", "release promote 0"} {
		p := history[len(history)-1-i]
		got, digest := f.proofOf(p.ID)
		if !p.HasProof || got.Stage+" "+got.Kind+" "+string(rune('0'+got.Approvals)) != want || got.Previous != before || got.ID != p.ID ||
			got.TenantID != f.tenant || !got.Covers(hex.EncodeToString(sum[:])) || !got.At.Equal(*p.DecidedAt) || got.Level != proof.LevelPassed {
			t.Fatalf("%s: %+v", want, got)
		}
		before = digest
	}
	doc, _ := f.store.Proof(f.ctx, f.tenant, asked.ID)
	var username string
	f.must(f.db.QueryRow(`SELECT username FROM users WHERE user_id = $1`, approver.UserID).Scan(&username))
	body := decoded(t, doc)
	if strings.Contains(body, username) || strings.Contains(body, approver.UserID.String()) || strings.Contains(body, "secret remark") || strings.Contains(body, "approved by") {
		t.Fatalf("a proof names no people: %s", body)
	}

	// an override says so, and so does a rollback
	b2, _ := f.build("payments", "2", "app.bin")
	p, _, err := f.e.Request(f.ctx, f.tenant, boss(f), b2, RequestInput{Stage: "release", Override: true, Reason: "urgent"})
	f.must(err)
	if got, _ := f.proofOf(p.ID); got.Level != proof.LevelOverridden {
		t.Fatalf("%+v", got)
	}
	back, err := f.rollback("release", RollbackInput{Build: "payments"})
	f.must(err)
	if got, _ := f.proofOf(back.ID); got.Level != proof.LevelRollback || got.Build.Number != "1" || got.Previous != before {
		t.Fatalf("%+v", got)
	}

	for _, q := range []string{`UPDATE promotion_proofs SET document = 'x' WHERE promotion_id = $1`, `DELETE FROM promotion_proofs WHERE promotion_id = $1`} {
		if _, err := f.db.Exec(q, p.ID); err == nil {
			t.Fatalf("append-only: %s", q)
		}
	}
	if _, err := f.store.Proof(f.ctx, uuid.New(), p.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another tenant: %v", err)
	}
	stages, err := f.store.BuildStages(f.ctx, f.tenant, b1)
	f.must(err)
	if len(stages) != 3 || stages[0].Stage != "dev" || !stages[2].Current || stages[2].Stage != "release" {
		t.Fatalf("%+v", stages)
	}
	if _, err := f.db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenant); err != nil {
		t.Fatalf("a tenant takes its proofs with it: %v", err)
	}
}

// An artifact without a SHA-256 checksum does not stop a promotion, but there is no
// proof that leaves it out.
func TestNoPartialProof(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"})
	f.sign()
	b, a := f.build("old", "1", "app.bin")
	_, err := f.db.Exec(`UPDATE artifacts SET checksum = 'md5:x' WHERE artifact_id = $1`, a)
	f.must(err)
	_, err = f.db.Exec(`UPDATE build_artifacts SET checksum = 'md5:x' WHERE artifact_id = $1`, a)
	f.must(err)
	f.promote(b, "dev")
	if list, err := f.store.Promotions(f.ctx, f.tenant, PromotionFilter{BuildID: &b}); err != nil || len(list) != 1 || list[0].HasProof {
		t.Fatalf("%+v %v", list, err)
	}
}

func decoded(t *testing.T, doc []byte) string {
	t.Helper()
	var env attestation.Envelope
	if err := json.Unmarshal(doc, &env); err != nil {
		t.Fatal(err)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// A released build that stops passing its policy is at risk until it passes again.
// People hear about it once.
func TestReleasedBuildsAreCheckedAgain(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"}, StageInput{Name: "release", Upstream: []string{"dev"}})
	verdict := map[uuid.UUID]pipelinegate.Result{}
	pass := pipelinegate.Result{Decision: pipelinegate.DecisionPass, Allowed: true}
	fails := func(detail string) pipelinegate.Result {
		return pipelinegate.Result{Decision: pipelinegate.DecisionFail, Checks: []pipelinegate.Check{{Name: "vulnerabilities", Status: "fail", Detail: detail}}}
	}
	runs := 0
	f.e.Evaluate = func(_ context.Context, _, a uuid.UUID, _ pipelinegate.Requirements) (pipelinegate.Result, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		runs++
		if r, ok := verdict[a]; ok {
			return r, nil
		}
		return pass, nil
	}
	var told []string
	f.e.OnAtRisk = func(_ context.Context, tenant uuid.UUID, list []AtRisk) {
		if tenant != f.tenant { // other tests' tenants share the database
			return
		}
		var s []string
		for _, r := range list {
			s = append(s, r.Build.Name+"#"+r.Build.Number+" "+r.Stage)
		}
		sort.Strings(s)
		told = append(told, strings.Join(s, ", "))
	}
	now := time.Now()
	f.e.Now = func() time.Time { return now }
	recheck := func(later time.Duration) string {
		t.Helper()
		now = now.Add(later)
		told = nil
		f.must(f.e.Recheck(context.Background()))
		return strings.Join(told, " | ")
	}
	risky := func() string {
		t.Helper()
		page, err := f.store.Projects(f.ctx, f.tenant, ProjectQuery{Status: ProjectsAtRisk})
		f.must(err)
		var s []string
		for _, p := range page.Projects {
			if !p.AtRisk {
				t.Fatalf("%+v", p)
			}
			for _, st := range p.Stages {
				if st.AtRiskSince != nil {
					s = append(s, p.Name+" "+st.Name)
				}
			}
		}
		sort.Strings(s)
		return strings.Join(s, ", ")
	}
	scan := func(a uuid.UUID) {
		t.Helper()
		_, err := f.db.Exec(`INSERT INTO security_scans (tenant_id, artifact_id, status, scan_type, priority, started_at, completed_at)
			VALUES ($1, $2, 'completed', 'full', 'normal', clock_timestamp(), clock_timestamp())`, f.tenant, a)
		f.must(err)
	}

	pay, payFile := f.build("payments", "1", "a.bin")
	web, webFile := f.build("web", "1", "b.bin")
	f.promote(pay, "dev")
	f.promote(pay, "release")
	f.promote(web, "dev")
	runs = 0
	// The first check follows at once, so that a scan in the first hour is noticed too.
	if got := recheck(0); got != "" || runs != 3 {
		t.Fatalf("just promoted: %q %d", got, runs)
	}
	if got := recheck(time.Minute); got != "" || runs != 3 {
		t.Fatalf("nothing is due: %q %d", got, runs)
	}
	verdict[payFile] = fails("1 critical")
	scan(payFile)
	if got := recheck(time.Minute); got != "payments#1 dev, payments#1 release" {
		t.Fatalf("a scan in the first hour: %q", got)
	}
	delete(verdict, payFile)
	scan(payFile)
	recheck(time.Minute)
	runs = 0
	if got := recheck(2 * time.Hour); got != "" || runs != 3 || risky() != "" {
		t.Fatalf("all pass: %q %d", got, runs)
	}

	// a scan finds something: at once, not after the hour
	verdict[payFile] = fails("1 critical")
	if got := recheck(time.Minute); got != "" {
		t.Fatalf("nothing is due yet: %q", got)
	}
	scan(payFile)
	if got := recheck(time.Minute); got != "payments#1 dev, payments#1 release" {
		t.Fatalf("told: %q", got)
	}
	if got := risky(); got != "payments dev, payments release" {
		t.Fatal(got)
	}
	if got := f.in("release"); got != "payments#1" {
		t.Fatalf("the build stays where it is: %s", got)
	}
	board, err := f.store.Board(f.ctx, f.tenant, "standard", "")
	f.must(err)
	if c := board.Stages[1]; c.AtRisk != 1 || c.Current.AtRiskSince == nil || len(c.Current.Problems) != 1 || !strings.Contains(c.Current.Problems[0].Detail, "1 critical") {
		t.Fatalf("%+v", c)
	}
	since := *board.Stages[1].Current.AtRiskSince
	if got := recheck(2 * time.Hour); got != "" {
		t.Fatalf("told again: %q", got)
	}
	// while a new scan runs nothing is known, so nothing changes
	verdict[payFile] = pipelinegate.Result{Decision: pipelinegate.DecisionPending}
	recheck(2 * time.Hour)
	if board, _ = f.store.Board(f.ctx, f.tenant, "standard", ""); board.Stages[1].Current.AtRiskSince == nil || !board.Stages[1].Current.AtRiskSince.Equal(since) {
		t.Fatalf("still at risk since then: %+v", board.Stages[1].Current)
	}
	delete(verdict, payFile)
	if got := recheck(2 * time.Hour); got != "" || risky() != "" {
		t.Fatalf("it passes again: %q %s", got, risky())
	}

	// an accepted problem is no news; another finding is
	verdict[webFile] = fails("1 critical")
	_, _, err = f.e.Request(f.ctx, f.tenant, Actor{UserID: f.dev, Admin: true}, web, RequestInput{Stage: "release", Override: true, Reason: "accepted"})
	f.must(err)
	if got := recheck(2 * time.Hour); got != "web#1 dev" {
		t.Fatalf("overridden for release only: %q", got)
	}
	verdict[webFile] = fails("2 critical")
	if got := recheck(2 * time.Hour); got != "web#1 release" {
		t.Fatalf("a new finding: %q", got)
	}

	// a build that is no longer current is not looked at
	pay2, _ := f.build("payments", "2", "a.bin")
	f.promote(pay2, "dev")
	f.promote(pay2, "release")
	verdict[payFile] = fails("3 critical")
	if got := recheck(2 * time.Hour); got != "" {
		t.Fatalf("an old build: %q", got)
	}

	// The check fails for one build: the others still get theirs, and it is tried
	// again after the hour, not every minute.
	broken := errors.New("scanner database away")
	inner := f.e.Evaluate
	f.e.Evaluate = func(ctx context.Context, tn, a uuid.UUID, r pipelinegate.Requirements) (pipelinegate.Result, error) {
		if a == webFile {
			_, _ = inner(ctx, tn, a, r)
			return pipelinegate.Result{}, broken
		}
		return inner(ctx, tn, a, r)
	}
	recheck(2 * time.Hour)
	runs = 0
	recheck(time.Minute)
	if runs != 0 || risky() != "web dev, web release" {
		t.Fatalf("%d runs, %s", runs, risky())
	}
}

func TestOwnersOfABuildAtRisk(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"})
	member, lead, qa := f.user("member"), f.user("lead"), f.user("qa")
	f.team("Payments", f.group("pay", member), f.group("leads", lead, member), "payments")
	f.team("Empty", nil, nil, "empty")
	qaGroup := f.group("qa", qa)
	names := map[uuid.UUID]string{member: "member", lead: "lead", qa: "qa"}
	for project, want := range map[string]string{"payments": "lead member", "empty": "qa", "loose": "qa"} {
		r := AtRisk{Build: BuildRef{Name: project}, stage: Stage{ApproverGroup: &Ref{ID: *qaGroup}}}
		ids, err := f.e.Owners(f.ctx, f.tenant, r)
		f.must(err)
		var got []string
		for _, id := range ids {
			got = append(got, names[id])
		}
		sort.Strings(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %v", project, got)
		}
	}
	if ids, err := f.e.Owners(f.ctx, f.tenant, AtRisk{Build: BuildRef{Name: "loose"}}); err != nil || len(ids) != 0 {
		t.Fatalf("the release managers: %v %v", ids, err)
	}
}
