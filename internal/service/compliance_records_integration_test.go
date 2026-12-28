package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

// Erasing a person: refused runs leave no false start in the trail, the
// certificate's signature can be checked from the download, also for ones
// issued before the signed text was kept, and the audit log stops showing the
// person's name without any entry being touched.
func TestErasureRecords(t *testing.T) {
	db := retentionTestDB(t)
	f := seedRetentionTenant(t, db)
	ctx := database.WithTenantScope(context.Background(), f.tenant)
	person := func(name string) (id uuid.UUID) {
		if err := db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`,
			f.tenant, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	tag := uuid.NewString()[:8]
	name, other := "Ghost-"+tag, "stays-"+tag
	subject, author, approver := person(name), person(other), person("approver-"+tag)

	audit := NewAuditLogService(db)
	forwarded := ""
	audit.SetForwarder(func(e *AuditLogEntry) { forwarded, _ = e.Metadata["username"].(string) })
	id := subject.String()
	if err := audit.LogEvent(ctx, &AuditLogEntry{TenantID: f.tenant.String(), EventType: "api.new", ResourceType: "x", UserID: &id, Action: "POST /new",
		Success: true, Metadata: map[string]interface{}{"username": name, "status": 200}}); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.QueryRow(`SELECT metadata::text FROM audit_logs WHERE tenant_id = $1 AND action = 'POST /new'`, f.tenant).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, name) || !strings.Contains(stored, "status") || forwarded != name {
		t.Errorf("stored %s, forwarded %q", stored, forwarded)
	}
	// As earlier releases wrote them, plus a sign-in attempt without an account
	if _, err := db.Exec(`INSERT INTO audit_logs (tenant_id, event_type, resource_type, resource_id, user_id, action, metadata) VALUES
		($1, 'api.old', 'x', '', $2, 'POST /old', jsonb_build_object('username', $4::text, 'status', 201)),
		($1, 'api.old', 'x', '', $3, 'POST /old', jsonb_build_object('username', $5::text)),
		($1, 'user_session', 'system', 'session', NULL, 'login', jsonb_build_object('username', upper($4::text)))`,
		f.tenant, subject, author, name, other); err != nil {
		t.Fatal(err)
	}
	shown := func() string {
		t.Helper()
		logs, _, err := audit.GetAuditLogs(ctx, &AuditLogFilters{TenantID: f.tenant.String(), Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(logs)
		return strings.ToLower(string(b))
	}
	if s := shown(); strings.Count(s, strings.ToLower(name)) < 3 {
		t.Fatalf("name should be shown before the erasure: %s", s)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	repo := repository.NewErasureRepository(db)
	svc := &ErasureService{Repo: repo, Audit: audit, Sign: func(b []byte) []byte { return ed25519.Sign(priv, b) }, KeyID: "k"}
	req, err := repo.Create(ctx, repository.NewErasureRequest{TenantID: f.tenant, CreatedBy: author, RequestType: "gdpr_right_to_erasure",
		ScopeType: "user", UserID: &subject, Reason: "asked", RequestSource: "admin", Priority: "normal"})
	if err != nil {
		t.Fatal(err)
	}
	run := func() (*models.ErasureRequest, error) {
		return svc.Execute(ctx, f.tenant, req, Actor{UserID: approver})
	}
	started := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT count(*) FROM erasure_audit WHERE request_id = $1 AND action = 'execution_started'`, req).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := run(); !errors.Is(err, repository.ErrErasureNotExecutable) || started() != 0 {
		t.Fatalf("run before approval: %v, %d starts", err, started())
	}
	if err := repo.Approve(ctx, f.tenant, req, approver, "", nil); err != nil {
		t.Fatal(err)
	}
	done, err := run()
	if err != nil || done.CertificateID == nil {
		t.Fatalf("run: %+v %v", done, err)
	}
	if _, err := run(); !errors.Is(err, repository.ErrErasureNotExecutable) || started() != 1 {
		t.Fatalf("second run: %v, %d starts", err, started())
	}

	s := shown()
	if strings.Contains(s, strings.ToLower(name)) {
		t.Errorf("the erased person's name is still shown: %s", s)
	}
	if !strings.Contains(s, other) || !strings.Contains(s, "201") {
		t.Errorf("more than the erased name was left out: %s", s)
	}

	verify := func(when string) {
		t.Helper()
		cert, err := repo.Certificate(ctx, f.tenant, *done.CertificateID)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Body      json.RawMessage `json:"body"`
			Signature string          `json:"signature"`
			Payload   []byte          `json:"signed_payload"`
		}
		if err := json.Unmarshal([]byte(cert.CertificateData), &doc); err != nil {
			t.Fatal(err)
		}
		sig, _ := base64.StdEncoding.DecodeString(doc.Signature)
		if !ed25519.Verify(pub, doc.Payload, sig) || string(doc.Body) != string(doc.Payload) {
			t.Errorf("%s: signature does not verify over %s", when, doc.Payload)
		}
	}
	verify("new certificate")
	if _, err := db.Exec(`UPDATE erasure_certificates SET signed_body = NULL WHERE certificate_id = $1`, *done.CertificateID); err != nil {
		t.Fatal(err)
	}
	verify("certificate from an earlier release")
}

// Properties are checked before they are stored, belong to an existing
// artifact, are found by tag, and go when their artifact goes.
func TestPropertyRules(t *testing.T) {
	db := retentionTestDB(t)
	f := seedRetentionTenant(t, db)
	ctx := database.WithTenantScope(context.Background(), f.tenant)
	svc := NewPropertyService(repository.NewPropertyRepository(db), encrypt.NewEncryptionService(encrypt.NewMockKMSClient()), "k")
	var user uuid.UUID
	var repo string
	if err := db.QueryRow(`SELECT uploaded_by, repository_id FROM artifacts WHERE artifact_id = $1`, f.artifact).Scan(&user, &repo); err != nil {
		t.Fatal(err)
	}
	create := func(r models.CreatePropertyRequest) (*models.PropertyResponse, error) {
		return svc.CreateProperty(ctx, f.tenant, f.artifact, &r, user)
	}

	for name, r := range map[string]models.CreatePropertyRequest{
		"no key":           {Value: "v"},
		"bad key":          {Key: "a b", Value: "v"},
		"long key":         {Key: strings.Repeat("k", 256), Value: "v"},
		"reserved key":     {Key: "scanner.x", Value: "v"},
		"reserved, case":   {Key: "Scanner.x", Value: "v"},
		"reserved single":  {Key: "Scan.Status", Value: "v"},
		"no value":         {Key: "k"},
		"large value":      {Key: "k", Value: strings.Repeat("v", MaxValueSize+1)},
		"null byte":        {Key: "k", Value: "a\x00b"},
		"unknown type":     {Key: "k", Value: "v", ValueType: "banana"},
		"not a number":     {Key: "k", Value: "abc", ValueType: "number"},
		"quoted number":    {Key: "k", Value: `"1"`, ValueType: "number"},
		"not a boolean":    {Key: "k", Value: "yes", ValueType: "boolean"},
		"broken JSON":      {Key: "k", Value: "{", ValueType: "json"},
		"not an array":     {Key: "k", Value: "{}", ValueType: "array"},
		"null array":       {Key: "k", Value: "null", ValueType: "array"},
		"many tags":        {Key: "k", Value: "v", Tags: strings.Split(strings.Repeat("t,", 20)+"t", ",")},
		"empty tag":        {Key: "k", Value: "v", Tags: []string{" "}},
		"long description": {Key: "k", Value: "v", Description: strings.Repeat("d", 1025)},
	} {
		if _, err := create(r); !errors.Is(err, ErrPropertyInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for typ, value := range map[string]string{"": "v", "number": "-1.5e3", "boolean": "false", "json": `{"a":[1]}`, "array": `["a"]`} {
		p, err := create(models.CreatePropertyRequest{Key: "ok." + typ + "x", Value: value, ValueType: typ})
		if err != nil || p.RepositoryID != repo || p.ValueType == "" {
			t.Errorf("type %q: %+v %v", typ, p, err)
		}
	}
	// The largest value, of random text that does not compress
	raw := make([]byte, MaxValueSize/2)
	_, _ = rand.Read(raw)
	if _, err := create(models.CreatePropertyRequest{Key: "large", Value: hex.EncodeToString(raw)}); err != nil {
		t.Errorf("64 KB value: %v", err)
	}
	if _, err := svc.CreateProperty(ctx, f.tenant, uuid.New(), &models.CreatePropertyRequest{Key: "k", Value: "v"}, user); !errors.Is(err, ErrArtifactNotFound) {
		t.Errorf("unknown artifact: %v", err)
	}
	if _, _, err := svc.GetPropertiesByArtifact(ctx, f.tenant, uuid.New(), 10, 0, true); !errors.Is(err, ErrArtifactNotFound) {
		t.Errorf("list of an unknown artifact: %v", err)
	}

	// The same key from several requests at once: one wins
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = create(models.CreatePropertyRequest{Key: "race", Value: "v", Tags: []string{"red", "blue"}})
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, ErrPropertyExists) {
			t.Errorf("race: %v", err)
		}
	}
	if won != 1 {
		t.Errorf("%d requests created the same key", won)
	}

	search := func(hidden []string, tags ...string) *models.PropertySearchResult {
		t.Helper()
		res, _, err := svc.SearchProperties(ctx, f.tenant, &models.SearchPropertiesRequest{Tags: tags, Limit: -1, Offset: -1}, hidden)
		if err != nil {
			t.Fatal(err)
		}
		if len(res) != 1 {
			return nil
		}
		return res[0]
	}
	p := search(nil, "blue", "red")
	if p == nil || p.Key != "race" {
		t.Fatalf("search by tag: %+v", p)
	}
	if search(nil, "blue", "green") != nil || search([]string{repo}, "blue") != nil {
		t.Error("search found a property without the tag, or in a hidden repository")
	}

	empty, number := "", "number"
	if _, err := svc.UpdateProperty(ctx, f.tenant, p.ID, &models.UpdatePropertyRequest{Value: &empty}, user); !errors.Is(err, ErrPropertyInvalid) {
		t.Errorf("empty value: %v", err)
	}
	if _, err := svc.UpdateProperty(ctx, f.tenant, p.ID, &models.UpdatePropertyRequest{ValueType: &number}, user); !errors.Is(err, ErrPropertyInvalid) {
		t.Errorf("type that does not fit the value: %v", err)
	}
	if _, err := svc.UpdateProperty(ctx, f.tenant, uuid.New(), &models.UpdatePropertyRequest{}, user); !errors.Is(err, ErrPropertyNotFound) {
		t.Errorf("update unknown: %v", err)
	}
	if err := svc.DeleteProperty(ctx, f.tenant, uuid.New(), user); !errors.Is(err, ErrPropertyNotFound) {
		t.Errorf("delete unknown: %v", err)
	}

	if _, err := db.Exec(`DELETE FROM artifacts WHERE artifact_id = $1`, f.artifact); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := db.QueryRow(`SELECT count(*) FROM artifact_properties WHERE artifact_id = $1`, f.artifact.String()).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d properties outlived their artifact (%v)", left, err)
	}
}
