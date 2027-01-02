package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/securestor/securestor/internal/zones/report"
)

func TestVerifyStorageReport(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	signer := auditchain.NewSigner(priv)
	tenant, zone, repo, now := uuid.New(), uuid.New(), uuid.New(), time.Now().UTC()
	doc, err := report.Sign(signer, &report.Report{ID: uuid.New(), TenantID: tenant, TenantName: "Acme", CreatedAt: now, Limits: report.Limits, FileCount: 1,
		Incomplete: []string{report.Moving}, MasterKey: "local",
		Zones: []report.Zone{{ID: zone, Name: "Cloud\x1b[31m", Place: "s3://b", Files: 1, Encrypted: true,
			Check: &report.Check{State: "done", FinishedAt: &now, Listed: true, Lost: 1, UnknownOwner: 2}}},
		Repositories: []report.Repository{{ID: repo, Name: "releases", ZoneID: zone}},
		Files:        []report.File{{RepositoryID: repo, Name: "=cmd()", ZoneID: zone, Since: &now, Found: report.Lost, Copies: []report.Copy{{ZoneID: zone, Waiting: true}}}}})
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := proof.KeyFile(tenant, []ed25519.PublicKey{signer.PublicKey()})
	foreign, _ := proof.KeyFile(uuid.New(), []ed25519.PublicKey{signer.PublicKey()})
	damaged := bytes.Clone(doc)
	damaged[len(damaged)/2] ^= 1
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for name, data := range map[string][]byte{"r.json": doc, "damaged.json": damaged, "keys.pem": keys, "foreign.pem": foreign} {
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		root := newRootCmd()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(append([]string{"verify-storage-report"}, args...))
		err := root.Execute()
		return out.String(), err
	}
	out, err := run(path("r.json"), "--key", path("keys.pem"), "--csv", path("files.csv"))
	if err != nil || strings.Contains(out, "\x1b") {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"verified: where the files of all repositories", "INCOMPLETE", "being moved to another zone", "encrypted by the zone", "PROBLEMS: 3 files", "nobody copied a disk"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	list, err := os.ReadFile(path("files.csv"))
	if err != nil || !strings.Contains(string(list), "releases,'=cmd(),") || !strings.Contains(string(list), "copy, waiting") || strings.Count(string(list), "\n") != 3 {
		t.Errorf("%v\n%s", err, list)
	}
	for _, args := range [][]string{
		{path("damaged.json"), "--key", path("keys.pem")},
		{path("r.json"), "--key", path("foreign.pem")},
		{path("r.json")},
		{path("r.json"), "--key", path("keys.pem"), "--csv", path("files.csv")}, // never over a file
	} {
		if out, err := run(args...); err == nil {
			t.Errorf("%v passes: %s", args, out)
		}
	}
}
