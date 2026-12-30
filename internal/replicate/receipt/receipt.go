// Package receipt makes and checks receipts of copy recalls: signed statements
// that all copies of a tenant's or a repository's files were removed from the
// replication targets, and that each target was looked at again afterwards. An
// auditor checks one without calling SecureStor.
//
// A receipt is an in-toto statement in a DSSE envelope, signed with the same
// key as promotion proofs. It leaves the installation: it names no people.
package receipt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/promotion/proof"
)

const (
	statementType = "https://in-toto.io/Statement/v1"
	// PredicateType names this kind of statement.
	PredicateType = "https://github.com/securestor/securestor/copy-recall/v1"
)

// What a target's older versions are: buckets with versioning keep deleted files.
const (
	VersionsNone       = "none"        // looked: there are none (left)
	VersionsNotChecked = "not_checked" // the store does not say
)

// Target is a place that held copies.
type Target struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"` // folder or bucket
	Location string `json:"location"`
	// FilesRemoved counts the files found and removed, and VersionsRemoved the
	// older versions of files in a bucket.
	FilesRemoved    int       `json:"files_removed"`
	VersionsRemoved int       `json:"older_versions_removed"`
	OlderVersions   string    `json:"older_versions"`
	Note            string    `json:"note,omitempty"`
	CheckedAt       time.Time `json:"checked_at"` // when nothing was found any more
}

// Recall is what a receipt says.
type Recall struct {
	ID             uuid.UUID  `json:"id"`
	TenantID       uuid.UUID  `json:"tenant_id"`
	RepositoryID   *uuid.UUID `json:"repository_id,omitempty"` // nil: the whole tenant
	RepositoryName string     `json:"repository_name,omitempty"`
	RequestedAt    time.Time  `json:"requested_at"`
	FinishedAt     time.Time  `json:"finished_at"`
	Targets        []Target   `json:"targets"`
	Limits         []string   `json:"limits"` // what the receipt does not say
}

// Limits is what no recall can know. It is part of every receipt.
var Limits = []string{
	"The original files are not affected.",
	"Targets that were taken out of the settings, or given another address, before the recall were not checked.",
	"Backups, snapshots and copies that somebody else made of a target are not covered.",
}

type statement struct {
	Type          string          `json:"_type"`
	Subject       []proof.Subject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

func scope(r Recall) string {
	s := "urn:securestor:tenant:" + r.TenantID.String()
	if r.RepositoryID != nil {
		s += ":repository:" + r.RepositoryID.String()
	}
	return s
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Sign makes a receipt.
func Sign(s proof.Signer, r Recall) ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	// in-toto wants a digest for its subject; a tenant has none, so it is that
	// of the predicate
	return proof.Seal(s, statement{Type: statementType, PredicateType: PredicateType, Predicate: raw,
		Subject: []proof.Subject{{Name: scope(r), Digest: map[string]string{"sha256": sum(raw)}}}})
}

// Verify checks a receipt's signature against trusted keys and reads it. The
// caller still has to compare the tenant.
func Verify(doc []byte, keys []ed25519.PublicKey) (*Recall, string, error) {
	body, keyID, err := proof.Open(doc, keys, "recall receipt")
	if err != nil {
		return nil, "", err
	}
	var st statement
	var r Recall
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, "", errors.New("the signed statement cannot be read")
	}
	if st.Type != statementType || st.PredicateType != PredicateType {
		return nil, "", errors.New("the signed statement is not a recall receipt")
	}
	if err := json.Unmarshal(st.Predicate, &r); err != nil || r.ID == uuid.Nil || r.TenantID == uuid.Nil {
		return nil, "", errors.New("the recall receipt cannot be read")
	}
	if len(st.Subject) != 1 || st.Subject[0].Name != scope(r) || st.Subject[0].Digest["sha256"] != sum(st.Predicate) {
		return nil, "", errors.New("the recall receipt's subject does not match its content")
	}
	return &r, keyID, nil
}
