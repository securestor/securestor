// Package report makes and checks storage reports: signed statements that say
// where the files of a tenant or a repository are. An auditor checks one
// without calling SecureStor.
//
// A report is an in-toto statement in a DSSE envelope, signed with the same key
// as promotion proofs. It leaves the installation: it names no people.
package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/promotion/proof"
)

const (
	statementType = "https://in-toto.io/Statement/v1"
	// PredicateType names this kind of statement.
	PredicateType = "https://github.com/securestor/securestor/storage-report/v1"

	// MaxFiles is how many files one report lists.
	MaxFiles = 200_000
	// MaxBytes bounds a report that is read.
	MaxBytes = 512 << 20
)

// Why a report is incomplete.
const (
	NotRecorded = "not_recorded" // some files are in Default, but not listed one by one
	Moving      = "moving"       // files are on the way to another zone
	Removing    = "removing"     // files were moved, and the old ones are still there

	AuditLogDamaged = "audit_log_damaged" // it does not verify, so exceptions and changes may be missing
)

// WhyIncomplete explains these reasons.
var WhyIncomplete = map[string]string{
	NotRecorded:     "Some files are in the zone Default, but their place is not recorded one by one.",
	Moving:          "Files were being moved to another zone.",
	Removing:        "Files were moved or deleted, and the old ones were not removed yet.",
	AuditLogDamaged: "The audit log does not verify, so exceptions and changes of rules may be missing or wrong.",
}

// What a file can be found to be, by a check of its zone.
const Lost = "lost"

// Report says where files are. ZoneIDs refer to Zones.
type Report struct {
	ID             uuid.UUID  `json:"id"`
	TenantID       uuid.UUID  `json:"tenant_id"`
	TenantName     string     `json:"tenant_name"`
	RepositoryID   *uuid.UUID `json:"repository_id,omitempty"` // nil: the whole tenant
	RepositoryName string     `json:"repository_name,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`

	Complete   bool     `json:"complete"`
	Incomplete []string `json:"incomplete"` // why it is not

	// AuditLog is the latest signed state of the audit log
	AuditLog *Checkpoint `json:"audit_log,omitempty"`
	// MasterKey says who holds the key that protects all other keys: local
	// (this installation), aws (AWS KMS) or mock (for trying out)
	MasterKey string `json:"master_key"`

	Zones        []Zone       `json:"zones"`
	Nodes        []Node       `json:"nodes"`
	Repositories []Repository `json:"repositories"`
	Moves        []Move       `json:"moves"`
	Exceptions   []Exception  `json:"exceptions"`
	Changes      []Change     `json:"zone_changes"`
	BackupPlace  *Statement   `json:"backup_place,omitempty"`
	Limits       []string     `json:"limits"` // what the report does not say

	FileCount int64  `json:"file_count"`
	Files     []File `json:"files,omitempty"`
}

// Checkpoint is a signed state of the audit log.
type Checkpoint struct {
	Seq       int64     `json:"seq"`
	EntryHash string    `json:"entry_hash"`
	CreatedAt time.Time `json:"created_at"`
	KeyID     string    `json:"key_id"`
}

// Zone is a place that holds files or copies, or has repositories.
type Zone struct {
	ID       uuid.UUID `json:"id"`
	Name     string    `json:"name"`
	Kind     string    `json:"kind"` // default, disk, object_store, folder
	Place    string    `json:"place"`
	Region   string    `json:"region,omitempty"`
	Endpoint string    `json:"endpoint,omitempty"`
	// StatedPlace is where the administrator says that a folder is. Nobody
	// checks it
	StatedPlace string `json:"stated_place,omitempty"`
	Confined    bool   `json:"confined"`
	Online      bool   `json:"online_lookups"`
	SameFile    string `json:"same_file,omitempty"`
	// Encrypted by the zone, with a key of its own. In other zones the
	// application encrypts artifacts if this is turned on (AppEncrypts)
	Encrypted   bool      `json:"encrypted_by_zone"`
	AppEncrypts bool      `json:"encrypted_by_application"`
	InBackup    bool      `json:"in_backup"` // of the files in it, if backups include files
	CreatedAt   time.Time `json:"created_at"`

	Files         int64  `json:"files"`
	Bytes         int64  `json:"bytes"`
	Copies        int64  `json:"copies"`
	CopiesWaiting int64  `json:"copies_waiting"`
	OldFiles      int64  `json:"old_files"` // replaced, moved or deleted, and not removed yet
	Check         *Check `json:"check,omitempty"`
}

// Check is the latest check of a zone: it read every file, and listed what is
// in the zone.
type Check struct {
	State      string     `json:"state"` // open, done, stopped
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Listed     bool       `json:"listed"`
	// Of the files of this report
	Lost    int64 `json:"files_lost"`
	Unknown int64 `json:"files_unknown"`
	// Of the whole zone: unknown files of which nobody can tell whose they are,
	// and files that were damaged or missing and have been written again
	UnknownOwner int64 `json:"files_of_unknown_owner"`
	Repaired     int64 `json:"files_repaired"`
}

// Node is a storage node from before zones, to which files are copied. Its
// copies are not recorded one by one.
type Node struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Place string `json:"place"`
}

// Repository is a repository and its zone.
type Repository struct {
	ID       uuid.UUID `json:"id"`
	Name     string    `json:"name"`
	ZoneID   uuid.UUID `json:"zone_id"`
	Recorded bool      `json:"recorded"` // whether the place of each file is written down
}

// Move is a move of a repository to another zone.
type Move struct {
	RepositoryID   uuid.UUID  `json:"repository_id"`
	RepositoryName string     `json:"repository_name"`
	From           string     `json:"from"`
	To             string     `json:"to"`
	State          string     `json:"state"` // open, done, replaced
	Reason         string     `json:"reason,omitempty"`
	Files          int64      `json:"files"`
	FilesLeft      *int64     `json:"files_left,omitempty"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// Exception is files that left a confined zone.
type Exception struct {
	At           time.Time `json:"at"`
	Action       string    `json:"action"` // left, same_file, same_file_refused
	To           string    `json:"to,omitempty"`
	Repositories []string  `json:"repositories,omitempty"`
	Reason       string    `json:"reason,omitempty"`
}

// Change is a change of a zone's rules.
type Change struct {
	At     time.Time       `json:"at"`
	ZoneID uuid.UUID       `json:"zone_id"`
	Action string          `json:"action"`
	From   string          `json:"from,omitempty"`
	To     string          `json:"to,omitempty"`
	Reason string          `json:"reason,omitempty"`
	Rules  map[string]bool `json:"rules,omitempty"` // as they were after it
}

// Statement is what an administrator said about something that nobody checks.
type Statement struct {
	Text string    `json:"text"`
	At   time.Time `json:"at"`
}

// File is a stored file.
type File struct {
	RepositoryID uuid.UUID `json:"repository_id"`
	Name         string    `json:"name"` // without an artifact, the name in the store
	Version      string    `json:"version,omitempty"`
	SHA256       string    `json:"sha256,omitempty"` // of the content, if SecureStor knows it
	Size         int64     `json:"size"`
	ZoneID       uuid.UUID `json:"zone_id"`
	// Since when it is in this zone; nil: an older version did not record it
	Since       *time.Time `json:"since,omitempty"`
	NotRecorded bool       `json:"not_recorded,omitempty"`
	Found       string     `json:"found,omitempty"` // lost: the latest check found it damaged or missing
	Copies      []Copy     `json:"copies,omitempty"`
}

// Copy is a copy of a file.
type Copy struct {
	ZoneID  uuid.UUID  `json:"zone_id"`
	Since   *time.Time `json:"since,omitempty"`
	Waiting bool       `json:"waiting,omitempty"` // not made yet, or has to be made again
}

// Limits is what no report can know. It is part of every report.
var Limits = []string{
	"The report says where SecureStor keeps the files and what was there at the last check. It cannot show that nobody copied a disk, a snapshot, a bucket or a backup by other means.",
	"People who may download files can take them elsewhere.",
	"The database holds names, versions, scan results and the audit log. It is not in a storage zone.",
	"Backups are made outside the storage zones. Where they are kept, and where a network drive is, was stated by an administrator and is not checked.",
	"Files that belong to a product and not to a repository, and files that are used for a short time while the server works, are on the installation's own storage and may not be listed.",
	"Moves, exceptions and changes of rules are listed as far back as the database and the audit log go.",
}

type statement struct {
	Type          string          `json:"_type"`
	Subject       []proof.Subject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

func scope(r *Report) string {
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

// Sign makes a signed report.
func Sign(s proof.Signer, r *Report) ([]byte, error) {
	if int64(len(r.Files)) != r.FileCount {
		return nil, errors.New("the storage report does not list its files")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	// in-toto wants a digest for its subject; a tenant has none, so it is that
	// of the predicate
	return proof.Seal(s, statement{Type: statementType, PredicateType: PredicateType, Predicate: raw,
		Subject: []proof.Subject{{Name: scope(r), Digest: map[string]string{"sha256": sum(raw)}}}})
}

// canonical reports whether doc is exactly what Sign writes for body, but for
// white space at the end.
func canonical(doc, body []byte, keyID string) bool {
	var env attestation.Envelope
	if err := json.Unmarshal(doc, &env); err != nil || len(env.Signatures) != 1 {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		return false
	}
	want, err := json.Marshal(attestation.Envelope{PayloadType: env.PayloadType, Payload: base64.StdEncoding.EncodeToString(body),
		Signatures: []attestation.DSSESignature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}}})
	return err == nil && bytes.Equal(bytes.TrimRight(doc, "\r\n \t"), want)
}

// Verify checks a report's signature against trusted keys and reads it. The
// caller still has to compare the tenant.
func Verify(doc []byte, keys []ed25519.PublicKey) (*Report, string, error) {
	body, keyID, err := proof.OpenUpTo(MaxBytes, doc, keys, "storage report")
	if err != nil {
		return nil, "", err
	}
	// The signature covers the statement. What is around it is checked too, so
	// that not one byte of the file can be changed
	if !canonical(doc, body, keyID) {
		return nil, "", errors.New("the file was changed after it was signed")
	}
	var st statement
	var r Report
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, "", errors.New("the signed statement cannot be read")
	}
	if st.Type != statementType || st.PredicateType != PredicateType {
		return nil, "", errors.New("the signed statement is not a storage report")
	}
	if err := json.Unmarshal(st.Predicate, &r); err != nil || r.ID == uuid.Nil || r.TenantID == uuid.Nil {
		return nil, "", errors.New("the storage report cannot be read")
	}
	if len(st.Subject) != 1 || st.Subject[0].Name != scope(&r) || st.Subject[0].Digest["sha256"] != sum(st.Predicate) {
		return nil, "", errors.New("the storage report's subject does not match its content")
	}
	if int64(len(r.Files)) != r.FileCount {
		return nil, "", errors.New("the storage report does not list as many files as it says")
	}
	return &r, keyID, nil
}
