package vex

import (
	"time"

	"github.com/google/uuid"
)

// OpenVEXContext is the OpenVEX version written.
const OpenVEXContext = "https://openvex.dev/ns/v0.2.0"

// OpenVEX is an OpenVEX document.
type OpenVEX struct {
	Context    string             `json:"@context"`
	ID         string             `json:"@id"`
	Author     string             `json:"author"`
	Role       string             `json:"role,omitempty"`
	Timestamp  string             `json:"timestamp"`
	Version    int                `json:"version"`
	Tooling    string             `json:"tooling,omitempty"`
	Statements []OpenVEXStatement `json:"statements"`
}

// OpenVEXStatement is one statement.
type OpenVEXStatement struct {
	Vulnerability   OpenVEXVuln      `json:"vulnerability"`
	Products        []OpenVEXProduct `json:"products"`
	Status          string           `json:"status"`
	StatusNotes     string           `json:"status_notes,omitempty"`
	Justification   string           `json:"justification,omitempty"`
	ImpactStatement string           `json:"impact_statement,omitempty"`
	ActionStatement string           `json:"action_statement,omitempty"`
	Timestamp       string           `json:"timestamp,omitempty"`
}

// OpenVEXVuln names the vulnerability.
type OpenVEXVuln struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

// OpenVEXProduct is a product a statement applies to.
type OpenVEXProduct struct {
	ID          string            `json:"@id"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

// BuildOpenVEX writes one statement per vulnerability and artifact. Artifacts
// that were never scanned get no statements: nothing is known about them.
func BuildOpenVEX(author string, artifacts []Artifact, assessed map[uuid.UUID][]Assessment, now time.Time) OpenVEX {
	ts := now.UTC().Format(time.RFC3339)
	doc := OpenVEX{
		Context:    OpenVEXContext,
		ID:         "urn:uuid:" + uuid.NewString(),
		Author:     author,
		Role:       "Document Creator",
		Timestamp:  ts,
		Version:    1,
		Tooling:    "SecureStor",
		Statements: []OpenVEXStatement{},
	}
	for _, a := range artifacts {
		if a.ScannedAt == nil {
			continue
		}
		prod := OpenVEXProduct{ID: a.PURL(), Identifiers: map[string]string{"purl": a.PURL()}}
		if h := a.SHA256(); h != "" {
			prod.Hashes = map[string]string{"sha-256": h}
		}
		for _, as := range assessed[a.ID] {
			st := OpenVEXStatement{
				Vulnerability: OpenVEXVuln{Name: as.VulnID, Description: as.Title, Aliases: as.Aliases},
				Products:      []OpenVEXProduct{prod},
				Status:        as.Status,
				StatusNotes:   componentNote(as.Components),
				Timestamp:     a.ScannedAt.UTC().Format(time.RFC3339),
			}
			switch as.Status {
			case StatusNotAffected:
				st.Justification, st.ImpactStatement = as.Justification, as.Impact
			case StatusAffected:
				st.ActionStatement = as.Action
			case StatusUnderInvestigation:
				if as.Action != "" {
					st.StatusNotes = joinNotes(st.StatusNotes, "Suggested: "+as.Action)
				}
			}
			doc.Statements = append(doc.Statements, st)
		}
	}
	return doc
}

func joinNotes(a, b string) string {
	if a == "" {
		return b
	}
	return a + ". " + b
}
