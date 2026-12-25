package handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/securestor/securestor/internal/repoaccess"
)

// EvidenceSources is where a build's evidence comes from, besides its promotions.
type EvidenceSources struct {
	Builds       *builds.Store
	Attestations *attestation.Store // may be nil
}

var notInFileName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func fileName(parts ...string) string {
	name := ""
	for i, p := range parts {
		if i > 0 {
			name += "-"
		}
		p = notInFileName.ReplaceAllString(p, "_")
		if len(p) > 80 {
			p = p[:80]
		}
		name += p
	}
	return name
}

// visibleBuild loads a build whose artifacts the caller may all see. A proof and the
// evidence name every artifact, so part of a build is not enough. False: answered.
func (h *PromotionHandler) visibleBuild(c *gin.Context, tenantID, buildID uuid.UUID) (builds.Detail, bool) {
	hidden, err := repoaccess.HiddenFor(c)
	if err != nil {
		respondInternal(c, err, "")
		return builds.Detail{}, false
	}
	d, err := h.evidence.Builds.Detail(c.Request.Context(), tenantID, buildID, hidden)
	if err != nil {
		respondBuildError(c, err)
		return d, false
	}
	if d.HiddenArtifacts > 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "This build has artifacts in repositories you cannot see"})
		return d, false
	}
	return d, true
}

func (h *PromotionHandler) getProof(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	id, ok := uuidParam(c, "promotion_id", "promotion")
	if !ok {
		return
	}
	p, err := h.store.Promotion(c.Request.Context(), tenantID, id)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	if _, ok := h.visibleBuild(c, tenantID, p.Build.ID); !ok {
		return
	}
	doc, err := h.store.Proof(c.Request.Context(), tenantID, id)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="`+fileName(p.Build.Name, p.Build.Number, p.Stage, "proof")+`.json"`)
	c.Data(http.StatusOK, "application/json", doc)
}

func (h *PromotionHandler) proofKeys(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	keys := h.engine.ProofKeys()
	if len(keys) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "This installation signs no promotion proofs"})
		return
	}
	if c.Query("format") == "pem" {
		file, err := proof.KeyFile(tenantID, keys)
		if err != nil {
			respondInternal(c, err, "")
			return
		}
		c.Header("Content-Disposition", `attachment; filename="securestor-promotion-keys.pem"`)
		c.Data(http.StatusOK, "application/x-pem-file", file)
		return
	}
	out := []gin.H{}
	for i, k := range keys {
		pem, err := proof.PEM(k)
		if err != nil {
			respondInternal(c, err, "")
			return
		}
		out = append(out, gin.H{"key_id": auditchain.KeyID(k), "algorithm": "Ed25519", "current": i == 0, "pem": string(pem)})
	}
	c.JSON(http.StatusOK, gin.H{"tenant_id": tenantID, "keys": out})
}

const evidenceReadme = `Evidence for %s #%s, downloaded from SecureStor on %s

build.json        the build: CI run, tests and artifacts with their SHA-256
stages.json       the stages the build is in now, and whether it is at risk
promotions.json   every request to promote it: who asked, each check, who approved
releases.json     the product releases and device updates made from it
proofs/           the signed proof of each promotion that entered a stage
attestations/     provenance and other signed statements about the artifacts
keys.pem          the public keys of the proofs, and the tenant they are for

Check that a file you received is in the stage "release":

  securestor-cli verify-promotion FILE --proof proofs/NAME.json --key keys.pem --stage release

Get keys.pem from SecureStor yourself (Lifecycles, or GET /api/v1/promotions/keys?format=pem)
and not from the same place as the proof: whoever could change one could change the other.

This file holds the names of people and what the checks found. The files in proofs/ do not:
share those outside your organization.
`

func (h *PromotionHandler) getEvidence(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	id, ok := uuidParam(c, "build_id", "build")
	if !ok {
		return
	}
	b, ok := h.visibleBuild(c, tenantID, id)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	promotions, err := h.allPromotions(ctx, tenantID, id)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	stages, err := h.store.BuildStages(ctx, tenantID, id)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	releases, err := h.store.Releases(ctx, tenantID, []uuid.UUID{id}, nil)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	keys, err := proof.KeyFile(tenantID, h.engine.ProofKeys())
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	name := fileName(b.Name, b.Number, "evidence")
	c.Header("Content-Type", "application/zip")
	c.Header("Content-Disposition", `attachment; filename="`+name+`.zip"`)
	c.Status(http.StatusOK)
	// Attestations go out one artifact at a time. If something fails on the way the
	// archive stays without its end, so it does not open rather than look complete.
	if err := h.writeEvidence(ctx, zip.NewWriter(c.Writer), name, tenantID, b, promotions, stages, releases[id], keys); err != nil && ctx.Err() == nil {
		slog.ErrorContext(ctx, "evidence download failed", "component", "promotion", "build_id", id, "error", err)
	}
}

func (h *PromotionHandler) allPromotions(ctx context.Context, tenantID, buildID uuid.UUID) ([]promotion.Promotion, error) {
	const page = 200
	all := []promotion.Promotion{}
	f := promotion.PromotionFilter{BuildID: &buildID, Limit: page}
	for {
		list, err := h.store.Promotions(ctx, tenantID, f)
		if err != nil {
			return nil, err
		}
		all = append(all, list...)
		if len(list) < page {
			return all, nil
		}
		f.Before = &list[len(list)-1].ID
	}
}

func (h *PromotionHandler) writeEvidence(ctx context.Context, z *zip.Writer, dir string, tenantID uuid.UUID, b builds.Detail,
	promotions []promotion.Promotion, stages []promotion.StageRecord, releases *promotion.BuildReleases, keys []byte) error {
	now := time.Now().UTC()
	add := func(name string, data []byte) error {
		w, err := z.CreateHeader(&zip.FileHeader{Name: dir + "/" + name, Method: zip.Deflate, Modified: now})
		if err == nil {
			_, err = w.Write(data)
		}
		return err
	}
	addJSON := func(name string, v any) error {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			return err
		}
		return add(name, buf.Bytes())
	}
	if err := add("README.txt", []byte(fmt.Sprintf(evidenceReadme, b.Name, b.Number, now.Format(time.RFC3339)))); err != nil {
		return err
	}
	if err := add("keys.pem", keys); err != nil {
		return err
	}
	for name, v := range map[string]any{"build.json": b, "stages.json": stages, "promotions.json": promotions, "releases.json": releases} {
		if err := addJSON(name, v); err != nil {
			return err
		}
	}
	for _, p := range promotions {
		if !p.HasProof {
			continue
		}
		doc, err := h.store.Proof(ctx, tenantID, p.ID)
		if err != nil {
			return err
		}
		if err := add("proofs/"+fileName(p.DecidedAt.UTC().Format("20060102T150405Z"), p.Stage, p.ID.String()[:8])+".json", doc); err != nil {
			return err
		}
	}
	if h.evidence.Attestations != nil {
		for _, a := range b.Artifacts {
			list, err := h.evidence.Attestations.List(ctx, tenantID, a.ID, true)
			if err != nil {
				return err
			}
			for _, att := range list {
				if err := add("attestations/"+fileName(a.Name, a.Version, att.ID.String()[:8])+".json", att.Document); err != nil {
					return err
				}
			}
		}
	}
	return z.Close()
}
