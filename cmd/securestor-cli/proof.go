package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/spf13/cobra"
)

// ---- promotion proofs ---------------------------------------------------------

func writeOut(cmd *cobra.Command, path string, data []byte) error {
	if path == "" || path == "-" {
		_, err := cmd.OutOrStdout().Write(data)
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func newBuildProofCmd() *cobra.Command {
	var buildID, output string
	cmd := &cobra.Command{
		Use:   "proof STAGE",
		Short: "Download the signed proof that the build entered a stage",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := buildIDOr(buildID)
			if err != nil {
				return err
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			var res struct {
				Promotions []struct {
					ID string `json:"id"`
				} `json:"promotions"`
			}
			q := url.Values{"build_id": {id}, "stage": {args[0]}, "status": {"promoted"}, "limit": {"1"}}
			if err := c.getJSON("/promotions?"+q.Encode(), &res); err != nil {
				return fmt.Errorf("find the promotion: %w", err)
			}
			if len(res.Promotions) == 0 {
				return fmt.Errorf("the build has not entered %s", args[0])
			}
			var doc json.RawMessage
			if err := c.getJSON("/promotions/"+url.PathEscape(res.Promotions[0].ID)+"/proof", &doc); err != nil {
				return fmt.Errorf("download the proof: %w", err)
			}
			return writeOut(cmd, output, doc)
		},
	}
	cmd.Flags().StringVar(&buildID, "build", "", "build ID (default: the build this job started)")
	cmd.Flags().StringVarP(&output, "output", "o", "", "file to write (default: standard output)")
	return cmd
}

func newPromotionKeysCmd() *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "promotion-keys",
		Short: "Download the public keys that verify promotion proofs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := apiClient()
			if err != nil {
				return err
			}
			var pem json.RawMessage
			if err := c.getJSON("/promotions/keys?format=pem", &pem); err != nil {
				return err
			}
			return writeOut(cmd, output, pem)
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "file to write (default: standard output)")
	return cmd
}

func newVerifyPromotionCmd() *cobra.Command {
	var proofFile, keyFile, stage, lifecycle, project, tenantID string
	var refuseOverridden bool
	cmd := &cobra.Command{
		Use:   "verify-promotion FILE",
		Short: "Check offline that a file belongs to a build that entered a stage",
		Long: `Check a promotion proof without contacting SecureStor: the signature, the tenant,
the stage, and that the proof is about exactly this file. FILE can also be a
digest, sha256:..., for example of a container image.

Exits 0 only when all of it holds. A proof says what happened at its time: it
cannot say that the build was rolled back, or became at risk, later.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			keyData, err := os.ReadFile(keyFile)
			if err != nil {
				return err
			}
			tenant, keys, err := proof.ReadKeyFile(keyData)
			if err != nil {
				return err
			}
			if tenantID != "" {
				if tenant, err = uuid.Parse(tenantID); err != nil {
					return fmt.Errorf("--tenant-id is not a valid ID")
				}
			}
			if tenant == uuid.Nil {
				return fmt.Errorf("the key file names no tenant: pass --tenant-id, because one key can sign for several tenants")
			}
			f, err := os.Open(proofFile)
			if err != nil {
				return err
			}
			defer f.Close()
			doc, err := io.ReadAll(io.LimitReader(f, proof.MaxBytes+1))
			if err != nil {
				return err
			}
			p, err := proof.Verify(doc, keys)
			if err != nil {
				return err
			}
			digest, err := digestOf(args[0])
			if err != nil {
				return err
			}
			switch {
			case p.TenantID != tenant:
				return fmt.Errorf("the proof is from another tenant (%s)", p.TenantID)
			case p.Stage != stage:
				return fmt.Errorf("the proof is for stage %q, not %q", p.Stage, stage)
			case lifecycle != "" && p.Lifecycle != lifecycle:
				return fmt.Errorf("the proof is for lifecycle %q, not %q", p.Lifecycle, lifecycle)
			case project != "" && p.Build.Name != project:
				return fmt.Errorf("the proof is for project %q, not %q", p.Build.Name, project)
			case !p.Covers(digest):
				return fmt.Errorf("the proof is not about this file (sha256:%s)", digest)
			case refuseOverridden && p.Level == proof.LevelOverridden:
				return fmt.Errorf("an administrator overrode failed checks to let this build into %s", p.Stage)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "verified: %s #%s entered %s (lifecycle %s) on %s\n", p.Build.Name, p.Build.Number, p.Stage, p.Lifecycle,
				p.At.Format("2006-01-02 15:04:05 MST"))
			switch p.Level {
			case proof.LevelOverridden:
				fmt.Fprintln(out, "note: an administrator overrode failed checks")
			case proof.LevelRollback:
				fmt.Fprintln(out, "note: by a rollback, which does not run the checks again")
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&proofFile, "proof", "", "the proof (from `build proof`)")
	fl.StringVar(&keyFile, "key", "", "the public keys (from `promotion-keys`)")
	fl.StringVar(&stage, "stage", "", "the stage the build must have entered")
	fl.StringVar(&lifecycle, "lifecycle", "", "also require this lifecycle")
	fl.StringVar(&project, "project", "", "also require this project (build name)")
	fl.StringVar(&tenantID, "tenant-id", "", "the tenant the proof must be from (default: the one the key file names)")
	fl.BoolVar(&refuseOverridden, "refuse-overridden", false, "fail when an administrator overrode failed checks")
	for _, f := range []string{"proof", "key", "stage"} {
		_ = cmd.MarkFlagRequired(f)
	}
	return cmd
}

func digestOf(fileOrDigest string) (string, error) {
	if len(fileOrDigest) == len("sha256:")+64 && fileOrDigest[:7] == "sha256:" {
		return fileOrDigest[7:], nil
	}
	f, err := os.Open(fileOrDigest)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
