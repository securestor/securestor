package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/attestation"
	"github.com/spf13/cobra"
)

// ---- upload -------------------------------------------------------------

func newUploadCmd() *cobra.Command {
	var repo, name, ver, artType string
	var bundle, sig, cert, build string
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "upload FILE",
		Short: "Upload an artifact; prints its ID",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if repo == "" || name == "" || ver == "" {
				return fmt.Errorf("--repository, --name and --version are required")
			}
			buildID := ""
			if build != "" {
				var err error
				if buildID, err = buildIDOr(build); err != nil {
					return err
				}
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			repoID, err := c.repositoryID(repo)
			if err != nil {
				return err
			}
			if bundle != "" && sig != "" {
				return fmt.Errorf("give --bundle or --signature, not both")
			}
			if cert != "" && sig == "" {
				return fmt.Errorf("--certificate needs --signature")
			}
			out, err := c.upload(args[0], map[string]string{
				"name": name, "version": ver, "repository_id": repoID, "artifact_type": artType,
			}, map[string]string{"signature_bundle": bundle, "signature": sig, "certificate": cert})
			if err != nil {
				return fmt.Errorf("upload: %w", err)
			}
			id := artifactIDFrom(out)
			if buildID != "" {
				if id == "" {
					return fmt.Errorf("upload succeeded but the response has no artifact ID to link")
				}
				if _, err := linkBuild(c, buildID, []string{id}); err != nil {
					return fmt.Errorf("uploaded %s, but linking it to the build failed: %w", id, err)
				}
			}
			if jsonOut {
				return printJSON(cmd.OutOrStdout(), out)
			}
			if id == "" {
				return fmt.Errorf("upload succeeded but the response has no artifact ID")
			}
			fmt.Fprintln(cmd.OutOrStdout(), id)
			if state, _ := out["signature"].(string); state != "" && state != "recorded" {
				return fmt.Errorf("uploaded, but the signature was not recorded: %s", strings.TrimPrefix(state, "failed: "))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&bundle, "bundle", "", "cosign bundle file to attach (cosign sign-blob --bundle); verified by the upload's scan")
	cmd.Flags().StringVar(&sig, "signature", "", "signature file (base64) to attach")
	cmd.Flags().StringVar(&cert, "certificate", "", "signing certificate file (PEM), with --signature")
	cmd.Flags().StringVar(&repo, "repository", "", "repository name or ID")
	cmd.Flags().StringVar(&name, "name", "", "artifact name")
	cmd.Flags().StringVar(&ver, "version", "", "artifact version")
	cmd.Flags().StringVar(&artType, "type", "", "artifact type (defaults to the repository's type)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "print the full response")
	cmd.Flags().StringVar(&build, "build", "", "link the artifact to this build (ID, or \"current\" for the build this job started)")
	return cmd
}

// artifactIDFrom finds the artifact ID in an upload response.
func artifactIDFrom(out map[string]interface{}) string {
	if id, ok := out["id"].(string); ok {
		return id
	}
	if a, ok := out["artifact"].(map[string]interface{}); ok {
		if id, ok := a["id"].(string); ok {
			return id
		}
	}
	return ""
}

// ---- check --------------------------------------------------------------

type checkResult struct {
	Decision string `json:"decision"`
	Allowed  bool   `json:"allowed"`
	Checks   []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"checks"`
	Artifact struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"artifact"`
}

type artifactRef struct {
	id, repo, name, version string
}

func (r artifactRef) query() (url.Values, error) {
	q := url.Values{}
	switch {
	case r.id != "":
		q.Set("artifact_id", r.id)
	case r.repo != "" && r.name != "" && r.version != "":
		q.Set("repository", r.repo)
		q.Set("name", r.name)
		q.Set("version", r.version)
	default:
		return nil, fmt.Errorf("give --artifact-id, or --repository, --name and --version")
	}
	return q, nil
}

func newCheckCmd() *cobra.Command {
	var ref artifactRef
	var require string
	var wait, interval time.Duration
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check an artifact against the security policy (exit 0 pass/warn, 1 fail, 2 pending, 3 error)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			q, err := ref.query()
			if err != nil {
				return err
			}
			if require != "" {
				q.Set("require", require)
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			res, raw, err := pollCheck(c, q, wait, interval, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if jsonOut {
				out.Write(raw)
				fmt.Fprintln(out)
			} else {
				printCheck(out, res)
			}
			return checkExit(res)
		},
	}
	addRefFlags(cmd, &ref)
	cmd.Flags().StringVar(&require, "require", "", "extra pipeline requirements: signature,sbom,provenance,ci")
	cmd.Flags().DurationVar(&wait, "wait", 0, "wait up to this long for a pending scan (e.g. 15m)")
	cmd.Flags().DurationVar(&interval, "interval", 10*time.Second, "how often to poll while waiting")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "print the full JSON answer")
	return cmd
}

func addRefFlags(cmd *cobra.Command, ref *artifactRef) {
	cmd.Flags().StringVar(&ref.id, "artifact-id", os.Getenv("SECURESTOR_ARTIFACT_ID"), "artifact ID (env SECURESTOR_ARTIFACT_ID)")
	cmd.Flags().StringVar(&ref.repo, "repository", "", "repository name (with --name and --version)")
	cmd.Flags().StringVar(&ref.name, "name", "", "artifact name")
	cmd.Flags().StringVar(&ref.version, "version", "", "artifact version")
}

// pollCheck asks for the decision until it is no longer pending or wait runs out.
func pollCheck(c *client, q url.Values, wait, interval time.Duration, log io.Writer) (*checkResult, []byte, error) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		var raw json.RawMessage
		if err := c.getJSON("/policy/check?"+q.Encode(), &raw); err != nil {
			return nil, nil, fmt.Errorf("policy check: %w", err)
		}
		var res checkResult
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, nil, fmt.Errorf("policy check: unexpected answer: %w", err)
		}
		if res.Decision != "pending" || !time.Now().Add(interval).Before(deadline) {
			return &res, raw, nil
		}
		fmt.Fprintf(log, "waiting: %s\n", pendingReason(&res))
		time.Sleep(interval)
	}
}

func pendingReason(r *checkResult) string {
	for _, ch := range r.Checks {
		if ch.Status == "pending" {
			return ch.Detail
		}
	}
	return "decision pending"
}

func printCheck(w io.Writer, r *checkResult) {
	label := r.Artifact.Name
	if r.Artifact.Version != "" {
		label += "@" + r.Artifact.Version
	}
	fmt.Fprintf(w, "%s: %s\n", label, strings.ToUpper(r.Decision))
	for _, ch := range r.Checks {
		fmt.Fprintf(w, "  %-16s %-8s %s\n", ch.Name, ch.Status, ch.Detail)
	}
}

func checkExit(r *checkResult) error {
	switch r.Decision {
	case "pass", "warn":
		return nil
	case "pending":
		return &codedError{code: exitPending, err: fmt.Errorf("decision still pending")}
	default:
		return &codedError{code: exitFail, err: fmt.Errorf("artifact does not meet the security policy")}
	}
}

// ---- attest / sbom / sign ----------------------------------------------

func newAttestCmd() *cobra.Command {
	var id, pqKeyFile string
	cmd := &cobra.Command{
		Use:   "attest FILE",
		Short: "Upload an in-toto / SLSA provenance attestation (DSSE envelope or statement)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			docs, err := readAttestations(args[0])
			if err != nil {
				return err
			}
			if pqKeyFile != "" {
				if docs, err = coSignPQ(docs, pqKeyFile); err != nil {
					return err
				}
			}
			c, err := clientFor(id)
			if err != nil {
				return err
			}
			for _, doc := range docs {
				var out struct {
					ID          string `json:"attestation_id"`
					BuilderID   string `json:"builder_id"`
					PredicateTy string `json:"predicate_type"`
					Status      string `json:"verification_status"`
					VerifiedBy  string `json:"verified_by"`
					VerifyError string `json:"verification_error"`
				}
				if err := c.sendJSON(http.MethodPost, "/artifacts/"+url.PathEscape(id)+"/attestations", doc, &out); err != nil {
					return fmt.Errorf("attest: %w", err)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "attestation %s recorded (%s): %s\n", out.ID,
					firstNonEmpty(out.BuilderID, out.PredicateTy), attestationStatus(out.Status, out.VerifiedBy, out.VerifyError))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&id, "artifact-id", os.Getenv("SECURESTOR_ARTIFACT_ID"), "artifact ID (env SECURESTOR_ARTIFACT_ID)")
	cmd.Flags().StringVar(&pqKeyFile, "pq-key", os.Getenv("SECURESTOR_PQ_KEY_FILE"),
		"ML-DSA-65 private key file: add a post-quantum co-signature before upload (env SECURESTOR_PQ_KEY_FILE)")
	return cmd
}

// coSignPQ adds an ML-DSA-65 co-signature to each signed document.
func coSignPQ(docs [][]byte, keyFile string) ([][]byte, error) {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	sk, err := attestation.ParsePQPrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("--pq-key: %w", err)
	}
	out := make([][]byte, 0, len(docs))
	for i, doc := range docs {
		signed, err := attestation.SignPQ(doc, sk)
		if err != nil {
			return nil, fmt.Errorf("co-sign document %d: %w", i+1, err)
		}
		out = append(out, signed)
	}
	return out, nil
}

func newPQKeygenCmd() *cobra.Command {
	var prefix string
	cmd := &cobra.Command{
		Use:   "pq-keygen",
		Short: "Make an ML-DSA-65 key pair for post-quantum provenance co-signatures",
		Long: "Writes PREFIX.key (the private seed, mode 0600) and PREFIX.pub. Put the public key in the\n" +
			"repository trust policy as the provenance ML-DSA-65 key, keep the private key in your CI secrets,\n" +
			"and pass it to `securestor attest --pq-key`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			keyPath, pubPath := prefix+".key", prefix+".pub"
			for _, p := range []string{keyPath, pubPath} {
				if _, err := os.Stat(p); err == nil {
					return fmt.Errorf("%s already exists; not overwriting it", p)
				}
			}
			priv, pub, err := attestation.GeneratePQKey()
			if err != nil {
				return err
			}
			if err := os.WriteFile(keyPath, priv, 0o600); err != nil {
				return err
			}
			if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s (keep secret) and %s\n", keyPath, pubPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&prefix, "output-prefix", "securestor-mldsa65", "file name prefix for the key pair")
	return cmd
}

// attestationStatus describes the server's signature verification.
func attestationStatus(status, by, verifyErr string) string {
	switch status {
	case "verified":
		return "signature verified (" + firstNonEmpty(by, "trusted signer") + ")"
	case "failed":
		return "signature check failed: " + verifyErr
	case "unverified":
		return "signed, not verified: the repository's trust policy names no provenance signer"
	case "unsigned":
		return "unsigned"
	case "error":
		return "signature not checked: " + verifyErr
	case "":
		return "recorded"
	}
	return status
}

// readAttestations reads one JSON document, or JSON Lines (one per line, as
// the SLSA GitHub generator writes *.intoto.jsonl).
func readAttestations(path string) ([][]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSpace(data)
	if json.Valid(data) {
		return [][]byte{data}, nil
	}
	var docs [][]byte
	for i, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if !json.Valid(line) {
			return nil, fmt.Errorf("%s line %d is not JSON", path, i+1)
		}
		docs = append(docs, line)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return docs, nil
}

func newSBOMCmd() *cobra.Command {
	var id string
	cmd := &cobra.Command{
		Use:   "sbom FILE",
		Short: "Upload a CycloneDX or SPDX JSON SBOM for an artifact",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			if !json.Valid(data) {
				return fmt.Errorf("%s is not JSON", args[0])
			}
			c, err := clientFor(id)
			if err != nil {
				return err
			}
			if err := c.sendJSON(http.MethodPut, "/embedded/artifacts/"+url.PathEscape(id)+"/sbom", data, nil); err != nil {
				return fmt.Errorf("sbom: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "SBOM recorded")
			return nil
		},
	}
	cmd.Flags().StringVar(&id, "artifact-id", os.Getenv("SECURESTOR_ARTIFACT_ID"), "artifact ID (env SECURESTOR_ARTIFACT_ID)")
	return cmd
}

func newSignCmd() *cobra.Command {
	var ref artifactRef
	var bundle, sig, cert string
	var noVerify bool
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Attach a cosign signature (--bundle, or --signature with --certificate) to an uploaded artifact",
		Long: "Attach a cosign signature to an artifact that is already uploaded. Name the artifact by\n" +
			"--repository, --name and --version, or by --artifact-id. To sign while uploading, pass\n" +
			"--bundle (or --signature) to `securestor upload` instead.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload, err := signaturePayload(bundle, sig, cert)
			if err != nil {
				return err
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			id, err := c.resolveArtifact(ref)
			if err != nil {
				return err
			}
			base := "/embedded/artifacts/" + url.PathEscape(id)
			if err := c.sendJSON(http.MethodPut, base+"/signature", payload, nil); err != nil {
				return fmt.Errorf("sign: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "signature recorded")
			if noVerify {
				return nil
			}
			// The upload's own scan may have run before the signature arrived:
			// start a verification scan so `check` sees the result.
			if err := c.sendJSON(http.MethodPost, base+"/verify", []byte("{}"), nil); err != nil {
				return fmt.Errorf("start verification: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "verification scan started")
			return nil
		},
	}
	addRefFlags(cmd, &ref)
	cmd.Flags().StringVar(&bundle, "bundle", "", "cosign bundle file (cosign sign-blob --bundle)")
	cmd.Flags().StringVar(&sig, "signature", "", "signature file (base64)")
	cmd.Flags().StringVar(&cert, "certificate", "", "signing certificate file (PEM)")
	cmd.Flags().BoolVar(&noVerify, "no-verify", false, "do not start a verification scan")
	return cmd
}

func signaturePayload(bundlePath, sigPath, certPath string) ([]byte, error) {
	m := map[string]interface{}{}
	switch {
	case bundlePath != "":
		data, err := os.ReadFile(bundlePath)
		if err != nil {
			return nil, err
		}
		if !json.Valid(data) {
			return nil, fmt.Errorf("%s is not a JSON bundle", bundlePath)
		}
		m["bundle"] = json.RawMessage(data)
	case sigPath != "":
		data, err := os.ReadFile(sigPath)
		if err != nil {
			return nil, err
		}
		m["signature"] = strings.TrimSpace(string(data))
		if certPath != "" {
			cdata, err := os.ReadFile(certPath)
			if err != nil {
				return nil, err
			}
			m["certificate"] = string(cdata)
		}
	default:
		return nil, fmt.Errorf("give --bundle, or --signature (with --certificate)")
	}
	return json.Marshal(m)
}

// ---- helpers ------------------------------------------------------------

func clientFor(artifactID string) (*client, error) {
	if strings.TrimSpace(artifactID) == "" {
		return nil, fmt.Errorf("--artifact-id is required")
	}
	return apiClient()
}

func printJSON(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
