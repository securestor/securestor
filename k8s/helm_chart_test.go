package k8s

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/config"
	"gopkg.in/yaml.v3"
)

const guide = "../docs/CUSTOMER_DEPLOYMENT.md"

type envVar struct {
	Name      string `yaml:"name"`
	Value     string `yaml:"value"`
	ValueFrom struct {
		SecretKeyRef struct {
			Name     string `yaml:"name"`
			Key      string `yaml:"key"`
			Optional bool   `yaml:"optional"`
		} `yaml:"secretKeyRef"`
	} `yaml:"valueFrom"`
}

type manifest struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	StringData map[string]string `yaml:"stringData"`
	Spec       struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Env          []envVar `yaml:"env"`
					VolumeMounts []struct {
						Name      string `yaml:"name"`
						MountPath string `yaml:"mountPath"`
					} `yaml:"volumeMounts"`
				} `yaml:"containers"`
				Volumes []struct {
					Name                  string `yaml:"name"`
					PersistentVolumeClaim struct {
						ClaimName string `yaml:"claimName"`
					} `yaml:"persistentVolumeClaim"`
				} `yaml:"volumes"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type chart map[string]manifest // by kind/name

// template renders the chart as release "securestor".
func template(t *testing.T, args ...string) (chart, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("helm is needed to test the chart")
		}
		t.Skip("helm is not installed")
	}
	cmd := exec.Command("helm", append([]string{"template", "securestor", "../charts/securestor",
		"--set", "image.api.repository=api", "--set", "image.frontend.repository=ui"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New(stderr.String())
	}
	c := chart{}
	for dec := yaml.NewDecoder(bytes.NewReader(out)); ; {
		var m manifest
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			return c, nil
		} else if err != nil {
			t.Fatal(err)
		}
		if m.Kind != "" {
			c[m.Kind+"/"+m.Metadata.Name] = m
		}
	}
}

func mustTemplate(t *testing.T, args ...string) chart {
	t.Helper()
	c, err := template(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// apiEnv returns the API's variables. Secret values come from secrets; each
// name may be set only once, because newer Helm versions refuse duplicates.
func (c chart) apiEnv(t *testing.T, secrets map[string]map[string]string) map[string]string {
	t.Helper()
	env := map[string]string{}
	for _, e := range c["Deployment/securestor-api"].Spec.Template.Spec.Containers[0].Env {
		if _, twice := env[e.Name]; twice {
			t.Errorf("%s is set twice", e.Name)
		}
		ref := e.ValueFrom.SecretKeyRef
		if ref.Name == "" {
			env[e.Name] = e.Value
			continue
		}
		value, ok := secrets[ref.Name][ref.Key]
		if !ok && !ref.Optional {
			t.Errorf("%s needs the key %s in the Secret %s", e.Name, ref.Key, ref.Name)
		}
		env[e.Name] = value
	}
	return env
}

// start loads the settings as the server does and runs its checks.
func start(t *testing.T, env map[string]string) (*config.Config, error) {
	t.Helper()
	for name, value := range env {
		t.Setenv(name, value)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	return cfg, cfg.ValidateProduction()
}

var production = []string{"--set", "bootstrap.adminUsername=jane", "--set", "bootstrap.adminEmail=jane@acme.com"}

// The values and Secrets in the guide have to give a server that starts (R31).
func TestHelmGuideStartsInProduction(t *testing.T) {
	raw, err := os.ReadFile(guide)
	if err != nil {
		t.Fatal(err)
	}
	values := regexp.MustCompile("(?s)```yaml\n(environment: production\n.*?)```").FindSubmatch(raw)
	if values == nil {
		t.Fatal("the guide has no values file")
	}
	file := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(file, values[1], 0o600); err != nil {
		t.Fatal(err)
	}

	secrets := map[string]map[string]string{}
	create := regexp.MustCompile(`(?s)create secret generic (\S+)(.*?)(?:\n\n|\n` + "```" + `)`)
	literal := regexp.MustCompile(`--from-literal=([a-z.-]+)=(?:'([^']*)'|"([^"]*)")`)
	for _, m := range create.FindAllStringSubmatch(string(raw), -1) {
		keys := map[string]string{}
		for _, l := range literal.FindAllStringSubmatch(m[2], -1) {
			value := l[2]
			if strings.HasPrefix(l[3], "$(openssl") {
				value = strings.Repeat("a1B2", 11)
			}
			keys[l[1]] = strings.NewReplacer("<password>", "pw", "<", "", ">", "").Replace(value)
		}
		secrets[m[1]] = keys
	}

	c := mustTemplate(t, "-f", file)
	env := c.apiEnv(t, secrets)
	if _, err := start(t, env); err != nil {
		t.Errorf("the server refuses the settings of the guide: %v", err)
	}
	if env["DATABASE_MIGRATION_URL"] == "" {
		t.Error("without DATABASE_MIGRATION_URL, production refuses the privileged database role")
	}
	if _, ok := c["StatefulSet/securestor-scan-worker"]; !ok || env["SCAN_EXECUTION"] != "worker" {
		t.Error("scanners run in the API pods")
	}
}

// Without existingSecret, the chart creates every key production needs.
func TestHelmGeneratedSecretStartsInProduction(t *testing.T) {
	c := mustTemplate(t, append(production, "--set-string",
		"secrets.databaseUrl=postgres://app:pw@db:5432/s?sslmode=verify-full&sslrootcert=/etc/ssl/postgres/ca.crt")...)
	env := c.apiEnv(t, map[string]map[string]string{"securestor-secrets": c["Secret/securestor-secrets"].StringData})
	if _, err := start(t, env); err != nil {
		t.Errorf("the server refuses the settings: %v", err)
	}
}

func TestHelmScanWorkers(t *testing.T) {
	existing := append([]string{"--set", "secrets.existingSecret=s"}, production...)
	for name, tt := range map[string]struct {
		args []string
		want bool
	}{
		"production":          {nil, true},
		"another name":        {[]string{"--set", "environment=staging"}, true},
		"development":         {[]string{"--set", "environment=development"}, false},
		"on in development":   {[]string{"--set", "environment=dev", "--set", "scanWorkers.enabled=true"}, true},
		"off in production":   {[]string{"--set", "scanWorkers.enabled=false"}, false},
		"written differently": {[]string{"--set", "environment=Test"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			c := mustTemplate(t, append(tt.args, existing...)...)
			_, workers := c["StatefulSet/securestor-scan-worker"]
			mode := ""
			for _, e := range c["Deployment/securestor-api"].Spec.Template.Spec.Containers[0].Env {
				if e.Name == "SCAN_EXECUTION" {
					mode = e.Value
				}
			}
			if workers != tt.want || (mode == "worker") != tt.want {
				t.Errorf("workers = %v, SCAN_EXECUTION = %q, want workers %v", workers, mode, tt.want)
			}
		})
	}
	if _, err := template(t, append(existing, "--set", "scanWorkers.enabled=yes please")...); err == nil {
		t.Error("an unknown value was accepted")
	}
}

// Pods with an object store keep nothing: backups need a volume (R30).
func TestHelmBackupsWithObjectStore(t *testing.T) {
	objects := append([]string{"--set", "secrets.existingSecret=s",
		"--set", "storage.objectStore.backend=s3", "--set", "storage.objectStore.bucket=b"}, production...)
	with := func(args ...string) []string { return append(append([]string{}, objects...), args...) }

	if _, err := template(t, objects...); err == nil || !strings.Contains(err.Error(), "backups.volume.enabled=true") {
		t.Errorf("backups on temporary storage were accepted: %v", err)
	}
	if _, err := template(t, with("--set", "backups.volume.enabled=true", "--set", "backups.volume.accessMode=ReadWriteOnce")...); err == nil {
		t.Error("a ReadWriteOnce volume was accepted for two replicas")
	}

	c := mustTemplate(t, with("--set", "backups.volume.enabled=true")...)
	if _, ok := c["PersistentVolumeClaim/securestor-backups"]; !ok {
		t.Error("no claim for the backups")
	}
	env := c.apiEnv(t, map[string]map[string]string{"s": {"database-url": "x", "jwt-secret": "x", "scan-worker-token": "x"}})
	pod := c["Deployment/securestor-api"].Spec.Template.Spec
	mount, claim := "", ""
	for _, m := range pod.Containers[0].VolumeMounts {
		if m.Name == "backups" {
			mount = m.MountPath
		}
	}
	for _, v := range pod.Volumes {
		if v.Name == "backups" {
			claim = v.PersistentVolumeClaim.ClaimName
		}
	}
	if claim != "securestor-backups" || mount == "" {
		t.Errorf("backup volume: claim %q at %q", claim, mount)
	}
	for _, name := range []string{"BACKUP_DIR", "AUDIT_CHAIN_ANCHOR_FILE"} {
		if !strings.HasPrefix(env[name], mount+"/") {
			t.Errorf("%s = %q is not on the volume %s", name, env[name], mount)
		}
	}
	cfg, _ := start(t, env)
	if w := strings.Join(cfg.Warnings(), "\n"); strings.Contains(w, "BACKUP_DIR") || strings.Contains(w, "ANCHOR") {
		t.Errorf("warnings: %s", w)
	}

	off := mustTemplate(t, with("--set", "backups.enabled=false")...).apiEnv(t, map[string]map[string]string{"s": {"database-url": "x", "jwt-secret": "x", "scan-worker-token": "x"}})
	if off["BACKUP_ENABLED"] != "false" || off["AUDIT_CHAIN_ANCHOR_FILE"] != "off" {
		t.Errorf("backups off: BACKUP_ENABLED=%q AUDIT_CHAIN_ANCHOR_FILE=%q", off["BACKUP_ENABLED"], off["AUDIT_CHAIN_ANCHOR_FILE"])
	}
}

// api.extraEnv, which earlier guides used for the SMTP key, still wins.
func TestHelmExtraEnvReplacesTheChartsOwn(t *testing.T) {
	c := mustTemplate(t, append([]string{"--set", "secrets.existingSecret=s", "--set", "backups.volume.enabled=true",
		"--set", "api.extraEnv[0].name=SMTP_ENCRYPTION_KEY", "--set", "api.extraEnv[0].value=own",
		"--set", "api.extraEnv[1].name=AUDIT_CHAIN_ANCHOR_FILE", "--set", "api.extraEnv[1].value=/own",
		"--set", "api.extraEnv[2].name=BACKUP_DIR", "--set", "api.extraEnv[2].value=/own"}, production...)...)
	env := c.apiEnv(t, map[string]map[string]string{"s": {"database-url": "x", "jwt-secret": "x", "scan-worker-token": "x"}})
	if env["SMTP_ENCRYPTION_KEY"] != "own" || env["AUDIT_CHAIN_ANCHOR_FILE"] != "/own" || env["BACKUP_DIR"] != "/own" {
		t.Errorf("extraEnv was not used: %v", env)
	}
}
