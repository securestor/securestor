package k8s

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type jobContainer struct {
	Name    string   `yaml:"name"`
	Command []string `yaml:"command"`
	Env     []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	} `yaml:"env"`
	VolumeMounts []struct {
		Name      string `yaml:"name"`
		MountPath string `yaml:"mountPath"`
		ReadOnly  bool   `yaml:"readOnly"`
	} `yaml:"volumeMounts"`
}

func TestTenantInitRequiresVerifiedDatabaseTLS(t *testing.T) {
	data, err := os.ReadFile("tenant-init-job.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var job struct {
		Spec struct {
			Template struct {
				Spec struct {
					InitContainers []jobContainer `yaml:"initContainers"`
					Containers     []jobContainer `yaml:"containers"`
					Volumes        []struct {
						Name   string `yaml:"name"`
						Secret struct {
							SecretName string `yaml:"secretName"`
							Items      []struct {
								Key  string `yaml:"key"`
								Path string `yaml:"path"`
							} `yaml:"items"`
						} `yaml:"secret"`
					} `yaml:"volumes"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(data, &job); err != nil {
		t.Fatal(err)
	}
	spec := job.Spec.Template.Spec
	caVolume := false
	for _, v := range spec.Volumes {
		for _, item := range v.Secret.Items {
			if v.Name == "postgres-ca" && v.Secret.SecretName == "securestor-secrets" && item.Key == "postgres-ca.crt" && item.Path == "ca.crt" {
				caVolume = true
			}
		}
	}
	if !caVolume {
		t.Fatal("PostgreSQL CA secret volume is missing")
	}

	containers := append(spec.InitContainers, spec.Containers...)
	if len(containers) != 2 {
		t.Fatalf("expected readiness and initialization containers, got %d", len(containers))
	}
	for _, container := range containers {
		t.Run(container.Name, func(t *testing.T) {
			env := make(map[string]string)
			for _, entry := range container.Env {
				env[entry.Name] = entry.Value
			}
			if env["PGSSLMODE"] != "verify-full" || env["PGSSLROOTCERT"] != "/etc/ssl/postgres/ca.crt" {
				t.Fatal("verified TLS is not configured")
			}
			mounted := false
			for _, mount := range container.VolumeMounts {
				if mount.Name == "postgres-ca" && mount.MountPath == "/etc/ssl/postgres" && mount.ReadOnly {
					mounted = true
				}
			}
			if !mounted || len(container.Command) != 3 {
				t.Fatal("read-only CA mount or container command is missing")
			}

			bin := t.TempDir()
			stub := "#!/bin/sh\n[ \"$PGSSLMODE\" = verify-full ] && [ \"$PGSSLROOTCERT\" = /etc/ssl/postgres/ca.crt ] || exit 1\nprintf '2\\n'\n"
			if err := os.WriteFile(filepath.Join(bin, "psql"), []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, host, db string
				wantOK         bool
			}{
				{"verified TCP", "db.example", "securestor", true},
				{"socket", "/tmp", "securestor", false},
				{"abstract socket", "@postgres", "securestor", false},
				{"multiple hosts", "db.example,/tmp", "securestor", false},
				{"connection URI", "db.example", "postgresql://db.example/db?sslmode=disable", false},
				{"connection options", "db.example", "dbname=securestor sslmode=disable", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, container.Command[0], container.Command[1:]...)
					cmd.Env = append(os.Environ(),
						"PATH="+bin+":"+os.Getenv("PATH"), "PGSSLMODE="+env["PGSSLMODE"],
						"PGSSLROOTCERT="+env["PGSSLROOTCERT"], "DB_HOST="+tc.host, "DB_NAME="+tc.db,
						"DB_PORT=5432", "DB_USER=test", "ENVIRONMENT=test", "DOMAIN=example.test",
						"ADMIN_EMAIL=test@example.test", "ADMIN_USERNAME=test", "ADMIN_PASSWORD_HASH=test",
						"ADMIN_FIRST_NAME=Test", "ADMIN_LAST_NAME=User", "PGOPTIONS=",
					)
					output, err := cmd.CombinedOutput()
					if ctx.Err() != nil {
						t.Fatalf("command timed out: %s", output)
					}
					if (err == nil) != tc.wantOK {
						t.Fatalf("unexpected result: %v: %s", err, strings.TrimSpace(string(output)))
					}
				})
			}
		})
	}
}
