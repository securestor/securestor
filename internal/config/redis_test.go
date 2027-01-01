package config

import (
	"strings"
	"testing"
)

func TestLoadRedisURL(t *testing.T) {
	const local, remote = "redis://localhost:6379/0", "rediss://:secret@redis.internal:6379/0"
	for _, tt := range []struct{ name, environment, value, want string }{
		{"production without Redis", "production", "", ""},
		{"production is case-insensitive", " Production ", "", ""},
		{"production with only spaces", "production", " \n", ""},
		{"production keeps the address", "production", remote, remote},
		{"line break from a secret file", "production", remote + "\n", remote},
		{"development uses this machine", "development", "", local},
		{"staging uses this machine", "staging", "", local},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ENVIRONMENT", tt.environment)
			t.Setenv("REDIS_URL", tt.value)
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.RedisURL != tt.want {
				t.Errorf("RedisURL = %q, want %q", cfg.RedisURL, tt.want)
			}
			// Other settings are missing here; only Redis must be accepted
			if err := cfg.ValidateProduction(); err != nil && strings.Contains(err.Error(), "REDIS_URL") {
				t.Errorf("refused: %v", err)
			}
		})
	}
}

func TestRedisSentinelSettings(t *testing.T) {
	cfg := Config{Environment: "production", RedisSentinelAddrs: "s0:26379"}
	if err := cfg.ValidateProduction(); err == nil || !strings.Contains(err.Error(), "REDIS_URL must be set with REDIS_SENTINEL_URL") {
		t.Errorf("Sentinel without REDIS_URL: %v", err)
	}
	const hint = "TLS on the Sentinels"
	cfg.RedisURL = "redis://:secret@redis.internal:6379/0"
	if w := strings.Join(cfg.Warnings(), "\n"); !strings.Contains(w, hint) {
		t.Errorf("no hint about TLS on the Sentinels: %q", w)
	}
	cfg.RedisSentinelAddrs = ""
	if w := strings.Join(cfg.Warnings(), "\n"); strings.Contains(w, hint) {
		t.Errorf("hint without Sentinel: %q", w)
	}
}
