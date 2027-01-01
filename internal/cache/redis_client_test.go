package cache

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseSentinelAddrs(t *testing.T) {
	got := ParseSentinelAddrs(" s0:26379, redis://s1:26379/ ,,rediss://s2:26379")
	want := []string{"s0:26379", "s1:26379", "s2:26379"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseSentinelAddrs() = %v, want %v", got, want)
	}
	if ParseSentinelAddrs("") != nil {
		t.Fatal("empty list should give no addresses")
	}
}

func TestBuildRedisOptionsSingleServer(t *testing.T) {
	opts, failover, err := buildRedisOptions(RedisConfig{URL: "redis://:pw@cache:6380/2"})
	if err != nil {
		t.Fatal(err)
	}
	if failover != nil {
		t.Fatal("no Sentinel configured, expected a single-server client")
	}
	if opts.Addr != "cache:6380" || opts.Password != "pw" || opts.DB != 2 {
		t.Fatalf("unexpected options: addr=%s db=%d", opts.Addr, opts.DB)
	}
}

func TestBuildRedisOptionsSentinel(t *testing.T) {
	_, failover, err := buildRedisOptions(RedisConfig{
		URL:              "redis://:pw@ignored:6379/1",
		PoolSize:         10,
		SentinelAddrs:    []string{"s0:26379", "s1:26379"},
		SentinelPassword: "sentinel-pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	if failover == nil {
		t.Fatal("expected Sentinel failover options")
	}
	if failover.MasterName != "mymaster" {
		t.Fatalf("master = %q, want default mymaster", failover.MasterName)
	}
	if failover.Password != "pw" || failover.DB != 1 || failover.PoolSize != 10 || failover.SentinelPassword != "sentinel-pw" {
		t.Fatalf("credentials/DB/pool not carried over: %+v", failover)
	}
	if !reflect.DeepEqual(failover.SentinelAddrs, []string{"s0:26379", "s1:26379"}) {
		t.Fatalf("sentinel addrs = %v", failover.SentinelAddrs)
	}
}

func TestInvalidRedisURLIsNotShown(t *testing.T) {
	for _, url := range []string{"redis://:secret@redis:6379/0\n", "redis://:secret/x@redis:6379/0", "redis://:123/secret@redis:6379/0"} {
		_, _, err := buildRedisOptions(RedisConfig{URL: url})
		if err == nil {
			t.Errorf("%q was accepted", url)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("the error shows the password: %v", err)
		}
	}
}
