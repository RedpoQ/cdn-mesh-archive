package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "controller.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func baseControllerConfig(t *testing.T) string {
	return writeConfig(t, `{
		"profile": "light",
		"data_dir": "/var/lib/cdn-mesh",
		"templates_dir": "/etc/cdn-mesh/templates",
		"upload_token_file": "/etc/cdn-mesh/upload.token",
		"probe_token_file": "/etc/cdn-mesh/probe.token",
		"admin_token_file": "/etc/cdn-mesh/admin.token",
		"status_token_file": "/etc/cdn-mesh/status.token",
		"subscription_tokens": {"mobile-home:sj": "token"},
		"vps_ids": ["sj"]
	}`)
}

func TestProfilePopulatesControllerCosts(t *testing.T) {
	cfg, err := LoadController(baseControllerConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Profile != "light" {
		t.Fatalf("unexpected profile %q", cfg.Profile)
	}
	if cfg.Policy.MaxLoss != 0.05 || cfg.Policy.MinSpeedMbps != 5 {
		t.Fatalf("profile policy not applied: %+v", cfg.Policy)
	}
	if cfg.Canary.TopK != 2 || cfg.Canary.QualityBytes != 512*1024 || cfg.Canary.IntervalSeconds != 600 {
		t.Fatalf("profile canary not applied: %+v", cfg.Canary)
	}
	if !cfg.Canary.Enabled {
		t.Fatal("profiles enable real-path probing by default")
	}
}

// An explicit value in the file must beat the profile, including an explicit
// zero that disables a feature.
func TestExplicitValuesOverrideProfile(t *testing.T) {
	path := writeConfig(t, `{
		"profile": "full",
		"data_dir": "/var/lib/cdn-mesh",
		"templates_dir": "/etc/cdn-mesh/templates",
		"upload_token_file": "/etc/cdn-mesh/upload.token",
		"probe_token_file": "/etc/cdn-mesh/probe.token",
		"admin_token_file": "/etc/cdn-mesh/admin.token",
		"status_token_file": "/etc/cdn-mesh/status.token",
		"subscription_tokens": {"mobile-home:sj": "token"},
		"vps_ids": ["sj"],
		"policy": {"min_speed_mbps": 12, "latency_ceiling_ms": 0},
		"canary": {"enabled": false}
	}`)
	cfg, err := LoadController(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.MinSpeedMbps != 12 {
		t.Fatalf("override ignored: %v", cfg.Policy.MinSpeedMbps)
	}
	if cfg.Policy.LatencyCeilingMS != 0 {
		t.Fatalf("explicit zero was replaced: %v", cfg.Policy.LatencyCeilingMS)
	}
	if cfg.Policy.MaxLoss != 0.03 {
		t.Fatalf("untouched profile field was lost: %v", cfg.Policy.MaxLoss)
	}
	if cfg.Canary.Enabled {
		t.Fatal("explicit canary disable was ignored")
	}
}

func TestUnknownProfileIsRejected(t *testing.T) {
	path := writeConfig(t, `{"profile": "turbo", "vps_ids": ["sj"]}`)
	if _, err := LoadController(path); err == nil {
		t.Fatal("unknown profile must be rejected")
	}
}
