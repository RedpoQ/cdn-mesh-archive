package routeragent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotateLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cdn-mesh.log")
	_ = os.WriteFile(path, []byte("1234567890"), 0o600)
	if err := rotateLog(path, 5); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path + ".1")
	if err != nil || string(old) != "1234567890" {
		t.Fatalf("rotation failed: %q %v", old, err)
	}
}

func TestUploadRetryAndReplay(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer server.Close()
	if err := uploadMeasurement(context.Background(), server.Client(), server.URL, "token", []byte(`{}`), "104.21.74.239", "sj"); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("got %d attempts, want 2", calls)
	}
	replay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusConflict) }))
	defer replay.Close()
	if err := uploadMeasurement(context.Background(), replay.Client(), replay.URL, "token", []byte(`{}`), "104.21.74.239", "sj"); err != nil {
		t.Fatalf("replay should be treated as accepted: %v", err)
	}
}

func TestWriteBoundedCIDRs(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "ip.txt")
	target := filepath.Join(root, "bounded.txt")
	_ = os.WriteFile(source, []byte("104.16.0.0/12\n172.64.0.0/24\n"), 0o600)
	if err := writeBoundedCIDRs(source, target, 8, ""); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(target)
	lines := strings.Fields(string(data))
	if len(lines) != 8 {
		t.Fatalf("got %d candidates, want 8", len(lines))
	}
	for _, line := range lines {
		if !strings.HasSuffix(line, "/24") {
			t.Fatalf("candidate is not bounded to /24: %s", line)
		}
	}
}

func TestParseCSVTopN(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.csv")
	data := "IP 地址,已发送,已接收,丢包率,平均延迟,下载速度(MB/s),地区码\n104.21.74.239,4,4,0.00,47.00,2.84,HKG\n172.66.196.31,4,4,0.00,50.53,8.94,HKG\n104.25.242.186,4,4,0.00,40.25,1.07,HKG\n"
	_ = os.WriteFile(path, []byte(data), 0o600)
	items, err := ParseCSV(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].IP != "104.21.74.239" || items[1].SpeedMbps != 8.94 {
		t.Fatalf("unexpected parse: %+v", items)
	}
}

func TestExampleRouterConfigLoads(t *testing.T) {
	cfg, err := LoadConfig(filepath.Join("..", "..", "router.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TopN < 1 || len(cfg.ValidateHosts) == 0 {
		t.Fatal("example router config is incomplete")
	}
}

func TestRouterProfilePopulatesCosts(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "router.json")
	body := `{
		"profile": "light",
		"network_id": "mobile-home",
		"vps_ids": ["sj"],
		"endpoint": "https://sub.example.com/measurements",
		"token_file": "/etc/cdn-mesh/upload.token",
		"probe_token_file": "/etc/cdn-mesh/probe.token",
		"validate_hosts": {"sj": ["sub.example.com"]}
	}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Profile != "light" || cfg.TopN != 4 || !cfg.Check.Enabled || cfg.Check.IntervalMinutes != 240 {
		t.Fatalf("profile not applied: %+v %+v", cfg, cfg.Check)
	}
	if cfg.QualityEndpoint != "https://sub.example.com/quality" {
		t.Fatalf("unexpected derived quality endpoint %q", cfg.QualityEndpoint)
	}
	// The scan filter must stay looser than the policy gate: it only decides what
	// is worth reporting.
	if cfg.Scan.MaxLoss < 0.2 {
		t.Fatalf("scan filter drifted tighter: %v", cfg.Scan.MaxLoss)
	}
}
