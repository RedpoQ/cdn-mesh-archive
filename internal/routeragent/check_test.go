package routeragent

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func testRouterConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	result := filepath.Join(root, "result.csv")
	rows := "IP 地址,已发送,已接收,丢包率,平均延迟,下载速度 (MB/s),地区\n" +
		"104.21.74.239,4,4,0.0000,30.1,12.5,HKG\n" +
		"172.66.196.31,4,4,0.0000,40.2,9.1,NRT\n" +
		"104.24.1.1,4,4,0.0000,50.0,8.0,LAX\n"
	if err := os.WriteFile(result, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(filepath.Join("..", "..", "router.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ResultFile = result
	return cfg
}

func TestPlanCheckIsBounded(t *testing.T) {
	cfg := testRouterConfig(t)
	cfg.Check.MaxIPs = 2
	plan, err := PlanCheck(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.IPs) != 2 {
		t.Fatalf("expected 2 IPs, got %v", plan.IPs)
	}
	if plan.Probes != 2*len(cfg.VPSIDs) {
		t.Fatalf("expected %d probes, got %d", 2*len(cfg.VPSIDs), plan.Probes)
	}
	if plan.EstimatedBytes != plan.Probes*pathProbeBytes {
		t.Fatalf("unexpected byte estimate %d", plan.EstimatedBytes)
	}
	if plan.EstimatedBytes > 64*1024*10 {
		t.Fatalf("a single check round should stay small, got %d bytes", plan.EstimatedBytes)
	}
}

// A dead candidate must produce a failed sample, never a panic or a hang.
func TestCheckPathReportsFailures(t *testing.T) {
	cfg := testRouterConfig(t)
	cfg.Check.MaxIPs = 2
	cfg.Check.Concurrency = 1
	cfg.Check.TimeoutSeconds = 3
	plan, err := PlanCheck(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Point at a closed port on loopback so nothing external is touched.
	plan.IPs = []string{"127.0.0.1"}
	plan.Port = 1
	plan.Probes = len(cfg.VPSIDs)
	samples := CheckPath(context.Background(), cfg, plan)
	if len(samples) != len(cfg.VPSIDs) {
		t.Fatalf("expected %d samples, got %d", len(cfg.VPSIDs), len(samples))
	}
	for _, sample := range samples {
		if sample.OK {
			t.Fatalf("closed port reported success: %+v", sample)
		}
		if sample.Error == "" {
			t.Fatal("failure was not explained")
		}
	}
	summary := Summary(samples)
	if summary["ok"] != 0 {
		t.Fatalf("unexpected summary %+v", summary)
	}
}

// A reachable endpoint yields a handshake and a first-byte timing, and the body
// is never read.
func TestCheckPathMeasuresLatency(t *testing.T) {
	restore := probeTLSConfig
	probeTLSConfig = func(string) *tls.Config {
		return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	}
	t.Cleanup(func() { probeTLSConfig = restore })
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("x", 1024)))
	}))
	defer server.Close()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	cfg := testRouterConfig(t)
	cfg.Check.Concurrency = 1
	cfg.Check.TimeoutSeconds = 5
	plan := PathPlan{
		Hosts: map[string]string{"sj": "example.com"}, IPs: []string{"127.0.0.1"},
		VPSIDs: []string{"sj"}, Port: port, Probes: 1, Concurrency: 1, TimeoutSeconds: 5,
	}
	samples := CheckPath(context.Background(), cfg, plan)
	if len(samples) != 1 {
		t.Fatalf("expected one sample, got %d", len(samples))
	}
	sample := samples[0]
	if !sample.OK {
		t.Fatalf("expected success against the test server: %+v", sample)
	}
	if sample.HandshakeMS <= 0 || sample.TTFBMS < 0 {
		t.Fatalf("timings not recorded: %+v", sample)
	}
}

func TestUploadPathSamplesDeprecatedEndpoint(t *testing.T) {
	var gotAuth string
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	root := t.TempDir()
	tokenPath := filepath.Join(root, "probe.token")
	if err := os.WriteFile(tokenPath, []byte("probe-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testRouterConfig(t)
	cfg.QualityEndpoint = server.URL + "/quality"
	cfg.ProbeTokenFile = tokenPath
	uploaded, err := UploadPathSamples(context.Background(), cfg, []PathSample{
		{IP: "104.21.74.239", VPSID: "sj", Host: "example.com", HandshakeMS: 30, TTFBMS: 60, OK: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if uploaded != 1 {
		t.Fatalf("expected 1 upload, got %d", uploaded)
	}
	if gotAuth != "Bearer probe-secret" || gotPath != "/quality" {
		t.Fatalf("unexpected request auth=%q path=%q", gotAuth, gotPath)
	}
}

func TestDeriveQualityEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://sub.example.com/measurements": "https://sub.example.com/quality",
		"https://sub.example.com/a/b":          "https://sub.example.com/a/quality",
	}
	for input, want := range cases {
		if got := deriveQualityEndpoint(input); got != want {
			t.Fatalf("%s: got %s want %s", input, got, want)
		}
	}
}

func TestCheckConfigValidation(t *testing.T) {
	good := CheckConfig{Enabled: true, IntervalMinutes: 120, MaxIPs: 5, Concurrency: 2, TimeoutSeconds: 15}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []CheckConfig{
		{Enabled: true, IntervalMinutes: 5, MaxIPs: 5, Concurrency: 2, TimeoutSeconds: 15},
		{Enabled: true, IntervalMinutes: 120, MaxIPs: 0, Concurrency: 2, TimeoutSeconds: 15},
		{Enabled: true, IntervalMinutes: 120, MaxIPs: 5, Concurrency: 8, TimeoutSeconds: 15},
		{Enabled: true, IntervalMinutes: 120, MaxIPs: 5, Concurrency: 2, TimeoutSeconds: 1},
	}
	for _, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected rejection for %+v", cfg)
		}
	}
	if err := (CheckConfig{Enabled: false}).Validate(); err != nil {
		t.Fatalf("disabled check must not be validated: %v", err)
	}
}

// The documented per-probe cost must remain an upper bound for a real probe.
func TestProbeBytesAreMeasured(t *testing.T) {
	restore := probeTLSConfig
	probeTLSConfig = func(string) *tls.Config {
		return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	}
	t.Cleanup(func() { probeTLSConfig = restore })

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("x", 512)))
	}))
	defer server.Close()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	cfg := testRouterConfig(t)
	plan := PathPlan{
		Hosts: map[string]string{"sj": "example.com"}, IPs: []string{"127.0.0.1"},
		VPSIDs: []string{"sj"}, Port: port, Probes: 1, Concurrency: 1, TimeoutSeconds: 5,
	}
	samples := CheckPath(context.Background(), cfg, plan)
	if len(samples) != 1 || !samples[0].OK {
		t.Fatalf("probe failed: %+v", samples)
	}
	sample := samples[0]
	if sample.BytesRead <= 0 || sample.BytesWritten <= 0 {
		t.Fatalf("bytes were not counted: %+v", sample)
	}
	total := sample.BytesRead + sample.BytesWritten
	if total > 4*pathProbeBytes {
		t.Fatalf("single probe cost %d bytes, more than four times the estimate", total)
	}

	summary := Summary(samples)
	if summary["bytes_total"].(int64) < total {
		t.Fatalf("summary under-reports: %+v", summary)
	}
	if summary["bytes_per_probe"].(int64) == 0 {
		t.Fatalf("summary has no per-probe figure: %+v", summary)
	}
}
