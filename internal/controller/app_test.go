package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cdnmesh/internal/build"
	"cdnmesh/internal/canary"
	"cdnmesh/internal/config"
	"cdnmesh/internal/model"
	"cdnmesh/internal/nodespec"
	"cdnmesh/internal/policy"
	"cdnmesh/internal/storage"
)

func testConfig(t *testing.T, root string) config.ControllerConfig {
	t.Helper()
	templates := filepath.Join(root, "templates")
	_ = os.MkdirAll(templates, 0o750)
	for _, vps := range []string{"sj", "la"} {
		_ = os.WriteFile(filepath.Join(templates, vps+".yaml"), []byte("server: __PREFERRED_IP__\nversion: __VERSION__\n"), 0o600)
	}
	files := map[string]string{}
	for _, name := range []string{"upload", "probe", "admin", "status"} {
		path := filepath.Join(root, name+".token")
		_ = os.WriteFile(path, []byte(name+"-secret"), 0o600)
		files[name] = path
	}
	cfg := config.ControllerConfig{
		Host: "127.0.0.1", Port: 2097, DataDir: filepath.Join(root, "data"), TemplatesDir: templates,
		UploadTokenFile: files["upload"], ProbeTokenFile: files["probe"], AdminTokenFile: files["admin"], StatusTokenFile: files["status"],
		SubscriptionTokens: map[string]string{"mobile-home:sj": "sj-sub", "mobile-home:la": "la-sub"},
		VPSIDs:             []string{"sj", "la"}, AllowedNetworks: []string{"mobile-home"}, Policy: policy.DefaultConfig(),
	}
	cfg.Policy.PromoteAfter = 2
	cfg.Policy.CooldownSeconds = 0
	cfg.Policy.Hysteresis = 0.1
	return cfg
}

func measurement(seq int, vps, ip string, speed float64) model.Measurement {
	return model.Measurement{
		NetworkID: "mobile-home", VPSID: vps, CandidateIP: ip, SpeedMbps: speed, LatencyMS: 100,
		ObservedAt: time.Now().UTC(), Validated: true, RequestID: fmt.Sprintf("request-%04d", seq),
	}
}

func TestPerVPSSubscriptions(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := app.Measurement(measurement(i, "sj", "104.21.74.239", 5)); err != nil {
			t.Fatal(err)
		}
		if _, err := app.Measurement(measurement(i+2, "la", "172.66.196.31", 7)); err != nil {
			t.Fatal(err)
		}
	}
	sj, _, err := app.Subscription("mobile-home", "sj", "sj-sub")
	if err != nil {
		t.Fatal(err)
	}
	la, _, err := app.Subscription("mobile-home", "la", "la-sub")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sj), "104.21.74.239") || !strings.Contains(string(la), "172.66.196.31") {
		t.Fatal("VPS subscriptions shared policy state")
	}
}

// Two consecutive real-path failures must roll the active candidate back. This
// goes through the live quality path, which is where those samples come from.
func TestQualityFailureTriggersRollback(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		app.Measurement(measurement(i, "sj", "104.21.74.239", 5))
	}
	for i := 0; i < 2; i++ {
		app.Measurement(measurement(i+2, "sj", "172.66.196.31", 8))
	}
	for i := 0; i < 2; i++ {
		_, err := app.Quality(model.QualityResult{
			NetworkID: "mobile-home", VPSID: "sj", CandidateIP: "172.66.196.31",
			Success: false, Stage: "xhttp", ObservedAt: time.Now().UTC(),
			RequestID: fmt.Sprintf("quality-request-%04d", i),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	content, meta, err := app.Subscription("mobile-home", "sj", "sj-sub")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "104.21.74.239") || meta.Version != 3 {
		t.Fatalf("quality rollback failed: version=%d content=%s", meta.Version, content)
	}
}

func TestRepublishPauseAndPin(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		app.Measurement(measurement(i, "sj", "104.21.74.239", 5))
	}
	if err := os.WriteFile(filepath.Join(cfg.TemplatesDir, "sj.yaml"), []byte("name: refreshed\nserver: __PREFERRED_IP__\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meta, err := app.Republish("admin-secret", "mobile-home", "sj")
	if err != nil {
		t.Fatal(err)
	}
	content, _, _ := app.Subscription("mobile-home", "sj", "sj-sub")
	if meta.Version != 2 || !strings.Contains(string(content), "refreshed") {
		t.Fatal("republish did not refresh template")
	}
	for i := 0; i < 2; i++ {
		app.Measurement(measurement(i+2, "sj", "172.66.196.31", 5.1))
	}
	if err := app.Pause("admin-secret", "mobile-home", "sj"); err != nil {
		t.Fatal(err)
	}
	app.Measurement(measurement(4, "sj", "172.66.196.31", 20))
	state, _ := app.Policy.Status("mobile-home", "sj")
	if state.ActiveIP != "104.21.74.239" || state.DecisionVersion != 2 {
		t.Fatal("pause did not freeze policy")
	}
	if _, err := app.Pin("admin-secret", "mobile-home", "sj", "172.66.196.31"); err != nil {
		t.Fatal(err)
	}
	content, meta, _ = app.Subscription("mobile-home", "sj", "sj-sub")
	if meta.Version != 3 || !strings.Contains(string(content), "172.66.196.31") {
		t.Fatal("pin did not publish selected candidate")
	}
	if err := app.Resume("admin-secret", "mobile-home", "sj"); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentMeasurementsDoNotLoseUpdates(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const count = 20
	// One timestamp for all of them: equal timestamps are accepted, older ones are
	// dropped by design, and this test is about the write lock, not ordering.
	stamp := time.Now().UTC()
	var wg sync.WaitGroup
	errCh := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			item := measurement(i, "sj", "104.21.74.239", 5)
			item.ObservedAt = stamp
			_, err := app.Measurement(item)
			errCh <- err
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	state, err := app.Policy.Status("mobile-home", "sj")
	if err != nil {
		t.Fatal(err)
	}
	if state.Candidates["104.21.74.239"].Observations != count {
		t.Fatalf("lost concurrent updates: got %d want %d", state.Candidates["104.21.74.239"].Observations, count)
	}
}

func TestPendingRecovery(t *testing.T) {
	root := t.TempDir()
	cfg := testConfig(t, root)
	store, err := storage.New(cfg.DataDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	engine := policy.New(store, cfg.Policy, nil)
	for i := 0; i < 2; i++ {
		if _, err := engine.Observe(measurement(i, "sj", "104.21.74.239", 5)); err != nil {
			t.Fatal(err)
		}
	}
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	content, _, err := app.Subscription("mobile-home", "sj", "sj-sub")
	if err != nil || !strings.Contains(string(content), "104.21.74.239") {
		t.Fatalf("pending publication was not recovered: %v %s", err, content)
	}
	state, _ := app.Policy.Status("mobile-home", "sj")
	if state.Pending != nil {
		t.Fatal("pending action not cleared")
	}
}

// A failed projection must not leave the published subscription on the old IP
// while the state claims a new one. The next request for the same key replays it.
func TestPendingIsReplayedOnNextRequest(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	template := filepath.Join(cfg.TemplatesDir, "sj.yaml")
	original, err := os.ReadFile(template)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if _, err := app.Measurement(measurement(i, "sj", "104.21.74.239", 5)); err != nil {
			t.Fatal(err)
		}
	}
	before, _, err := app.Subscription("mobile-home", "sj", "sj-sub")
	if err != nil {
		t.Fatal(err)
	}

	// Break publication, then record a decision that cannot be published. The
	// challenger needs two samples to become eligible before it can be promoted.
	if err := os.Remove(template); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Measurement(measurement(2, "sj", "172.66.196.31", 20)); err != nil {
		t.Fatalf("first sample should not publish yet: %v", err)
	}
	if _, err := app.Measurement(measurement(3, "sj", "172.66.196.31", 20)); err == nil {
		t.Fatal("expected the publish to fail")
	}
	state, _ := app.Policy.Status("mobile-home", "sj")
	if state.Pending == nil {
		t.Fatal("failed publish left no pending action to replay")
	}
	if state.ActiveIP != "172.66.196.31" {
		t.Fatalf("unexpected active %q", state.ActiveIP)
	}
	stillOld, _, _ := app.Subscription("mobile-home", "sj", "sj-sub")
	if string(stillOld) != string(before) {
		t.Fatal("subscription changed even though publication failed")
	}

	// Repair publication. Any later request for the same key must first replay it.
	if err := os.WriteFile(template, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Measurement(measurement(4, "sj", "172.66.196.31", 20)); err != nil {
		t.Fatal(err)
	}
	served, _, err := app.Subscription("mobile-home", "sj", "sj-sub")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(served), "172.66.196.31") {
		t.Fatalf("pending decision was never replayed: %s", served)
	}
	state, _ = app.Policy.Status("mobile-home", "sj")
	if state.Pending != nil {
		t.Fatal("pending action survived a successful replay")
	}
	status, err := app.Status("status-secret")
	if err != nil {
		t.Fatal(err)
	}
	if counters, ok := status["pending_recovery"].(map[string]any); !ok || counters["retried"].(int64) < 1 {
		t.Fatalf("replay is not visible in status: %+v", status["pending_recovery"])
	}
}

// sweepHarness builds an app with a few eligible candidates and a fake prober.
func sweepHarness(t *testing.T, candidates int, fake func(context.Context, nodespec.NodeSpec, string, canary.Target, time.Duration, int64) canary.Result) *App {
	t.Helper()
	cfg := testConfig(t, t.TempDir())
	cfg.Canary.Enabled = true
	cfg.Canary.IntervalSeconds = 60
	cfg.Canary.SweepConcurrency = 2
	cfg.Canary.SweepBudgetSeconds = 60
	template := "proxies:\n" +
		"- name: XHTTP\n  type: vless\n  server: __PREFERRED_IP__\n  port: 443\n" +
		"  uuid: 11111111-1111-1111-1111-111111111111\n  tls: true\n  network: xhttp\n" +
		"  servername: example.com\n  xhttp-opts:\n    path: /x\n    host: example.com\n"
	for _, vpsID := range cfg.VPSIDs {
		if err := os.WriteFile(filepath.Join(cfg.TemplatesDir, vpsID+".yaml"), []byte(template), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	app.Close()
	app.measure = fake
	ips := []string{"104.21.74.239", "172.66.196.31", "104.24.1.1", "172.64.1.1", "104.25.1.1", "172.65.1.1"}
	for i := 0; i < candidates && i < len(ips); i++ {
		for j := 0; j < 2; j++ {
			if _, err := app.Measurement(measurement(i*10+j, "sj", ips[i], float64(10+i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	return app
}

func TestSweepRespectsWallClockBudget(t *testing.T) {
	slow := func(context.Context, nodespec.NodeSpec, string, canary.Target, time.Duration, int64) canary.Result {
		time.Sleep(400 * time.Millisecond)
		return canary.Result{Success: true, HandshakeMS: 20, TTFBMS: 40}
	}
	app := sweepHarness(t, 6, slow)
	app.Config.Canary.TopK = 6
	app.Config.Canary.SweepConcurrency = 1
	app.Config.Canary.SweepBudgetSeconds = 1

	started := time.Now()
	result := app.sweep(context.Background(), func() (canary.Target, int64) {
		return canary.Target{Host: "example.com", Port: 80, Path: "/"}, 0
	})
	elapsed := time.Since(started)

	if result.Probed+result.Skipped != len(app.qualityCandidates(storage.StateRef{NetworkID: "mobile-home", VPSID: "sj"})) {
		t.Fatalf("probed+skipped does not add up: %+v", result)
	}
	if result.Skipped == 0 {
		t.Fatalf("budget did not cut the sweep short: %+v", result)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("sweep overran its budget: %v", elapsed)
	}
	status, err := app.Status("status-secret")
	if err != nil {
		t.Fatal(err)
	}
	sweeps := status["sweeps"].(map[string]any)
	if sweeps["skipped"].(int64) < 1 {
		t.Fatalf("skips are not visible in status: %+v", sweeps)
	}
}

func TestSweepRunsTargetsConcurrently(t *testing.T) {
	var active, peak atomic.Int64
	fake := func(context.Context, nodespec.NodeSpec, string, canary.Target, time.Duration, int64) canary.Result {
		current := active.Add(1)
		for {
			seen := peak.Load()
			if current <= seen || peak.CompareAndSwap(seen, current) {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
		active.Add(-1)
		return canary.Result{Success: true, HandshakeMS: 20, TTFBMS: 40}
	}
	app := sweepHarness(t, 6, fake)

	result := app.sweep(context.Background(), func() (canary.Target, int64) {
		return canary.Target{Host: "example.com", Port: 80, Path: "/"}, 0
	})
	if result.Probed < 2 {
		t.Fatalf("expected several probes, got %+v", result)
	}
	if peak.Load() < 2 {
		t.Fatalf("probes never overlapped, peak concurrency %d", peak.Load())
	}
}

// The build stamp must be the same one the binary prints.
func TestStatusReportsTheBuildVersion(t *testing.T) {
	cfg := testConfig(t, t.TempDir())
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	status, err := app.Status("status-secret")
	if err != nil {
		t.Fatal(err)
	}
	if status["version"] != build.Version {
		t.Fatalf("status reports %q, build stamp is %q", status["version"], build.Version)
	}
	if build.Version == "" {
		t.Fatal("build version must never be empty")
	}
}
