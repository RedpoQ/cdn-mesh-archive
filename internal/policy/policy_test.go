package policy

import (
	"testing"
	"time"

	"cdnmesh/internal/model"
	"cdnmesh/internal/storage"
)

func testEngine(t *testing.T, now *time.Time) *Engine {
	t.Helper()
	store, err := storage.New(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.PromoteAfter = 2
	cfg.RollbackAfter = 2
	cfg.CooldownSeconds = 60
	cfg.Hysteresis = 0.2
	return New(store, cfg, func() time.Time { return *now })
}

func measure(ip string, speed float64, validated bool, now time.Time) model.Measurement {
	return model.Measurement{NetworkID: "mobile-home", VPSID: "sj", CandidateIP: ip, SpeedMbps: speed, LatencyMS: 100, Colo: "HKG", ObservedAt: now, Validated: validated}
}

func TestRequiresValidationAndSuccesses(t *testing.T) {
	now := time.Now().UTC()
	e := testEngine(t, &now)
	for i := 0; i < 2; i++ {
		if d, err := e.Observe(measure("104.21.74.239", 5, false, now)); err != nil || d != nil {
			t.Fatalf("unvalidated decision=%v err=%v", d, err)
		}
	}
	if d, _ := e.Observe(measure("104.21.74.239", 5, true, now)); d != nil {
		t.Fatal("promoted too early")
	}
	if d, _ := e.Observe(measure("104.21.74.239", 5, true, now)); d == nil || d.SelectedIP != "104.21.74.239" {
		t.Fatal("expected promotion")
	}
}

func TestHysteresisCooldownAndRollback(t *testing.T) {
	now := time.Now().UTC()
	e := testEngine(t, &now)
	for i := 0; i < 2; i++ {
		e.Observe(measure("104.21.74.239", 5, true, now))
	}
	now = now.Add(30 * time.Second)
	for i := 0; i < 2; i++ {
		e.Observe(measure("172.66.196.31", 8, true, now))
	}
	if d, _ := e.Observe(measure("104.21.74.239", 5, true, now)); d != nil {
		t.Fatal("promoted during cooldown")
	}
	now = now.Add(31 * time.Second)
	if d, _ := e.Observe(measure("172.66.196.31", 8, true, now)); d == nil || d.SelectedIP != "172.66.196.31" {
		t.Fatal("expected challenger promotion")
	}
	bad := measure("172.66.196.31", 0.2, true, now)
	bad.Loss = 0.8
	if d, _ := e.Observe(bad); d != nil {
		t.Fatal("rollback too early")
	}
	if d, _ := e.Observe(bad); d == nil || d.Action != "rollback" || d.SelectedIP != "104.21.74.239" {
		t.Fatal("expected rollback")
	}
}

func TestNetworkIsolation(t *testing.T) {
	now := time.Now().UTC()
	e := testEngine(t, &now)
	for i := 0; i < 2; i++ {
		e.Observe(measure("104.21.74.239", 5, true, now))
	}
	other := measure("172.66.196.31", 8, true, now)
	other.NetworkID = "office"
	e.Observe(other)
	state, _ := e.Status("mobile-home", "sj")
	if state.ActiveIP != "104.21.74.239" {
		t.Fatal("network state leaked")
	}
	la := measure("104.21.74.239", 5, true, now)
	la.VPSID = "la"
	for i := 0; i < 2; i++ {
		e.Observe(la)
	}
	now = now.Add(61 * time.Second)
	e.Observe(measure("172.66.196.31", 8, true, now))
	if d, _ := e.Observe(measure("172.66.196.31", 8, true, now)); d == nil {
		t.Fatal("SJ policy did not advance independently")
	}
	laState, _ := e.Status("mobile-home", "la")
	if laState.ActiveIP != "104.21.74.239" {
		t.Fatal("VPS state leaked")
	}
}

func TestManualRollbackOverride(t *testing.T) {
	now := time.Now().UTC()
	e := testEngine(t, &now)
	for i := 0; i < 2; i++ {
		e.Observe(measure("104.21.74.239", 5, true, now))
	}
	for i := 0; i < 2; i++ {
		e.Observe(measure("172.66.196.31", 8, true, now))
	}
	now = now.Add(2 * time.Minute)
	e.Observe(measure("172.66.196.31", 8, true, now))
	if err := e.PrepareRollback("mobile-home", "sj", 1, "104.21.74.239"); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.Observe(measure("172.66.196.31", 20, true, now)); d != nil {
		t.Fatal("manual override was bypassed")
	}
	if err := e.Resume("mobile-home", "sj"); err != nil {
		t.Fatal(err)
	}
}
