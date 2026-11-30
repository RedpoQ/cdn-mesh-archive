package policy

import (
	"strings"
	"testing"
	"time"

	"cdnmesh/internal/model"
	"cdnmesh/internal/storage"
)

func newQualityEngine(t *testing.T, now *time.Time) *Engine {
	t.Helper()
	store, err := storage.New(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.CooldownSeconds = 60
	return New(store, cfg, func() time.Time { return *now })
}

func qualityMeasure(ip string, speed float64, validated bool, at time.Time) model.Measurement {
	return model.Measurement{
		NetworkID: "mobile-home", VPSID: "sj", CandidateIP: ip, Loss: 0, SpeedMbps: speed,
		LatencyMS: 100, Colo: "HKG", ObservedAt: at, Validated: validated,
	}
}

// The historical peak must not hold the route once the candidate has degraded.
func TestDegradedCandidateIsReplaced(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)

	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("104.21.74.239", 100, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	state, _ := e.Status("mobile-home", "sj")
	if state.ActiveIP != "104.21.74.239" {
		t.Fatalf("expected initial promotion, got %q", state.ActiveIP)
	}

	now = now.Add(61 * time.Second)
	for i := 0; i < 2; i++ {
		if d, _ := e.Observe(qualityMeasure("172.66.196.31", 8, true, now)); d != nil {
			t.Fatalf("steady challenger must not displace a much faster candidate yet: %+v", d)
		}
	}

	// The incumbent collapses to 6 Mbps. Its historical peak is 100, so it is
	// far below its own reference and must yield to the steady 8 Mbps node.
	now = now.Add(61 * time.Second)
	var decision *model.PolicyDecision
	for i := 0; i < 3; i++ {
		next, err := e.Observe(qualityMeasure("104.21.74.239", 6, true, now))
		if err != nil {
			t.Fatal(err)
		}
		if next != nil {
			decision = next
		}
	}
	if decision == nil {
		t.Fatal("degraded candidate was never replaced")
	}
	if decision.SelectedIP != "172.66.196.31" {
		t.Fatalf("expected replacement challenger, got %s", decision.SelectedIP)
	}
	if !strings.Contains(decision.Reason, "degraded") {
		t.Fatalf("expected degradation reason, got %q", decision.Reason)
	}
}

// Sticky Validated must expire: an old validation cannot keep a candidate eligible.
func TestExpiredValidationDisqualifiesCandidate(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)

	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("104.21.74.239", 50, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	state, _ := e.Status("mobile-home", "sj")
	if state.ActiveIP != "104.21.74.239" {
		t.Fatal("expected initial promotion")
	}

	now = now.Add(27 * time.Hour)
	var decision *model.PolicyDecision
	for i := 0; i < 2; i++ {
		next, err := e.Observe(qualityMeasure("172.66.196.31", 50, true, now))
		if err != nil {
			t.Fatal(err)
		}
		if next != nil {
			decision = next
		}
	}
	if decision == nil {
		t.Fatal("candidate with expired validation kept the route")
	}
	if decision.SelectedIP != "172.66.196.31" {
		t.Fatalf("unexpected selection %s", decision.SelectedIP)
	}
}

// When a real-path floor is configured, no candidate is eligible until the
// tunnel actually delivers that throughput.
func TestRealPathFloorGatesPromotion(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	e.Config.MinRealSpeedMbps = 5

	for i := 0; i < 3; i++ {
		if d, _ := e.Observe(qualityMeasure("104.21.74.239", 50, true, now)); d != nil {
			t.Fatal("promoted without real-path evidence")
		}
	}

	if _, err := e.ObserveQuality(model.QualityResult{
		NetworkID: "mobile-home", VPSID: "sj", CandidateIP: "104.21.74.239",
		Success: true, HandshakeMS: 20, TTFBMS: 60, ThroughputMbps: 2, ObservedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.Observe(qualityMeasure("104.21.74.239", 50, true, now)); d != nil {
		t.Fatal("promoted while real throughput is below the floor")
	}

	if _, err := e.ObserveQuality(model.QualityResult{
		NetworkID: "mobile-home", VPSID: "sj", CandidateIP: "104.21.74.239",
		Success: true, HandshakeMS: 20, TTFBMS: 45, ThroughputMbps: 12, ObservedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	d, err := e.Observe(qualityMeasure("104.21.74.239", 50, true, now))
	if err != nil {
		t.Fatal(err)
	}
	if d == nil || d.SelectedIP != "104.21.74.239" {
		t.Fatal("expected promotion once the real path cleared the floor")
	}
	state, _ := e.Status("mobile-home", "sj")
	candidate := state.Candidates["104.21.74.239"]
	if candidate.RealScore != 12*100/20 {
		t.Fatalf("unexpected real score %v", candidate.RealScore)
	}
}

// A repeated real-path failure must roll the active candidate back.
func TestRealPathFailureRollsBack(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("104.21.74.239", 50, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("172.66.196.31", 40, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	state, _ := e.Status("mobile-home", "sj")
	if state.ActiveIP != "104.21.74.239" {
		t.Fatalf("unexpected active %q", state.ActiveIP)
	}

	fail := model.QualityResult{
		NetworkID: "mobile-home", VPSID: "sj", CandidateIP: "104.21.74.239",
		Success: false, ObservedAt: now, Stage: "tls",
	}
	var decision *model.PolicyDecision
	for i := 0; i < 2; i++ {
		next, err := e.ObserveQuality(fail)
		if err != nil {
			t.Fatal(err)
		}
		if next != nil {
			decision = next
		}
	}
	if decision == nil || decision.Action != "rollback" || decision.SelectedIP != "172.66.196.31" {
		t.Fatalf("expected rollback to the fallback, got %+v", decision)
	}
}

// The retained window must stay bounded and drive the ranking, not the peak.
func TestSampleWindowIsBounded(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	for i := 0; i < 20; i++ {
		if _, err := e.Observe(qualityMeasure("104.21.74.239", 10, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	state, _ := e.Status("mobile-home", "sj")
	candidate := state.Candidates["104.21.74.239"]
	if len(candidate.Samples) != e.Config.SampleWindow {
		t.Fatalf("window not bounded: %d", len(candidate.Samples))
	}
	last := candidate.Samples[len(candidate.Samples)-1]
	if candidate.Score != last.Score {
		t.Fatalf("window score %v does not track recent samples %v", candidate.Score, last.Score)
	}
}

// Old state files have no LastValidatedAt; they must not be stranded ineligible.
func TestLegacyStateWithoutValidationTimestamp(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	legacy := &model.CandidateState{
		IP: "104.21.74.239", Validated: true, LastSeen: &now,
		LastLoss: 0, LastSpeedMbps: 20, LastScore: 20,
		Samples: []model.Sample{
			{ObservedAt: now, SpeedMbps: 20, Score: 20, Validated: true},
			{ObservedAt: now, SpeedMbps: 20, Score: 20, Validated: true},
		},
	}
	state := &model.PolicyState{NetworkID: "mobile-home", VPSID: "sj", Candidates: map[string]*model.CandidateState{legacy.IP: legacy}}
	if err := e.save(state); err != nil {
		t.Fatal(err)
	}
	if !e.eligible(legacy, now) {
		t.Fatal("legacy state should still be eligible through LastSeen fallback")
	}
}

// Delivered throughput must outrank a fast edge-local CFST number.
func TestRealThroughputDecidesTheRoute(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	e.Config.CooldownSeconds = 0

	// A looks excellent to CFST but delivers almost nothing through the tunnel.
	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("104.21.74.239", 100, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	if state, _ := e.Status("mobile-home", "sj"); state.ActiveIP != "104.21.74.239" {
		t.Fatal("expected CFST-based initial promotion")
	}

	if _, err := e.ObserveQuality(model.QualityResult{
		NetworkID: "mobile-home", VPSID: "sj", CandidateIP: "104.21.74.239",
		Success: true, HandshakeMS: 30, ThroughputMbps: 3, ObservedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("172.66.196.31", 8, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.ObserveQuality(model.QualityResult{
		NetworkID: "mobile-home", VPSID: "sj", CandidateIP: "172.66.196.31",
		Success: true, HandshakeMS: 30, ThroughputMbps: 30, ObservedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	d, err := e.Observe(qualityMeasure("172.66.196.31", 8, true, now))
	if err != nil {
		t.Fatal(err)
	}
	if d == nil {
		t.Fatal("real-path throughput was ignored")
	}
	if d.SelectedIP != "172.66.196.31" {
		t.Fatalf("unexpected selection %s", d.SelectedIP)
	}
}

// A late-arriving sample must not move LastSeen backwards or enter the window.
func TestOutOfOrderSampleIsIgnored(t *testing.T) {
	now := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	e.Config.CooldownSeconds = 0

	fresh := qualityMeasure("104.21.74.239", 20, true, now)
	for i := 0; i < 3; i++ {
		if _, err := e.Observe(fresh); err != nil {
			t.Fatal(err)
		}
	}
	state, _ := e.Status("mobile-home", "sj")
	before := state.Candidates["104.21.74.239"]
	if before.LastSeen == nil || !before.LastSeen.Equal(now) {
		t.Fatalf("unexpected last seen %v", before.LastSeen)
	}
	samplesBefore := len(before.Samples)
	scoreBefore := before.LastScore

	// Same candidate, an hour older, with values chosen to be obviously wrong.
	stale := qualityMeasure("104.21.74.239", 1, false, now.Add(-time.Hour))
	stale.Loss = 0.9
	if d, err := e.Observe(stale); err != nil || d != nil {
		t.Fatalf("stale sample produced a decision=%v err=%v", d, err)
	}

	state, _ = e.Status("mobile-home", "sj")
	after := state.Candidates["104.21.74.239"]
	if !after.LastSeen.Equal(now) {
		t.Fatalf("LastSeen moved backwards to %v", after.LastSeen)
	}
	if len(after.Samples) != samplesBefore {
		t.Fatalf("stale sample entered the window: %d -> %d", samplesBefore, len(after.Samples))
	}
	if after.LastScore != scoreBefore || after.LastSpeedMbps != 20 {
		t.Fatalf("stale sample overwrote the latest values: %+v", after)
	}
}

// Windows written by an older build may be unordered; reading them must not
// depend on arrival order.
func TestUnorderedWindowIsRepairedOnLoad(t *testing.T) {
	now := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	ordered := []time.Time{now.Add(-30 * time.Minute), now.Add(-20 * time.Minute), now.Add(-10 * time.Minute)}
	candidate := &model.CandidateState{
		IP: "104.21.74.239", Validated: true, LastSeen: &ordered[2],
		LastLoss: 0, LastSpeedMbps: 10, Samples: []model.Sample{
			{ObservedAt: ordered[2], SpeedMbps: 10, Score: 10, Validated: true},
			{ObservedAt: ordered[0], SpeedMbps: 10, Score: 10, Validated: true},
			{ObservedAt: ordered[1], SpeedMbps: 10, Score: 10, Validated: true},
		},
	}
	state, _ := e.load("mobile-home", "sj")
	state.Candidates[candidate.IP] = candidate
	if err := e.save(state); err != nil {
		t.Fatal(err)
	}
	loaded, err := e.Status("mobile-home", "sj")
	if err != nil {
		t.Fatal(err)
	}
	samples := loaded.Candidates[candidate.IP].Samples
	for i := 1; i < len(samples); i++ {
		if samples[i].ObservedAt.Before(samples[i-1].ObservedAt) {
			t.Fatalf("window still unordered: %v", samples)
		}
	}
}
