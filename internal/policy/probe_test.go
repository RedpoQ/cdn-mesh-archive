package policy

import (
	"strings"
	"testing"
	"time"

	"cdnmesh/internal/model"
)

func probe(ip string, handshakeMS, ttfbMS float64, at time.Time) model.QualityResult {
	return model.QualityResult{
		NetworkID: "mobile-home", VPSID: "sj", CandidateIP: ip, Success: handshakeMS > 0,
		HandshakeMS: handshakeMS, TTFBMS: ttfbMS, ObservedAt: at,
	}
}

func failedProbe(ip string, at time.Time) model.QualityResult {
	return model.QualityResult{NetworkID: "mobile-home", VPSID: "sj", CandidateIP: ip, ObservedAt: at}
}

// A latency regression caught by the five-minute sweep must switch the route
// long before the twelve-hour measurement cycle notices.
func TestProbeLatencyDrivesSwitch(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	e.Config.CooldownSeconds = 0

	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("104.21.74.239", 10, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("172.66.196.31", 10, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	if state, _ := e.Status("mobile-home", "sj"); state.ActiveIP != "104.21.74.239" {
		t.Fatalf("unexpected initial active %q", state.ActiveIP)
	}

	for i := 0; i < 3; i++ {
		now = now.Add(5 * time.Minute)
		if _, err := e.ObserveQuality(probe("104.21.74.239", 200, 100, now)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.ObserveQuality(probe("172.66.196.31", 50, 30, now)); err != nil {
			t.Fatal(err)
		}
	}

	d, err := e.Observe(qualityMeasure("172.66.196.31", 10, true, now))
	if err != nil {
		t.Fatal(err)
	}
	if d == nil {
		t.Fatal("latency regression did not trigger a switch")
	}
	if d.SelectedIP != "172.66.196.31" || !strings.Contains(d.Reason, "latency") {
		t.Fatalf("unexpected decision %+v", d)
	}
}

// A latency ceiling turns a slow node into an ineligible one, which lets the
// normal switch path take over.
func TestLatencyCeilingGatesEligibility(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	e.Config.CooldownSeconds = 0
	e.Config.LatencyCeilingMS = 200

	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("104.21.74.239", 10, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := e.Observe(qualityMeasure("172.66.196.31", 10, true, now)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		now = now.Add(5 * time.Minute)
		if _, err := e.ObserveQuality(probe("104.21.74.239", 200, 120, now)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.ObserveQuality(probe("172.66.196.31", 40, 20, now)); err != nil {
			t.Fatal(err)
		}
	}

	active, _ := e.Status("mobile-home", "sj")
	if active.Candidates["104.21.74.239"].ProbeLatencyMS != 320 {
		t.Fatalf("unexpected probe latency %v", active.Candidates["104.21.74.239"].ProbeLatencyMS)
	}
	d, err := e.Observe(qualityMeasure("172.66.196.31", 10, true, now))
	if err != nil {
		t.Fatal(err)
	}
	if d == nil || d.SelectedIP != "172.66.196.31" {
		t.Fatalf("ceiling did not move the route: %+v", d)
	}
}

// Two samples are not enough evidence to act on.
func TestProbeMinSamplesRequired(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	e.Config.CooldownSeconds = 0

	for i := 0; i < 2; i++ {
		e.Observe(qualityMeasure("104.21.74.239", 10, true, now))
		e.Observe(qualityMeasure("172.66.196.31", 10, true, now))
	}
	for i := 0; i < 2; i++ {
		now = now.Add(5 * time.Minute)
		e.ObserveQuality(probe("104.21.74.239", 200, 100, now))
		e.ObserveQuality(probe("172.66.196.31", 50, 30, now))
	}
	if d, _ := e.Observe(qualityMeasure("172.66.196.31", 10, true, now)); d != nil {
		t.Fatalf("acted on only two probe samples: %+v", d)
	}
}

// The probe window must stay bounded and failures must not invent a latency.
func TestProbeWindowIsBoundedAndFailuresIgnored(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)

	for i := 0; i < 10; i++ {
		now = now.Add(5 * time.Minute)
		if _, err := e.ObserveQuality(probe("104.21.74.239", 40, 20, now)); err != nil {
			t.Fatal(err)
		}
	}
	state, _ := e.Status("mobile-home", "sj")
	candidate := state.Candidates["104.21.74.239"]
	if len(candidate.Probes) != probeWindow {
		t.Fatalf("probe window not bounded: %d", len(candidate.Probes))
	}
	if candidate.ProbeLatencyMS != 60 {
		t.Fatalf("unexpected latency %v", candidate.ProbeLatencyMS)
	}

	for i := 0; i < probeWindow; i++ {
		now = now.Add(5 * time.Minute)
		e.ObserveQuality(failedProbe("104.21.74.239", now))
	}
	state, _ = e.Status("mobile-home", "sj")
	candidate = state.Candidates["104.21.74.239"]
	if candidate.ProbeLatencyMS != 0 || candidate.ProbeLatencyAt != nil {
		t.Fatalf("failed probes still reported a latency: %+v", candidate.ProbeLatencyMS)
	}
}

// Stale probe evidence must not drive a switch.
func TestStaleProbeLatencyIgnored(t *testing.T) {
	now := time.Date(2025, 1, 1, 3, 0, 0, 0, time.UTC)
	e := newQualityEngine(t, &now)
	e.Config.CooldownSeconds = 0

	for i := 0; i < 2; i++ {
		e.Observe(qualityMeasure("104.21.74.239", 10, true, now))
		e.Observe(qualityMeasure("172.66.196.31", 10, true, now))
	}
	for i := 0; i < 3; i++ {
		now = now.Add(5 * time.Minute)
		e.ObserveQuality(probe("104.21.74.239", 200, 100, now))
		e.ObserveQuality(probe("172.66.196.31", 50, 30, now))
	}
	now = now.Add(time.Duration(e.Config.ProbeTTLSeconds) * time.Second).Add(time.Minute)
	if d, _ := e.Observe(qualityMeasure("172.66.196.31", 10, true, now)); d != nil {
		t.Fatalf("acted on stale probe data: %+v", d)
	}
}
