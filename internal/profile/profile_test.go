package profile

import (
	"strings"
	"testing"
)

func TestEveryTierIsValid(t *testing.T) {
	for _, name := range Names() {
		spec, err := For(Tier(name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := spec.Policy.Validate(); err != nil {
			t.Fatalf("%s policy invalid: %v", name, err)
		}
		if spec.Policy.SampleWindow < spec.Policy.PromoteAfter+1 {
			t.Fatalf("%s sample_window cannot hold a promotion window", name)
		}
		if spec.Canary.QualityIntervalSeconds < spec.Canary.IntervalSeconds {
			t.Fatalf("%s quality interval shorter than liveness", name)
		}
		if spec.Policy.MinRealSpeedMbps > 0 && spec.Canary.QualityBytes == 0 {
			t.Fatalf("%s gates on real speed without measuring it", name)
		}
		if spec.Router.ScanIntervalHours < 1 || 24%spec.Router.ScanIntervalHours != 0 {
			t.Fatalf("%s scan interval does not divide a day", name)
		}
	}
}

// The tiers must be ordered by cost, otherwise the names lie.
func TestTierCostIsMonotonic(t *testing.T) {
	order := []Tier{Nano, Light, Balanced, Full}
	var previousEstimate Estimate
	for i, name := range order {
		spec, err := For(name)
		if err != nil {
			t.Fatal(err)
		}
		estimate := spec.Estimate()
		if i > 0 && estimate.ScanMiBPerDay < previousEstimate.ScanMiBPerDay {
			t.Fatalf("%s scans less than the cheaper tier", name)
		}
		if i > 0 && estimate.ControllerMiBPerDay < previousEstimate.ControllerMiBPerDay {
			t.Fatalf("%s probes less than the cheaper tier", name)
		}
		previousEstimate = estimate
	}
}

// Hard budget ceilings for one network/VPS pair. These are the numbers quoted in
// the documentation, so they are asserted rather than trusted.
func TestTierBudgetsStayWithinDocumentedCeilings(t *testing.T) {
	cases := []struct {
		tier      Tier
		maxScan   float64
		maxCheckK float64
		maxCtrl   float64
	}{
		{Nano, 35, 0, 10},
		{Light, 50, 300, 45},
		{Balanced, 100, 800, 220},
		{Full, 300, 1800, 1200},
	}
	for _, tc := range cases {
		spec, err := For(tc.tier)
		if err != nil {
			t.Fatal(err)
		}
		estimate := spec.Estimate()
		if estimate.ScanMiBPerDay > tc.maxScan {
			t.Fatalf("%s scan budget %.0f MiB/day exceeds %.0f", tc.tier, estimate.ScanMiBPerDay, tc.maxScan)
		}
		if estimate.CheckKiBPerDay > tc.maxCheckK {
			t.Fatalf("%s check budget %.0f KiB/day exceeds %.0f", tc.tier, estimate.CheckKiBPerDay, tc.maxCheckK)
		}
		if estimate.ControllerMiBPerDay > tc.maxCtrl {
			t.Fatalf("%s controller budget %.0f MiB/day exceeds %.0f", tc.tier, estimate.ControllerMiBPerDay, tc.maxCtrl)
		}
	}
}

func TestNanoDoesNotProbe(t *testing.T) {
	spec, err := For(Nano)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Router.CheckEnabled {
		t.Fatal("nano must not add a periodic check")
	}
	if spec.Canary.QualityBytes != 0 {
		t.Fatal("nano must not pull throughput")
	}
}

func TestCronLines(t *testing.T) {
	nano, _ := For(Nano)
	if lines := nano.CronLines("/usr/bin/cdn-mesh", "/etc/cdn-mesh/router.json", "/var/log/cdn-mesh.log"); len(lines) != 1 {
		t.Fatalf("nano should only schedule the scan, got %v", lines)
	}
	balanced, _ := For(Balanced)
	lines := balanced.CronLines("/usr/bin/cdn-mesh", "/etc/cdn-mesh/router.json", "/var/log/cdn-mesh.log")
	if len(lines) != 2 {
		t.Fatalf("balanced should schedule scan and check, got %v", lines)
	}
	if !strings.Contains(lines[0], "router run") || !strings.Contains(lines[0], "*/12") {
		t.Fatalf("unexpected scan line %q", lines[0])
	}
	if !strings.Contains(lines[1], "router check") || !strings.Contains(lines[1], "*/2") {
		t.Fatalf("unexpected check line %q", lines[1])
	}
}

func TestResolve(t *testing.T) {
	if tier, err := Resolve(""); err != nil || tier != Default() {
		t.Fatalf("empty should resolve to the default tier, got %v %v", tier, err)
	}
	if tier, err := Resolve("FULL"); err != nil || tier != Full {
		t.Fatalf("names should be case insensitive, got %v %v", tier, err)
	}
	if _, err := Resolve("turbo"); err == nil {
		t.Fatal("unknown tier must be rejected")
	}
}

func TestDetectNeverReturnsUnknownTier(t *testing.T) {
	tier := Detect()
	if _, err := For(tier); err != nil {
		t.Fatalf("detected tier %q is not usable: %v", tier, err)
	}
}
