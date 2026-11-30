// Package profile defines named resource tiers. A tier names one cost class for
// the whole deployment: it decides how often the router measures, how much it
// downloads while doing so, how often the Controller probes, and how much
// traffic that probing is allowed to use.
//
// A tier is applied before the config file is decoded, so any field written in
// the JSON overrides the tier. That keeps "pick a tier" simple for normal users
// while leaving every knob reachable for operators.
package profile

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"cdnmesh/internal/policy"
)

type Tier string

const (
	Nano     Tier = "nano"
	Light    Tier = "light"
	Balanced Tier = "balanced"
	Full     Tier = "full"
)

var tiers = []Tier{Nano, Light, Balanced, Full}

// Router holds the router-side budget: how much the scheduled scan downloads and
// whether the cheap path check runs between scans.
type Router struct {
	ScanIntervalHours    int  `json:"scan_interval_hours"`
	TopN                 int  `json:"top_n"`
	Threads              int  `json:"threads"`
	Pings                int  `json:"pings"`
	DownloadCount        int  `json:"download_count"`
	DownloadSecs         int  `json:"download_secs"`
	ScanTimeoutSecs      int  `json:"scan_timeout_secs"`
	CheckEnabled         bool `json:"check_enabled"`
	CheckIntervalMinutes int  `json:"check_interval_minutes"`
	CheckMaxIPs          int  `json:"check_max_ips"`
	CheckConcurrency     int  `json:"check_concurrency"`
	CheckTimeoutSeconds  int  `json:"check_timeout_seconds"`
}

// Canary holds the controller-side probe budget.
type Canary struct {
	IntervalSeconds        int   `json:"interval_seconds"`
	TopK                   int   `json:"top_k"`
	QualityBytes           int64 `json:"quality_bytes"`
	QualityIntervalSeconds int   `json:"quality_interval_seconds"`
	SweepConcurrency       int   `json:"sweep_concurrency"`
}

type Spec struct {
	Tier   Tier
	Router Router
	Policy policy.Config
	Canary Canary
}

// Assumptions used by the cost estimates. They are deliberately round numbers:
// the point is order of magnitude, not accounting.
const (
	pathProbeBytes  = 12 * 1024 // TCP + TLS handshake + response headers
	scanMbpsAssumed = 30.0      // download throughput during a CFST scan
	runtimeRSSMiB   = 20        // transient Go runtime footprint of a one-shot run
	bytesPerMiB     = 1024 * 1024
	minutesPerDay   = 1440
	secondsPerDay   = 86400
)

// Estimate is the daily cost of a tier for one network/VPS pair.
type Estimate struct {
	ScanMiBPerDay       float64
	CheckKiBPerDay      float64
	ControllerMiBPerDay float64
	PeakRSSMiB          int
}

func For(tier Tier) (Spec, error) {
	switch tier {
	case Nano:
		return Spec{
			Tier: Nano,
			Router: Router{
				ScanIntervalHours: 12, TopN: 3, Threads: 8, Pings: 3, DownloadCount: 2, DownloadSecs: 2, ScanTimeoutSecs: 900,
				CheckEnabled: false, CheckIntervalMinutes: 0, CheckMaxIPs: 0, CheckConcurrency: 1, CheckTimeoutSeconds: 10,
			},
			Policy: policy.Config{
				MinSpeedMbps: 5, MaxLoss: 0.08, PromoteAfter: 2, RollbackAfter: 2,
				CooldownSeconds: 1800, Hysteresis: 0.15, MaxCandidates: 24, CandidateTTLSeconds: 36 * 3600,
				DegradeMargin: 0.4, ScoreHalfLifeSecs: 6 * 3600, ValidationTTLSecs: 26 * 3600,
				SampleWindow: 8, MinRealSpeedMbps: 0, RealTTLSeconds: 2 * 3600,
				LatencyCeilingMS: 0, ProbeHysteresis: 0.25, ProbeMinSamples: 3, ProbeTTLSeconds: 15 * 60,
			},
			Canary: Canary{IntervalSeconds: 900, TopK: 2, QualityBytes: 0, QualityIntervalSeconds: 3600, SweepConcurrency: 1},
		}, nil
	case Light:
		return Spec{
			Tier: Light,
			Router: Router{
				ScanIntervalHours: 12, TopN: 4, Threads: 10, Pings: 3, DownloadCount: 3, DownloadSecs: 2, ScanTimeoutSecs: 900,
				CheckEnabled: true, CheckIntervalMinutes: 240, CheckMaxIPs: 3, CheckConcurrency: 1, CheckTimeoutSeconds: 12,
			},
			Policy: policy.Config{
				MinSpeedMbps: 5, MaxLoss: 0.05, PromoteAfter: 2, RollbackAfter: 2,
				CooldownSeconds: 1800, Hysteresis: 0.15, MaxCandidates: 32, CandidateTTLSeconds: 36 * 3600,
				DegradeMargin: 0.4, ScoreHalfLifeSecs: 6 * 3600, ValidationTTLSecs: 26 * 3600,
				SampleWindow: 8, MinRealSpeedMbps: 0, RealTTLSeconds: 2 * 3600,
				LatencyCeilingMS: 400, ProbeHysteresis: 0.25, ProbeMinSamples: 3, ProbeTTLSeconds: 20 * 60,
			},
			Canary: Canary{IntervalSeconds: 600, TopK: 2, QualityBytes: 512 * 1024, QualityIntervalSeconds: 3600, SweepConcurrency: 1},
		}, nil
	case Balanced:
		return Spec{
			Tier: Balanced,
			Router: Router{
				ScanIntervalHours: 12, TopN: 5, Threads: 16, Pings: 4, DownloadCount: 4, DownloadSecs: 3, ScanTimeoutSecs: 1200,
				CheckEnabled: true, CheckIntervalMinutes: 120, CheckMaxIPs: 5, CheckConcurrency: 2, CheckTimeoutSeconds: 15,
			},
			Policy: policy.Config{
				MinSpeedMbps: 5, MaxLoss: 0.05, PromoteAfter: 2, RollbackAfter: 2,
				CooldownSeconds: 1800, Hysteresis: 0.15, MaxCandidates: 32, CandidateTTLSeconds: 36 * 3600,
				DegradeMargin: 0.4, ScoreHalfLifeSecs: 6 * 3600, ValidationTTLSecs: 26 * 3600,
				SampleWindow: 8, MinRealSpeedMbps: 0, RealTTLSeconds: 2 * 3600,
				LatencyCeilingMS: 300, ProbeHysteresis: 0.25, ProbeMinSamples: 3, ProbeTTLSeconds: 15 * 60,
			},
			Canary: Canary{IntervalSeconds: 300, TopK: 3, QualityBytes: 1024 * 1024, QualityIntervalSeconds: 1800, SweepConcurrency: 2},
		}, nil
	case Full:
		return Spec{
			Tier: Full,
			Router: Router{
				ScanIntervalHours: 8, TopN: 6, Threads: 20, Pings: 4, DownloadCount: 5, DownloadSecs: 5, ScanTimeoutSecs: 1500,
				CheckEnabled: true, CheckIntervalMinutes: 60, CheckMaxIPs: 6, CheckConcurrency: 2, CheckTimeoutSeconds: 20,
			},
			Policy: policy.Config{
				MinSpeedMbps: 8, MaxLoss: 0.03, PromoteAfter: 3, RollbackAfter: 2,
				CooldownSeconds: 1200, Hysteresis: 0.12, MaxCandidates: 48, CandidateTTLSeconds: 36 * 3600,
				DegradeMargin: 0.35, ScoreHalfLifeSecs: 4 * 3600, ValidationTTLSecs: 20 * 3600,
				SampleWindow: 10, MinRealSpeedMbps: 0, RealTTLSeconds: 90 * 60,
				LatencyCeilingMS: 250, ProbeHysteresis: 0.2, ProbeMinSamples: 4, ProbeTTLSeconds: 10 * 60,
			},
			Canary: Canary{IntervalSeconds: 180, TopK: 5, QualityBytes: 2 * 1024 * 1024, QualityIntervalSeconds: 900, SweepConcurrency: 3},
		}, nil
	default:
		return Spec{}, fmt.Errorf("unknown profile %q (choose one of %s)", tier, strings.Join(Names(), ", "))
	}
}

func Names() []string {
	out := make([]string, 0, len(tiers))
	for _, tier := range tiers {
		out = append(out, string(tier))
	}
	return out
}

// Default is the tier used when a config does not name one. It is the safest
// tier that still delivers the quality features on typical hardware.
func Default() Tier { return Balanced }

// Resolve normalises a configured profile name.
func Resolve(value string) (Tier, error) {
	name := strings.ToLower(strings.TrimSpace(value))
	if name == "" {
		return Default(), nil
	}
	for _, tier := range tiers {
		if string(tier) == name {
			return tier, nil
		}
	}
	return "", fmt.Errorf("unknown profile %q (choose one of %s)", value, strings.Join(Names(), ", "))
}

// Detect suggests a tier from the host's memory and architecture. It only reads
// /proc/meminfo, so it is safe to call from preflight on any platform.
func Detect() Tier {
	ram := memoryMiB()
	switch {
	case ram == 0:
		return Default()
	case ram <= 64:
		return Nano
	case ram <= 160:
		return Light
	case ram <= 512:
		return Balanced
	default:
		return Full
	}
}

func memoryMiB() int {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "MemTotal:" {
			continue
		}
		kib, err := strconv.Atoi(fields[1])
		if err != nil {
			return 0
		}
		return kib / 1024
	}
	return 0
}

// Estimate reports the daily cost of the tier for one network/VPS pair.
func (s Spec) Estimate() Estimate {
	scansPerDay := 24 / float64(max(s.Router.ScanIntervalHours, 1))
	// CFST only runs the download test for the IPs that reach its Top-N, so the
	// download budget is bounded by both numbers.
	tested := s.Router.DownloadCount
	if s.Router.TopN > 0 && s.Router.TopN < tested {
		tested = s.Router.TopN
	}
	downloadSeconds := float64(tested * s.Router.DownloadSecs)
	scanMiB := scansPerDay * downloadSeconds * scanMbpsAssumed / 8

	checkKiB := 0.0
	if s.Router.CheckEnabled && s.Router.CheckIntervalMinutes > 0 {
		rounds := float64(minutesPerDay) / float64(s.Router.CheckIntervalMinutes)
		checkKiB = rounds * float64(s.Router.CheckMaxIPs) * pathProbeBytes / 1024
	}

	probes := float64(secondsPerDay) / float64(max(s.Canary.IntervalSeconds, 1))
	controllerMiB := probes * float64(s.Canary.TopK+1) * pathProbeBytes / bytesPerMiB
	if s.Canary.QualityBytes > 0 && s.Canary.QualityIntervalSeconds > 0 {
		quality := float64(secondsPerDay) / float64(max(s.Canary.QualityIntervalSeconds, 1))
		controllerMiB += quality * float64(s.Canary.TopK+1) * float64(s.Canary.QualityBytes) / bytesPerMiB
	}

	return Estimate{
		ScanMiBPerDay: scanMiB, CheckKiBPerDay: checkKiB,
		ControllerMiBPerDay: controllerMiB, PeakRSSMiB: runtimeRSSMiB,
	}
}

// Summary is a one-line human description used by preflight and docs.
func (s Spec) Summary() string {
	e := s.Estimate()
	check := "off"
	if s.Router.CheckEnabled {
		check = fmt.Sprintf("every %dm", s.Router.CheckIntervalMinutes)
	}
	return fmt.Sprintf(
		"%s: scan every %dh (%.0f MiB/day), path check %s (%.0f KiB/day), controller probes %.0f MiB/day, peak RSS ~%d MiB",
		s.Tier, s.Router.ScanIntervalHours, e.ScanMiBPerDay, check, e.CheckKiBPerDay, e.ControllerMiBPerDay, e.PeakRSSMiB,
	)
}

// CronLines renders the OpenWrt cron entries for the tier.
func (s Spec) CronLines(binary, config, log string) []string {
	lines := []string{
		fmt.Sprintf("37 */%d * * * %s router run --config %s --log %s --max-log-mib 1",
			s.Router.ScanIntervalHours, binary, config, log),
	}
	if s.Router.CheckEnabled && s.Router.CheckIntervalMinutes > 0 {
		step := s.Router.CheckIntervalMinutes / 60
		if step < 1 {
			step = 1
		}
		// Offset the check from the scan so the two never run together.
		lines = append(lines, fmt.Sprintf("13 */%d * * * %s router check --config %s --log %s --max-log-mib 1",
			step, binary, config, log))
	}
	return lines
}
