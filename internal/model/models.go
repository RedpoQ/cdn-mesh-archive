package model

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"time"
)

var networkPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var requestPattern = regexp.MustCompile(`^[A-Za-z0-9:_-]{8,128}$`)

func ValidID(value string) bool {
	return networkPattern.MatchString(value)
}

type Measurement struct {
	NetworkID   string    `json:"network_id"`
	VPSID       string    `json:"vps_id"`
	CandidateIP string    `json:"candidate_ip"`
	Loss        float64   `json:"loss"`
	LatencyMS   float64   `json:"latency_ms"`
	SpeedMbps   float64   `json:"speed_mbps"`
	Colo        string    `json:"colo"`
	ObservedAt  time.Time `json:"observed_at"`
	Source      string    `json:"source"`
	Validated   bool      `json:"validated"`
	RequestID   string    `json:"request_id"`
}

func (m Measurement) Validate() error {
	if !ValidID(m.NetworkID) || !ValidID(m.VPSID) {
		return fmt.Errorf("invalid network_id or vps_id")
	}
	if net.ParseIP(m.CandidateIP) == nil || net.ParseIP(m.CandidateIP).To4() == nil {
		return fmt.Errorf("candidate_ip must be IPv4")
	}
	if math.IsNaN(m.Loss) || math.IsInf(m.Loss, 0) || m.Loss < 0 || m.Loss > 1 {
		return fmt.Errorf("loss out of range")
	}
	if math.IsNaN(m.LatencyMS) || math.IsInf(m.LatencyMS, 0) || m.LatencyMS < 0 {
		return fmt.Errorf("latency_ms out of range")
	}
	if math.IsNaN(m.SpeedMbps) || math.IsInf(m.SpeedMbps, 0) || m.SpeedMbps < 0 || m.SpeedMbps > maxSpeedMbps {
		return fmt.Errorf("speed_mbps out of range")
	}
	if m.LatencyMS > maxLatencyMS {
		return fmt.Errorf("latency_ms out of range")
	}
	if m.ObservedAt.IsZero() {
		return fmt.Errorf("observed_at is required")
	}
	if len(m.Colo) > 16 || len(m.Source) > 32 {
		return fmt.Errorf("metadata too long")
	}
	if !requestPattern.MatchString(m.RequestID) {
		return fmt.Errorf("invalid request_id")
	}
	return nil
}

type CandidateStatus string

const (
	StatusObserved  CandidateStatus = "observed"
	StatusValidated CandidateStatus = "validated"
	StatusActive    CandidateStatus = "active"
	StatusRejected  CandidateStatus = "rejected"
)

type CandidateState struct {
	IP                  string          `json:"ip"`
	Status              CandidateStatus `json:"status"`
	Observations        int             `json:"observations"`
	Failures            int             `json:"failures"`
	ConsecutiveFailures int             `json:"consecutive_failures"`
	LastScore           float64         `json:"last_score"`
	BestScore           float64         `json:"best_score"`
	Score               float64         `json:"score"`
	LastLoss            float64         `json:"last_loss"`
	LastSpeedMbps       float64         `json:"last_speed_mbps"`
	LastLatencyMS       float64         `json:"last_latency_ms"`
	LastColo            string          `json:"last_colo"`
	LastSeen            *time.Time      `json:"last_seen"`
	LastProbeAt         *time.Time      `json:"last_probe_at,omitempty"`
	LastValidatedAt     *time.Time      `json:"last_validated_at,omitempty"`
	Validated           bool            `json:"validated"`
	Samples             []Sample        `json:"samples,omitempty"`
	Probes              []ProbeSample   `json:"probes,omitempty"`
	ProbeLatencyMS      float64         `json:"probe_latency_ms,omitempty"`
	ProbeLatencyAt      *time.Time      `json:"probe_latency_at,omitempty"`
	RealScore           float64         `json:"real_score,omitempty"`
	RealSpeedMbps       float64         `json:"real_speed_mbps,omitempty"`
	RealBestMbps        float64         `json:"real_best_mbps,omitempty"`
	RealHandshakeMS     float64         `json:"real_handshake_ms,omitempty"`
	RealTTFBMS          float64         `json:"real_ttfb_ms,omitempty"`
	RealFailures        int             `json:"real_failures,omitempty"`
	LastRealAt          *time.Time      `json:"last_real_at,omitempty"`
}

// ProbeSample is one real-path liveness sample. It is cheap (a single
// handshake plus a small request) so it runs far more often than a full
// measurement, which is why it drives fast latency-based switching.
type ProbeSample struct {
	ObservedAt  time.Time `json:"observed_at"`
	HandshakeMS float64   `json:"handshake_ms"`
	TTFBMS      float64   `json:"ttfb_ms"`
	LatencyMS   float64   `json:"latency_ms"`
	Success     bool      `json:"success"`
}

// Sample is one retained measurement observation. The window keeps the most
// recent observations so ranking reflects current quality, not a lifetime peak.
type Sample struct {
	ObservedAt time.Time `json:"observed_at"`
	Loss       float64   `json:"loss"`
	LatencyMS  float64   `json:"latency_ms"`
	SpeedMbps  float64   `json:"speed_mbps"`
	Score      float64   `json:"score"`
	Validated  bool      `json:"validated"`
}

type PendingAction struct {
	Type        string          `json:"type"`
	Decision    *PolicyDecision `json:"decision,omitempty"`
	Version     int             `json:"version,omitempty"`
	PreferredIP string          `json:"preferred_ip,omitempty"`
}

type PolicyState struct {
	NetworkID       string                     `json:"network_id"`
	VPSID           string                     `json:"vps_id"`
	ActiveIP        string                     `json:"active_ip,omitempty"`
	PreviousIP      string                     `json:"previous_ip,omitempty"`
	DecisionVersion int                        `json:"decision_version"`
	LastDecisionAt  *time.Time                 `json:"last_decision_at,omitempty"`
	ManualOverride  bool                       `json:"manual_override,omitempty"`
	OverrideReason  string                     `json:"override_reason,omitempty"`
	Pending         *PendingAction             `json:"pending,omitempty"`
	Candidates      map[string]*CandidateState `json:"candidates"`
}

type PolicyDecision struct {
	NetworkID  string    `json:"network_id"`
	VPSID      string    `json:"vps_id"`
	Action     string    `json:"action"`
	PreviousIP string    `json:"previous_ip,omitempty"`
	SelectedIP string    `json:"selected_ip"`
	Version    int       `json:"version"`
	Reason     string    `json:"reason"`
	CreatedAt  time.Time `json:"created_at"`
}

type SubscriptionMeta struct {
	NetworkID   string    `json:"network_id"`
	VPSID       string    `json:"vps_id"`
	Version     int       `json:"version"`
	PreferredIP string    `json:"preferred_ip"`
	ContentHash string    `json:"content_hash"`
	Path        string    `json:"path"`
	CreatedAt   time.Time `json:"created_at"`
	RollbackOf  *int      `json:"rollback_of,omitempty"`
}

// QualityResult is a real-path sample: it is taken through the actual
// VLESS/XHTTP tunnel to the candidate IP, so throughput and latency reflect
// the delivery path rather than an edge-local speed test.
type QualityResult struct {
	NetworkID      string    `json:"network_id"`
	VPSID          string    `json:"vps_id"`
	CandidateIP    string    `json:"candidate_ip"`
	Success        bool      `json:"success"`
	HandshakeMS    float64   `json:"handshake_ms"`
	TTFBMS         float64   `json:"ttfb_ms"`
	ThroughputMbps float64   `json:"throughput_mbps"`
	Bytes          int64     `json:"bytes"`
	ObservedAt     time.Time `json:"observed_at"`
	Stage          string    `json:"stage"`
	Error          string    `json:"error"`
	RequestID      string    `json:"request_id"`
}

// Bounds on reported numbers. A reporter is authenticated but not trusted to
// send finite-looking nonsense: the score is linear in speed, so one absurd
// sample would dominate every honest candidate.
const (
	maxSpeedMbps = 10000
	maxLatencyMS = 600000
)

func (q QualityResult) Validate() error {
	if !ValidID(q.NetworkID) || !ValidID(q.VPSID) {
		return fmt.Errorf("invalid network_id or vps_id")
	}
	if net.ParseIP(q.CandidateIP) == nil || net.ParseIP(q.CandidateIP).To4() == nil {
		return fmt.Errorf("invalid candidate_ip")
	}
	if q.ObservedAt.IsZero() {
		return fmt.Errorf("invalid observed_at")
	}
	for name, value := range map[string]float64{
		"handshake_ms": q.HandshakeMS, "ttfb_ms": q.TTFBMS, "throughput_mbps": q.ThroughputMbps,
	} {
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return fmt.Errorf("%s out of range", name)
		}
	}
	if q.ThroughputMbps > maxSpeedMbps || q.HandshakeMS > maxLatencyMS || q.TTFBMS > maxLatencyMS {
		return fmt.Errorf("quality values out of range")
	}
	if q.Bytes < 0 || q.Bytes > 256*1024*1024 {
		return fmt.Errorf("invalid byte count")
	}
	if len(q.Stage) > 32 || len(q.Error) > 256 {
		return fmt.Errorf("quality metadata too long")
	}
	if !requestPattern.MatchString(q.RequestID) {
		return fmt.Errorf("invalid request_id")
	}
	return nil
}
