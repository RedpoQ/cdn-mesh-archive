package policy

import (
	"fmt"
	"math"
	"net"
	"os"
	"sort"
	"time"

	"cdnmesh/internal/model"
	"cdnmesh/internal/storage"
)

type Config struct {
	MinSpeedMbps        float64 `json:"min_speed_mbps"`
	MaxLoss             float64 `json:"max_loss"`
	PromoteAfter        int     `json:"promote_after"`
	RollbackAfter       int     `json:"rollback_after"`
	CooldownSeconds     int     `json:"cooldown_seconds"`
	Hysteresis          float64 `json:"hysteresis"`
	MaxCandidates       int     `json:"max_candidates"`
	CandidateTTLSeconds int     `json:"candidate_ttl_seconds"`
	DegradeMargin       float64 `json:"degrade_margin"`
	ScoreHalfLifeSecs   int     `json:"score_half_life_seconds"`
	ValidationTTLSecs   int     `json:"validation_ttl_seconds"`
	SampleWindow        int     `json:"sample_window"`
	MinRealSpeedMbps    float64 `json:"min_real_speed_mbps"`
	RealTTLSeconds      int     `json:"real_ttl_seconds"`
	LatencyCeilingMS    float64 `json:"latency_ceiling_ms"`
	ProbeHysteresis     float64 `json:"probe_hysteresis"`
	ProbeMinSamples     int     `json:"probe_min_samples"`
	ProbeTTLSeconds     int     `json:"probe_ttl_seconds"`
}

// probeWindow bounds how many liveness samples are retained per candidate.
const probeWindow = 6

func DefaultConfig() Config {
	return Config{
		MinSpeedMbps: 5, MaxLoss: 0.05, PromoteAfter: 2, RollbackAfter: 2,
		CooldownSeconds: 1800, Hysteresis: 0.15, MaxCandidates: 32, CandidateTTLSeconds: 36 * 3600,
		DegradeMargin: 0.4, ScoreHalfLifeSecs: 6 * 3600, ValidationTTLSecs: 26 * 3600,
		SampleWindow: 8, MinRealSpeedMbps: 0, RealTTLSeconds: 2 * 3600,
		LatencyCeilingMS: 0, ProbeHysteresis: 0.25, ProbeMinSamples: 3, ProbeTTLSeconds: 15 * 60,
	}
}

// withDefaults fills every unset field so a partial config does not silently
// disable quality controls.
// withDefaults only repairs structurally invalid values, so an explicit zero
// (for example max_loss: 0) is never silently replaced by a looser default.
// Threshold defaults come from the deployment profile instead.
func (c Config) withDefaults() Config {
	if c == (Config{}) {
		return DefaultConfig()
	}
	d := DefaultConfig()
	set := func(target *int, value int) {
		if *target == 0 {
			*target = value
		}
	}
	set(&c.PromoteAfter, d.PromoteAfter)
	set(&c.RollbackAfter, d.RollbackAfter)
	set(&c.MaxCandidates, d.MaxCandidates)
	set(&c.CandidateTTLSeconds, d.CandidateTTLSeconds)
	set(&c.SampleWindow, d.SampleWindow)
	set(&c.ScoreHalfLifeSecs, d.ScoreHalfLifeSecs)
	set(&c.ValidationTTLSecs, d.ValidationTTLSecs)
	set(&c.RealTTLSeconds, d.RealTTLSeconds)
	set(&c.ProbeMinSamples, d.ProbeMinSamples)
	set(&c.ProbeTTLSeconds, d.ProbeTTLSeconds)
	if c.CooldownSeconds < 0 {
		c.CooldownSeconds = 0
	}
	return c
}

func (c Config) Validate() error {
	if c.MinSpeedMbps < 0 || c.MaxLoss < 0 || c.MaxLoss > 1 || c.Hysteresis < 0 {
		return fmt.Errorf("invalid policy thresholds")
	}
	if c.DegradeMargin < 0 || c.DegradeMargin > 1 || c.MinRealSpeedMbps < 0 {
		return fmt.Errorf("invalid degradation thresholds")
	}
	if c.PromoteAfter < 1 || c.RollbackAfter < 1 || c.MaxCandidates < 1 || c.CooldownSeconds < 0 || c.CandidateTTLSeconds < 1 {
		return fmt.Errorf("invalid policy counters")
	}
	if c.SampleWindow < c.PromoteAfter+1 || c.SampleWindow > 64 {
		return fmt.Errorf("sample_window must exceed promote_after and be at most 64")
	}
	if c.ScoreHalfLifeSecs < 60 || c.ValidationTTLSecs < 60 || c.RealTTLSeconds < 60 {
		return fmt.Errorf("invalid quality windows")
	}
	if c.LatencyCeilingMS < 0 || c.ProbeHysteresis < 0 || c.ProbeHysteresis > 1 {
		return fmt.Errorf("invalid probe thresholds")
	}
	if c.ProbeMinSamples < 1 || c.ProbeMinSamples > probeWindow {
		return fmt.Errorf("probe_min_samples must be between 1 and %d", probeWindow)
	}
	if c.ProbeTTLSeconds < 60 {
		return fmt.Errorf("invalid probe_ttl_seconds")
	}
	return nil
}

func (c Config) Score(loss, latencyMS, speedMbps float64) float64 {
	if latencyMS < 10 {
		latencyMS = 10
	}
	return speedMbps * (1 - loss) * 100 / latencyMS
}

type Engine struct {
	Store  *storage.Store
	Config Config
	Now    func() time.Time
}

func New(store *storage.Store, config Config, now func() time.Time) *Engine {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Engine{Store: store, Config: config.withDefaults(), Now: now}
}

func (e *Engine) load(networkID, vpsID string) (*model.PolicyState, error) {
	if !model.ValidID(networkID) || !model.ValidID(vpsID) {
		return nil, fmt.Errorf("invalid network_id or vps_id")
	}
	state := &model.PolicyState{NetworkID: networkID, VPSID: vpsID, Candidates: map[string]*model.CandidateState{}}
	if err := e.Store.LoadState(networkID, vpsID, state); err != nil {
		if os.IsNotExist(err) {
			return state, nil
		}
		return nil, err
	}
	if state.Candidates == nil {
		state.Candidates = map[string]*model.CandidateState{}
	}
	// Windows must be ordered by time, not by arrival. Ordering here repairs state
	// written before the ordering guard existed and keeps every reader simple.
	for _, candidate := range state.Candidates {
		sort.SliceStable(candidate.Samples, func(i, j int) bool {
			return candidate.Samples[i].ObservedAt.Before(candidate.Samples[j].ObservedAt)
		})
		sort.SliceStable(candidate.Probes, func(i, j int) bool {
			return candidate.Probes[i].ObservedAt.Before(candidate.Probes[j].ObservedAt)
		})
	}
	return state, nil
}

func (e *Engine) save(state *model.PolicyState) error {
	return e.Store.SaveState(state.NetworkID, state.VPSID, state)
}

// decayFactor shrinks a score by sample age so stale peaks cannot hold a route.
func (e *Engine) decayFactor(at time.Time, now time.Time) float64 {
	halfLife := float64(e.Config.ScoreHalfLifeSecs)
	if halfLife <= 0 {
		return 1
	}
	age := now.Sub(at).Seconds()
	if age <= 0 {
		return 1
	}
	return math.Pow(0.5, age/halfLife)
}

// effectiveScore is the candidate's current standing: a robust median of the
// recent window, decayed by age.
func (e *Engine) effectiveScore(c *model.CandidateState, now time.Time) float64 {
	score := e.windowScore(c, 3)
	if score == 0 {
		score = c.Score
	}
	if c.LastSeen == nil {
		return 0
	}
	return score * e.decayFactor(*c.LastSeen, now)
}

// referenceScore is the same decayed scale applied to the historical peak, so
// "degraded" compares like with like regardless of how old the samples are.
func (e *Engine) referenceScore(c *model.CandidateState, now time.Time) float64 {
	if c.LastSeen == nil || c.BestScore == 0 {
		return 0
	}
	return c.BestScore * e.decayFactor(*c.LastSeen, now)
}

// windowScore is the median of the newest n samples, which resists a single
// lucky measurement driving the ranking.
func (e *Engine) windowScore(c *model.CandidateState, n int) float64 {
	samples := c.Samples
	if len(samples) == 0 {
		return 0
	}
	if len(samples) > n {
		samples = samples[len(samples)-n:]
	}
	values := make([]float64, len(samples))
	for i, sample := range samples {
		values[i] = sample.Score
	}
	sort.Float64s(values)
	mid := len(values) / 2
	if len(values)%2 == 1 {
		return values[mid]
	}
	return (values[mid-1] + values[mid]) / 2
}

func (e *Engine) healthy(sample model.Sample) bool {
	return sample.Loss <= e.Config.MaxLoss && sample.SpeedMbps >= e.Config.MinSpeedMbps
}

// qualified is a healthy sample that was also confirmed through the real path.
func (e *Engine) qualified(sample model.Sample) bool {
	return sample.Validated && e.healthy(sample)
}

// eligible answers "may this candidate carry traffic right now". It uses only
// recent evidence: a majority of the newest window must be good, validation
// must be fresh, and real-path quality must pass when it is enabled.
func (e *Engine) eligible(c *model.CandidateState, now time.Time) bool {
	if c == nil || !c.Validated || c.LastSeen == nil {
		return false
	}
	if now.Sub(*c.LastSeen) > time.Duration(e.Config.CandidateTTLSeconds)*time.Second {
		return false
	}
	if c.LastLoss > e.Config.MaxLoss || c.LastSpeedMbps < e.Config.MinSpeedMbps {
		return false
	}
	validatedAt := c.LastValidatedAt
	if validatedAt == nil {
		validatedAt = c.LastSeen
	}
	if now.Sub(*validatedAt) > time.Duration(e.Config.ValidationTTLSecs)*time.Second {
		return false
	}
	n := e.Config.PromoteAfter + 1
	if len(c.Samples) < e.Config.PromoteAfter {
		return false
	}
	if len(c.Samples) < n {
		n = len(c.Samples)
	}
	qualified := 0
	for _, sample := range c.Samples[len(c.Samples)-n:] {
		if e.qualified(sample) {
			qualified++
		}
	}
	if qualified < e.Config.PromoteAfter {
		return false
	}
	if e.Config.LatencyCeilingMS > 0 {
		if latency, ok := e.probeLatency(c, now); ok && latency > e.Config.LatencyCeilingMS {
			return false
		}
	}
	return e.realPathOK(c, now)
}

func (e *Engine) realPathOK(c *model.CandidateState, now time.Time) bool {
	if e.Config.MinRealSpeedMbps <= 0 {
		return true
	}
	if c.LastRealAt == nil || now.Sub(*c.LastRealAt) > time.Duration(e.Config.RealTTLSeconds)*time.Second {
		return false
	}
	return c.RealSpeedMbps >= e.Config.MinRealSpeedMbps
}

// probeLatency returns the median real-path latency (handshake + TTFB) from
// recent successful liveness samples, or ok=false when the evidence is too old
// or too thin to act on.
func (e *Engine) probeLatency(c *model.CandidateState, now time.Time) (float64, bool) {
	if c.ProbeLatencyMS <= 0 || c.ProbeLatencyAt == nil {
		return 0, false
	}
	if now.Sub(*c.ProbeLatencyAt) > time.Duration(e.Config.ProbeTTLSeconds)*time.Second {
		return 0, false
	}
	successes := 0
	for _, probe := range c.Probes {
		if probe.Success && probe.LatencyMS > 0 {
			if now.Sub(probe.ObservedAt) <= time.Duration(e.Config.ProbeTTLSeconds)*time.Second {
				successes++
			}
		}
	}
	if successes < e.Config.ProbeMinSamples {
		return 0, false
	}
	return c.ProbeLatencyMS, true
}

// observeProbe appends a liveness sample and refreshes the median latency.
func (e *Engine) observeProbe(c *model.CandidateState, probe model.ProbeSample) {
	c.Probes = append(c.Probes, probe)
	if len(c.Probes) > probeWindow {
		c.Probes = append([]model.ProbeSample(nil), c.Probes[len(c.Probes)-probeWindow:]...)
	}
	var values []float64
	var newest *time.Time
	cutoff := probe.ObservedAt.Add(-time.Duration(e.Config.ProbeTTLSeconds) * time.Second)
	for _, item := range c.Probes {
		if !item.Success || item.LatencyMS <= 0 || item.ObservedAt.Before(cutoff) {
			continue
		}
		values = append(values, item.LatencyMS)
		if newest == nil || item.ObservedAt.After(*newest) {
			at := item.ObservedAt
			newest = &at
		}
	}
	if len(values) == 0 {
		c.ProbeLatencyMS = 0
		c.ProbeLatencyAt = nil
		return
	}
	sort.Float64s(values)
	mid := len(values) / 2
	if len(values)%2 == 1 {
		c.ProbeLatencyMS = values[mid]
	} else {
		c.ProbeLatencyMS = (values[mid-1] + values[mid]) / 2
	}
	c.ProbeLatencyAt = newest
}

// standing returns the value used to compare two candidates, plus whether that
// value came from the real path. Throughput delivered through the tunnel is the
// honest axis; the CFST window score is the fallback when it is unavailable.
func (e *Engine) standing(c *model.CandidateState, now time.Time) (float64, bool) {
	if c.LastRealAt != nil && c.RealSpeedMbps > 0 && now.Sub(*c.LastRealAt) <= time.Duration(e.Config.RealTTLSeconds)*time.Second {
		return c.RealSpeedMbps, true
	}
	return e.effectiveScore(c, now), false
}

// realReference is the historical real-path peak on the same axis as standing.
func (e *Engine) realReference(c *model.CandidateState, now time.Time) float64 {
	if c.LastRealAt == nil || c.RealBestMbps == 0 {
		return 0
	}
	if now.Sub(*c.LastRealAt) > time.Duration(e.Config.RealTTLSeconds)*time.Second {
		return 0
	}
	return c.RealBestMbps
}

func (e *Engine) best(state *model.PolicyState, exclude string, now time.Time) *model.CandidateState {
	var list []*model.CandidateState
	for ip, c := range state.Candidates {
		if ip != exclude && e.eligible(c, now) {
			list = append(list, c)
		}
	}
	if len(list) == 0 {
		return nil
	}
	sort.Slice(list, func(i, j int) bool {
		left, right := list[i], list[j]
		lv, lreal := e.standing(left, now)
		rv, rreal := e.standing(right, now)
		if lreal != rreal {
			return lreal
		}
		if lv != rv {
			return lv > rv
		}
		// Same standing: prefer the candidate with the lower real-path latency.
		llat, lok := e.probeLatency(left, now)
		rlat, rok := e.probeLatency(right, now)
		if lok && rok && llat != rlat {
			return llat < rlat
		}
		return left.IP < right.IP
	})
	return list[0]
}

func (e *Engine) decide(state *model.PolicyState, action string, selected *model.CandidateState, reason string) (*model.PolicyDecision, error) {
	now := e.Now()
	previous := state.ActiveIP
	state.PreviousIP = previous
	state.ActiveIP = selected.IP
	state.ManualOverride = false
	state.OverrideReason = ""
	state.DecisionVersion++
	state.LastDecisionAt = &now
	for ip, c := range state.Candidates {
		if ip == state.ActiveIP {
			c.Status = model.StatusActive
		} else if c.Status == model.StatusActive {
			if c.Validated {
				c.Status = model.StatusValidated
			} else {
				c.Status = model.StatusObserved
			}
		}
	}
	decision := &model.PolicyDecision{
		NetworkID: state.NetworkID, VPSID: state.VPSID, Action: action, PreviousIP: previous,
		SelectedIP: selected.IP, Version: state.DecisionVersion, Reason: reason, CreatedAt: now,
	}
	state.Pending = &model.PendingAction{Type: "publish", Decision: decision}
	if err := e.Store.AppendJSONL("decisions", decision); err != nil {
		return nil, err
	}
	return decision, nil
}

func (e *Engine) Observe(m model.Measurement) (*model.PolicyDecision, error) {
	state, err := e.load(m.NetworkID, m.VPSID)
	if err != nil {
		return nil, err
	}
	c := state.Candidates[m.CandidateIP]
	if c == nil {
		if len(state.Candidates) >= e.Config.MaxCandidates {
			oldestIP := ""
			var oldest time.Time
			for ip, candidate := range state.Candidates {
				if ip == state.ActiveIP {
					continue
				}
				seen := time.Time{}
				if candidate.LastSeen != nil {
					seen = *candidate.LastSeen
				}
				if oldest.IsZero() || seen.Before(oldest) {
					oldest, oldestIP = seen, ip
				}
			}
			if oldestIP != "" {
				delete(state.Candidates, oldestIP)
			}
		}
		c = &model.CandidateState{IP: m.CandidateIP, Status: model.StatusObserved, LastLoss: 1}
		state.Candidates[c.IP] = c
	}
	seen := m.ObservedAt
	if c.LastSeen != nil && seen.Before(*c.LastSeen) {
		// Older than what we already hold. Retries and two reporters sharing a
		// network_id produce these; letting them in would move LastSeen backwards
		// and make "the newest three samples" mean "the last three arrivals".
		return nil, nil
	}
	c.LastSeen = &seen
	c.LastLoss = m.Loss
	c.LastSpeedMbps = m.SpeedMbps
	c.LastLatencyMS = m.LatencyMS
	c.LastColo = m.Colo
	score := e.Config.Score(m.Loss, m.LatencyMS, m.SpeedMbps)
	c.LastScore = score
	if score > c.BestScore {
		c.BestScore = score
	}
	sample := model.Sample{ObservedAt: seen, Loss: m.Loss, LatencyMS: m.LatencyMS, SpeedMbps: m.SpeedMbps, Score: score, Validated: m.Validated}
	c.Samples = append(c.Samples, sample)
	if window := e.Config.SampleWindow; len(c.Samples) > window {
		c.Samples = append([]model.Sample(nil), c.Samples[len(c.Samples)-window:]...)
	}
	c.Score = e.windowScore(c, 3)
	if m.Validated {
		c.Validated = true
		if c.LastValidatedAt == nil || seen.After(*c.LastValidatedAt) {
			validatedAt := seen
			c.LastValidatedAt = &validatedAt
		}
	}
	sampleGood := e.healthy(sample)
	if sampleGood {
		c.ConsecutiveFailures = 0
		if c.Validated {
			c.Observations++
			c.Status = model.StatusValidated
		} else {
			c.Status = model.StatusObserved
		}
	} else {
		c.Failures++
		c.ConsecutiveFailures++
		c.Status = model.StatusRejected
	}

	now := e.Now()
	var decision *model.PolicyDecision
	if !state.ManualOverride {
		if state.ActiveIP == "" {
			if best := e.best(state, "", now); best != nil {
				decision, err = e.decide(state, "promote", best, "initial eligible candidate")
			}
		} else if active := state.Candidates[state.ActiveIP]; active != nil {
			cooldownOK := state.LastDecisionAt == nil || now.Sub(*state.LastDecisionAt) >= time.Duration(e.Config.CooldownSeconds)*time.Second
			challenger := e.best(state, state.ActiveIP, now)
			switch {
			case active.ConsecutiveFailures >= e.Config.RollbackAfter:
				if challenger != nil {
					decision, err = e.decide(state, "rollback", challenger, "active candidate failed threshold")
				}
			case cooldownOK && challenger != nil && e.eligible(active, now):
				// Never mix axes: switch to delivered throughput only when both sides
				// have a fresh real-path sample, otherwise compare CFST windows.
				activeScore, challengerScore := e.effectiveScore(active, now), e.effectiveScore(challenger, now)
				reference := e.referenceScore(active, now)
				if _, ok := e.standing(active, now); ok {
					if _, ok := e.standing(challenger, now); ok {
						activeScore, challengerScore = active.RealSpeedMbps, challenger.RealSpeedMbps
						reference = e.realReference(active, now)
					}
				}
				switch {
				case reference > 0 && activeScore < reference*(1-e.Config.DegradeMargin) && challengerScore > activeScore:
					decision, err = e.decide(state, "promote", challenger, "active candidate degraded below its recent peak")
				case challengerScore > activeScore*(1+e.Config.Hysteresis):
					decision, err = e.decide(state, "promote", challenger, "challenger exceeded hysteresis threshold")
				case e.lowerLatency(active, challenger, now):
					// The cheap five-minute probe caught congestion that the twelve-hour
					// measurement cycle has not seen yet.
					decision, err = e.decide(state, "promote", challenger, "challenger has lower real-path latency")
				}
			case cooldownOK && challenger != nil:
				// The active candidate is no longer eligible (stale validation or a
				// failed gate) but has not reached the hard failure count yet.
				decision, err = e.decide(state, "promote", challenger, "active candidate no longer eligible")
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if active := state.Candidates[state.ActiveIP]; active != nil {
		active.Status = model.StatusActive
	}
	if err := e.save(state); err != nil {
		return nil, fmt.Errorf("save policy state: %w", err)
	}
	return decision, nil
}

func (e *Engine) ObserveQuality(q model.QualityResult) (*model.PolicyDecision, error) {
	state, err := e.load(q.NetworkID, q.VPSID)
	if err != nil {
		return nil, err
	}
	c := state.Candidates[q.CandidateIP]
	if c == nil {
		c = &model.CandidateState{IP: q.CandidateIP, Status: model.StatusObserved, LastLoss: 1}
		state.Candidates[c.IP] = c
	}
	seen := q.ObservedAt
	if c.LastProbeAt != nil && seen.Before(*c.LastProbeAt) {
		return nil, nil
	}
	c.LastProbeAt = &seen
	c.LastRealAt = &seen
	probeLatency := 0.0
	if q.Success {
		probeLatency = q.HandshakeMS + q.TTFBMS
	}
	e.observeProbe(c, model.ProbeSample{
		ObservedAt: seen, HandshakeMS: q.HandshakeMS, TTFBMS: q.TTFBMS,
		LatencyMS: probeLatency, Success: q.Success,
	})
	if q.Success {
		c.RealFailures = 0
		c.RealHandshakeMS = q.HandshakeMS
		c.RealTTFBMS = q.TTFBMS
		// A latency-only sample (no throughput request) must not erase the last
		// measured throughput, or frequent cheap checks would starve the gate.
		if q.ThroughputMbps > 0 {
			c.RealSpeedMbps = q.ThroughputMbps
			if q.ThroughputMbps > c.RealBestMbps {
				c.RealBestMbps = q.ThroughputMbps
			}
			if q.HandshakeMS > 0 {
				c.RealScore = q.ThroughputMbps * 100 / math.Max(q.HandshakeMS, 10)
			}
		}
	} else {
		c.RealFailures++
		c.RealSpeedMbps = 0
		c.RealScore = 0
	}
	var decision *model.PolicyDecision
	if !state.ManualOverride && state.ActiveIP == q.CandidateIP && c.RealFailures >= e.Config.RollbackAfter {
		fallback := e.best(state, state.ActiveIP, e.Now())
		if fallback != nil {
			decision, err = e.decide(state, "rollback", fallback, "active candidate failed real-path probe")
		}
	}
	if err != nil {
		return nil, err
	}
	if active := state.Candidates[state.ActiveIP]; active != nil {
		active.Status = model.StatusActive
	}
	if err := e.save(state); err != nil {
		return nil, fmt.Errorf("save quality policy state: %w", err)
	}
	return decision, nil
}

// lowerLatency reports whether the challenger's real-path latency is
// meaningfully better than the incumbent's, on one axis and one unit.
func (e *Engine) lowerLatency(active, challenger *model.CandidateState, now time.Time) bool {
	activeLatency, activeOK := e.probeLatency(active, now)
	challengerLatency, challengerOK := e.probeLatency(challenger, now)
	if !activeOK || !challengerOK {
		return false
	}
	if e.Config.ProbeHysteresis <= 0 {
		return challengerLatency < activeLatency
	}
	return challengerLatency < activeLatency*(1-e.Config.ProbeHysteresis)
}

func (e *Engine) Republish(networkID, vpsID string) (*model.PolicyDecision, error) {
	state, err := e.load(networkID, vpsID)
	if err != nil {
		return nil, err
	}
	if state.ActiveIP == "" {
		return nil, fmt.Errorf("no active candidate")
	}
	now := e.Now()
	state.DecisionVersion++
	state.LastDecisionAt = &now
	decision := &model.PolicyDecision{
		NetworkID: networkID, VPSID: vpsID, Action: "republish", PreviousIP: state.ActiveIP,
		SelectedIP: state.ActiveIP, Version: state.DecisionVersion, Reason: "manual template refresh", CreatedAt: now,
	}
	state.Pending = &model.PendingAction{Type: "publish", Decision: decision}
	if err := e.Store.AppendJSONL("decisions", decision); err != nil {
		return nil, err
	}
	if err := e.save(state); err != nil {
		return nil, err
	}
	return decision, nil
}

func (e *Engine) Pause(networkID, vpsID string) error {
	state, err := e.load(networkID, vpsID)
	if err != nil {
		return err
	}
	if state.ActiveIP == "" {
		return fmt.Errorf("no active candidate")
	}
	state.ManualOverride = true
	state.OverrideReason = "paused"
	return e.save(state)
}

func (e *Engine) Pin(networkID, vpsID, ip string) (*model.PolicyDecision, error) {
	state, err := e.load(networkID, vpsID)
	if err != nil {
		return nil, err
	}
	candidate := state.Candidates[ip]
	if candidate == nil || !candidate.Validated {
		return nil, fmt.Errorf("candidate is not validated")
	}
	now := e.Now()
	previous := state.ActiveIP
	state.PreviousIP = previous
	state.ActiveIP = ip
	state.ManualOverride = true
	state.OverrideReason = "pinned"
	state.DecisionVersion++
	state.LastDecisionAt = &now
	decision := &model.PolicyDecision{
		NetworkID: networkID, VPSID: vpsID, Action: "pin", PreviousIP: previous,
		SelectedIP: ip, Version: state.DecisionVersion, Reason: "manual pin", CreatedAt: now,
	}
	state.Pending = &model.PendingAction{Type: "publish", Decision: decision}
	if err := e.Store.AppendJSONL("decisions", decision); err != nil {
		return nil, err
	}
	if err := e.save(state); err != nil {
		return nil, err
	}
	return decision, nil
}

func (e *Engine) PrepareRollback(networkID, vpsID string, version int, preferredIP string) error {
	if !model.ValidID(networkID) || !model.ValidID(vpsID) || version < 1 || !netParseIPv4(preferredIP) {
		return fmt.Errorf("invalid rollback target")
	}
	state, err := e.load(networkID, vpsID)
	if err != nil {
		return err
	}
	now := e.Now()
	state.PreviousIP = state.ActiveIP
	state.ActiveIP = preferredIP
	state.ManualOverride = true
	state.OverrideReason = "manual_rollback"
	state.DecisionVersion++
	state.LastDecisionAt = &now
	state.Pending = &model.PendingAction{Type: "rollback", Version: version, PreferredIP: preferredIP}
	return e.save(state)
}

func (e *Engine) MarkPendingDone(networkID, vpsID string) error {
	state, err := e.load(networkID, vpsID)
	if err != nil {
		return err
	}
	state.Pending = nil
	return e.save(state)
}

func (e *Engine) Resume(networkID, vpsID string) error {
	state, err := e.load(networkID, vpsID)
	if err != nil {
		return err
	}
	state.ManualOverride = false
	state.OverrideReason = ""
	state.Pending = nil
	return e.save(state)
}

func (e *Engine) Pending() ([]*model.PolicyState, error) {
	refs, err := e.Store.ListStates()
	if err != nil {
		return nil, err
	}
	var result []*model.PolicyState
	for _, ref := range refs {
		state, err := e.load(ref.NetworkID, ref.VPSID)
		if err != nil {
			return nil, err
		}
		if state.Pending != nil {
			result = append(result, state)
		}
	}
	return result, nil
}

// Eligibility counts candidates that may carry traffic right now.
func (e *Engine) Eligibility(networkID, vpsID string) (int, error) {
	state, err := e.load(networkID, vpsID)
	if err != nil {
		return 0, err
	}
	now := e.Now()
	count := 0
	for _, candidate := range state.Candidates {
		if e.eligible(candidate, now) {
			count++
		}
	}
	return count, nil
}

func (e *Engine) Status(networkID, vpsID string) (*model.PolicyState, error) {
	return e.load(networkID, vpsID)
}

// TopCandidates returns the best candidates regardless of eligibility, ordered
// by current standing. The real-path prober needs this: before any real-path
// evidence exists no candidate is eligible, so an eligibility filter would
// never let the prober bootstrap.
func (e *Engine) TopCandidates(networkID, vpsID string, limit int) ([]*model.CandidateState, error) {
	state, err := e.load(networkID, vpsID)
	if err != nil {
		return nil, err
	}
	now := e.Now()
	list := make([]*model.CandidateState, 0, len(state.Candidates))
	for _, candidate := range state.Candidates {
		if candidate.LastSeen == nil {
			continue
		}
		list = append(list, candidate)
	}
	sort.Slice(list, func(i, j int) bool {
		li, ri := e.effectiveScore(list[i], now), e.effectiveScore(list[j], now)
		if li != ri {
			return li > ri
		}
		return list[i].IP < list[j].IP
	})
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list, nil
}

func netParseIPv4(value string) bool {
	parsed := net.ParseIP(value)
	return parsed != nil && parsed.To4() != nil
}
