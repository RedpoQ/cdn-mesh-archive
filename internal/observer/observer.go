package observer

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"time"

	"cdnmesh/internal/model"
	"cdnmesh/internal/policy"
	"cdnmesh/internal/storage"
)

type Observer struct {
	Store      *storage.Store
	Policy     *policy.Engine
	Version    string
	StaleAfter time.Duration
}

func (o *Observer) Snapshot() (map[string]any, error) {
	refs, err := o.Store.ListStates()
	if err != nil {
		return nil, err
	}
	var entries []map[string]any
	for _, ref := range refs {
		state, err := o.Policy.Status(ref.NetworkID, ref.VPSID)
		if err != nil {
			return nil, err
		}
		var sub model.SubscriptionMeta
		_ = o.Store.ReadJSON(filepath.Join(o.Store.SubscriptionDir(ref.NetworkID, ref.VPSID), "current.json"), &sub)
		var lastMeasurement *time.Time
		var candidates []map[string]any
		for _, candidate := range state.Candidates {
			if candidate.LastSeen != nil && (lastMeasurement == nil || candidate.LastSeen.After(*lastMeasurement)) {
				lastMeasurement = candidate.LastSeen
			}
			candidates = append(candidates, map[string]any{
				"ip": candidate.IP, "status": candidate.Status, "score": candidate.LastScore,
				"window_score": candidate.Score, "best_score": candidate.BestScore,
				"loss": candidate.LastLoss, "latency_ms": candidate.LastLatencyMS,
				"speed_mbps": candidate.LastSpeedMbps, "colo": candidate.LastColo,
				"observations": candidate.Observations, "failures": candidate.ConsecutiveFailures,
				"validated": candidate.Validated, "last_validated_at": candidate.LastValidatedAt,
				"samples": len(candidate.Samples),
				"probes":  len(candidate.Probes), "probe_latency_ms": candidate.ProbeLatencyMS,
				"last_probe_at": candidate.LastProbeAt,
				"real_score":    candidate.RealScore, "real_speed_mbps": candidate.RealSpeedMbps,
				"real_handshake_ms": candidate.RealHandshakeMS, "real_ttfb_ms": candidate.RealTTFBMS,
				"real_failures": candidate.RealFailures, "last_real_at": candidate.LastRealAt,
			})
		}
		sort.Slice(candidates, func(i, j int) bool {
			left := candidates[i]["score"].(float64)
			right := candidates[j]["score"].(float64)
			if left == right {
				return candidates[i]["ip"].(string) < candidates[j]["ip"].(string)
			}
			return left > right
		})
		if len(candidates) > 8 {
			candidates = candidates[:8]
		}
		staleAfter := o.StaleAfter
		if staleAfter <= 0 {
			staleAfter = 26 * time.Hour
		}
		stale := lastMeasurement == nil || time.Since(*lastMeasurement) > staleAfter
		eligible, _ := o.Policy.Eligibility(ref.NetworkID, ref.VPSID)
		entries = append(entries, map[string]any{
			"network_id": state.NetworkID, "vps_id": state.VPSID, "active_ip": state.ActiveIP,
			"previous_ip": state.PreviousIP, "decision_version": state.DecisionVersion,
			"last_decision_at": state.LastDecisionAt, "last_measurement_at": lastMeasurement,
			"stale": stale, "manual_override": state.ManualOverride, "override_reason": state.OverrideReason,
			"pending": state.Pending, "candidate_count": len(state.Candidates), "eligible": eligible,
			"candidates": candidates, "subscription": sub,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i]["network_id"] == entries[j]["network_id"] {
			return entries[i]["vps_id"].(string) < entries[j]["vps_id"].(string)
		}
		return entries[i]["network_id"].(string) < entries[j]["network_id"].(string)
	})
	measurements, _ := o.Store.ReadJSONL("measurements", 10)
	probes, _ := o.Store.ReadJSONL("probes", 10)
	decisions, _ := o.Store.ReadJSONL("decisions", 10)
	quality, _ := o.Store.ReadJSONL("quality", 10)
	return map[string]any{
		"service": "cdn-mesh-controller", "version": o.Version,
		"checked_at": time.Now().UTC(), "storage": o.Store.Health(),
		"networks": entries, "recent_measurements": rawObjects(measurements),
		"recent_probes": rawObjects(probes), "recent_quality": rawObjects(quality),
		"recent_decisions": rawObjects(decisions),
	}, nil
}

func rawObjects(values []json.RawMessage) []any {
	result := make([]any, 0, len(values))
	for _, value := range values {
		var obj any
		if json.Unmarshal(value, &obj) == nil {
			result = append(result, obj)
		}
	}
	return result
}
