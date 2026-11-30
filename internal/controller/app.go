package controller

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"cdnmesh/internal/build"
	"cdnmesh/internal/canary"
	"cdnmesh/internal/config"
	"cdnmesh/internal/ingest"
	"cdnmesh/internal/model"
	"cdnmesh/internal/nodespec"
	"cdnmesh/internal/observer"
	"cdnmesh/internal/policy"
	"cdnmesh/internal/projection"
	"cdnmesh/internal/storage"
)

type App struct {
	Config             config.ControllerConfig
	Store              *storage.Store
	Policy             *policy.Engine
	Projector          *projection.Projector
	Observer           *observer.Observer
	Ingest             *ingest.Service
	UploadToken        string
	ProbeToken         string
	UploadTokens       map[string]string
	ProbeTokens        map[string]string
	AdminToken         string
	StatusToken        string
	SubscriptionTokens map[string]string
	AllowedNetworks    map[string]bool
	AllowedVPSs        map[string]bool
	locksMu            sync.Mutex
	locks              map[string]*sync.Mutex
	CanaryNodes        map[string]nodespec.NodeSpec
	CanaryDisabled     string
	canaryTarget       canary.Target
	qualityTarget      canary.Target
	canaryCancel       context.CancelFunc
	canaryWG           sync.WaitGroup
	pendingRetried     atomic.Int64
	pendingFailed      atomic.Int64
	sweepProbed        atomic.Int64
	sweepSkipped       atomic.Int64
	measure            func(context.Context, nodespec.NodeSpec, string, canary.Target, time.Duration, int64) canary.Result
}

func New(cfg config.ControllerConfig) (*App, error) {
	if cfg.StaleAfterSeconds == 0 {
		cfg.StaleAfterSeconds = 26 * 3600
	}
	if cfg.Canary.IntervalSeconds == 0 {
		cfg.Canary.IntervalSeconds = 300
	}
	if cfg.Canary.TimeoutSeconds == 0 {
		cfg.Canary.TimeoutSeconds = 8
	}
	if cfg.Canary.Target == "" {
		cfg.Canary.Target = "1.1.1.1:80"
	}
	if cfg.Canary.TopK == 0 {
		cfg.Canary.TopK = 3
	}
	if cfg.Canary.QualityBytes == 0 {
		cfg.Canary.QualityBytes = 2 * 1024 * 1024
	}
	if cfg.Canary.QualityIntervalSeconds == 0 {
		cfg.Canary.QualityIntervalSeconds = 1800
	}
	if cfg.Canary.SweepConcurrency == 0 {
		cfg.Canary.SweepConcurrency = 2
	}
	if cfg.Canary.SweepBudgetSeconds == 0 {
		// Finish well inside the ticker so sweeps do not queue behind each other.
		cfg.Canary.SweepBudgetSeconds = cfg.Canary.IntervalSeconds * 2 / 3
		if cfg.Canary.SweepBudgetSeconds < 30 {
			cfg.Canary.SweepBudgetSeconds = 30
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	store, err := storage.New(cfg.DataDir, 0)
	if err != nil {
		return nil, err
	}
	upload, err := config.ReadToken(cfg.UploadTokenFile)
	if err != nil {
		return nil, err
	}
	probe, err := config.ReadToken(cfg.ProbeTokenFile)
	if err != nil {
		return nil, err
	}
	uploadTokens, err := readTokenSet(cfg.UploadTokenFiles)
	if err != nil {
		return nil, err
	}
	probeTokens, err := readTokenSet(cfg.ProbeTokenFiles)
	if err != nil {
		return nil, err
	}
	admin, err := config.ReadToken(cfg.AdminTokenFile)
	if err != nil {
		return nil, err
	}
	status, err := config.ReadToken(cfg.StatusTokenFile)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, network := range cfg.AllowedNetworks {
		allowed[network] = true
	}
	allowedVPS := map[string]bool{}
	for _, vpsID := range cfg.VPSIDs {
		allowedVPS[vpsID] = true
	}
	engine := policy.New(store, cfg.Policy, nil)
	projector := projection.New(store, cfg.TemplatesDir, nil)
	if err := projector.ValidateTemplates(cfg.VPSIDs); err != nil {
		return nil, err
	}
	ingestService, err := ingest.New(store, 5*time.Minute)
	if err != nil {
		return nil, err
	}
	app := &App{
		Config: cfg, Store: store,
		Policy: engine, Projector: projector,
		Observer:    &observer.Observer{Store: store, Policy: engine, Version: build.Version, StaleAfter: time.Duration(cfg.StaleAfterSeconds) * time.Second},
		Ingest:      ingestService,
		UploadToken: upload, ProbeToken: probe, AdminToken: admin, StatusToken: status,
		UploadTokens: uploadTokens, ProbeTokens: probeTokens,
		SubscriptionTokens: cfg.SubscriptionTokens, AllowedNetworks: allowed, AllowedVPSs: allowedVPS,
		locks: map[string]*sync.Mutex{}, measure: canary.Measure,
	}
	if err := app.RecoverPending(); err != nil {
		return nil, err
	}
	if cfg.Canary.Enabled {
		target, err := canary.ParseTarget(cfg.Canary.Target)
		if err != nil {
			return nil, err
		}
		app.canaryTarget = target
		if cfg.Canary.QualityTarget != "" {
			qualityTarget, err := canary.ParseTarget(cfg.Canary.QualityTarget)
			if err != nil {
				return nil, err
			}
			app.qualityTarget = qualityTarget
		}
		nodes, err := app.loadCanaryNodes()
		if err != nil {
			// A template that does not expose exactly one VLESS XHTTP node cannot
			// support real-path probing. Refusing to start would brick otherwise
			// working installs, so degrade loudly instead - unless a real-path gate
			// was requested, in which case nothing could ever be promoted.
			if cfg.Policy.MinRealSpeedMbps > 0 {
				return nil, fmt.Errorf("min_real_speed_mbps needs a canary-capable template: %w", err)
			}
			log.Printf("real-path probing disabled: %v", err)
			app.CanaryDisabled = err.Error()
		} else {
			app.CanaryNodes = nodes
			app.startCanary()
		}
	}
	return app, nil
}

func (a *App) loadCanaryNodes() (map[string]nodespec.NodeSpec, error) {
	result := map[string]nodespec.NodeSpec{}
	for _, vpsID := range a.Config.VPSIDs {
		data, err := os.ReadFile(filepath.Join(a.Config.TemplatesDir, vpsID+".yaml"))
		if err != nil {
			return nil, err
		}
		_, nodes, err := nodespec.ParseNodes(data)
		if err != nil {
			return nil, err
		}
		var matches []nodespec.NodeSpec
		for _, node := range nodes {
			if node.Class == nodespec.CDNOK && node.Protocol == "vless" && node.Transport == "xhttp" {
				matches = append(matches, node)
			}
		}
		if len(matches) != 1 {
			return nil, fmt.Errorf("canary requires exactly one VLESS XHTTP node for %s", vpsID)
		}
		result[vpsID] = matches[0]
	}
	return result, nil
}

func (a *App) startCanary() {
	ctx, cancel := context.WithCancel(context.Background())
	a.canaryCancel = cancel
	a.canaryWG.Add(1)
	go func() {
		defer a.canaryWG.Done()
		a.runHealthSweep(ctx)
		if a.Config.Canary.QualityTarget != "" {
			a.runQualitySweep(ctx)
		}
		health := time.NewTicker(time.Duration(a.Config.Canary.IntervalSeconds) * time.Second)
		defer health.Stop()
		var quality *time.Ticker
		var qualityCh <-chan time.Time
		if a.Config.Canary.QualityTarget != "" {
			quality = time.NewTicker(time.Duration(a.Config.Canary.QualityIntervalSeconds) * time.Second)
			qualityCh = quality.C
			defer quality.Stop()
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-health.C:
				a.runHealthSweep(ctx)
			case <-qualityCh:
				a.runQualitySweep(ctx)
			}
		}
	}()
}

// runHealthSweep keeps the liveness signal fresh for failover: a real VLESS
// handshake per candidate, no bulk transfer.
func (a *App) runHealthSweep(ctx context.Context) {
	a.sweep(ctx, func() (canary.Target, int64) { return a.canaryTarget, 0 })
}

// runQualitySweep measures delivered throughput through the tunnel, which is
// the only number that reflects what the node will actually serve.
func (a *App) runQualitySweep(ctx context.Context) {
	a.sweep(ctx, func() (canary.Target, int64) { return a.qualityTarget, a.Config.Canary.QualityBytes })
}

// sweepResult reports what one sweep managed to do. Probed + Skipped always
// equals the number of jobs the sweep planned.
type sweepResult struct {
	Probed  int
	Skipped int
	Failed  int
}

// sweep probes candidates in parallel under a wall-clock budget. Serial probing
// tied the sweep length to the number of targets, so a controller with many
// networks could never finish before its own ticker fired again.
func (a *App) sweep(ctx context.Context, plan func() (canary.Target, int64)) sweepResult {
	refs, err := a.Store.ListStates()
	if err != nil {
		log.Printf("canary state scan failed: %v", err)
		return sweepResult{}
	}
	timeout := time.Duration(a.Config.Canary.TimeoutSeconds) * time.Second
	target, budget := plan()

	type job struct {
		ref  storage.StateRef
		node nodespec.NodeSpec
		ip   string
	}
	var jobs []job
	for _, ref := range refs {
		node, ok := a.CanaryNodes[ref.VPSID]
		if !ok {
			continue
		}
		for _, candidateIP := range a.qualityCandidates(ref) {
			jobs = append(jobs, job{ref: ref, node: node, ip: candidateIP})
		}
	}
	if len(jobs) == 0 {
		return sweepResult{}
	}

	limit := a.Config.Canary.SweepBudgetSeconds
	if limit <= 0 {
		limit = a.Config.Canary.IntervalSeconds
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(limit)*time.Second)
	defer cancel()

	workers := a.Config.Canary.SweepConcurrency
	if workers < 1 {
		workers = 1
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}
	var cursor atomic.Int64
	var probed, failed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				position := int(cursor.Add(1)) - 1
				if position >= len(jobs) {
					return
				}
				if runCtx.Err() != nil {
					return
				}
				item := jobs[position]
				result := a.measure(runCtx, item.node, item.ip, target, timeout, budget)
				if runCtx.Err() != nil && !result.Success {
					// The budget cut this probe short. That is not evidence about
					// the candidate, so it must not become a failure sample.
					continue
				}
				a.reportQuality(item.ref, item.ip, result, budget > 0)
				probed.Add(1)
				if !result.Success {
					failed.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	result := sweepResult{
		Probed: int(probed.Load()), Skipped: len(jobs) - int(probed.Load()), Failed: int(failed.Load()),
	}
	if result.Skipped > 0 {
		log.Printf("canary sweep budget exhausted: probed=%d skipped=%d failed=%d", result.Probed, result.Skipped, result.Failed)
	}
	a.sweepProbed.Add(int64(result.Probed))
	a.sweepSkipped.Add(int64(result.Skipped))
	return result
}

// qualityCandidates is the active IP plus the strongest current candidates. It
// deliberately ignores eligibility: before the first real-path sample exists no
// candidate is eligible, so an eligibility filter would never bootstrap.
func (a *App) qualityCandidates(ref storage.StateRef) []string {
	state, err := a.Policy.Status(ref.NetworkID, ref.VPSID)
	if err != nil {
		return nil
	}
	ranked, err := a.Policy.TopCandidates(ref.NetworkID, ref.VPSID, a.Config.Canary.TopK)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	result := make([]string, 0, len(ranked)+1)
	if state.ActiveIP != "" {
		result = append(result, state.ActiveIP)
		seen[state.ActiveIP] = true
	}
	for _, candidate := range ranked {
		if seen[candidate.IP] {
			continue
		}
		result = append(result, candidate.IP)
		seen[candidate.IP] = true
	}
	return result
}

func (a *App) reportQuality(ref storage.StateRef, candidateIP string, result canary.Result, withThroughput bool) {
	requestID, err := newProbeRequestID()
	if err != nil {
		return
	}
	throughput := 0.0
	if withThroughput {
		throughput = result.ThroughputMbps
	}
	payload := model.QualityResult{
		NetworkID: ref.NetworkID, VPSID: ref.VPSID, CandidateIP: candidateIP,
		Success: result.Success, HandshakeMS: result.HandshakeMS, TTFBMS: result.TTFBMS,
		ThroughputMbps: throughput, Bytes: result.Bytes, Stage: result.Stage, Error: result.Error,
		ObservedAt: time.Now().UTC(), RequestID: requestID,
	}
	if _, err := a.Quality(payload); err != nil {
		log.Printf("quality report failed: %v", err)
	}
}

func (a *App) Close() {
	if a.canaryCancel != nil {
		a.canaryCancel()
	}
	a.canaryWG.Wait()
}

func newProbeRequestID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return "canary-" + hex.EncodeToString(random[:]), nil
}

func (a *App) lockFor(networkID, vpsID string) *sync.Mutex {
	key := networkID + ":" + vpsID
	a.locksMu.Lock()
	defer a.locksMu.Unlock()
	lock := a.locks[key]
	if lock == nil {
		lock = &sync.Mutex{}
		a.locks[key] = lock
	}
	return lock
}

func (a *App) RecoverPending() error {
	pending, err := a.Policy.Pending()
	if err != nil {
		return err
	}
	for _, state := range pending {
		lock := a.lockFor(state.NetworkID, state.VPSID)
		lock.Lock()
		err := a.finishPending(state)
		lock.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// finishPendingForKey replays a leftover publication before new work touches the
// same key. Without it a failed projection leaves the state claiming one active
// IP while the published subscription still serves another, until a restart.
func (a *App) finishPendingForKey(networkID, vpsID string) error {
	state, err := a.Policy.Status(networkID, vpsID)
	if err != nil {
		return err
	}
	if state.Pending == nil {
		return nil
	}
	if err := a.finishPending(state); err != nil {
		a.pendingFailed.Add(1)
		return fmt.Errorf("replay pending %s: %w", state.Pending.Type, err)
	}
	a.pendingRetried.Add(1)
	return nil
}

func (a *App) finishPending(state *model.PolicyState) error {
	switch state.Pending.Type {
	case "publish":
		if _, err := a.Projector.Publish(state.Pending.Decision); err != nil {
			return err
		}
	case "rollback":
		// The decision version was incremented before the publish was attempted, so
		// it is the version this replay should produce.
		if _, err := a.Projector.Rollback(state.NetworkID, state.VPSID, state.Pending.Version, state.DecisionVersion); err != nil {
			return err
		}
	default:
		return errors.New("unknown pending action")
	}
	return a.Policy.MarkPendingDone(state.NetworkID, state.VPSID)
}

// readTokenSet loads per-network token files. Networks without an entry fall
// back to the single token, so existing single-tenant configs keep working.
func readTokenSet(files map[string]string) (map[string]string, error) {
	tokens := map[string]string{}
	for networkID, path := range files {
		token, err := config.ReadToken(path)
		if err != nil {
			return nil, fmt.Errorf("read token for %s: %w", networkID, err)
		}
		tokens[networkID] = token
	}
	return tokens, nil
}

// AuthorizeUpload reports whether this token may report for this network. A
// shared token lets any reporter write to any allowed network, so a deployment
// with more than one operator must bind tokens per network.
func (a *App) AuthorizeUpload(networkID, token string) bool {
	return a.authorize(a.UploadTokens, a.UploadToken, networkID, token)
}

// AuthorizeProbe is the same check for real-path samples.
func (a *App) AuthorizeProbe(networkID, token string) bool {
	return a.authorize(a.ProbeTokens, a.ProbeToken, networkID, token)
}

func (a *App) authorize(perNetwork map[string]string, fallback, networkID, token string) bool {
	if token == "" {
		return false
	}
	if expected, ok := perNetwork[networkID]; ok {
		return TokenEqual(token, expected)
	}
	return TokenEqual(token, fallback)
}
func TokenEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (a *App) Measurement(raw model.Measurement) (map[string]any, error) {
	if len(a.AllowedNetworks) > 0 && !a.AllowedNetworks[raw.NetworkID] {
		return nil, errors.New("network not allowed")
	}
	if len(a.AllowedVPSs) > 0 && !a.AllowedVPSs[raw.VPSID] {
		return nil, errors.New("vps not allowed")
	}
	lock := a.lockFor(raw.NetworkID, raw.VPSID)
	lock.Lock()
	defer lock.Unlock()
	if err := a.finishPendingForKey(raw.NetworkID, raw.VPSID); err != nil {
		return nil, err
	}
	measurement, err := a.Ingest.Measurement(raw)
	if err != nil {
		return nil, err
	}
	decision, err := a.Policy.Observe(measurement)
	if err != nil {
		return nil, err
	}
	return a.publishDecision(decision, measurement.NetworkID, measurement.VPSID)
}

// Quality records a real-path sample: handshake latency, TTFB and delivered
// throughput measured through the tunnel rather than against the edge.
func (a *App) Quality(raw model.QualityResult) (map[string]any, error) {
	if len(a.AllowedNetworks) > 0 && !a.AllowedNetworks[raw.NetworkID] {
		return nil, errors.New("network not allowed")
	}
	if len(a.AllowedVPSs) > 0 && !a.AllowedVPSs[raw.VPSID] {
		return nil, errors.New("vps not allowed")
	}
	lock := a.lockFor(raw.NetworkID, raw.VPSID)
	lock.Lock()
	defer lock.Unlock()
	if err := a.finishPendingForKey(raw.NetworkID, raw.VPSID); err != nil {
		return nil, err
	}
	quality, err := a.Ingest.Quality(raw)
	if err != nil {
		return nil, err
	}
	decision, err := a.Policy.ObserveQuality(quality)
	if err != nil {
		return nil, err
	}
	return a.publishDecision(decision, quality.NetworkID, quality.VPSID)
}

func (a *App) publishDecision(decision *model.PolicyDecision, networkID, vpsID string) (map[string]any, error) {
	var subscriptions []model.SubscriptionMeta
	var decisionObj any
	if decision != nil {
		decisionObj = decision
		meta, err := a.Projector.Publish(decision)
		if err != nil {
			return nil, err
		}
		if err := a.Policy.MarkPendingDone(networkID, vpsID); err != nil {
			return nil, err
		}
		subscriptions = append(subscriptions, meta)
	}
	return map[string]any{"accepted": true, "decision": decisionObj, "subscriptions": subscriptions}, nil
}

func (a *App) Subscription(networkID, vpsID, token string) ([]byte, model.SubscriptionMeta, error) {
	if !model.ValidID(networkID) || !model.ValidID(vpsID) {
		return nil, model.SubscriptionMeta{}, errors.New("invalid subscription")
	}
	expected := a.SubscriptionTokens[networkID+":"+vpsID]
	if expected == "" || !TokenEqual(token, expected) {
		return nil, model.SubscriptionMeta{}, errors.New("invalid subscription token")
	}
	return a.Projector.Current(networkID, vpsID)
}

func (a *App) Status(token string) (map[string]any, error) {
	if !TokenEqual(token, a.StatusToken) {
		return nil, errors.New("invalid status token")
	}
	snapshot, err := a.Observer.Snapshot()
	if err != nil {
		return nil, err
	}
	snapshot["profile"] = a.Config.Profile
	snapshot["canary"] = map[string]any{
		"enabled": a.Config.Canary.Enabled, "active": len(a.CanaryNodes) > 0,
		"disabled_reason": a.CanaryDisabled,
	}
	snapshot["pending_recovery"] = map[string]any{
		"retried": a.pendingRetried.Load(), "failed": a.pendingFailed.Load(),
	}
	snapshot["sweeps"] = map[string]any{
		"probed": a.sweepProbed.Load(), "skipped": a.sweepSkipped.Load(),
		"concurrency": a.Config.Canary.SweepConcurrency, "budget_seconds": a.Config.Canary.SweepBudgetSeconds,
	}
	return snapshot, nil
}

func (a *App) Rollback(token string, networkID, vpsID string, version int) (model.SubscriptionMeta, error) {
	if !TokenEqual(token, a.AdminToken) {
		return model.SubscriptionMeta{}, errors.New("invalid admin token")
	}
	if !model.ValidID(networkID) || !model.ValidID(vpsID) {
		return model.SubscriptionMeta{}, errors.New("invalid rollback target")
	}
	lock := a.lockFor(networkID, vpsID)
	lock.Lock()
	defer lock.Unlock()
	if err := a.finishPendingForKey(networkID, vpsID); err != nil {
		return model.SubscriptionMeta{}, err
	}
	target, err := a.Projector.VersionMeta(networkID, vpsID, version)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	if err := a.Policy.PrepareRollback(networkID, vpsID, version, target.PreferredIP); err != nil {
		return model.SubscriptionMeta{}, err
	}
	state, err := a.Policy.Status(networkID, vpsID)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	meta, err := a.Projector.Rollback(networkID, vpsID, version, state.DecisionVersion)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	if err := a.Policy.MarkPendingDone(networkID, vpsID); err != nil {
		return model.SubscriptionMeta{}, err
	}
	return meta, nil
}

func (a *App) Republish(token string, networkID, vpsID string) (model.SubscriptionMeta, error) {
	if !TokenEqual(token, a.AdminToken) {
		return model.SubscriptionMeta{}, errors.New("invalid admin token")
	}
	if err := a.validateTarget(networkID, vpsID); err != nil {
		return model.SubscriptionMeta{}, err
	}
	lock := a.lockFor(networkID, vpsID)
	lock.Lock()
	defer lock.Unlock()
	if err := a.finishPendingForKey(networkID, vpsID); err != nil {
		return model.SubscriptionMeta{}, err
	}
	decision, err := a.Policy.Republish(networkID, vpsID)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	meta, err := a.Projector.Publish(decision)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	if err := a.Policy.MarkPendingDone(networkID, vpsID); err != nil {
		return model.SubscriptionMeta{}, err
	}
	return meta, nil
}

func (a *App) Pause(token string, networkID, vpsID string) error {
	if !TokenEqual(token, a.AdminToken) {
		return errors.New("invalid admin token")
	}
	if err := a.validateTarget(networkID, vpsID); err != nil {
		return err
	}
	lock := a.lockFor(networkID, vpsID)
	lock.Lock()
	defer lock.Unlock()
	return a.Policy.Pause(networkID, vpsID)
}

func (a *App) Pin(token string, networkID, vpsID, ip string) (model.SubscriptionMeta, error) {
	if !TokenEqual(token, a.AdminToken) {
		return model.SubscriptionMeta{}, errors.New("invalid admin token")
	}
	if err := a.validateTarget(networkID, vpsID); err != nil {
		return model.SubscriptionMeta{}, err
	}
	lock := a.lockFor(networkID, vpsID)
	lock.Lock()
	defer lock.Unlock()
	if err := a.finishPendingForKey(networkID, vpsID); err != nil {
		return model.SubscriptionMeta{}, err
	}
	decision, err := a.Policy.Pin(networkID, vpsID, ip)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	meta, err := a.Projector.Publish(decision)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	if err := a.Policy.MarkPendingDone(networkID, vpsID); err != nil {
		return model.SubscriptionMeta{}, err
	}
	return meta, nil
}

func (a *App) validateTarget(networkID, vpsID string) error {
	if !model.ValidID(networkID) || !model.ValidID(vpsID) {
		return errors.New("invalid target")
	}
	if len(a.AllowedNetworks) > 0 && !a.AllowedNetworks[networkID] {
		return errors.New("network not allowed")
	}
	if len(a.AllowedVPSs) > 0 && !a.AllowedVPSs[vpsID] {
		return errors.New("vps not allowed")
	}
	return nil
}

func (a *App) Resume(token string, networkID, vpsID string) error {
	if !TokenEqual(token, a.AdminToken) {
		return errors.New("invalid admin token")
	}
	if err := a.validateTarget(networkID, vpsID); err != nil {
		return err
	}
	lock := a.lockFor(networkID, vpsID)
	lock.Lock()
	defer lock.Unlock()
	return a.Policy.Resume(networkID, vpsID)
}
