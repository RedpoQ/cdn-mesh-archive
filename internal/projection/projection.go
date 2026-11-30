package projection

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"cdnmesh/internal/model"
	"cdnmesh/internal/storage"
)

var ErrNotFound = errors.New("subscription not found")

// historyDepth is how many published versions are kept per subscription.
const historyDepth = 10

type Projector struct {
	Store        *storage.Store
	TemplatesDir string
	Now          func() time.Time
}

func New(store *storage.Store, templatesDir string, now func() time.Time) *Projector {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Projector{Store: store, TemplatesDir: templatesDir, Now: now}
}

func (p *Projector) template(vpsID string) ([]byte, error) {
	if !model.ValidID(vpsID) {
		return nil, errors.New("invalid vps_id")
	}
	data, err := os.ReadFile(filepath.Join(p.TemplatesDir, vpsID+".yaml"))
	if err != nil {
		return nil, fmt.Errorf("read template %s: %w", vpsID, err)
	}
	if !bytes.Contains(data, []byte("__PREFERRED_IP__")) {
		return nil, fmt.Errorf("template %s missing preferred IP placeholder", vpsID)
	}
	return data, nil
}

func (p *Projector) ValidateTemplates(vpsIDs []string) error {
	for _, vpsID := range vpsIDs {
		if _, err := p.template(vpsID); err != nil {
			return err
		}
	}
	return nil
}

func (p *Projector) Publish(decision *model.PolicyDecision) (model.SubscriptionMeta, error) {
	if decision == nil || !model.ValidID(decision.NetworkID) || !model.ValidID(decision.VPSID) || decision.Version < 1 {
		return model.SubscriptionMeta{}, errors.New("invalid policy decision")
	}
	template, err := p.template(decision.VPSID)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	content := bytes.ReplaceAll(template, []byte("__PREFERRED_IP__"), []byte(decision.SelectedIP))
	content = bytes.ReplaceAll(content, []byte("__VERSION__"), []byte(fmt.Sprint(decision.Version)))
	sum := sha256.Sum256(content)
	hash := hex.EncodeToString(sum[:])
	// Always write. Returning early on an unchanged hash kept the served content
	// identical but skipped the version file, so decision_version and the
	// published version drifted apart and rollback --version N could not find a
	// version that the state claimed existed.
	meta := model.SubscriptionMeta{
		NetworkID: decision.NetworkID, VPSID: decision.VPSID, Version: decision.Version,
		PreferredIP: decision.SelectedIP, ContentHash: hash,
		Path: p.Store.CurrentPath(decision.NetworkID, decision.VPSID), CreatedAt: p.Now(),
	}
	if err := p.Store.WriteSubscription(decision.NetworkID, decision.VPSID, decision.Version, content, meta); err != nil {
		return model.SubscriptionMeta{}, err
	}
	p.prune(decision.NetworkID, decision.VPSID)
	return meta, nil
}

func (p *Projector) Current(networkID, vpsID string) ([]byte, model.SubscriptionMeta, error) {
	if !model.ValidID(networkID) || !model.ValidID(vpsID) {
		return nil, model.SubscriptionMeta{}, ErrNotFound
	}
	content, meta, err := p.Store.ReadSubscription(networkID, vpsID)
	if err != nil {
		return nil, meta, ErrNotFound
	}
	sum := sha256.Sum256(content)
	if hex.EncodeToString(sum[:]) != meta.ContentHash {
		content, err = os.ReadFile(p.Store.VersionPath(networkID, vpsID, meta.Version))
		if err != nil {
			return nil, meta, errors.New("current subscription is inconsistent")
		}
	}
	return content, meta, nil
}

func (p *Projector) VersionMeta(networkID, vpsID string, version int) (model.SubscriptionMeta, error) {
	if !model.ValidID(networkID) || !model.ValidID(vpsID) || version < 1 {
		return model.SubscriptionMeta{}, ErrNotFound
	}
	var meta model.SubscriptionMeta
	if err := p.Store.ReadJSON(p.Store.VersionMetaPath(networkID, vpsID, version), &meta); err != nil {
		if os.IsNotExist(err) {
			return meta, ErrNotFound
		}
		return meta, err
	}
	return meta, nil
}

// Rollback republishes the content of source as a new version. The source keeps
// its own metadata: overwriting it made v-N claim it was a rollback of itself and
// destroyed the original record.
func (p *Projector) Rollback(networkID, vpsID string, source, version int) (model.SubscriptionMeta, error) {
	if !model.ValidID(networkID) || !model.ValidID(vpsID) || source < 1 || version < 1 {
		return model.SubscriptionMeta{}, ErrNotFound
	}
	content, err := os.ReadFile(p.Store.VersionPath(networkID, vpsID, source))
	if err != nil {
		return model.SubscriptionMeta{}, ErrNotFound
	}
	original, err := p.VersionMeta(networkID, vpsID, source)
	if err != nil {
		return model.SubscriptionMeta{}, err
	}
	sum := sha256.Sum256(content)
	meta := original
	meta.Version = version
	meta.Path = p.Store.CurrentPath(networkID, vpsID)
	meta.CreatedAt = p.Now()
	meta.ContentHash = hex.EncodeToString(sum[:])
	meta.RollbackOf = &source
	if err := p.Store.WriteSubscription(networkID, vpsID, version, content, meta); err != nil {
		return model.SubscriptionMeta{}, err
	}
	p.prune(networkID, vpsID)
	_ = p.Store.AppendJSONL("decisions", map[string]any{
		"network_id": networkID, "vps_id": vpsID, "action": "manual_rollback",
		"version": version, "source_version": source, "created_at": p.Now(),
	})
	return meta, nil
}

// prune keeps the newest history entries. Unbounded version files slowly fill the
// data directory on a long-running controller.
func (p *Projector) prune(networkID, vpsID string) {
	if err := p.Store.PruneVersions(networkID, vpsID, historyDepth); err != nil {
		return
	}
}
