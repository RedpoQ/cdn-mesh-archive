package projection

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cdnmesh/internal/model"
	"cdnmesh/internal/storage"
)

func TestPublishAndRollback(t *testing.T) {
	root := t.TempDir()
	templates := filepath.Join(root, "templates")
	_ = os.MkdirAll(templates, 0o750)
	_ = os.WriteFile(filepath.Join(templates, "sj.yaml"), []byte("proxies:\n- name: XHTTP\n  server: __PREFERRED_IP__\n  version: __VERSION__\n"), 0o600)
	store, _ := storage.New(filepath.Join(root, "data"), 0)
	p := New(store, templates, nil)
	d1 := &model.PolicyDecision{NetworkID: "mobile-home", VPSID: "sj", SelectedIP: "104.21.74.239", Version: 1, CreatedAt: time.Now().UTC()}
	d2 := &model.PolicyDecision{NetworkID: "mobile-home", VPSID: "sj", SelectedIP: "172.66.196.31", Version: 2, CreatedAt: time.Now().UTC()}
	if _, err := p.Publish(d1); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Publish(d2); err != nil {
		t.Fatal(err)
	}
	content, meta, err := p.Current("mobile-home", "sj")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(content, []byte("172.66.196.31")) || meta.Version != 2 {
		t.Fatal("wrong current subscription")
	}
	sum := sha256.Sum256(content)
	if meta.ContentHash != hex.EncodeToString(sum[:]) {
		t.Fatal("hash mismatch")
	}
	if _, err := p.Rollback("mobile-home", "sj", 1, 3); err != nil {
		t.Fatal(err)
	}
	content, meta, _ = p.Current("mobile-home", "sj")
	if !bytes.Contains(content, []byte("104.21.74.239")) || meta.Version != 3 {
		t.Fatal("rollback should publish a new version")
	}
	if meta.RollbackOf == nil || *meta.RollbackOf != 1 {
		t.Fatalf("rollback should record its source, got %v", meta.RollbackOf)
	}
	source, err := p.VersionMeta("mobile-home", "sj", 1)
	if err != nil {
		t.Fatal(err)
	}
	if source.RollbackOf != nil || source.Version != 1 {
		t.Fatalf("source version was modified: %+v", source)
	}
	if _, err := os.Stat(p.Store.VersionPath("mobile-home", "sj", 3)); err != nil {
		t.Fatalf("rollback version file missing: %v", err)
	}
}

// The same content under a new decision version must still produce a version
// file, otherwise state and subscription disagree about what exists.
func TestUnchangedContentStillPublishesAVersion(t *testing.T) {
	root := t.TempDir()
	templates := filepath.Join(root, "templates")
	_ = os.MkdirAll(templates, 0o750)
	_ = os.WriteFile(filepath.Join(templates, "sj.yaml"), []byte("server: __PREFERRED_IP__\n"), 0o600)
	store, _ := storage.New(filepath.Join(root, "data"), 0)
	p := New(store, templates, nil)

	first := &model.PolicyDecision{NetworkID: "mobile-home", VPSID: "sj", SelectedIP: "104.21.74.239", Version: 1}
	second := &model.PolicyDecision{NetworkID: "mobile-home", VPSID: "sj", SelectedIP: "104.21.74.239", Version: 2}
	if _, err := p.Publish(first); err != nil {
		t.Fatal(err)
	}
	meta, err := p.Publish(second)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Version != 2 {
		t.Fatalf("published version %d, want 2", meta.Version)
	}
	if _, err := p.VersionMeta("mobile-home", "sj", 2); err != nil {
		t.Fatalf("version 2 has no metadata: %v", err)
	}
	if _, err := os.Stat(p.Store.VersionPath("mobile-home", "sj", 2)); err != nil {
		t.Fatalf("version 2 has no content: %v", err)
	}
}

// History must stay bounded.
func TestVersionHistoryIsPruned(t *testing.T) {
	root := t.TempDir()
	templates := filepath.Join(root, "templates")
	_ = os.MkdirAll(templates, 0o750)
	_ = os.WriteFile(filepath.Join(templates, "sj.yaml"), []byte("server: __PREFERRED_IP__\n"), 0o600)
	store, _ := storage.New(filepath.Join(root, "data"), 0)
	p := New(store, templates, nil)

	total := historyDepth + 5
	for version := 1; version <= total; version++ {
		decision := &model.PolicyDecision{NetworkID: "mobile-home", VPSID: "sj", SelectedIP: "104.21.74.239", Version: version}
		if _, err := p.Publish(decision); err != nil {
			t.Fatal(err)
		}
	}
	for version := 1; version <= total; version++ {
		_, err := os.Stat(p.Store.VersionPath("mobile-home", "sj", version))
		shouldExist := version > total-historyDepth
		if shouldExist && err != nil {
			t.Fatalf("version %d should be kept: %v", version, err)
		}
		if !shouldExist && err == nil {
			t.Fatalf("version %d should have been pruned", version)
		}
	}
	if _, _, err := p.Current("mobile-home", "sj"); err != nil {
		t.Fatalf("pruning broke the current subscription: %v", err)
	}
}
