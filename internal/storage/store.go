package storage

import (
	"bufio"
	"cdnmesh/internal/model"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Store struct {
	Root          string
	MaxJSONLBytes int64
	mu            sync.Mutex
}

func New(root string, maxJSONLBytes int64) (*Store, error) {
	if maxJSONLBytes <= 0 {
		maxJSONLBytes = 5 * 1024 * 1024
	}
	s := &Store{Root: root, MaxJSONLBytes: maxJSONLBytes}
	for _, dir := range []string{"state", "subscriptions", "logs"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func (s *Store) WriteJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	return atomicWrite(path, data, 0o600)
}

func (s *Store) ReadJSON(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

func (s *Store) AppendJSONL(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(s.Root, "logs", name+".jsonl")
	s.mu.Lock()
	defer s.mu.Unlock()
	if info, err := os.Stat(path); err == nil && info.Size() >= s.MaxJSONLBytes {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func (s *Store) ReadJSONL(name string, limit int) ([]json.RawMessage, error) {
	path := filepath.Join(s.Root, "logs", name+".jsonl")
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limit > 0 && len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	result := make([]json.RawMessage, 0, len(lines))
	for _, line := range lines {
		result = append(result, json.RawMessage(line))
	}
	return result, scanner.Err()
}

type StateRef struct {
	NetworkID string
	VPSID     string
}

func (s *Store) SeenPath() string {
	return filepath.Join(s.Root, "seen.json")
}

func (s *Store) StatePath(networkID, vpsID string) string {
	return filepath.Join(s.Root, "state", networkID, vpsID+".json")
}

func (s *Store) SaveState(networkID, vpsID string, state any) error {
	return s.WriteJSON(s.StatePath(networkID, vpsID), state)
}

func (s *Store) LoadState(networkID, vpsID string, target any) error {
	return s.ReadJSON(s.StatePath(networkID, vpsID), target)
}

func (s *Store) ListStates() ([]StateRef, error) {
	root := filepath.Join(s.Root, "state")
	networks, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var result []StateRef
	for _, network := range networks {
		if !network.IsDir() {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(root, network.Name()))
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.IsDir() && filepath.Ext(entry.Name()) == ".json" {
				result = append(result, StateRef{NetworkID: network.Name(), VPSID: entry.Name()[:len(entry.Name())-len(".json")]})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].NetworkID == result[j].NetworkID {
			return result[i].VPSID < result[j].VPSID
		}
		return result[i].NetworkID < result[j].NetworkID
	})
	return result, nil
}

func (s *Store) ListNetworks() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.Root, "state"))
	if err != nil {
		return nil, err
	}
	var result []string
	for _, entry := range entries {
		if entry.IsDir() {
			result = append(result, entry.Name())
		}
	}
	sort.Strings(result)
	return result, nil
}

func (s *Store) SubscriptionDir(networkID, vpsID string) string {
	return filepath.Join(s.Root, "subscriptions", networkID, vpsID)
}

func (s *Store) VersionPath(networkID, vpsID string, version int) string {
	return filepath.Join(s.SubscriptionDir(networkID, vpsID), fmt.Sprintf("v-%d.yaml", version))
}

func (s *Store) VersionMetaPath(networkID, vpsID string, version int) string {
	return filepath.Join(s.SubscriptionDir(networkID, vpsID), fmt.Sprintf("v-%d.json", version))
}

func (s *Store) CurrentPath(networkID, vpsID string) string {
	return filepath.Join(s.SubscriptionDir(networkID, vpsID), "current.yaml")
}

func (s *Store) CurrentMetaPath(networkID, vpsID string) string {
	return filepath.Join(s.SubscriptionDir(networkID, vpsID), "current.json")
}

func (s *Store) WriteSubscription(networkID, vpsID string, version int, content []byte, meta any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := atomicWrite(s.VersionPath(networkID, vpsID, version), content, 0o600); err != nil {
		return err
	}
	metaData, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	metaData = append(metaData, '\n')
	if err := atomicWrite(s.VersionMetaPath(networkID, vpsID, version), metaData, 0o600); err != nil {
		return err
	}
	if err := atomicWrite(s.CurrentPath(networkID, vpsID), content, 0o600); err != nil {
		return err
	}
	return atomicWrite(s.CurrentMetaPath(networkID, vpsID), metaData, 0o600)
}

// PruneVersions keeps the newest `keep` published versions of a subscription and
// removes the rest, so the data directory does not grow without bound.
func (s *Store) PruneVersions(networkID, vpsID string, keep int) error {
	if keep < 1 {
		return nil
	}
	dir := s.SubscriptionDir(networkID, vpsID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	type version struct {
		number int
		base   string
	}
	var versions []version
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "v-") || !strings.HasSuffix(name, ".yaml") {
			continue
		}
		number, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(name, "v-"), ".yaml"))
		if err != nil {
			continue
		}
		versions = append(versions, version{number: number, base: strings.TrimSuffix(name, ".yaml")})
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i].number > versions[j].number })
	s.mu.Lock()
	defer s.mu.Unlock()
	for index, item := range versions {
		if index < keep {
			continue
		}
		_ = os.Remove(filepath.Join(dir, item.base+".yaml"))
		_ = os.Remove(filepath.Join(dir, item.base+".json"))
	}
	return nil
}
func (s *Store) ReadSubscription(networkID, vpsID string) ([]byte, model.SubscriptionMeta, error) {
	content, err := os.ReadFile(s.CurrentPath(networkID, vpsID))
	if err != nil {
		return nil, model.SubscriptionMeta{}, err
	}
	var meta model.SubscriptionMeta
	if err := s.ReadJSON(s.CurrentMetaPath(networkID, vpsID), &meta); err != nil {
		return nil, meta, err
	}
	return content, meta, nil
}

func (s *Store) Health() map[string]any {
	networks, _ := s.ListNetworks()
	subs, _ := filepath.Glob(filepath.Join(s.Root, "subscriptions", "*", "*", "current.yaml"))
	return map[string]any{
		"ok":            true,
		"root":          s.Root,
		"networks":      len(networks),
		"subscriptions": len(subs),
		"checked_at":    time.Now().UTC(),
	}
}

func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}
