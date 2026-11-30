package ingest

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"cdnmesh/internal/cfnet"
	"cdnmesh/internal/model"
	"cdnmesh/internal/storage"
)

var (
	ErrRateLimit = errors.New("rate limit")
	ErrReplay    = errors.New("duplicate request_id")
)

type TokenBucket struct {
	mu       sync.Mutex
	capacity float64
	refill   float64
	tokens   float64
	updated  time.Time
}

func NewTokenBucket(capacity int, refillPerSecond float64) *TokenBucket {
	return &TokenBucket{capacity: float64(capacity), refill: refillPerSecond, tokens: float64(capacity), updated: time.Now()}
}

func (b *TokenBucket) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += now.Sub(b.updated).Seconds() * b.refill
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	b.updated = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type Service struct {
	Store        *storage.Store
	MaxClockSkew time.Duration
	Rate         *TokenBucket
	mu           sync.Mutex
	seen         map[string]time.Time
}

func New(store *storage.Store, skew time.Duration) (*Service, error) {
	s := &Service{Store: store, MaxClockSkew: skew, Rate: NewTokenBucket(60, 1), seen: map[string]time.Time{}}
	if err := store.ReadJSON(store.SeenPath(), &s.seen); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	return s, nil
}

func (s *Service) acceptRequest(requestID string, observedAt time.Time) error {
	if !s.Rate.Allow() {
		return ErrRateLimit
	}
	if delta := time.Since(observedAt); delta > s.MaxClockSkew || delta < -s.MaxClockSkew {
		return errors.New("timestamp is stale or in the future")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for id, at := range s.seen {
		if now.Sub(at) > 2*s.MaxClockSkew {
			delete(s.seen, id)
		}
	}
	if _, exists := s.seen[requestID]; exists {
		return ErrReplay
	}
	s.seen[requestID] = now
	if err := s.Store.WriteJSON(s.Store.SeenPath(), s.seen); err != nil {
		delete(s.seen, requestID)
		return err
	}
	return nil
}

func (s *Service) Measurement(raw model.Measurement) (model.Measurement, error) {
	if err := raw.Validate(); err != nil {
		return raw, err
	}
	ip := net.ParseIP(raw.CandidateIP)
	if !cfnet.IsCloudflare(ip) {
		return raw, errors.New("candidate is not a Cloudflare address")
	}
	if err := s.acceptRequest(raw.RequestID, raw.ObservedAt); err != nil {
		return raw, err
	}
	if err := s.Store.AppendJSONL("measurements", raw); err != nil {
		return raw, err
	}
	return raw, nil
}

// Quality accepts a real-path sample (handshake, TTFB, tunnel throughput).
func (s *Service) Quality(raw model.QualityResult) (model.QualityResult, error) {
	if err := raw.Validate(); err != nil {
		return raw, err
	}
	ip := net.ParseIP(raw.CandidateIP)
	if !cfnet.IsCloudflare(ip) {
		return raw, errors.New("candidate is not a Cloudflare address")
	}
	if err := s.acceptRequest(raw.RequestID, raw.ObservedAt); err != nil {
		return raw, err
	}
	if err := s.Store.AppendJSONL("quality", raw); err != nil {
		return raw, err
	}
	return raw, nil
}
