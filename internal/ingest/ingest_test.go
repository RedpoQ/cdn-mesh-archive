package ingest

import (
	"errors"
	"testing"
	"time"

	"cdnmesh/internal/model"
	"cdnmesh/internal/storage"
)

func TestMeasurementValidationAndReplay(t *testing.T) {
	store, _ := storage.New(t.TempDir(), 0)
	svc, err := New(store, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	good := model.Measurement{NetworkID: "mobile-home", VPSID: "sj", CandidateIP: "104.21.74.239", SpeedMbps: 5, LatencyMS: 100, ObservedAt: time.Now().UTC(), RequestID: "request-0001"}
	if _, err := svc.Measurement(good); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Measurement(good); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay rejection, got %v", err)
	}
	good.CandidateIP = "8.8.8.8"
	good.RequestID = "request-0002"
	if _, err := svc.Measurement(good); err == nil {
		t.Fatal("accepted non-Cloudflare IP")
	}
	good.CandidateIP = "104.21.74.239"
	good.RequestID = "request-0003"
	good.ObservedAt = time.Now().UTC().Add(-time.Hour)
	if _, err := svc.Measurement(good); err == nil {
		t.Fatal("accepted stale measurement")
	}
}

func TestQualityValidationAndReplay(t *testing.T) {
	store, _ := storage.New(t.TempDir(), 0)
	svc, err := New(store, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	good := model.QualityResult{
		NetworkID: "mobile-home", VPSID: "sj", CandidateIP: "104.21.74.239",
		Success: true, HandshakeMS: 24, TTFBMS: 61, ThroughputMbps: 18.5, Bytes: 1 << 20,
		ObservedAt: time.Now().UTC(), RequestID: "quality-0001",
	}
	if _, err := svc.Quality(good); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Quality(good); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay rejection, got %v", err)
	}
	good.RequestID = "quality-0002"
	good.CandidateIP = "8.8.8.8"
	if _, err := svc.Quality(good); err == nil {
		t.Fatal("accepted non-Cloudflare IP")
	}
	good.CandidateIP = "104.21.74.239"
	good.RequestID = "quality-0003"
	good.ThroughputMbps = -1
	if _, err := svc.Quality(good); err == nil {
		t.Fatal("accepted negative throughput")
	}
}
