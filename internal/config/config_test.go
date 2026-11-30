package config

import (
	"path/filepath"
	"testing"
)

// The shipped example must stay loadable: schema drift here breaks deployment
// before anyone notices.
func TestExampleControllerConfigLoads(t *testing.T) {
	cfg, err := LoadController(filepath.Join("..", "..", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.MinRealSpeedMbps > 0 && (!cfg.Canary.Enabled || cfg.Canary.QualityTarget == "") {
		t.Fatal("example config requests a real-path gate without enabling measurement")
	}
	if cfg.Policy.SampleWindow < cfg.Policy.PromoteAfter+1 {
		t.Fatal("example sample_window cannot hold a promotion window")
	}
	if cfg.Canary.QualityIntervalSeconds < cfg.Canary.IntervalSeconds {
		t.Fatal("example quality interval is shorter than the liveness interval")
	}
}
