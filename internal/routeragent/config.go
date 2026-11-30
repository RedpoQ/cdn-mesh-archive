package routeragent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"cdnmesh/internal/model"
	"cdnmesh/internal/profile"
)

type ScanConfig struct {
	Threads       int     `json:"threads"`
	Pings         int     `json:"pings"`
	DownloadCount int     `json:"download_count"`
	DownloadSecs  int     `json:"download_secs"`
	Port          int     `json:"port"`
	URL           string  `json:"url"`
	MaxLoss       float64 `json:"max_loss"`
	MinSpeed      float64 `json:"min_speed"`
	TimeoutSecs   int     `json:"timeout_secs"`
}

// CheckConfig bounds the cheap path check that runs between scans. It exists so
// a latency regression is noticed in hours instead of at the next full scan.
type CheckConfig struct {
	Enabled         bool   `json:"enabled"`
	IntervalMinutes int    `json:"interval_minutes"`
	MaxIPs          int    `json:"max_ips"`
	Concurrency     int    `json:"concurrency"`
	TimeoutSeconds  int    `json:"timeout_seconds"`
	Host            string `json:"host"`
}

type Config struct {
	Profile         string              `json:"profile"`
	NetworkID       string              `json:"network_id"`
	VPSIDs          []string            `json:"vps_ids"`
	Endpoint        string              `json:"endpoint"`
	QualityEndpoint string              `json:"quality_endpoint"`
	TokenFile       string              `json:"token_file"`
	ProbeTokenFile  string              `json:"probe_token_file"`
	CFSTBinary      string              `json:"cfst_binary"`
	CIDRFile        string              `json:"cidr_file"`
	ResultFile      string              `json:"result_file"`
	SeedFile        string              `json:"seed_file"`
	TopN            int                 `json:"top_n"`
	MaxCandidates   int                 `json:"max_candidates"`
	ValidateHosts   map[string][]string `json:"validate_hosts"`
	AllowProxyRoute bool                `json:"allow_proxy_route"`
	Scan            ScanConfig          `json:"scan"`
	Check           CheckConfig         `json:"check"`
}

func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var head struct {
		Profile string `json:"profile"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return Config{}, err
	}
	tier, err := profile.Resolve(head.Profile)
	if err != nil {
		return Config{}, err
	}
	spec, err := profile.For(tier)
	if err != nil {
		return Config{}, err
	}
	// The tier pre-populates every cost-bearing field; the file then overrides.
	// The scan filters stay loose on purpose: they decide what is worth
	// reporting, while the Controller's policy decides what is worth using.
	cfg := Config{
		Profile:    string(tier),
		CFSTBinary: "/usr/bin/cfst", CIDRFile: "/etc/cfst-ip.txt",
		ResultFile: "/etc/cfst-result.csv", TopN: spec.Router.TopN, MaxCandidates: 32,
		Scan: ScanConfig{
			Threads: spec.Router.Threads, Pings: spec.Router.Pings,
			DownloadCount: spec.Router.DownloadCount, DownloadSecs: spec.Router.DownloadSecs,
			Port: 443, URL: "https://speed.cloudflare.com/__down?bytes=1048576",
			MaxLoss: 0.2, MinSpeed: 1, TimeoutSecs: spec.Router.ScanTimeoutSecs,
		},
		Check: CheckConfig{
			Enabled: spec.Router.CheckEnabled, IntervalMinutes: spec.Router.CheckIntervalMinutes,
			MaxIPs: spec.Router.CheckMaxIPs, Concurrency: spec.Router.CheckConcurrency,
			TimeoutSeconds: spec.Router.CheckTimeoutSeconds,
		},
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	if cfg.MaxCandidates <= 0 {
		cfg.MaxCandidates = 32
	}
	if cfg.SeedFile == "" {
		cfg.SeedFile = cfg.ResultFile
	}
	if len(cfg.VPSIDs) == 0 {
		for vpsID := range cfg.ValidateHosts {
			cfg.VPSIDs = append(cfg.VPSIDs, vpsID)
		}
	}
	if cfg.QualityEndpoint == "" {
		cfg.QualityEndpoint = deriveQualityEndpoint(cfg.Endpoint)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// deriveQualityEndpoint turns the measurement endpoint into its quality sibling.
func deriveQualityEndpoint(endpoint string) string {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	if index := strings.LastIndex(parsed.Path, "/"); index >= 0 {
		parsed.Path = parsed.Path[:index]
	}
	parsed.Path += "/quality"
	return parsed.String()
}

func (c Config) Validate() error {
	if !model.ValidID(c.NetworkID) || c.Endpoint == "" || c.TokenFile == "" {
		return fmt.Errorf("invalid router identity or endpoint")
	}
	endpoint, err := url.Parse(c.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return fmt.Errorf("router endpoint must be HTTPS")
	}
	if c.TopN < 1 || c.TopN > 32 {
		return fmt.Errorf("top_n must be between 1 and 32")
	}
	if c.MaxCandidates < 1 || c.MaxCandidates > 512 {
		return fmt.Errorf("max_candidates must be between 1 and 512")
	}
	if len(c.VPSIDs) == 0 || len(c.ValidateHosts) == 0 {
		return fmt.Errorf("vps_ids and validate_hosts are required")
	}
	seen := map[string]bool{}
	for _, vpsID := range c.VPSIDs {
		if !model.ValidID(vpsID) || seen[vpsID] {
			return fmt.Errorf("invalid or duplicate vps_id")
		}
		seen[vpsID] = true
		hosts := c.ValidateHosts[vpsID]
		if len(hosts) == 0 {
			return fmt.Errorf("validation host required for %s", vpsID)
		}
		for _, host := range hosts {
			if host == "" || strings.ContainsAny(host, "/:@ \t") {
				return fmt.Errorf("invalid validation host for %s", vpsID)
			}
		}
	}
	if c.Scan.Threads < 1 || c.Scan.Threads > 256 || c.Scan.Pings < 1 || c.Scan.Pings > 20 || c.Scan.DownloadCount < 1 || c.Scan.DownloadCount > 20 || c.Scan.DownloadSecs < 1 || c.Scan.DownloadSecs > 30 {
		return fmt.Errorf("scan budget out of range")
	}
	if c.Scan.Port < 1 || c.Scan.Port > 65535 || c.Scan.MaxLoss < 0 || c.Scan.MaxLoss > 1 || c.Scan.MinSpeed <= 0 || c.Scan.TimeoutSecs < 60 || c.Scan.TimeoutSecs > 7200 {
		return fmt.Errorf("invalid scan limits")
	}
	scanURL, err := url.Parse(c.Scan.URL)
	if err != nil || scanURL.Scheme != "https" || scanURL.Host == "" {
		return fmt.Errorf("scan URL must be HTTPS")
	}
	if err := c.Check.Validate(); err != nil {
		return err
	}
	return nil
}

func (c CheckConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.IntervalMinutes < 15 || c.IntervalMinutes > 1440 {
		return fmt.Errorf("check interval_minutes must be between 15 and 1440")
	}
	if c.MaxIPs < 1 || c.MaxIPs > 16 {
		return fmt.Errorf("check max_ips must be between 1 and 16")
	}
	if c.Concurrency < 1 || c.Concurrency > 4 {
		return fmt.Errorf("check concurrency must be between 1 and 4")
	}
	if c.TimeoutSeconds < 3 || c.TimeoutSeconds > 30 {
		return fmt.Errorf("check timeout_seconds must be between 3 and 30")
	}
	if c.Host != "" && strings.ContainsAny(c.Host, "/:@ \t") {
		return fmt.Errorf("invalid check host")
	}
	return nil
}
