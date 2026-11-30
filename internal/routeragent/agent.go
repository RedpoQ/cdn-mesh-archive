package routeragent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"cdnmesh/internal/model"
	"cdnmesh/internal/storage"
)

type Candidate struct {
	IP        string
	Loss      float64
	LatencyMS float64
	SpeedMbps float64
	Colo      string
}

func Preflight(cfg Config) map[string]any {
	result := map[string]any{
		"os": runtime.GOOS, "arch": runtime.GOARCH,
		"cfst_asset": CFSTAsset(runtime.GOOS, runtime.GOARCH),
		"network_id": cfg.NetworkID, "vps_ids": cfg.VPSIDs, "max_candidates": cfg.MaxCandidates, "seed_file": cfg.SeedFile,
	}
	for name, path := range map[string]string{"cfst": cfg.CFSTBinary, "cidr_file": cfg.CIDRFile, "token_file": cfg.TokenFile} {
		info, err := os.Stat(path)
		if err != nil {
			result[name] = "missing"
		} else {
			result[name] = map[string]any{"path": path, "size": info.Size(), "mode": info.Mode().String()}
		}
	}
	if free, err := diskFree(filepath.Dir(cfg.ResultFile)); err == nil {
		result["free_mib"] = free / 1024 / 1024
	}
	if iface, gateway, err := defaultRoute(); err == nil {
		result["default_route"] = map[string]any{"interface": iface, "gateway": gateway, "proxy_route_risk": proxyRoute(iface)}
	}
	return result
}

func CFSTAsset(goos, goarch string) string {
	if goos != "linux" {
		return ""
	}
	switch goarch {
	case "amd64":
		return "cfst_linux_amd64.tar.gz"
	case "arm64":
		return "cfst_linux_arm64.tar.gz"
	case "arm":
		return "cfst_linux_armv7.tar.gz"
	case "mips":
		return "cfst_linux_mips.tar.gz"
	case "mipsle":
		return "cfst_linux_mipsle.tar.gz"
	case "mips64":
		return "cfst_linux_mips64.tar.gz"
	case "mips64le":
		return "cfst_linux_mips64le.tar.gz"
	default:
		return ""
	}
}

func ParseCSV(path string, topN int) ([]Candidate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	reader := csv.NewReader(f)
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	var result []Candidate
	for i, row := range records {
		if i == 0 || len(row) < 7 {
			continue
		}
		clean := func(v string) string { return strings.TrimSpace(v) }
		loss, err := strconv.ParseFloat(clean(row[3]), 64)
		if err != nil {
			continue
		}
		latency, err := strconv.ParseFloat(clean(row[4]), 64)
		if err != nil {
			continue
		}
		speed, err := strconv.ParseFloat(clean(row[5]), 64)
		if err != nil {
			continue
		}
		result = append(result, Candidate{IP: clean(row[0]), Loss: loss, LatencyMS: latency, SpeedMbps: speed, Colo: clean(row[6])})
		if len(result) >= topN {
			break
		}
	}
	return result, nil
}

func Scan(ctx context.Context, cfg Config) ([]Candidate, error) {
	if !cfg.AllowProxyRoute {
		if iface, _, err := defaultRoute(); err == nil && proxyRoute(iface) {
			return nil, fmt.Errorf("default route %s looks like a proxy/TUN; use direct WAN routing or set allow_proxy_route=true after verification", iface)
		}
	}
	lock := filepath.Join(os.TempDir(), "cdn-mesh-scan.lock")
	if err := os.Mkdir(lock, 0o700); err != nil {
		if info, statErr := os.Stat(lock); statErr == nil && time.Since(info.ModTime()) > 30*time.Minute {
			_ = os.RemoveAll(lock)
			if err := os.Mkdir(lock, 0o700); err != nil {
				return nil, err
			}
		} else {
			return nil, errors.New("scan already running")
		}
	}
	defer os.RemoveAll(lock)
	tmp, err := os.MkdirTemp("", "cdn-mesh-scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	csvPath := filepath.Join(tmp, "result.csv")
	logPath := filepath.Join(os.TempDir(), "cdn-mesh-scan.log")
	log, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	defer log.Close()
	cidrPath := filepath.Join(tmp, "cidr.txt")
	if err := writeBoundedCIDRs(cfg.CIDRFile, cidrPath, cfg.MaxCandidates, cfg.SeedFile); err != nil {
		return nil, err
	}
	args := []string{
		"-f", cidrPath, "-n", strconv.Itoa(cfg.Scan.Threads), "-t", strconv.Itoa(cfg.Scan.Pings),
		"-dn", strconv.Itoa(cfg.Scan.DownloadCount), "-dt", strconv.Itoa(cfg.Scan.DownloadSecs),
		"-tp", strconv.Itoa(cfg.Scan.Port), "-url", cfg.Scan.URL,
		"-tlr", strconv.FormatFloat(cfg.Scan.MaxLoss, 'f', -1, 64),
		"-sl", strconv.FormatFloat(cfg.Scan.MinSpeed, 'f', -1, 64),
		"-p", strconv.Itoa(cfg.TopN), "-o", csvPath,
	}
	scanCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Scan.TimeoutSecs)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(scanCtx, cfg.CFSTBinary, args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("cfst failed: %w", err)
	}
	if err := storage.CopyFile(csvPath, cfg.ResultFile); err != nil {
		return nil, err
	}
	return ParseCSV(csvPath, cfg.TopN)
}

func proxyRoute(iface string) bool {
	iface = strings.ToLower(iface)
	for _, prefix := range []string{"tun", "utun", "wg", "tailscale", "cni", "flannel"} {
		if strings.HasPrefix(iface, prefix) {
			return true
		}
	}
	return false
}

func writeBoundedCIDRs(source, target string, max int, seedFile string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	var prefixes []netip.Prefix
	total := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil || !prefix.Addr().Is4() {
			continue
		}
		prefix = prefix.Masked()
		prefixes = append(prefixes, prefix)
		if prefix.Bits() >= 24 {
			total++
		} else {
			total += 1 << (24 - prefix.Bits())
		}
	}
	if total == 0 {
		return errors.New("no IPv4 CIDRs found")
	}
	var seeds []string
	if seedFile != "" {
		if candidates, err := ParseCSV(seedFile, max); err == nil {
			for _, candidate := range candidates {
				addr, err := netip.ParseAddr(candidate.IP)
				if err == nil && addr.Is4() {
					seeds = append(seeds, netip.PrefixFrom(addr, 32).String())
				}
			}
		}
	}
	exploreMax := max - len(seeds)
	if exploreMax < 0 {
		exploreMax = 0
	}
	selectedIndexes := map[int]bool{}
	if exploreMax == 0 {
		// Seed-only scan.
	} else if total <= exploreMax {
		for i := 0; i < total; i++ {
			selectedIndexes[i] = true
		}
	} else {
		for i := 0; i < exploreMax; i++ {
			selectedIndexes[i*total/exploreMax] = true
		}
	}
	selected := make([]string, 0, max)
	selected = append(selected, seeds...)
	index := 0
	for _, prefix := range prefixes {
		if prefix.Bits() >= 24 {
			if selectedIndexes[index] {
				selected = append(selected, prefix.String())
			}
			index++
			continue
		}
		addr := prefix.Addr()
		for {
			if selectedIndexes[index] {
				selected = append(selected, netip.PrefixFrom(addr, 24).String())
			}
			index++
			next := nextIPv4Subnet(addr)
			if !next.IsValid() || !prefix.Contains(next) {
				break
			}
			addr = next
		}
	}
	seen := map[string]bool{}
	unique := make([]string, 0, len(selected))
	for _, item := range selected {
		if !seen[item] {
			seen[item] = true
			unique = append(unique, item)
		}
	}
	return os.WriteFile(target, []byte(strings.Join(unique, "\n")+"\n"), 0o600)
}

func nextIPv4Subnet(addr netip.Addr) netip.Addr {
	bytes := addr.As4()
	bytes[2]++
	if bytes[2] == 0 {
		bytes[1]++
		if bytes[1] == 0 {
			bytes[0]++
		}
	}
	return netip.AddrFrom4(bytes)
}

func ValidateCandidate(ctx context.Context, ip string, hosts []string) bool {
	for _, host := range hosts {
		for i := 0; i < 3; i++ {
			if !validateOnce(ctx, ip, host) {
				return false
			}
		}
	}
	return true
}

func validateOnce(ctx context.Context, ip, host string) bool {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy:             nil,
		TLSClientConfig:   &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, "443"))
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	// Any answer from the edge below 5xx means the TLS/HTTP path through this
	// candidate works. Requiring a specific status would misclassify healthy
	// IPs as invalid whenever the fronted site answers differently.
	return resp.StatusCode < 500
}

func Upload(ctx context.Context, cfg Config, candidates []Candidate) error {
	tokenData, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(tokenData))
	if token == "" {
		return errors.New("empty upload token")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	transport := &http.Transport{
		Proxy:             nil,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	observed := time.Now().UTC()
	for _, candidate := range candidates {
		for _, vpsID := range cfg.VPSIDs {
			requestID, err := newRequestID()
			if err != nil {
				return err
			}
			measurement := model.Measurement{
				NetworkID: cfg.NetworkID, VPSID: vpsID, CandidateIP: candidate.IP, Loss: candidate.Loss,
				LatencyMS: candidate.LatencyMS, SpeedMbps: candidate.SpeedMbps, Colo: candidate.Colo,
				ObservedAt: observed, Source: "cfst", Validated: ValidateCandidate(ctx, candidate.IP, cfg.ValidateHosts[vpsID]),
				RequestID: requestID,
			}
			body, _ := json.Marshal(measurement)
			if err := uploadMeasurement(ctx, client, cfg.Endpoint, token, body, candidate.IP, vpsID); err != nil {
				return err
			}
		}
	}
	return nil
}

func uploadMeasurement(ctx context.Context, client *http.Client, endpoint, token string, body []byte, ip, vpsID string) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err == nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && bytes.Contains(data, []byte(`"accepted":true`)) {
				return nil
			}
			if resp.StatusCode == http.StatusConflict {
				return nil
			}
			lastErr = fmt.Errorf("upload %s/%s failed: %s %s", ip, vpsID, resp.Status, strings.TrimSpace(string(data)))
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return lastErr
			}
		} else {
			lastErr = err
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 2 * time.Second):
			}
		}
	}
	return lastErr
}

func Run(ctx context.Context, cfg Config, logPath string, maxLogBytes int64) error {
	if maxLogBytes <= 0 {
		maxLogBytes = 1024 * 1024
	}
	if err := rotateLog(logPath, maxLogBytes); err != nil {
		return err
	}
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	logger := log.New(file, "", log.LstdFlags)
	logger.Printf("start network=%s vps=%v max_candidates=%d", cfg.NetworkID, cfg.VPSIDs, cfg.MaxCandidates)
	candidates, err := Scan(ctx, cfg)
	if err != nil {
		logger.Printf("scan failed: %v", err)
		return err
	}
	if err := Upload(ctx, cfg, candidates); err != nil {
		logger.Printf("upload failed: %v", err)
		return err
	}
	logger.Printf("completed candidates=%d", len(candidates))
	return nil
}

func rotateLog(path string, maxBytes int64) error {
	if info, err := os.Stat(path); err == nil && info.Size() >= maxBytes {
		if err := os.Remove(path + ".1"); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
	}
	return os.MkdirAll(filepath.Dir(path), 0o750)
}

func newRequestID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("cfst-%x", random[:]), nil
}
