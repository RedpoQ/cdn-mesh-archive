package routeragent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cdnmesh/internal/model"
)

// pathProbeBytes is the traffic one check costs: TCP + TLS handshake with a
// certificate chain, plus the request and response headers. The body is never
// read, which is what keeps this affordable on a router.
const pathProbeBytes = 12 * 1024

// probeTLSConfig is a seam for tests; production always verifies the edge.
var probeTLSConfig = func(host string) *tls.Config {
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
}

// PathSample is one cheap client-side path measurement. It says nothing about
// throughput on purpose: throughput is measured by the Controller, latency is
// what the router can afford to watch often.
type PathSample struct {
	IP           string  `json:"ip"`
	VPSID        string  `json:"vps_id"`
	Host         string  `json:"host"`
	HandshakeMS  float64 `json:"handshake_ms"`
	TTFBMS       float64 `json:"ttfb_ms"`
	BytesRead    int64   `json:"bytes_read"`
	BytesWritten int64   `json:"bytes_written"`
	OK           bool    `json:"ok"`
	Error        string  `json:"error,omitempty"`
}

// countingConn measures what a probe actually costs. The documented cost is a
// constant; this is the measurement that keeps the constant honest.
type countingConn struct {
	net.Conn
	read    *atomic.Int64
	written *atomic.Int64
}

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func (c countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

// PathPlan describes what a check would do. It is printed by --dry-run so the
// cost can be seen before a single byte leaves the router.
type PathPlan struct {
	Hosts          map[string]string `json:"hosts"`
	IPs            []string          `json:"ips"`
	VPSIDs         []string          `json:"vps_ids"`
	Port           int               `json:"port"`
	Probes         int               `json:"probes"`
	Concurrency    int               `json:"concurrency"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	EstimatedBytes int               `json:"estimated_bytes"`
}

func PlanCheck(cfg Config) (PathPlan, error) {
	candidates, err := ParseCSV(cfg.ResultFile, cfg.Check.MaxIPs)
	if err != nil {
		return PathPlan{}, fmt.Errorf("read last scan result %s: %w", cfg.ResultFile, err)
	}
	var ips []string
	for _, candidate := range candidates {
		ips = append(ips, candidate.IP)
	}
	if len(ips) == 0 {
		return PathPlan{}, fmt.Errorf("no candidates in %s", cfg.ResultFile)
	}
	hosts := map[string]string{}
	for _, vpsID := range cfg.VPSIDs {
		if cfg.Check.Host != "" {
			hosts[vpsID] = cfg.Check.Host
			continue
		}
		if list := cfg.ValidateHosts[vpsID]; len(list) > 0 {
			hosts[vpsID] = list[0]
		}
	}
	plan := PathPlan{
		Hosts: hosts, IPs: ips, VPSIDs: cfg.VPSIDs, Port: 443,
		Probes: len(ips) * len(cfg.VPSIDs), Concurrency: cfg.Check.Concurrency,
		TimeoutSeconds: cfg.Check.TimeoutSeconds,
	}
	plan.EstimatedBytes = plan.Probes * pathProbeBytes
	return plan, nil
}

// CheckPath performs the plan: one handshake plus one header round-trip per
// candidate. It never reads a response body and never allocates a buffer larger
// than a single byte.
func CheckPath(ctx context.Context, cfg Config, plan PathPlan) []PathSample {
	type job struct {
		ip    string
		vpsID string
		host  string
	}
	jobs := make([]job, 0, plan.Probes)
	for _, vpsID := range plan.VPSIDs {
		host := plan.Hosts[vpsID]
		if host == "" {
			continue
		}
		for _, ip := range plan.IPs {
			jobs = append(jobs, job{ip: ip, vpsID: vpsID, host: host})
		}
	}
	samples := make([]PathSample, len(jobs))
	workers := plan.Concurrency
	if workers < 1 {
		workers = 1
	}
	index := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for position := range index {
				item := jobs[position]
				samples[position] = probePath(ctx, item.ip, item.vpsID, item.host, plan.Port, plan.TimeoutSeconds)
			}
		}()
	}
	for position := range jobs {
		if ctx.Err() != nil {
			break
		}
		index <- position
	}
	close(index)
	wg.Wait()
	return samples
}

func probePath(ctx context.Context, ip, vpsID, host string, port, timeoutSeconds int) PathSample {
	sample := PathSample{IP: ip, VPSID: vpsID, Host: host}
	timeout := time.Duration(timeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if port <= 0 {
		port = 443
	}
	dialer := &net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		sample.Error = "connect: " + err.Error()
		return sample
	}
	defer raw.Close()
	started := time.Now()
	var readBytes, writtenBytes atomic.Int64
	conn := tls.Client(countingConn{Conn: raw, read: &readBytes, written: &writtenBytes}, probeTLSConfig(host))
	if err := conn.HandshakeContext(ctx); err != nil {
		sample.Error = "handshake: " + err.Error()
		return sample
	}
	sample.HandshakeMS = float64(time.Since(started).Microseconds()) / 1000
	request := "GET / HTTP/1.1\r\nHost: " + host +
		"\r\nUser-Agent: cdn-mesh-check/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	requestStart := time.Now()
	if _, err := conn.Write([]byte(request)); err != nil {
		sample.Error = "write: " + err.Error()
		return sample
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var one [1]byte
	if _, err := conn.Read(one[:]); err != nil {
		sample.Error = "response: " + err.Error()
		return sample
	}
	sample.TTFBMS = float64(time.Since(requestStart).Microseconds()) / 1000
	sample.BytesRead = readBytes.Load()
	sample.BytesWritten = writtenBytes.Load()
	sample.OK = true
	return sample
}

// UploadPathSamples reports the samples as real-path liveness records, so the
// Controller feeds them into the same window its own probes use.
func UploadPathSamples(ctx context.Context, cfg Config, samples []PathSample) (int, error) {
	if len(samples) == 0 {
		return 0, nil
	}
	if cfg.ProbeTokenFile == "" {
		return 0, fmt.Errorf("probe_token_file is required to report path samples")
	}
	tokenData, err := os.ReadFile(cfg.ProbeTokenFile)
	if err != nil {
		return 0, err
	}
	token := strings.TrimSpace(string(tokenData))
	if token == "" {
		return 0, fmt.Errorf("empty probe token")
	}
	transport := &http.Transport{
		Proxy:             nil,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	observed := time.Now().UTC()
	uploaded := 0
	for _, sample := range samples {
		if sample.IP == "" {
			continue
		}
		requestID, err := newCheckRequestID()
		if err != nil {
			return uploaded, err
		}
		stage := "complete"
		if !sample.OK {
			stage = "path"
		}
		payload := model.QualityResult{
			NetworkID: cfg.NetworkID, VPSID: sample.VPSID, CandidateIP: sample.IP,
			Success: sample.OK, HandshakeMS: sample.HandshakeMS, TTFBMS: sample.TTFBMS,
			Bytes: sample.BytesRead + sample.BytesWritten, Stage: stage, Error: strings.TrimSpace(sample.Error), ObservedAt: observed,
			RequestID: requestID,
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return uploaded, err
		}
		if err := postJSON(ctx, client, cfg.QualityEndpoint, token, body); err != nil {
			return uploaded, err
		}
		uploaded++
	}
	return uploaded, nil
}

func postJSON(ctx context.Context, client *http.Client, endpoint, token string, body []byte) error {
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
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusConflict {
				return nil
			}
			lastErr = fmt.Errorf("post %s failed: %s %s", endpoint, resp.Status, strings.TrimSpace(string(data)))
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

// Summary renders a one-line result for the log.
func Summary(samples []PathSample) map[string]any {
	ok, failed := 0, 0
	best, worst := 0.0, 0.0
	var bytesRead, bytesWritten int64
	probes := 0
	for _, sample := range samples {
		if sample.IP == "" {
			continue
		}
		bytesRead += sample.BytesRead
		bytesWritten += sample.BytesWritten
		probes++
		if !sample.OK {
			failed++
			continue
		}
		ok++
		latency := sample.HandshakeMS + sample.TTFBMS
		if best == 0 || latency < best {
			best = latency
		}
		if latency > worst {
			worst = latency
		}
	}
	perProbe := int64(0)
	if probes > 0 {
		perProbe = (bytesRead + bytesWritten) / int64(probes)
	}
	return map[string]any{
		"probes": probes, "ok": ok, "failed": failed,
		"best_ms": round1(best), "worst_ms": round1(worst),
		"bytes_read": bytesRead, "bytes_written": bytesWritten,
		"bytes_total":     bytesRead + bytesWritten,
		"bytes_per_probe": perProbe,
	}
}

func round1(value float64) float64 {
	return math.Round(value*10) / 10
}

func newCheckRequestID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("path-%x", random[:]), nil
}
