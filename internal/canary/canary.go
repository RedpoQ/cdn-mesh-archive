package canary

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	http "github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"cdnmesh/internal/nodespec"
	utls "github.com/refraction-networking/utls"
)

type Result struct {
	Success        bool
	LatencyMS      float64
	HandshakeMS    float64
	TTFBMS         float64
	ThroughputMbps float64
	Bytes          int64
	Stage          string
	Error          string
}

// Target is the endpoint the tunnel is asked to reach, expressed as
// host:port/path?query.
type Target struct {
	Host string
	Port int
	Path string
}

func ParseTarget(value string) (Target, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return Target{}, errors.New("empty target")
	}
	hostPort := value
	path := "/"
	if index := strings.Index(value, "/"); index >= 0 {
		hostPort, path = value[:index], value[index:]
	}
	host, portText, err := net.SplitHostPort(hostPort)
	if err != nil {
		return Target{}, errors.New("target must be host:port[/path]")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return Target{}, errors.New("invalid target port")
	}
	if host == "" {
		return Target{}, errors.New("invalid target host")
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return Target{Host: host, Port: port, Path: path}, nil
}

// Probe is the liveness check: a real VLESS/XHTTP handshake plus one small
// request through the tunnel.
func Probe(ctx context.Context, node nodespec.NodeSpec, candidateIP, target string, timeout time.Duration) Result {
	parsed, err := ParseTarget(target)
	if err != nil {
		return Result{Stage: "config", Error: sanitizeError(err)}
	}
	return Measure(ctx, node, candidateIP, parsed, timeout, 0)
}

// Measure runs the same handshake but can also pull a bounded body through the
// tunnel to report real-path throughput rather than an edge-local speed test.
func Measure(ctx context.Context, node nodespec.NodeSpec, candidateIP string, target Target, timeout time.Duration, maxBytes int64) Result {
	started := time.Now()
	var handshakeMu sync.Mutex
	handshakeMS := 0.0
	recordHandshake := func() float64 {
		handshakeMu.Lock()
		defer handshakeMu.Unlock()
		return handshakeMS
	}
	fail := func(stage string, err error) Result {
		return Result{LatencyMS: float64(time.Since(started).Microseconds()) / 1000, HandshakeMS: recordHandshake(), Stage: stage, Error: sanitizeError(err)}
	}
	if node.Protocol != "vless" || node.Transport != "xhttp" || !node.TLS {
		return fail("config", errors.New("canary requires VLESS XHTTP with TLS"))
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	host := node.Host
	if host == "" {
		host = node.SNI
	}
	if host == "" {
		return fail("config", errors.New("missing XHTTP host"))
	}
	serverName := node.SNI
	if serverName == "" {
		serverName = host
	}
	port := node.Port
	if port <= 0 {
		port = 443
	}
	path := node.Path
	if path == "" {
		path = "/"
	}
	parsed, err := url.Parse(path)
	if err != nil {
		return fail("config", errors.New("invalid XHTTP path"))
	}
	if !strings.HasPrefix(parsed.Path, "/") {
		parsed.Path = "/" + parsed.Path
	}
	mode := node.Mode
	if mode == "" || mode == "auto" {
		mode = "packet-up"
	}
	if mode != "packet-up" && mode != "stream-one" {
		return fail("config", fmt.Errorf("unsupported XHTTP mode: %s", mode))
	}
	uuid, err := parseUUID(node.UUID)
	if err != nil {
		return fail("config", errors.New("invalid VLESS UUID"))
	}
	targetHost, targetPort := target.Host, target.Port
	requestBytes, err := buildVLESSRequestWithPayload(uuid, targetHost, targetPort, buildTunnelRequest(target))
	if err != nil {
		return fail("config", err)
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	alpn := node.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2"}
	}
	useHTTP1 := len(alpn) == 1 && alpn[0] == "http/1.1"
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(candidateIP, strconv.Itoa(port)))
			if err != nil {
				return nil, err
			}
			handshakeStart := time.Now()
			tlsConn := utls.UClient(raw, &utls.Config{ServerName: serverName, NextProtos: alpn, MinVersion: tls.VersionTLS12}, utls.HelloChrome_Auto)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			handshakeMu.Lock()
			if elapsed := float64(time.Since(handshakeStart).Microseconds()) / 1000; elapsed > handshakeMS {
				handshakeMS = elapsed
			}
			handshakeMu.Unlock()
			return tlsConn, nil
		},
		IdleConnTimeout: 300 * time.Second,
	}
	if !useHTTP1 {
		transport.Protocols = protocols
		transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: 45 * time.Second}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := *parsed
	base.Path = strings.TrimSuffix(base.Path, "/") + "/"
	base.Host = host
	base.Scheme = "https"
	if mode == "stream-one" {
		reader, writer := io.Pipe()
		go func() {
			_, _ = writer.Write(requestBytes)
			_ = writer.Close()
		}()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String(), reader)
		if err != nil {
			return fail("stream-one", err)
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/grpc")
		setCommonHeaders(req)
		resp, err := client.Do(req)
		if err != nil {
			return fail("stream-one", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fail("stream-one", fmt.Errorf("unexpected status %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
		}
		if _, err := readVLESSResponse(ctx, resp.Body); err != nil {
			return fail("vless", err)
		}
		return Result{
			Success: true, LatencyMS: float64(time.Since(started).Microseconds()) / 1000,
			HandshakeMS: recordHandshake(), TTFBMS: float64(time.Since(started).Microseconds()) / 1000, Stage: "complete",
		}
	}
	sessionID := randomUUID()
	downloadURL := base
	downloadURL.Path += sessionID
	downloadReq, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL.String(), nil)
	if err != nil {
		return fail("download-open", err)
	}
	downloadReq.Host = host
	setCommonHeaders(downloadReq)
	gotConn := make(chan struct{}, 1)
	downloadReq = downloadReq.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			select {
			case gotConn <- struct{}{}:
			default:
			}
		},
	}))
	type downloadResult struct {
		resp *http.Response
		err  error
	}
	downloadDone := make(chan downloadResult, 1)
	go func() {
		resp, err := client.Do(downloadReq)
		downloadDone <- downloadResult{resp: resp, err: err}
	}()
	select {
	case <-gotConn:
	case result := <-downloadDone:
		if result.err != nil {
			return fail("download-open", result.err)
		}
		result.resp.Body.Close()
		return fail("download-open", fmt.Errorf("unexpected status %d", result.resp.StatusCode))
	case <-ctx.Done():
		return fail("download-open", ctx.Err())
	}
	time.Sleep(30 * time.Millisecond)
	uploadURL := base
	uploadURL.Path += sessionID + "/0"
	uploadReq, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL.String(), bytes.NewReader(requestBytes))
	if err != nil {
		return fail("upload", err)
	}
	uploadReq.Host = host
	uploadReq.ContentLength = int64(len(requestBytes))
	setCommonHeaders(uploadReq)
	uploadStart := time.Now()
	uploadResp, err := client.Do(uploadReq)
	if err != nil {
		return fail("upload", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(uploadResp.Body, 65536))
	uploadResp.Body.Close()
	if uploadResp.StatusCode != http.StatusOK {
		return fail("upload", fmt.Errorf("unexpected status %d", uploadResp.StatusCode))
	}
	download := <-downloadDone
	if download.err != nil {
		return fail("download-open", download.err)
	}
	defer download.resp.Body.Close()
	if download.resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(download.resp.Body, 512))
		return fail("download-open", fmt.Errorf("unexpected status %d: %s", download.resp.StatusCode, strings.TrimSpace(string(body))))
	}
	targetResp, err := readVLESSResponse(ctx, download.resp.Body)
	if err != nil {
		return fail("vless", err)
	}
	defer targetResp.Body.Close()
	// The VLESS header has arrived; from here everything is payload delivered
	// through the real tunnel, so this is the number worth ranking on.
	ttfbMS := float64(time.Since(uploadStart).Microseconds()) / 1000
	budget := maxBytes
	if budget <= 0 {
		budget = 64 * 1024
	}
	bodyStart := time.Now()
	delivered, readErr := io.CopyN(io.Discard, targetResp.Body, budget)
	elapsed := time.Since(bodyStart).Seconds()
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return fail("payload", readErr)
	}
	if delivered == 0 {
		return fail("payload", errors.New("empty tunnel payload"))
	}
	throughput := 0.0
	if elapsed > 0 {
		throughput = float64(delivered) * 8 / elapsed / 1e6
	}
	return Result{
		Success: true, LatencyMS: float64(time.Since(started).Microseconds()) / 1000,
		HandshakeMS: recordHandshake(), TTFBMS: ttfbMS, ThroughputMbps: throughput,
		Bytes: delivered, Stage: "complete",
	}
}

// buildTunnelRequest is the plain HTTP request sent through the tunnel.
func buildTunnelRequest(target Target) string {
	return fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cdn-mesh-canary/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n", target.Path, target.Host)
}

func buildVLESSRequestWithPayload(uuid []byte, host string, port int, payload string) ([]byte, error) {
	buf := bytes.NewBuffer(nil)
	buf.WriteByte(0)
	buf.Write(uuid)
	buf.WriteByte(0)
	buf.WriteByte(1)
	_ = binary.Write(buf, binary.BigEndian, uint16(port))
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			buf.WriteByte(1)
			buf.Write(v4)
		} else {
			buf.WriteByte(3)
			buf.Write(ip.To16())
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("canary target host too long")
		}
		buf.WriteByte(2)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	buf.WriteString(payload)
	return buf.Bytes(), nil
}

// readVLESSResponse consumes the VLESS response header and returns the target's
// HTTP response with its body still readable. Keeping the *http.Response (and
// therefore the buffered reader) means no payload bytes are lost before a
// throughput measurement starts.
func readVLESSResponse(ctx context.Context, reader io.Reader) (*http.Response, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	if header[0] != 0 {
		return nil, errors.New("invalid VLESS response version")
	}
	if header[1] > 0 {
		if _, err := io.CopyN(io.Discard, reader, int64(header[1])); err != nil {
			return nil, err
		}
	}
	type result struct {
		resp *http.Response
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		resp, err := http.ReadResponse(bufio.NewReader(reader), &http.Request{Method: http.MethodGet})
		ch <- result{resp: resp, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case item := <-ch:
		if item.err != nil {
			return nil, item.err
		}
		if item.resp.StatusCode < 200 || item.resp.StatusCode >= 400 {
			item.resp.Body.Close()
			return nil, fmt.Errorf("unexpected target status %d", item.resp.StatusCode)
		}
		return item.resp, nil
	}
}

func parseUUID(value string) ([]byte, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(value), "-", "")
	decoded, err := hex.DecodeString(clean)
	if err != nil || len(decoded) != 16 {
		return nil, errors.New("invalid UUID")
	}
	return decoded, nil
}

func randomUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func setCommonHeaders(req *http.Request) {
	padding := 100 + cryptoRandInt(901)
	referer := *req.URL
	referer.RawQuery = "x_padding=" + strings.Repeat("X", padding)
	req.Header.Set("Referer", referer.String())
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Priority", "u=1, i")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-CH-UA", `"Chromium";v="144", "Not_A Brand";v="99", "Google Chrome";v="144"`)
	req.Header.Set("Sec-CH-UA-Mobile", "?0")
	req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	req.Header.Set("DNT", "1")
}

func cryptoRandInt(max int) int {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 100
	}
	return int(binary.BigEndian.Uint16(b[:])) % max
}

func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if len(message) > 200 {
		message = message[:200]
	}
	return message
}
