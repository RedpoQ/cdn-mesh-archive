package httpserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cdnmesh/internal/config"
	"cdnmesh/internal/controller"
	"cdnmesh/internal/model"
	"cdnmesh/internal/policy"
)

type authFixture struct {
	server *httptest.Server
	tokens map[string]string
}

func newAuthFixture(t *testing.T) authFixture {
	t.Helper()
	root := t.TempDir()
	templates := filepath.Join(root, "templates")
	if err := os.MkdirAll(templates, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(templates, "sj.yaml"), []byte("server: __PREFERRED_IP__\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) string {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tokens := map[string]string{
		"upload":        write("upload.token", "upload-secret"),
		"probe":         write("probe.token", "probe-secret"),
		"admin":         write("admin.token", "admin-secret"),
		"status":        write("status.token", "status-secret"),
		"home-upload":   write("home-upload.token", "home-upload-secret"),
		"home-probe":    write("home-probe.token", "home-probe-secret"),
		"office-upload": write("office-upload.token", "office-upload-secret"),
	}
	cfg := config.ControllerConfig{
		Host: "127.0.0.1", Port: 2098, DataDir: filepath.Join(root, "data"), TemplatesDir: templates,
		UploadTokenFile: tokens["upload"], ProbeTokenFile: tokens["probe"],
		AdminTokenFile: tokens["admin"], StatusTokenFile: tokens["status"],
		UploadTokenFiles: map[string]string{"mobile-home": tokens["home-upload"], "office": tokens["office-upload"]},
		ProbeTokenFiles:  map[string]string{"mobile-home": tokens["home-probe"]},
		VPSIDs:           []string{"sj"},
		AllowedNetworks:  []string{"mobile-home", "office", "lab"},
		Policy:           policy.DefaultConfig(),
	}
	cfg.Policy.CooldownSeconds = 0
	app, err := controller.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(New(app))
	t.Cleanup(server.Close)
	return authFixture{server: server, tokens: tokens}
}

func (f authFixture) post(t *testing.T, path, token string, body any) int {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, f.server.URL+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode
}

var authSeq int

func (f authFixture) measurement(network string, speed float64) model.Measurement {
	authSeq++
	return model.Measurement{
		NetworkID: network, VPSID: "sj", CandidateIP: "104.21.74.239",
		SpeedMbps: speed, LatencyMS: 50, ObservedAt: time.Now().UTC(),
		Validated: true, RequestID: fmt.Sprintf("auth-request-%04d", authSeq),
	}
}

// A token bound to one network must not be able to report for another.
func TestUploadTokenIsBoundToItsNetwork(t *testing.T) {
	f := newAuthFixture(t)

	if code := f.post(t, "/measurements", "home-upload-secret", f.measurement("mobile-home", 20)); code != http.StatusOK {
		t.Fatalf("own network rejected: %d", code)
	}
	if code := f.post(t, "/measurements", "office-upload-secret", f.measurement("mobile-home", 20)); code != http.StatusUnauthorized {
		t.Fatalf("foreign token accepted: %d", code)
	}
	if code := f.post(t, "/measurements", "office-upload-secret", f.measurement("office", 20)); code != http.StatusOK {
		t.Fatalf("own network rejected: %d", code)
	}
	// A network without its own file falls back to the shared token, which keeps
	// single-operator deployments working.
	if code := f.post(t, "/measurements", "upload-secret", f.measurement("lab", 20)); code != http.StatusOK {
		t.Fatalf("fallback token rejected: %d", code)
	}
	if code := f.post(t, "/measurements", "home-upload-secret", f.measurement("lab", 20)); code != http.StatusUnauthorized {
		t.Fatalf("per-network token used as the shared fallback: %d", code)
	}
}

func TestProbeTokenIsBoundToItsNetwork(t *testing.T) {
	f := newAuthFixture(t)
	body := func(network string) model.QualityResult {
		authSeq++
		return model.QualityResult{
			NetworkID: network, VPSID: "sj", CandidateIP: "104.21.74.239",
			Success: true, HandshakeMS: 20, TTFBMS: 40, ObservedAt: time.Now().UTC(),
			RequestID: fmt.Sprintf("auth-quality-%04d", authSeq),
		}
	}
	if code := f.post(t, "/quality", "home-probe-secret", body("mobile-home")); code != http.StatusOK {
		t.Fatalf("own network rejected: %d", code)
	}
	if code := f.post(t, "/quality", "probe-secret", body("mobile-home")); code != http.StatusUnauthorized {
		t.Fatalf("shared token bypassed a per-network binding: %d", code)
	}
	if code := f.post(t, "/quality", "home-probe-secret", body("office")); code != http.StatusUnauthorized {
		t.Fatalf("per-network probe token crossed networks: %d", code)
	}
	if code := f.post(t, "/quality", "probe-secret", body("office")); code != http.StatusOK {
		t.Fatalf("fallback probe token rejected: %d", code)
	}
}

// Authenticated does not mean trusted with arbitrary magnitudes.
func TestReportedValuesAreBounded(t *testing.T) {
	f := newAuthFixture(t)
	if code := f.post(t, "/measurements", "home-upload-secret", f.measurement("mobile-home", 1e9)); code != http.StatusBadRequest {
		t.Fatalf("absurd speed accepted: %d", code)
	}
	if code := f.post(t, "/measurements", "home-upload-secret", f.measurement("mobile-home", 100)); code != http.StatusOK {
		t.Fatalf("plausible speed rejected: %d", code)
	}
}
