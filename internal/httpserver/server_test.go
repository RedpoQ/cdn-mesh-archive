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
	"strings"
	"testing"
	"time"

	"cdnmesh/internal/config"
	"cdnmesh/internal/controller"
	"cdnmesh/internal/model"
	"cdnmesh/internal/policy"
)

func TestUnknownRoute(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/panel", nil)
	rec := httptest.NewRecorder()
	New(nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("removed panel route should be 404, got %d", rec.Code)
	}
}

func TestEndToEnd(t *testing.T) {
	root := t.TempDir()
	templates := filepath.Join(root, "templates")
	_ = os.MkdirAll(templates, 0o750)
	_ = os.WriteFile(filepath.Join(templates, "sj.yaml"), []byte("proxies:\n- name: XHTTP\n  server: __PREFERRED_IP__\n  version: __VERSION__\n"), 0o600)
	tokens := map[string]string{}
	for _, name := range []string{"upload", "probe", "admin", "status"} {
		path := filepath.Join(root, name+".token")
		_ = os.WriteFile(path, []byte(name+"-secret"), 0o600)
		tokens[name] = path
	}
	cfg := config.ControllerConfig{
		Host: "127.0.0.1", Port: 2097, DataDir: filepath.Join(root, "data"), TemplatesDir: templates,
		UploadTokenFile: tokens["upload"], ProbeTokenFile: tokens["probe"], AdminTokenFile: tokens["admin"], StatusTokenFile: tokens["status"],
		SubscriptionTokens: map[string]string{"mobile-home:sj": "sub-secret"}, VPSIDs: []string{"sj"}, AllowedNetworks: []string{"mobile-home"},
		Policy: policy.DefaultConfig(),
	}
	cfg.Policy.PromoteAfter = 2
	cfg.Policy.CooldownSeconds = 0
	cfg.Policy.Hysteresis = 0.1
	app, err := controller.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(New(app))
	defer server.Close()
	client := server.Client()
	post := func(path, token string, body any) []byte {
		data, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("post %s: %s %s", path, resp.Status, out)
		}
		return out
	}
	seq := 0
	measurement := func(ip string, speed float64) model.Measurement {
		seq++
		return model.Measurement{NetworkID: "mobile-home", VPSID: "sj", CandidateIP: ip, SpeedMbps: speed, LatencyMS: 100, Colo: "HKG", ObservedAt: time.Now().UTC(), Validated: true, RequestID: fmt.Sprintf("request-%04d", seq)}
	}
	for i := 0; i < 2; i++ {
		post("/measurements", "upload-secret", measurement("104.21.74.239", 5))
	}
	for i := 0; i < 2; i++ {
		post("/measurements", "upload-secret", measurement("172.66.196.31", 8))
	}
	resp, err := client.Get(server.URL + "/sub/mobile-home/sj/sub-secret")
	if err != nil {
		t.Fatal(err)
	}
	content, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(content), "172.66.196.31") || resp.Header.Get("X-Subscription-Version") != "2" {
		t.Fatal("wrong subscription")
	}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/status", nil)
	req.Header.Set("Authorization", "Bearer status-secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&status)
	resp.Body.Close()
	post("/admin/rollback", "admin-secret", map[string]any{"network_id": "mobile-home", "vps_id": "sj", "version": 1})
	resp, _ = client.Get(server.URL + "/sub/mobile-home/sj/sub-secret")
	content, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(content), "104.21.74.239") {
		t.Fatal("rollback failed")
	}
	post("/measurements", "upload-secret", measurement("172.66.196.31", 20))
	resp, _ = client.Get(server.URL + "/sub/mobile-home/sj/sub-secret")
	content, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(content), "104.21.74.239") {
		t.Fatal("manual rollback was overwritten")
	}
	post("/admin/resume", "admin-secret", map[string]any{"network_id": "mobile-home", "vps_id": "sj"})
}
