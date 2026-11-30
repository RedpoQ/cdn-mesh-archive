package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"cdnmesh/internal/routeragent"
)

// The shipped artifacts must agree with each other. A deployment that copies
// config.example.json and the ingress fragment has to work, so the port and the
// routed paths are cross-checked here instead of being trusted.
func TestDeployArtifactsAgree(t *testing.T) {
	cfg, err := LoadController(filepath.Join("..", "..", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	routerPath := filepath.Join("..", "..", "router.example.json")
	router, err := routeragent.LoadConfig(routerPath)
	if err != nil {
		t.Fatal(err)
	}

	ingress := readFile(t, filepath.Join("..", "..", "deploy", "cloudflared", "ingress.fragment.yml"))

	// Every routed service port must be the controller's port.
	for _, port := range regexp.MustCompile(`127\.0\.0\.1:(\d+)`).FindAllStringSubmatch(ingress, -1) {
		value, err := strconv.Atoi(port[1])
		if err != nil {
			t.Fatalf("unparsable ingress port %q", port[1])
		}
		if value != cfg.Port {
			t.Fatalf("ingress routes to port %d but the controller binds %d", value, cfg.Port)
		}
	}

	// Every endpoint the router actually posts to needs a route.
	paths := regexp.MustCompile(`(?m)^\s*path:\s*(\S+)`).FindAllStringSubmatch(ingress, -1)
	for _, endpoint := range []string{router.Endpoint, router.QualityEndpoint} {
		if !routedBy(paths, endpoint) {
			t.Fatalf("router posts to %s but no ingress path covers it (paths: %v)", endpoint, paths)
		}
	}
	if len(paths) == 0 {
		t.Fatal("ingress fragment has no path entries")
	}
}

// The deployment reference must not contradict the example config either.
func TestDeploymentReferenceUsesTheExamplePort(t *testing.T) {
	cfg, err := LoadController(filepath.Join("..", "..", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	reference := readFile(t, filepath.Join("..", "..", ".agents", "skills", "cdn-mesh-deploy", "references", "vps.md"))
	seen := 0
	for _, match := range regexp.MustCompile(`127\.0\.0\.1:(\d+)`).FindAllStringSubmatch(reference, -1) {
		seen++
		value, err := strconv.Atoi(match[1])
		if err != nil {
			t.Fatalf("unparsable port in vps.md: %q", match[1])
		}
		if value != cfg.Port {
			t.Fatalf("vps.md mentions 127.0.0.1:%d but the example controller binds %d", value, cfg.Port)
		}
	}
	if seen == 0 {
		t.Fatal("vps.md no longer documents a controller port")
	}
}

func routedBy(patterns [][]string, endpoint string) bool {
	for _, pattern := range patterns {
		if len(pattern) < 2 {
			continue
		}
		if strings.Contains(endpoint, pattern[1]) {
			return true
		}
	}
	return false
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
