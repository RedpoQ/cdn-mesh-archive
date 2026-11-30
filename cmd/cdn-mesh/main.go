package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"cdnmesh/internal/build"
	"cdnmesh/internal/canary"
	"cdnmesh/internal/cfst"
	"cdnmesh/internal/config"
	"cdnmesh/internal/controller"
	"cdnmesh/internal/httpserver"
	"cdnmesh/internal/model"
	"cdnmesh/internal/nodespec"
	"cdnmesh/internal/profile"
	"cdnmesh/internal/routeragent"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cdn-mesh <controller|preflight|discover|template|canary|quality|router|status|doctor|explain|republish|pause|pin|rollback|resume|version>")
	}
	switch args[0] {
	case "controller":
		return controllerCmd(args[1:])
	case "preflight":
		return preflightCmd(args[1:])
	case "discover":
		return discoverCmd(args[1:])
	case "template":
		return templateCmd(args[1:])
	case "canary":
		return canaryCmd(args[1:])
	case "quality":
		return qualityCmd(args[1:])
	case "router":
		if len(args) < 2 {
			return errors.New("usage: cdn-mesh router <run|scan|upload|check|cron|install-cfst>")
		}
		switch args[1] {
		case "run":
			return routerRunCmd(args[2:])
		case "install-cfst":
			return installCFSTCmd(args[2:])
		case "scan":
			return routerScanCmd(args[2:])
		case "upload":
			return routerUploadCmd(args[2:])
		case "check":
			return routerCheckCmd(args[2:])
		case "cron":
			return routerCronCmd(args[2:])
		default:
			return errors.New("unknown router command")
		}
	case "profile":
		return profileCmd(args[1:])
	case "status":
		return statusCmd(args[1:])
	case "doctor":
		return doctorCmd(args[1:])
	case "explain":
		return explainCmd(args[1:])
	case "republish":
		return adminTargetCmd("republish", args[1:], false)
	case "pause":
		return adminTargetCmd("pause", args[1:], false)
	case "pin":
		return adminTargetCmd("pin", args[1:], true)
	case "rollback":
		return rollbackCmd(args[1:])
	case "resume":
		return resumeCmd(args[1:])
	case "version":
		fmt.Println("cdn-mesh " + build.Version)
		return nil
	default:
		return errors.New("unknown command")
	}
}

func controllerCmd(args []string) error {
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	configPath := fs.String("config", "", "controller config JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadController(*configPath)
	if err != nil {
		return err
	}
	app, err := controller.New(cfg)
	if err != nil {
		return err
	}
	defer app.Close()
	server := &http.Server{
		Addr: fmt.Sprintf("%s:%d", cfg.Host, cfg.Port), Handler: httpserver.New(app),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
	}
	fmt.Printf("cdn-mesh controller listening on %s\n", server.Addr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	}
}

func preflightCmd(args []string) error {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	configPath := fs.String("config", "", "router config JSON")
	jsonOut := fs.Bool("json", true, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := routeragent.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	return printJSON(routeragent.Preflight(cfg), *jsonOut)
}

func discoverCmd(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	sourceFile := fs.String("source-file", "", "subscription/template file")
	sourceStdin := fs.Bool("source-stdin", false, "read source from stdin")
	jsonOut := fs.Bool("json", true, "JSON output")
	selectIDs := fs.String("select", "", "comma-separated CDN node IDs")
	profile := fs.String("profile", "", "profile ID for selection file")
	out := fs.String("out", "", "selection output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var data []byte
	var err error
	if *sourceStdin {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 4*1024*1024))
	} else {
		data, err = os.ReadFile(*sourceFile)
	}
	if err != nil {
		return err
	}
	result, err := nodespec.Parse(data)
	if err != nil {
		return err
	}
	if *selectIDs != "" {
		if *profile == "" || !model.ValidID(*profile) || *out == "" {
			return errors.New("--select requires --profile and --out")
		}
		selected, err := selectNodes(result, *selectIDs)
		if err != nil {
			return err
		}
		selection := map[string]any{"profile": *profile, "source_format": result.Format, "nodes": selected}
		if err := writeJSONFile(*out, selection); err != nil {
			return err
		}
		return printJSON(map[string]any{"selected": selected, "selection_file": *out}, *jsonOut)
	}
	if *jsonOut {
		return printJSON(result, true)
	}
	fmt.Printf("format: %s\n", result.Format)
	for _, node := range result.Nodes {
		fmt.Printf("%s  %-18s  %-24s  %s:%d  %s\n", node.ID, node.Class, node.Name, node.Server, node.Port, node.Reason)
	}
	return nil
}

func templateCmd(args []string) error {
	fs := flag.NewFlagSet("template", flag.ContinueOnError)
	sourceFile := fs.String("source-file", "", "Clash subscription/template file")
	selectIDs := fs.String("select", "", "comma-separated CDN node IDs")
	profile := fs.String("profile", "", "profile ID")
	out := fs.String("out", "", "output template path")
	includeDirect := fs.Bool("include-direct", false, "preserve direct-only nodes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *selectIDs == "" || *profile == "" || !model.ValidID(*profile) || *out == "" {
		return errors.New("--select, --profile, and --out are required")
	}
	data, err := os.ReadFile(*sourceFile)
	if err != nil {
		return err
	}
	ids := strings.Split(*selectIDs, ",")
	for i := range ids {
		ids[i] = strings.TrimSpace(ids[i])
	}
	rendered, err := nodespec.RenderClash(data, ids, *includeDirect)
	if err != nil {
		return err
	}
	if err := writePrivateFile(*out, rendered); err != nil {
		return err
	}
	return printJSON(map[string]any{"profile": *profile, "template_file": *out, "include_direct": *includeDirect}, true)
}

func selectNodes(result nodespec.Result, raw string) ([]nodespec.PublicNode, error) {
	wanted := map[string]bool{}
	for _, id := range strings.Split(raw, ",") {
		id = strings.TrimSpace(id)
		if id != "" {
			wanted[id] = true
		}
	}
	var selected []nodespec.PublicNode
	for _, node := range result.Nodes {
		if wanted[node.ID] {
			if node.Class != nodespec.CDNOK {
				return nil, fmt.Errorf("node %s is not CDN compatible", node.ID)
			}
			selected = append(selected, node)
			delete(wanted, node.ID)
		}
	}
	if len(wanted) > 0 {
		return nil, fmt.Errorf("unknown node selection")
	}
	return selected, nil
}

func writeJSONFile(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writePrivateFile(path, data)
}

func writePrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".selection-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func canaryCmd(args []string) error {
	fs := flag.NewFlagSet("canary", flag.ContinueOnError)
	templatePath := fs.String("template", "", "VPS-side Clash template")
	ip := fs.String("ip", "", "candidate Cloudflare IP")
	target := fs.String("target", "1.1.1.1:80", "TCP target through the proxy")
	timeout := fs.Int("timeout", 8, "timeout seconds")
	mode := fs.String("mode", "", "override XHTTP mode")
	http1 := fs.Bool("http1", false, "force HTTP/1.1")
	if err := fs.Parse(args); err != nil {
		return err
	}
	selected, err := canaryNode(*templatePath, *mode, *http1)
	if err != nil {
		return err
	}
	result := canary.Probe(context.Background(), selected, *ip, *target, time.Duration(*timeout)*time.Second)
	return printJSON(canaryResult(result), true)
}

func canaryResult(result canary.Result) map[string]any {
	return map[string]any{
		"success": result.Success, "latency_ms": result.LatencyMS,
		"handshake_ms": result.HandshakeMS, "ttfb_ms": result.TTFBMS,
		"throughput_mbps": result.ThroughputMbps, "bytes": result.Bytes,
		"stage": result.Stage, "error": result.Error,
	}
}

// qualityCmd pulls real traffic through a candidate's tunnel so you can see the
// throughput the node actually delivers, not just whether it answers.
func qualityCmd(args []string) error {
	fs := flag.NewFlagSet("quality", flag.ContinueOnError)
	templatePath := fs.String("template", "", "VPS-side Clash template")
	ip := fs.String("ip", "", "candidate Cloudflare IP")
	target := fs.String("target", "speed.cloudflare.com:80/__down?bytes=1048576", "endpoint reached through the tunnel")
	bytes := fs.Int64("bytes", 1048576, "payload bytes pulled through the tunnel")
	timeout := fs.Int("timeout", 20, "timeout seconds")
	mode := fs.String("mode", "", "override XHTTP mode")
	http1 := fs.Bool("http1", false, "force HTTP/1.1")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ip == "" {
		return errors.New("--ip is required")
	}
	parsed, err := canary.ParseTarget(*target)
	if err != nil {
		return err
	}
	selected, err := canaryNode(*templatePath, *mode, *http1)
	if err != nil {
		return err
	}
	result := canary.Measure(context.Background(), selected, *ip, parsed, time.Duration(*timeout)*time.Second, *bytes)
	return printJSON(canaryResult(result), true)
}

func canaryNode(templatePath, mode string, http1 bool) (nodespec.NodeSpec, error) {
	if templatePath == "" {
		return nodespec.NodeSpec{}, errors.New("--template is required")
	}
	data, err := os.ReadFile(templatePath)
	if err != nil {
		return nodespec.NodeSpec{}, err
	}
	_, nodes, err := nodespec.ParseNodes(data)
	if err != nil {
		return nodespec.NodeSpec{}, err
	}
	var selected []nodespec.NodeSpec
	for _, node := range nodes {
		if node.Class == nodespec.CDNOK && node.Protocol == "vless" && node.Transport == "xhttp" {
			selected = append(selected, node)
		}
	}
	if len(selected) != 1 {
		return nodespec.NodeSpec{}, errors.New("template must contain exactly one VLESS XHTTP node")
	}
	if mode != "" {
		selected[0].Mode = mode
	}
	if http1 {
		selected[0].ALPN = []string{"http/1.1"}
	}
	return selected[0], nil
}

func installCFSTCmd(args []string) error {
	fs := flag.NewFlagSet("router install-cfst", flag.ContinueOnError)
	target := fs.String("target", "/usr/bin/cfst", "install path")
	arch := fs.String("arch", "", "architecture override, e.g. armv5/armv6/armv7")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := cfst.Install(context.Background(), *target, *arch); err != nil {
		return err
	}
	return printJSON(map[string]any{"installed": *target, "version": cfst.Version}, true)
}

func routerCheckCmd(args []string) error {
	fs := flag.NewFlagSet("router check", flag.ContinueOnError)
	configPath := fs.String("config", "", "router config JSON")
	dryRun := fs.Bool("dry-run", false, "print the plan and cost without sending any traffic")
	logPath := fs.String("log", "", "append a summary line to this log file")
	maxLogMiB := fs.Int("max-log-mib", 1, "rotate log at this size")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := routeragent.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	if !cfg.Check.Enabled {
		return printJSON(map[string]any{"skipped": true, "reason": "check disabled in this profile"}, true)
	}
	plan, err := routeragent.PlanCheck(cfg)
	if err != nil {
		return err
	}
	if *dryRun {
		return printJSON(map[string]any{
			"profile": cfg.Profile, "plan": plan, "concurrency": plan.Concurrency,
			"estimated_kib": plan.EstimatedBytes / 1024, "writes_nothing": true,
		}, true)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(plan.TimeoutSeconds*plan.Probes/plan.Concurrency+10)*time.Second)
	defer cancel()
	samples := routeragent.CheckPath(ctx, cfg, plan)
	uploaded, err := routeragent.UploadPathSamples(ctx, cfg, samples)
	result := routeragent.Summary(samples)
	result["uploaded"] = uploaded
	result["profile"] = cfg.Profile
	if *logPath != "" {
		if err := appendLog(*logPath, int64(*maxLogMiB)*1024*1024, fmt.Sprintf("check %v", result)); err != nil {
			return err
		}
	}
	if err != nil {
		return fmt.Errorf("path samples measured but not uploaded: %w", err)
	}
	return printJSON(result, true)
}

func routerCronCmd(args []string) error {
	fs := flag.NewFlagSet("router cron", flag.ContinueOnError)
	configPath := fs.String("config", "", "router config JSON")
	binary := fs.String("binary", "/usr/bin/cdn-mesh", "installed binary path")
	logPath := fs.String("log", "/var/log/cdn-mesh.log", "log file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := routeragent.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	spec, err := profile.For(profile.Tier(cfg.Profile))
	if err != nil {
		return err
	}
	lines := spec.CronLines(*binary, *configPath, *logPath)
	fmt.Println("# profile:", spec.Summary())
	for _, line := range lines {
		fmt.Println(line)
	}
	return nil
}

func appendLog(path string, maxBytes int64, line string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.Size() >= maxBytes {
		_ = file.Close()
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
		file, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer file.Close()
	}
	_, err = fmt.Fprintf(file, "%s %s\n", time.Now().Format("2006/01/02 15:04:05"), line)
	return err
}

func profileCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cdn-mesh profile <list|show|detect>")
	}
	switch args[0] {
	case "list":
		detected := profile.Detect()
		fmt.Printf("%-10s %-26s %-10s %-12s %s\n", "PROFILE", "ROUTER SCAN", "CHECK", "ROUTER MB/D", "CONTROLLER MB/D")
		for _, name := range profile.Names() {
			spec, err := profile.For(profile.Tier(name))
			if err != nil {
				return err
			}
			estimate := spec.Estimate()
			check := "off"
			if spec.Router.CheckEnabled {
				check = fmt.Sprintf("%dm", spec.Router.CheckIntervalMinutes)
			}
			marker := ""
			if profile.Tier(name) == detected {
				marker = "  <= detected"
			}
			fmt.Printf("%-10s %-26s %-10s %-12.0f %.0f%s\n", name,
				fmt.Sprintf("every %dh, %dx%ds", spec.Router.ScanIntervalHours, spec.Router.DownloadCount, spec.Router.DownloadSecs),
				check, estimate.ScanMiBPerDay, estimate.ControllerMiBPerDay, marker)
		}
		return nil
	case "show":
		name := ""
		if len(args) > 1 {
			name = args[1]
		}
		tier, err := profile.Resolve(name)
		if err != nil {
			return err
		}
		spec, err := profile.For(tier)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{
			"profile": spec.Tier, "summary": spec.Summary(), "estimate": spec.Estimate(),
			"router": spec.Router, "canary": spec.Canary, "policy": spec.Policy,
		}, true)
	case "detect":
		tier := profile.Detect()
		spec, err := profile.For(tier)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"profile": tier, "summary": spec.Summary()}, true)
	default:
		return errors.New("usage: cdn-mesh profile <list|show|detect>")
	}
}

func routerRunCmd(args []string) error {
	fs := flag.NewFlagSet("router run", flag.ContinueOnError)
	configPath := fs.String("config", "", "router config JSON")
	logPath := fs.String("log", "/var/log/cdn-mesh.log", "log file")
	maxLogMiB := fs.Int("max-log-mib", 1, "rotate log at this size")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := routeragent.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	return routeragent.Run(context.Background(), cfg, *logPath, int64(*maxLogMiB)*1024*1024)
}

func routerScanCmd(args []string) error {
	fs := flag.NewFlagSet("router scan", flag.ContinueOnError)
	configPath := fs.String("config", "", "router config JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := routeragent.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	candidates, err := routeragent.Scan(context.Background(), cfg)
	if err != nil {
		return err
	}
	if err := routeragent.Upload(context.Background(), cfg, candidates); err != nil {
		return err
	}
	return printJSON(map[string]any{"uploaded": len(candidates), "result_file": cfg.ResultFile}, true)
}

func routerUploadCmd(args []string) error {
	fs := flag.NewFlagSet("router upload", flag.ContinueOnError)
	configPath := fs.String("config", "", "router config JSON")
	csvPath := fs.String("csv", "", "CFST CSV")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := routeragent.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	candidates, err := routeragent.ParseCSV(*csvPath, cfg.TopN)
	if err != nil {
		return err
	}
	if err := routeragent.Upload(context.Background(), cfg, candidates); err != nil {
		return err
	}
	return printJSON(map[string]any{"uploaded": len(candidates)}, true)
}

func statusCmd(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	configPath := fs.String("config", "", "controller config JSON")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadController(*configPath)
	if err != nil {
		return err
	}
	token, err := config.ReadToken(cfg.StatusTokenFile)
	if err != nil {
		return err
	}
	body, err := adminRequest(cfg, "/status", http.MethodGet, token, nil)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(body, true)
	}
	return printStatusHuman(body)
}

func doctorCmd(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	configPath := fs.String("config", "", "controller config JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadController(*configPath)
	if err != nil {
		return err
	}
	_, err = adminRequest(cfg, "/healthz", http.MethodGet, "", nil)
	if err != nil {
		return fmt.Errorf("controller health: %w", err)
	}
	fmt.Println("[OK] controller health")
	token, err := config.ReadToken(cfg.StatusTokenFile)
	if err != nil {
		return err
	}
	status, err := adminRequest(cfg, "/status", http.MethodGet, token, nil)
	if err != nil {
		return fmt.Errorf("controller status: %w", err)
	}
	stale, pending, overridden, starved := 0, 0, 0, 0
	if root, ok := status.(map[string]any); ok {
		if storage, ok := root["storage"].(map[string]any); ok {
			fmt.Printf("[OK] storage networks=%v subscriptions=%v\n", storage["networks"], storage["subscriptions"])
		}
		if entries, ok := root["networks"].([]any); ok {
			for _, item := range entries {
				entry, _ := item.(map[string]any)
				if entry["stale"] == true {
					stale++
				}
				if entry["pending"] != nil {
					pending++
				}
				if entry["manual_override"] == true {
					overridden++
				}
				if eligible, ok := entry["eligible"].(float64); ok && eligible == 0 && entry["active_ip"] == nil {
					starved++
				}
			}
			fmt.Printf("[OK] policy entries=%d\n", len(entries))
		}
	}
	if starved > 0 {
		fmt.Printf("[WARN] %d target(s) have no eligible candidate: check min_speed_mbps, max_loss and validation\n", starved)
	}
	if stale > 0 {
		fmt.Printf("[WARN] stale measurements=%d\n", stale)
	} else {
		fmt.Println("[OK] measurements fresh")
	}
	if pending > 0 {
		fmt.Printf("[WARN] pending actions=%d\n", pending)
	}
	if overridden > 0 {
		fmt.Printf("[WARN] manual overrides=%d\n", overridden)
	}
	return nil
}

func explainCmd(args []string) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	configPath := fs.String("config", "", "controller config JSON")
	network := fs.String("network", "", "network ID")
	vps := fs.String("vps", "", "VPS ID")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadController(*configPath)
	if err != nil {
		return err
	}
	token, err := config.ReadToken(cfg.StatusTokenFile)
	if err != nil {
		return err
	}
	body, err := adminRequest(cfg, "/status", http.MethodGet, token, nil)
	if err != nil {
		return err
	}
	entry, err := findStatusEntry(body, *network, *vps)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(entry, true)
	}
	fmt.Printf("network=%s vps=%s active=%s version=%v\n", entry["network_id"], entry["vps_id"], entry["active_ip"], entry["decision_version"])
	if entry["manual_override"] == true {
		fmt.Printf("manual override: %v\n", entry["override_reason"])
	}
	fmt.Println("candidates:")
	if candidates, ok := entry["candidates"].([]any); ok {
		for _, item := range candidates {
			candidate, _ := item.(map[string]any)
			real := ""
			if speed, _ := candidate["real_speed_mbps"].(float64); speed > 0 {
				handshake, _ := candidate["real_handshake_ms"].(float64)
				real = fmt.Sprintf(" real=%5.2fMbps handshake=%5.1fms", speed, handshake)
			}
			probe := ""
			if latency, _ := candidate["probe_latency_ms"].(float64); latency > 0 {
				probes, _ := candidate["probes"].(float64)
				probe = fmt.Sprintf(" path=%5.1fms(n=%d)", latency, int(probes))
			}
			fmt.Printf("  %-16s %-10s score=%6.2f window=%6.2f peak=%6.2f loss=%4.2f latency=%6.1fms speed=%5.2fMbps%s%s %s\n",
				candidate["ip"], candidate["status"], candidate["score"], candidate["window_score"],
				candidate["best_score"], candidate["loss"], candidate["latency_ms"], candidate["speed_mbps"], real, probe, candidate["colo"])
		}
	}
	if eligible, ok := entry["eligible"].(float64); ok {
		fmt.Printf("eligible candidates: %d of %v\n", int(eligible), entry["candidate_count"])
	}
	return nil
}

func adminTargetCmd(action string, args []string, withIP bool) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	configPath := fs.String("config", "", "controller config JSON")
	network := fs.String("network", "", "network ID")
	vps := fs.String("vps", "", "VPS ID")
	ip := fs.String("ip", "", "candidate IP to pin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *network == "" || *vps == "" || (withIP && *ip == "") {
		return errors.New("--network and --vps are required")
	}
	cfg, err := config.LoadController(*configPath)
	if err != nil {
		return err
	}
	token, err := config.ReadToken(cfg.AdminTokenFile)
	if err != nil {
		return err
	}
	payloadMap := map[string]any{"network_id": *network, "vps_id": *vps}
	if withIP {
		payloadMap["ip"] = *ip
	}
	payload, _ := json.Marshal(payloadMap)
	body, err := adminRequest(cfg, "/admin/"+action, http.MethodPost, token, payload)
	if err != nil {
		return err
	}
	return printJSON(body, true)
}

func printStatusHuman(body any) error {
	root, ok := body.(map[string]any)
	if !ok {
		return errors.New("invalid status response")
	}
	entries, _ := root["networks"].([]any)
	if len(entries) == 0 {
		fmt.Println("no policy states yet")
		return nil
	}
	fmt.Printf("%-16s %-6s %-18s %-6s %-14s %-12s %s\n", "NETWORK", "VPS", "ACTIVE IP", "VER", "LAST SEEN", "STATE", "OVERRIDE")
	for _, item := range entries {
		entry, _ := item.(map[string]any)
		state := "ok"
		if entry["stale"] == true {
			state = "STALE"
		}
		if entry["pending"] != nil {
			state = "PENDING"
		}
		override := ""
		if entry["manual_override"] == true {
			override, _ = entry["override_reason"].(string)
		}
		fmt.Printf("%-16s %-6s %-18v %-6v %-14s %-12s %s\n", entry["network_id"], entry["vps_id"], entry["active_ip"], entry["decision_version"], formatAgo(entry["last_measurement_at"]), state, override)
	}
	return nil
}

func findStatusEntry(body any, networkID, vpsID string) (map[string]any, error) {
	root, ok := body.(map[string]any)
	if !ok {
		return nil, errors.New("invalid status response")
	}
	entries, _ := root["networks"].([]any)
	var matched []map[string]any
	for _, item := range entries {
		entry, _ := item.(map[string]any)
		if networkID != "" && entry["network_id"] != networkID {
			continue
		}
		if vpsID != "" && entry["vps_id"] != vpsID {
			continue
		}
		matched = append(matched, entry)
	}
	if len(matched) != 1 {
		return nil, errors.New("status entry not found or ambiguous")
	}
	return matched[0], nil
}

func formatAgo(value any) string {
	text, _ := value.(string)
	if text == "" {
		return "never"
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return "unknown"
	}
	delta := time.Since(parsed)
	if delta < time.Minute {
		return "just now"
	}
	if delta < time.Hour {
		return fmt.Sprintf("%dm ago", int(delta.Minutes()))
	}
	return fmt.Sprintf("%dh ago", int(delta.Hours()))
}

func rollbackCmd(args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	configPath := fs.String("config", "", "controller config JSON")
	network := fs.String("network", "", "network ID")
	vps := fs.String("vps", "", "VPS ID")
	version := fs.Int("version", 0, "subscription version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadController(*configPath)
	if err != nil {
		return err
	}
	token, err := config.ReadToken(cfg.AdminTokenFile)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{"network_id": *network, "vps_id": *vps, "version": *version})
	body, err := adminRequest(cfg, "/admin/rollback", http.MethodPost, token, payload)
	if err != nil {
		return err
	}
	return printJSON(body, true)
}

func resumeCmd(args []string) error {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	configPath := fs.String("config", "", "controller config JSON")
	network := fs.String("network", "", "network ID")
	vps := fs.String("vps", "", "VPS ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadController(*configPath)
	if err != nil {
		return err
	}
	token, err := config.ReadToken(cfg.AdminTokenFile)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{"network_id": *network, "vps_id": *vps})
	_, err = adminRequest(cfg, "/admin/resume", http.MethodPost, token, payload)
	return err
}

func adminRequest(cfg config.ControllerConfig, path, method, token string, payload []byte) (any, error) {
	host := cfg.Host
	if host == "0.0.0.0" || host == "" {
		host = "127.0.0.1"
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://%s:%d%s", host, cfg.Port, path), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, errors.New(strings.TrimSpace(string(data)))
	}
	var result any
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func printJSON(value any, enabled bool) error {
	if !enabled {
		return nil
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}
