package nodespec

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Classification string

const (
	CDNOK      Classification = "cdn_ok"
	DirectOnly Classification = "direct_only"
	Unknown    Classification = "unknown"
)

type NodeSpec struct {
	ID          string
	Name        string
	Protocol    string
	Transport   string
	Server      string
	Port        int
	SNI         string
	Host        string
	Path        string
	ServiceName string
	Mode        string
	ALPN        []string
	TLS         bool
	Reality     bool
	UUID        string
	Password    string
	Class       Classification
	Reason      string
	raw         map[string]any
}

type PublicNode struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Protocol    string         `json:"protocol"`
	Transport   string         `json:"transport"`
	Server      string         `json:"server"`
	Port        int            `json:"port"`
	SNI         string         `json:"sni,omitempty"`
	Host        string         `json:"host,omitempty"`
	Path        string         `json:"path,omitempty"`
	ServiceName string         `json:"service_name,omitempty"`
	TLS         bool           `json:"tls"`
	Class       Classification `json:"class"`
	Reason      string         `json:"reason"`
}

func (n NodeSpec) Public() PublicNode {
	return PublicNode{
		ID: n.ID, Name: n.Name, Protocol: n.Protocol, Transport: n.Transport, Server: n.Server, Port: n.Port,
		SNI: n.SNI, Host: n.Host, Path: n.Path, ServiceName: n.ServiceName, TLS: n.TLS, Class: n.Class, Reason: n.Reason,
	}
}

type Result struct {
	Format string       `json:"format"`
	Nodes  []PublicNode `json:"nodes"`
}

func Detect(data []byte) (string, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return "", errors.New("empty source")
	}
	var object map[string]any
	if json.Unmarshal(data, &object) == nil {
		if _, ok := object["proxies"]; ok {
			return "clash-json", nil
		}
		if _, ok := object["outbounds"]; ok {
			return "json", nil
		}
		return "json", nil
	}
	var document yaml.Node
	if yaml.Unmarshal(data, &document) == nil {
		var clash struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if yaml.Unmarshal(data, &clash) == nil && len(clash.Proxies) > 0 {
			return "clash-yaml", nil
		}
	}
	if strings.Contains(trimmed, "://") {
		return "uri", nil
	}
	if decoded, err := decodeBase64(trimmed); err == nil && strings.Contains(decoded, "://") {
		return "base64-uri", nil
	}
	return "", errors.New("unsupported subscription source")
}

func Parse(data []byte) (Result, error) {
	format, nodes, err := ParseNodes(data)
	if err != nil {
		return Result{}, err
	}
	public := make([]PublicNode, 0, len(nodes))
	for _, node := range nodes {
		public = append(public, node.Public())
	}
	return Result{Format: format, Nodes: public}, nil
}

func ParseNodes(data []byte) (string, []NodeSpec, error) {
	format, err := Detect(data)
	if err != nil {
		return "", nil, err
	}
	var nodes []NodeSpec
	switch format {
	case "clash-yaml":
		nodes, err = parseClashYAML(data)
	case "clash-json":
		nodes, err = parseClashJSON(data)
	case "json":
		nodes, err = parseJSON(data)
	case "uri":
		nodes, err = parseURILines(string(data))
	case "base64-uri":
		var decoded string
		decoded, err = decodeBase64(strings.TrimSpace(string(data)))
		if err == nil {
			nodes, err = parseURILines(decoded)
		}
	}
	if err != nil {
		return "", nil, err
	}
	if len(nodes) == 0 {
		return "", nil, errors.New("no proxy nodes found")
	}
	for i := range nodes {
		nodes[i].Class, nodes[i].Reason = classify(nodes[i])
		nodes[i].ID = nodeID(nodes[i].raw, i)
	}
	return format, nodes, nil
}

func RenderClash(data []byte, selectedIDs []string, includeDirect bool) ([]byte, error) {
	format, err := Detect(data)
	if err != nil {
		return nil, err
	}
	if format != "clash-yaml" && format != "clash-json" {
		return nil, errors.New("template rendering currently requires a Clash YAML/JSON source")
	}
	var doc map[string]any
	if format == "clash-json" {
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, err
		}
	} else if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	proxies, ok := doc["proxies"].([]any)
	if !ok {
		return nil, errors.New("Clash source has no proxies")
	}
	wanted := map[string]bool{}
	for _, id := range selectedIDs {
		wanted[id] = true
	}
	selected := make([]any, 0, len(proxies))
	matched := 0
	for i, item := range proxies {
		proxy := mapValue(item)
		if proxy == nil {
			continue
		}
		node := clashNode(proxy)
		class, _ := classify(node)
		id := nodeID(proxy, i)
		if wanted[id] {
			if class != CDNOK {
				return nil, fmt.Errorf("node %s is not CDN compatible", id)
			}
			proxy["server"] = "__PREFERRED_IP__"
			selected = append(selected, proxy)
			matched++
			delete(wanted, id)
		} else if includeDirect && class == DirectOnly {
			selected = append(selected, proxy)
		}
	}
	if matched == 0 || len(wanted) > 0 {
		return nil, errors.New("selection contains unknown nodes")
	}
	doc["proxies"] = selected
	return yaml.Marshal(doc)
}

func parseClashYAML(data []byte) ([]NodeSpec, error) {
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var nodes []NodeSpec
	for _, proxy := range doc.Proxies {
		nodes = append(nodes, clashNode(proxy))
	}
	return nodes, nil
}

func parseClashJSON(data []byte) ([]NodeSpec, error) {
	var doc struct {
		Proxies []map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var nodes []NodeSpec
	for _, proxy := range doc.Proxies {
		nodes = append(nodes, clashNode(proxy))
	}
	return nodes, nil
}

func clashNode(proxy map[string]any) NodeSpec {
	n := NodeSpec{
		Name: stringValue(proxy["name"]), Protocol: strings.ToLower(stringValue(proxy["type"])),
		Server: stringValue(proxy["server"]), Port: intValue(proxy["port"]), UUID: stringValue(proxy["uuid"]),
		Password: stringValue(proxy["password"]), Transport: strings.ToLower(stringValue(proxy["network"])), raw: proxy,
	}
	if n.Transport == "" {
		n.Transport = "tcp"
	}
	n.TLS = boolValue(proxy["tls"])
	n.ALPN = stringSliceValue(proxy["alpn"])
	n.SNI = stringValue(proxy["servername"])
	if n.SNI == "" {
		n.SNI = stringValue(proxy["sni"])
	}
	if opts := mapValue(proxy["ws-opts"]); opts != nil {
		n.Path = stringValue(opts["path"])
		n.Host = headerHost(opts["headers"])
	}
	if opts := mapValue(proxy["http-opts"]); opts != nil {
		if n.Path == "" {
			n.Path = stringValue(opts["path"])
		}
		if n.Host == "" {
			n.Host = headerHost(opts["headers"])
		}
	}
	if opts := mapValue(proxy["xhttp-opts"]); opts != nil {
		if n.Path == "" {
			n.Path = stringValue(opts["path"])
		}
		if n.Host == "" {
			n.Host = stringValue(opts["host"])
		}
		n.Mode = strings.ToLower(stringValue(opts["mode"]))
	}
	if opts := mapValue(proxy["grpc-opts"]); opts != nil {
		n.ServiceName = stringValue(opts["grpc-service-name"])
	}
	n.Reality = mapValue(proxy["reality-opts"]) != nil
	return n
}

func parseJSON(data []byte) ([]NodeSpec, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	outbounds, ok := doc["outbounds"].([]any)
	if !ok {
		return nil, errors.New("JSON source has no outbounds")
	}
	var nodes []NodeSpec
	for _, item := range outbounds {
		outbound, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if _, singbox := outbound["type"]; singbox {
			nodes = append(nodes, singboxNode(outbound))
		} else if _, xray := outbound["protocol"]; xray {
			if node, ok := xrayNode(outbound); ok {
				nodes = append(nodes, node)
			}
		}
	}
	return nodes, nil
}

func singboxNode(outbound map[string]any) NodeSpec {
	n := NodeSpec{
		Name: stringValue(outbound["tag"]), Protocol: strings.ToLower(stringValue(outbound["type"])),
		Server: stringValue(outbound["server"]), Port: intValue(outbound["server_port"]),
		UUID: stringValue(outbound["uuid"]), Password: stringValue(outbound["password"]), raw: outbound,
	}
	if tls := mapValue(outbound["tls"]); tls != nil {
		n.TLS = boolValue(tls["enabled"])
		n.SNI = stringValue(tls["server_name"])
		n.Reality = boolValue(tls["reality"])
	}
	if transport := mapValue(outbound["transport"]); transport != nil {
		n.Transport = strings.ToLower(stringValue(transport["type"]))
		n.Path = stringValue(transport["path"])
		n.Host = headerHost(transport["headers"])
		n.ServiceName = stringValue(transport["service_name"])
	}
	if n.Transport == "" {
		n.Transport = "tcp"
	}
	return n
}

func xrayNode(outbound map[string]any) (NodeSpec, bool) {
	n := NodeSpec{Name: stringValue(outbound["tag"]), Protocol: strings.ToLower(stringValue(outbound["protocol"])), Transport: "tcp", raw: outbound}
	settings := mapValue(outbound["settings"])
	if settings == nil {
		return n, false
	}
	if next := sliceValue(settings["vnext"]); len(next) > 0 {
		first := mapValue(next[0])
		n.Server = stringValue(first["address"])
		n.Port = intValue(first["port"])
		if users := sliceValue(first["users"]); len(users) > 0 {
			user := mapValue(users[0])
			n.UUID = stringValue(user["id"])
		}
	}
	if servers := sliceValue(settings["servers"]); len(servers) > 0 {
		first := mapValue(servers[0])
		n.Server = stringValue(first["address"])
		n.Port = intValue(first["port"])
		n.Password = stringValue(first["password"])
	}
	stream := mapValue(outbound["streamSettings"])
	if stream == nil {
		return n, n.Server != ""
	}
	n.Transport = strings.ToLower(stringValue(stream["network"]))
	n.TLS = stringValue(stream["security"]) == "tls"
	n.Reality = mapValue(stream["realitySettings"]) != nil
	if tls := mapValue(stream["tlsSettings"]); tls != nil {
		n.SNI = stringValue(tls["serverName"])
	}
	if ws := mapValue(stream["wsSettings"]); ws != nil {
		n.Path = stringValue(ws["path"])
		n.Host = headerHost(ws["headers"])
	}
	if http := mapValue(stream["httpSettings"]); http != nil {
		n.Path = stringValue(http["path"])
		n.Host = firstString(http["host"])
	}
	if grpc := mapValue(stream["grpcSettings"]); grpc != nil {
		n.ServiceName = stringValue(grpc["serviceName"])
	}
	return n, n.Server != ""
}

func parseURILines(text string) ([]NodeSpec, error) {
	var nodes []NodeSpec
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if node, ok := parseURI(line); ok {
			nodes = append(nodes, node)
		}
	}
	return nodes, nil
}

func parseURI(value string) (NodeSpec, bool) {
	u, err := url.Parse(value)
	if err != nil {
		return NodeSpec{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "vmess" {
		node, ok := parseVmess(value)
		return node, ok
	}
	if scheme != "vless" && scheme != "trojan" && scheme != "ss" {
		return NodeSpec{}, false
	}
	n := NodeSpec{Protocol: scheme, Server: u.Hostname(), raw: map[string]any{"uri": value}}
	n.Port = intValue(u.Port())
	if u.User != nil {
		if scheme == "vless" {
			n.UUID = u.User.Username()
		} else {
			n.Password, _ = u.User.Password()
		}
	}
	n.Name = u.Fragment
	if decoded, err := url.QueryUnescape(n.Name); err == nil {
		n.Name = decoded
	}
	query := u.Query()
	n.Transport = strings.ToLower(query.Get("type"))
	if n.Transport == "" {
		n.Transport = "tcp"
	}
	n.TLS = query.Get("security") == "tls" || scheme == "trojan"
	n.SNI = query.Get("sni")
	if n.SNI == "" {
		n.SNI = query.Get("serverName")
	}
	n.Host = query.Get("host")
	n.Path = query.Get("path")
	n.ServiceName = query.Get("serviceName")
	n.Reality = query.Get("security") == "reality"
	return n, n.Server != ""
}

func parseVmess(value string) (NodeSpec, bool) {
	encoded := strings.TrimPrefix(value, "vmess://")
	decoded, err := decodeBase64(encoded)
	if err != nil {
		return NodeSpec{}, false
	}
	var raw map[string]any
	if json.Unmarshal([]byte(decoded), &raw) != nil {
		return NodeSpec{}, false
	}
	n := NodeSpec{Protocol: "vmess", Name: stringValue(raw["ps"]), Server: stringValue(raw["add"]), UUID: stringValue(raw["id"]), raw: raw}
	n.Port = intValue(raw["port"])
	if port, err := strconv.Atoi(stringValue(raw["port"])); err == nil {
		n.Port = port
	}
	n.Transport = strings.ToLower(stringValue(raw["net"]))
	if n.Transport == "" {
		n.Transport = "tcp"
	}
	n.TLS = stringValue(raw["tls"]) == "tls"
	n.SNI = stringValue(raw["sni"])
	n.Host = stringValue(raw["host"])
	n.Path = stringValue(raw["path"])
	n.ServiceName = stringValue(raw["path"])
	return n, n.Server != ""
}

func classify(n NodeSpec) (Classification, string) {
	protocol := strings.ToLower(n.Protocol)
	transport := strings.ToLower(n.Transport)
	if n.Reality || protocol == "hysteria2" || protocol == "tuic" || protocol == "ss" {
		return DirectOnly, "transport/protocol is not HTTP CDN compatible"
	}
	if protocol != "vless" && protocol != "vmess" && protocol != "trojan" {
		return Unknown, "unsupported protocol"
	}
	if transport != "xhttp" && transport != "ws" && transport != "grpc" {
		return DirectOnly, "TCP/UDP transport is not CDN compatible"
	}
	if !n.TLS {
		return Unknown, "CDN candidate requires TLS"
	}
	if n.Server == "" || n.Port < 1 || n.Port > 65535 {
		return Unknown, "incomplete endpoint"
	}
	return CDNOK, "HTTP transport with TLS"
}

func nodeID(raw map[string]any, index int) string {
	encoded, _ := json.Marshal(raw)
	sum := sha256.Sum256(append(encoded, []byte(fmt.Sprintf(":%d", index))...))
	return "node-" + hex.EncodeToString(sum[:4])
}

func decodeBase64(value string) (string, error) {
	value = strings.Join(strings.Fields(value), "")
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(value); err == nil {
			return string(decoded), nil
		}
	}
	return "", errors.New("invalid base64")
}

func stringSliceValue(value any) []string {
	values := sliceValue(value)
	result := make([]string, 0, len(values))
	for _, item := range values {
		result = append(result, strings.ToLower(stringValue(item)))
	}
	return result
}

func firstString(value any) string {
	if values := sliceValue(value); len(values) > 0 {
		return stringValue(values[0])
	}
	return stringValue(value)
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}

func intValue(value any) int {
	switch typed := value.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	case string:
		parsed, _ := strconv.Atoi(typed)
		return parsed
	default:
		return 0
	}
}

func boolValue(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return typed == "true"
	default:
		return false
	}
}

func mapValue(value any) map[string]any {
	if value == nil {
		return nil
	}
	if result, ok := value.(map[string]any); ok {
		return result
	}
	return nil
}

func sliceValue(value any) []any {
	if value == nil {
		return nil
	}
	if result, ok := value.([]any); ok {
		return result
	}
	return nil
}

func headerHost(value any) string {
	headers := mapValue(value)
	if headers == nil {
		return ""
	}
	for key, item := range headers {
		if strings.EqualFold(key, "Host") || strings.EqualFold(key, "host") {
			return stringValue(item)
		}
	}
	return ""
}
