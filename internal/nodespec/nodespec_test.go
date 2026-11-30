package nodespec

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestClashDiscovery(t *testing.T) {
	source := []byte(`proxies:
  - name: SJ XHTTP
    type: vless
    server: 104.21.74.239
    port: 443
    uuid: secret-uuid
    network: xhttp
    tls: true
    servername: cdn.example.com
    http-opts:
      path: /xhttp
      headers:
        Host: cdn.example.com
  - name: SJ REALITY
    type: vless
    server: 23.226.132.253
    port: 443
    uuid: secret-uuid
    network: tcp
    tls: true
    reality-opts:
      public-key: key
  - name: LA HY2
    type: hysteria2
    server: 23.226.132.253
    port: 8443
    password: secret-password
`)
	result, err := Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != "clash-yaml" || len(result.Nodes) != 3 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.Nodes[0].Class != CDNOK || result.Nodes[1].Class != DirectOnly || result.Nodes[2].Class != DirectOnly {
		t.Fatalf("wrong classification: %+v", result.Nodes)
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "secret-uuid") || strings.Contains(string(encoded), "secret-password") {
		t.Fatal("public discovery leaked credentials")
	}
	rendered, err := RenderClash(source, []string{result.Nodes[0].ID}, true)
	if err != nil {
		t.Fatal(err)
	}
	var output struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(rendered, &output); err != nil {
		t.Fatal(err)
	}
	if len(output.Proxies) != 3 || output.Proxies[0]["server"] != "__PREFERRED_IP__" || output.Proxies[0]["uuid"] != "secret-uuid" || output.Proxies[1]["server"] != "23.226.132.253" {
		t.Fatalf("template rendering changed protected fields: %s", rendered)
	}
}

func TestBase64URIAndVmess(t *testing.T) {
	uri := "vless://11111111-1111-1111-1111-111111111111@104.21.74.239:443?type=xhttp&security=tls&sni=cdn.example.com&host=cdn.example.com&path=%2Fxhttp#SJ\n"
	result, err := Parse([]byte(base64.StdEncoding.EncodeToString([]byte(uri))))
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != "base64-uri" || len(result.Nodes) != 1 || result.Nodes[0].Class != CDNOK {
		t.Fatalf("unexpected URI result: %+v", result)
	}
	vmessJSON := `{"v":"2","ps":"VMess WS","add":"104.21.74.239","port":"443","id":"secret","net":"ws","tls":"tls","host":"cdn.example.com","path":"/ws"}`
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	result, err = Parse([]byte(vmess))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Nodes) != 1 || result.Nodes[0].Protocol != "vmess" || result.Nodes[0].Class != CDNOK {
		t.Fatalf("unexpected VMess result: %+v", result)
	}
}

func TestSingboxAndXray(t *testing.T) {
	singbox := []byte(`{"outbounds":[{"type":"vless","tag":"singbox","server":"104.21.74.239","server_port":443,"uuid":"secret","tls":{"enabled":true,"server_name":"cdn.example.com"},"transport":{"type":"ws","path":"/ws","headers":{"Host":"cdn.example.com"}}}]}`)
	result, err := Parse(singbox)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Nodes) != 1 || result.Nodes[0].Class != CDNOK || result.Nodes[0].Transport != "ws" {
		t.Fatalf("unexpected sing-box result: %+v", result)
	}
	xray := []byte(`{"outbounds":[{"protocol":"vless","tag":"xray","settings":{"vnext":[{"address":"172.66.196.31","port":443,"users":[{"id":"secret","encryption":"none"}]}]},"streamSettings":{"network":"grpc","security":"tls","tlsSettings":{"serverName":"cdn.example.com"},"grpcSettings":{"serviceName":"grpc"}}}]}`)
	result, err = Parse(xray)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Nodes) != 1 || result.Nodes[0].Class != CDNOK || result.Nodes[0].ServiceName != "grpc" {
		t.Fatalf("unexpected Xray result: %+v", result)
	}
}
