package canary

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestBuildVLESSRequest(t *testing.T) {
	uuid := bytes.Repeat([]byte{0x11}, 16)
	payload := "GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n"
	data, err := buildVLESSRequestWithPayload(uuid, "1.1.1.1", 80, payload)
	if err != nil {
		t.Fatal(err)
	}
	if data[0] != 0 || !bytes.Equal(data[1:17], uuid) || data[17] != 0 || data[18] != 1 {
		t.Fatal("invalid VLESS header")
	}
	if binary.BigEndian.Uint16(data[19:21]) != 80 || data[21] != 1 || !bytes.Equal(data[22:26], []byte{1, 1, 1, 1}) {
		t.Fatal("invalid VLESS destination")
	}
	if !strings.Contains(string(data[26:]), "Host: 1.1.1.1") {
		t.Fatal("missing HTTP request")
	}
}

func TestParseUUID(t *testing.T) {
	if _, err := parseUUID("11111111-1111-4111-8111-111111111111"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseUUID("bad"); err == nil {
		t.Fatal("accepted invalid UUID")
	}
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in      string
		want    Target
		wantErr bool
	}{
		{in: "1.1.1.1:80", want: Target{Host: "1.1.1.1", Port: 80, Path: "/"}},
		{in: "speed.cloudflare.com:80/__down?bytes=1048576", want: Target{Host: "speed.cloudflare.com", Port: 80, Path: "/__down?bytes=1048576"}},
		{in: "example.com:443/x", want: Target{Host: "example.com", Port: 443, Path: "/x"}},
		{in: "example.com", wantErr: true},
		{in: "example.com:0/x", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%q: expected error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("%q: got %+v want %+v", tc.in, got, tc.want)
		}
	}
}
