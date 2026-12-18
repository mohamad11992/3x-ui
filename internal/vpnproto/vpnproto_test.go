package vpnproto

import (
	"strings"
	"testing"
	"time"
)

func TestConfigs(t *testing.T) {
	s := &Settings{ServerName: "panel.example.ir", CertFile: "/root/cert/fullchain.pem", KeyFile: "/root/cert/privkey.pem",
		Clients: []Client{{Email: "neo123456", Password: "secret12345678", Enable: true}, {Email: "off", Password: "x", Enable: false}, {Email: "exp", Password: "x", Enable: true, ExpiryTime: 1}}}
	now := time.Now()
	sw := SwanctlConf(1, s, now)
	if !strings.Contains(sw, "eap-mschapv2") || !strings.Contains(sw, "neo123456") || strings.Contains(sw, "eap-off") || strings.Contains(sw, "eap-exp") {
		t.Fatal(sw)
	}
	oc := OcservConf(2, 443, s, now)
	if !strings.Contains(oc, "tcp-port = 443") || !strings.Contains(OcservPasswd(s, now), "neo123456:*:$6$") {
		t.Fatal(oc)
	}
}

func TestParseSwanctlSAs(t *testing.T) {
	raw := "remote-eap-id = neo123456\nbytes-in = 100\nbytes-out = 50\nremote-eap-id = neo123456\nbytes-in = 10\nbytes-out = 5\n"
	n, traffic := parseSwanctlSAs(raw)
	if n != 1 || traffic["neo123456"] != 165 {
		t.Fatalf("n=%d traffic=%v", n, traffic)
	}
}
