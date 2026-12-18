// Package vpnproto implements IKEv2 (strongSwan/swanctl) and
// OpenConnect (ocserv) inbound backends for the 3x-ui panel.
// GPL-3.0, same license as upstream 3x-ui.
package vpnproto

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Client is one username/password account.
type Client struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	Enable     bool   `json:"enable"`
	ExpiryTime int64  `json:"expiryTime"` // ms epoch, 0 = never
	TotalGB    int64  `json:"totalGB"`    // bytes, 0 = unlimited
}

// Settings mirrors inbound.settings JSON for ikev2/openconnect.
type Settings struct {
	Clients     []Client `json:"clients"`
	ServerName  string   `json:"serverName"` // cert CN / domain
	CertFile    string   `json:"certFile"`
	KeyFile     string   `json:"keyFile"`
	Pool        string   `json:"pool"`        // e.g. 192.168.50.0/24
	DNS         string   `json:"dns"`         // e.g. 1.1.1.1
	MaxSessions int      `json:"maxSessions"` // openconnect, 0 = 1
	// Reference-panel fields (IKEv2 Protocol tab)
	EAPMethod     string `json:"eapMethod"` // eap-mschapv2
	MTU           int    `json:"mtu"`       // client MTU, default 1400
	MSSClamp      int    `json:"mssClamp"`  // TCP MSS clamp, default 1360
	IKEProposals  string `json:"ikeProposals"`
	ESPProposals  string `json:"espProposals"`
	Fragmentation bool   `json:"fragmentation"`
	MOBIKE        bool   `json:"mobike"`
	ForceUDP      bool   `json:"forceUdp"`
	DPDDelay      string `json:"dpdDelay"`   // 30s
	DPDTimeout    string `json:"dpdTimeout"` // 120s
	DPDAction     string `json:"dpdAction"`  // clear
	IKERekey      string `json:"ikeRekey"`   // 4h
	ChildRekey    string `json:"childRekey"` // 1h
	TunnelMode    string `json:"tunnelMode"` // full|split
	LocalTS       string `json:"localTs"`    // split tunnel CIDRs
	NATKeepalive  string `json:"natKeepalive"`
	SendCert      string `json:"sendCert"` // always|ifasked|never
	// OpenConnect extras
	UDPEnabled bool   `json:"udpEnabled"`
	Banner     string `json:"banner"`
}

func ParseSettings(raw string) (*Settings, error) {
	s := &Settings{}
	if strings.TrimSpace(raw) == "" {
		return s, nil
	}
	if err := json.Unmarshal([]byte(raw), s); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Settings) activeClients(now time.Time) []Client {
	var out []Client
	for _, c := range s.Clients {
		if !c.Enable || c.Email == "" || c.Password == "" {
			continue
		}
		if c.ExpiryTime > 0 && now.UnixMilli() > c.ExpiryTime {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

func defaults(s *Settings, proto string) {
	if s.Pool == "" {
		if proto == "ikev2" {
			s.Pool = "192.168.50.0/24"
		} else {
			s.Pool = "192.168.60.0/24"
		}
	}
	if s.DNS == "" {
		s.DNS = "1.1.1.1"
	}
	if s.MaxSessions <= 0 {
		s.MaxSessions = 1
	}
	if s.EAPMethod == "" {
		s.EAPMethod = "eap-mschapv2"
	}
	if s.MTU <= 0 {
		s.MTU = 1400
	}
	if s.MSSClamp <= 0 {
		s.MSSClamp = 1360
	}
	if s.IKEProposals == "" {
		s.IKEProposals = "aes128gcm16-prfsha256-curve25519,chacha20poly1305-prfsha256-curve25519,aes256-sha256-modp2048"
	}
	if s.ESPProposals == "" {
		s.ESPProposals = "aes128gcm16,chacha20poly1305,aes256gcm16"
	}
	if s.DPDDelay == "" {
		s.DPDDelay = "30s"
	}
	if s.DPDAction == "" {
		s.DPDAction = "clear"
	}
	if s.SendCert == "" {
		s.SendCert = "always"
	}
	if s.LocalTS == "" {
		s.LocalTS = "0.0.0.0/0"
	}
}

// SwanctlConf renders /etc/swanctl/conf.d/3x-ui-ikev2-<id>.conf
func SwanctlConf(id int, s *Settings, now time.Time) string {
	defaults(s, "ikev2")
	var b strings.Builder
	fmt.Fprintf(&b, "connections {\n  3x-ui-ikev2-%d {\n    version = 2\n    proposals = %s\n    dpd_delay = %s\n    send_cert = %s\n    fragmentation = %s\n    mobike = %s\n    encap = %s\n    local {\n      auth = pubkey\n      certs = %s\n      id = %s\n    }\n    remote {\n      auth = %s\n      eap_id = %%any\n    }\n    children {\n      3x-ui-ikev2-%d {\n        local_ts = %s\n        esp_proposals = %s\n        dpd_action = %s\n        close_action = clear\n        rekey_time = %s\n      }\n    }\n    pools = 3x-ui-pool-%d\n  }\n}\npools {\n  3x-ui-pool-%d {\n    addrs = %s\n    dns = %s\n  }\n}\nsecrets {\n", id, s.IKEProposals, s.DPDDelay, s.SendCert, yesNo(s.Fragmentation), yesNo(s.MOBIKE), yesNo(s.ForceUDP), filepath.Base(s.CertFile), s.ServerName, s.EAPMethod, id, s.LocalTS, s.ESPProposals, s.DPDAction, orDefault(s.ChildRekey, "1h"), id, id, s.Pool, s.DNS)
	for _, c := range s.activeClients(now) {
		fmt.Fprintf(&b, "  eap-%s {\n    id = %s\n    secret = %q\n  }\n", sanitize(c.Email), c.Email, c.Password)
	}
	b.WriteString("}\n")
	return b.String()
}

// OcservConf renders ocserv config fragment for one inbound.
func OcservConf(id, port int, s *Settings, now time.Time) string {
	defaults(s, "openconnect")
	if port <= 0 {
		port = 443
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# 3x-ui openconnect inbound %d\nauth = \"plain[passwd=/etc/ocserv/3x-ui-%d.passwd]\"\ntcp-port = %d\nudp-port = %d\nserver-cert = %s\nserver-key = %s\nipv4-network = %s\nipv4-netmask = 255.255.255.0\ndns = %s\nmax-same-clients = %d\nisolate-workers = false\nuse-occtl = true\n", id, id, port, port, s.CertFile, s.KeyFile, networkAddr(s.Pool), s.DNS, s.MaxSessions)
	return b.String()
}

// OcservPasswd renders plain passwd file lines user:*:password (ocpasswd format uses crypt; plain auth accepts cleartext with * placeholder group field as generated by ocpasswd -g).
func OcservPasswd(s *Settings, now time.Time) string {
	var b strings.Builder
	for _, c := range s.activeClients(now) {
		fmt.Fprintf(&b, "%s:*:%s\n", c.Email, c.Password)
	}
	return b.String()
}

func networkAddr(pool string) string {
	if i := strings.Index(pool, "/"); i > 0 {
		return pool[:i]
	}
	return pool
}

func sanitize(s string) string {
	r := strings.NewReplacer("@", "-", ".", "-", " ", "-", "/", "-")
	return r.Replace(s)
}

// Apply writes config files and reloads the daemon. Best-effort:
// missing daemon returns error so panel can show status.
func Apply(proto string, id, port int, s *Settings) error {
	now := time.Now()
	switch proto {
	case "ikev2":
		path := fmt.Sprintf("/etc/swanctl/conf.d/3x-ui-ikev2-%d.conf", id)
		if err := writeFile(path, SwanctlConf(id, s, now), 0600); err != nil {
			return err
		}
		return run("swanctl", "--load-all")
	case "openconnect":
		if err := writeFile(fmt.Sprintf("/etc/ocserv/3x-ui-%d.conf", id), OcservConf(id, port, s, now), 0644); err != nil {
			return err
		}
		if err := writeFile(fmt.Sprintf("/etc/ocserv/3x-ui-%d.passwd", id), OcservPasswd(s, now), 0600); err != nil {
			return err
		}
		return run("systemctl", "reload-or-restart", "ocserv")
	}
	return fmt.Errorf("unknown protocol %s", proto)
}

// Remove deletes generated config and reloads.
func Remove(proto string, id int) error {
	switch proto {
	case "ikev2":
		_ = os.Remove(fmt.Sprintf("/etc/swanctl/conf.d/3x-ui-ikev2-%d.conf", id))
		return run("swanctl", "--load-all")
	case "openconnect":
		_ = os.Remove(fmt.Sprintf("/etc/ocserv/3x-ui-%d.conf", id))
		_ = os.Remove(fmt.Sprintf("/etc/ocserv/3x-ui-%d.passwd", id))
		return run("systemctl", "reload-or-restart", "ocserv")
	}
	return nil
}

// Status reports daemon presence.
func Status(proto string) string {
	bin := map[string]string{"ikev2": "swanctl", "openconnect": "ocserv"}[proto]
	if _, err := exec.LookPath(bin); err != nil {
		return "not-installed"
	}
	return "installed"
}

// NATCommands returns iptables commands for pool masquerade (run once at install).
func NATCommands(pool, iface string) []string {
	return []string{
		fmt.Sprintf("iptables -t nat -A POSTROUTING -s %s -o %s -j MASQUERADE", pool, iface),
		fmt.Sprintf("iptables -A FORWARD -s %s -j ACCEPT", pool),
		fmt.Sprintf("iptables -A FORWARD -d %s -m state --state RELATED,ESTABLISHED -j ACCEPT", pool),
		"sysctl -w net.ipv4.ip_forward=1",
	}
}

// InstallCommands per distro family.
func InstallCommands(proto string) []string {
	if proto == "ikev2" {
		return []string{"apt-get install -y strongswan strongswan-swanctl charon-systemd libcharon-extra-plugins"}
	}
	return []string{"apt-get install -y ocserv"}
}

func writeFile(path, content string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), perm)
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %s", name, args, strings.TrimSpace(string(out)))
	}
	return nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
