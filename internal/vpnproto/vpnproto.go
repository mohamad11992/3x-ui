// Package vpnproto implements IKEv2 (strongSwan/swanctl) and
// OpenConnect (ocserv) inbound backends for the 3x-ui panel.
// GPL-3.0, same license as upstream 3x-ui.
package vpnproto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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
	Clients       []Client `json:"clients"`
	ServerName    string   `json:"serverName"` // cert CN / domain
	CertFile      string   `json:"certFile"`
	KeyFile       string   `json:"keyFile"`
	Pool          string   `json:"pool"`
	DNS           string   `json:"dns"`
	MaxSessions   int      `json:"maxSessions"`
	EAPMethod     string   `json:"eapMethod"`
	MTU           int      `json:"mtu"`
	MSSClamp      int      `json:"mssClamp"`
	IKEProposals  string   `json:"ikeProposals"`
	ESPProposals  string   `json:"espProposals"`
	Fragmentation bool     `json:"fragmentation"`
	MOBIKE        bool     `json:"mobike"`
	ForceUDP      bool     `json:"forceUdp"`
	DPDDelay      string   `json:"dpdDelay"`
	DPDTimeout    string   `json:"dpdTimeout"`
	DPDAction     string   `json:"dpdAction"`
	IKERekey      string   `json:"ikeRekey"`
	ChildRekey    string   `json:"childRekey"`
	TunnelMode    string   `json:"tunnelMode"`
	LocalTS       string   `json:"localTs"`
	NATKeepalive  string   `json:"natKeepalive"`
	SendCert      string   `json:"sendCert"`
	UDPEnabled    bool     `json:"udpEnabled"`
	Banner        string   `json:"banner"`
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
		s.DNS = "1.1.1.1, 8.8.8.8"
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
		s.IKEProposals = "aes128gcm16-prfsha256-curve25519,chacha20poly1305-prfsha256-curve25519,aes256-sha256-modp2048,aes128-sha256-modp2048"
	}
	if s.ESPProposals == "" {
		s.ESPProposals = "aes128gcm16,chacha20poly1305,aes256gcm16,aes256-sha256"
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
	if s.LocalTS == "" || s.TunnelMode != "split" {
		s.LocalTS = "0.0.0.0/0"
	}
}

// resolveCert fills CertFile/KeyFile/ServerName from the panel's usual
// cert store (/root/cert/<domain>/fullchain.pem + privkey.pem) when the
// admin left them blank, so a fresh inbound works out of the box.
func resolveCert(s *Settings) {
	if s.CertFile != "" && s.KeyFile != "" {
		return
	}
	var dirs []string
	if s.ServerName != "" {
		dirs = append(dirs, filepath.Join("/root/cert", s.ServerName))
	}
	if found, _ := filepath.Glob("/root/cert/*/fullchain.pem"); len(found) > 0 {
		sort.Strings(found)
		for _, f := range found {
			d := filepath.Dir(f)
			if filepath.Base(d) == "ip" {
				continue // IP cert, not usable as IKE identity
			}
			dirs = append(dirs, d)
		}
	}
	for _, d := range dirs {
		cert := filepath.Join(d, "fullchain.pem")
		if _, err := os.Stat(cert); err != nil {
			continue
		}
		key := ""
		for _, name := range []string{"privkey.pem", "key.pem", "private.key"} {
			if _, err := os.Stat(filepath.Join(d, name)); err == nil {
				key = filepath.Join(d, name)
				break
			}
		}
		if key == "" {
			continue
		}
		if s.CertFile == "" {
			s.CertFile = cert
		}
		if s.KeyFile == "" {
			s.KeyFile = key
		}
		if s.ServerName == "" {
			s.ServerName = filepath.Base(d)
		}
		return
	}
}

// SwanctlConf renders /etc/swanctl/conf.d/3x-ui-ikev2-<id>.conf
func SwanctlConf(id int, s *Settings, now time.Time) string {
	defaults(s, "ikev2")
	ike := s.IKEProposals
	if !strings.Contains(ike, "modp2048") {
		ike += ",aes256-sha256-modp2048,aes128-sha256-modp2048"
	}
	esp := s.ESPProposals
	if !strings.Contains(esp, "aes256-sha256") {
		esp += ",aes256-sha256"
	}
	unique := "never"
	if s.MaxSessions <= 1 {
		unique = "replace"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "connections {\n  3x-ui-ikev2-%d {\n    version = 2\n    proposals = %s\n    dpd_delay = %s\n    send_cert = %s\n    fragmentation = %s\n    mobike = %s\n    encap = %s\n    unique = %s\n    rekey_time = %s\n    local {\n      auth = pubkey\n", id, ike, s.DPDDelay, s.SendCert, yesNo(s.Fragmentation), yesNo(s.MOBIKE), yesNo(s.ForceUDP), unique, orDefault(s.IKERekey, "4h"))
	if s.CertFile != "" {
		fmt.Fprintf(&b, "      certs = %s\n", filepath.Base(s.CertFile))
	}
	if s.ServerName != "" {
		fmt.Fprintf(&b, "      id = %s\n", s.ServerName)
	}
	fmt.Fprintf(&b, "    }\n    remote {\n      auth = %s\n      eap_id = %%any\n    }\n    children {\n      3x-ui-ikev2-%d {\n        local_ts = %s\n        esp_proposals = %s\n        dpd_action = %s\n        close_action = clear\n        rekey_time = %s\n      }\n    }\n    pools = 3x-ui-pool-%d\n  }\n}\npools {\n  3x-ui-pool-%d {\n    addrs = %s\n    dns = %s\n  }\n}\nsecrets {\n", s.EAPMethod, id, s.LocalTS, esp, s.DPDAction, orDefault(s.ChildRekey, "1h"), id, id, s.Pool, s.DNS)
	for _, c := range s.activeClients(now) {
		fmt.Fprintf(&b, "  eap-%s {\n    id = %q\n    secret = %q\n  }\n", sanitize(c.Email), c.Email, c.Password)
	}
	b.WriteString("}\n")
	return b.String()
}

// OcservConf renders the full /etc/ocserv/ocserv.conf for one inbound.
func OcservConf(id, port int, s *Settings, now time.Time) string {
	defaults(s, "openconnect")
	if port <= 0 {
		port = 443
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# 3x-ui openconnect inbound %d (managed by panel, do not edit)\nauth = \"plain[passwd=/etc/ocserv/3x-ui-%d.passwd]\"\ntcp-port = %d\n", id, id, port)
	if s.UDPEnabled {
		fmt.Fprintf(&b, "udp-port = %d\n", port)
	}
	fmt.Fprintf(&b, "run-as-user = nobody\nrun-as-group = nogroup\nsocket-file = /run/ocserv-socket\nchroot-dir = /var/lib/ocserv\nisolate-workers = false\nmax-clients = 256\nmax-same-clients = %d\nserver-cert = %s\nserver-key = %s\n", s.MaxSessions, s.CertFile, s.KeyFile)
	if s.CertFile != "" {
		fmt.Fprintf(&b, "ca-cert = %s\n", s.CertFile)
	}
	fmt.Fprintf(&b, "ipv4-network = %s\nipv4-netmask = %s\n", networkAddr(s.Pool), poolNetmask(s.Pool))
	for _, dns := range strings.Split(s.DNS, ",") {
		if dns = strings.TrimSpace(dns); dns != "" {
			fmt.Fprintf(&b, "dns = %s\n", dns)
		}
	}
	fmt.Fprintf(&b, "tunnel-all-dns = true\nmtu = %d\ncisco-client-compat = true\ndtls-legacy = true\nkeepalive = 32400\ndpd = 90\nmobile-dpd = 1800\nswitch-to-tcp-timeout = 25\ntry-mtu-discovery = true\nping-leases = false\nuse-occtl = true\npid-file = /run/ocserv.pid\nlog-level = 2\ndevice = vpns\npredictable-ips = true\n", s.MTU)
	if s.Banner != "" {
		fmt.Fprintf(&b, "banner = %q\n", s.Banner)
	}
	return b.String()
}

// OcservPasswd renders ocpasswd lines user:*:sha512crypt(password).
// ocserv plain auth verifies with crypt(), so cleartext never works.
func OcservPasswd(s *Settings, now time.Time) string {
	var b strings.Builder
	for _, c := range s.activeClients(now) {
		fmt.Fprintf(&b, "%s:*:%s\n", c.Email, cryptPassword(c.Password))
	}
	return b.String()
}

func cryptPassword(password string) string {
	cmd := exec.Command("openssl", "passwd", "-6", "-stdin")
	cmd.Stdin = strings.NewReader(password + "\n")
	out, err := cmd.Output()
	if err != nil {
		return password
	}
	return strings.TrimSpace(string(out))
}

func networkAddr(pool string) string {
	if ip, _, err := net.ParseCIDR(pool); err == nil {
		return ip.String()
	}
	if i := strings.Index(pool, "/"); i > 0 {
		return pool[:i]
	}
	return pool
}

func poolNetmask(pool string) string {
	if _, ipnet, err := net.ParseCIDR(pool); err == nil {
		return net.IP(ipnet.Mask).String()
	}
	return "255.255.255.0"
}

func sanitize(s string) string {
	r := strings.NewReplacer("@", "-", ".", "-", " ", "-", "/", "-")
	return r.Replace(s)
}

// installSwanctlCert copies cert chain + key into swanctl's directories:
// leaf -> x509/, intermediates -> x509ca/, key -> private/.
func installSwanctlCert(s *Settings) error {
	if s.CertFile == "" || s.KeyFile == "" {
		return fmt.Errorf("no certificate configured (set server address/cert or issue one for the domain)")
	}
	chain, err := os.ReadFile(s.CertFile)
	if err != nil {
		return err
	}
	blocks := splitPEM(chain)
	if len(blocks) == 0 {
		return fmt.Errorf("certificate file %s has no PEM block", s.CertFile)
	}
	if err := writeFile(filepath.Join("/etc/swanctl/x509", filepath.Base(s.CertFile)), blocks[0], 0644); err != nil {
		return err
	}
	for i, blk := range blocks[1:] {
		name := fmt.Sprintf("3x-ui-ca-%d.pem", i)
		if err := writeFile(filepath.Join("/etc/swanctl/x509ca", name), blk, 0644); err != nil {
			return err
		}
	}
	key, err := os.ReadFile(s.KeyFile)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join("/etc/swanctl/private", filepath.Base(s.KeyFile)), string(key), 0600)
}

func splitPEM(data []byte) []string {
	var out []string
	rest := string(data)
	for {
		start := strings.Index(rest, "-----BEGIN CERTIFICATE-----")
		if start < 0 {
			break
		}
		end := strings.Index(rest[start:], "-----END CERTIFICATE-----")
		if end < 0 {
			break
		}
		end += start + len("-----END CERTIFICATE-----")
		out = append(out, rest[start:end]+"\n")
		rest = rest[end:]
	}
	return out
}

// applyNAT enables forwarding + masquerade + MSS clamp for the pool.
// Idempotent; best-effort (errors returned for logging).
func applyNAT(s *Settings) error {
	_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644)
	if _, err := exec.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables not installed")
	}
	rules := [][]string{
		{"-t", "nat", "-C", "POSTROUTING", "-s", s.Pool, "!", "-d", s.Pool, "-j", "MASQUERADE"},
		{"-C", "FORWARD", "-s", s.Pool, "-j", "ACCEPT"},
		{"-C", "FORWARD", "-d", s.Pool, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	if s.MSSClamp > 0 {
		rules = append(rules, []string{"-t", "mangle", "-C", "FORWARD", "-s", s.Pool, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", strconv.Itoa(s.MSSClamp)})
	}
	var firstErr error
	for _, check := range rules {
		if exec.Command("iptables", check...).Run() == nil {
			continue
		}
		add := append([]string{}, check...)
		for i, a := range add {
			if a == "-C" {
				add[i] = "-A"
			}
		}
		if out, err := exec.Command("iptables", add...).CombinedOutput(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("iptables %v: %s", add, strings.TrimSpace(string(out)))
		}
	}
	return firstErr
}

// Apply writes config files, NAT and (re)loads the daemon.
func Apply(proto string, id, port int, s *Settings) error {
	now := time.Now()
	defaults(s, proto)
	resolveCert(s)
	switch proto {
	case "ikev2":
		if _, err := exec.LookPath("swanctl"); err != nil {
			return fmt.Errorf("strongSwan not installed: apt-get install -y strongswan strongswan-swanctl charon-systemd libcharon-extra-plugins")
		}
		if err := installSwanctlCert(s); err != nil {
			return err
		}
		path := fmt.Sprintf("/etc/swanctl/conf.d/3x-ui-ikev2-%d.conf", id)
		if err := writeFile(path, SwanctlConf(id, s, now), 0600); err != nil {
			return err
		}
		if err := applyNAT(s); err != nil {
			return err
		}
		_ = run("systemctl", "enable", "--now", "strongswan")
		return run("swanctl", "--load-all")
	case "openconnect":
		if _, err := exec.LookPath("ocserv"); err != nil {
			return fmt.Errorf("ocserv not installed: apt-get install -y ocserv")
		}
		if s.CertFile == "" || s.KeyFile == "" {
			return fmt.Errorf("no certificate configured (set server address/cert or issue one for the domain)")
		}
		_ = os.MkdirAll("/var/lib/ocserv/run", 0755)
		if err := writeFile("/etc/ocserv/ocserv.conf", OcservConf(id, port, s, now), 0644); err != nil {
			return err
		}
		if err := writeFile(fmt.Sprintf("/etc/ocserv/3x-ui-%d.passwd", id), OcservPasswd(s, now), 0600); err != nil {
			return err
		}
		if err := applyNAT(s); err != nil {
			return err
		}
		_ = run("systemctl", "enable", "ocserv")
		return run("systemctl", "restart", "ocserv")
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
		_ = os.Remove(fmt.Sprintf("/etc/ocserv/3x-ui-%d.passwd", id))
		return run("systemctl", "stop", "ocserv")
	}
	return nil
}

func serviceName(proto string) string {
	if proto == "ikev2" {
		return "strongswan"
	}
	return "ocserv"
}

// StatusInfo is returned to the panel status bar.
type StatusInfo struct {
	Protocol  string           `json:"protocol"`
	Installed bool             `json:"installed"`
	Running   bool             `json:"running"`
	Version   string           `json:"version,omitempty"`
	Sessions  int              `json:"sessions"`
	Traffic   map[string]int64 `json:"traffic,omitempty"` // user -> bytes in+out
	Detail    string           `json:"detail,omitempty"`
}

func Status(proto string) string {
	info := StatusDetail(proto)
	if !info.Installed {
		return "not-installed"
	}
	if info.Running {
		return "running"
	}
	return "stopped"
}

func StatusDetail(proto string) StatusInfo {
	bin := map[string]string{"ikev2": "swanctl", "openconnect": "ocserv"}[proto]
	info := StatusInfo{Protocol: proto, Traffic: map[string]int64{}}
	path, err := exec.LookPath(bin)
	if err != nil {
		info.Detail = bin + " not installed"
		return info
	}
	info.Installed = true
	if out, err := exec.Command(path, "--version").CombinedOutput(); err == nil {
		info.Version = strings.TrimSpace(strings.Split(string(out), "\n")[0])
	}
	info.Running = exec.Command("systemctl", "is-active", "--quiet", serviceName(proto)).Run() == nil
	if proto == "ikev2" && info.Running {
		if out, err := exec.Command("swanctl", "--list-sas", "--raw").CombinedOutput(); err == nil {
			info.Sessions, info.Traffic = parseSwanctlSAs(string(out))
		}
	}
	if proto == "openconnect" && info.Running {
		if out, err := exec.Command("occtl", "show", "users").CombinedOutput(); err == nil {
			info.Detail = strings.TrimSpace(string(out))
			lines := strings.Split(info.Detail, "\n")
			if len(lines) > 1 {
				info.Sessions = len(lines) - 1
			}
		}
	}
	return info
}

var (
	reEAPID    = regexp.MustCompile(`remote-eap-id\s*=\s*([^\s]+)`)
	reBytesIn  = regexp.MustCompile(`bytes-in\s*=\s*(\d+)`)
	reBytesOut = regexp.MustCompile(`bytes-out\s*=\s*(\d+)`)
)

func parseSwanctlSAs(raw string) (int, map[string]int64) {
	traffic := map[string]int64{}
	users := map[string]bool{}
	// Each IKE SA block carries one remote-eap-id; child bytes follow it.
	parts := reEAPID.Split(raw, -1)
	ids := reEAPID.FindAllStringSubmatch(raw, -1)
	for i, m := range ids {
		user := strings.Trim(m[1], `"`)
		users[user] = true
		if i+1 < len(parts) {
			var total int64
			for _, re := range []*regexp.Regexp{reBytesIn, reBytesOut} {
				for _, bm := range re.FindAllStringSubmatch(parts[i+1], -1) {
					n, _ := strconv.ParseInt(bm[1], 10, 64)
					total += n
				}
			}
			traffic[user] += total
		}
	}
	return len(users), traffic
}

// Action runs a status-bar action: status|reload|restart|start|stop.
func Action(proto, action string) (StatusInfo, error) {
	if proto != "ikev2" && proto != "openconnect" {
		return StatusInfo{}, fmt.Errorf("unknown protocol %s", proto)
	}
	var err error
	switch action {
	case "status", "refresh":
	case "reload":
		if proto == "ikev2" {
			err = run("swanctl", "--load-all")
		} else {
			err = run("systemctl", "reload-or-restart", "ocserv")
		}
	case "restart", "start", "stop":
		err = run("systemctl", action, serviceName(proto))
		if err == nil && action != "stop" && proto == "ikev2" {
			err = run("swanctl", "--load-all")
		}
	default:
		return StatusInfo{}, fmt.Errorf("unknown action %s", action)
	}
	return StatusDetail(proto), err
}

// NATCommands returns iptables commands for pool masquerade.
func NATCommands(pool, iface string) []string {
	return []string{
		fmt.Sprintf("iptables -t nat -A POSTROUTING -s %s ! -d %s -j MASQUERADE", pool, pool),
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
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}

func run(name string, args ...string) error {
	var buf bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %v: %s", name, args, strings.TrimSpace(buf.String()))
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
