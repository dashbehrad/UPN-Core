//go:build linux

package servervpn

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// ipv6ConfPath is the per-interface IPv6 sysctl directory. It is a variable so
// tests can point disableIPv6 at a temporary directory.
var ipv6ConfPath = func(iface string) string {
	return filepath.Join("/proc/sys/net/ipv6/conf", iface)
}

// disableIPv6 turns IPv6 off for iface by writing disable_ipv6=1. At the
// default tunnel MTU of 1280 (the IPv6 minimum link MTU) the kernel always has
// per-interface IPv6 state, so this write is what disables IPv6 on the
// interface; the ip6tables/nft DROP rules in setupIPv6Guard are the second
// layer. The kernel only removes the per-interface sysctl directory when IPv6
// is disabled for the whole system (ipv6.disable=1), and a missing path counts
// as success in that case.
func disableIPv6(iface string) (bool, string) {
	dir := ipv6ConfPath(iface)
	path := filepath.Join(dir, "disable_ipv6")
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, derr := os.Stat(dir); errors.Is(derr, os.ErrNotExist) {
				return true, "kernel has no IPv6 state for the interface (IPv6 disabled system-wide)"
			}
			return false, fmt.Sprintf("%s: %v", path, err)
		}
		return false, fmt.Sprintf("%s: %v", path, err)
	}
	if strings.TrimSpace(string(raw)) == "1" {
		return true, "disable_ipv6=1 (already set)"
	}
	if werr := os.WriteFile(path, []byte("1\n"), 0o644); werr != nil {
		if out, serr := runCmd("sysctl", "-w", "net.ipv6.conf."+iface+".disable_ipv6=1"); serr != nil {
			return false, fmt.Sprintf("write %s: %v; sysctl: %v %s", path, werr, serr, out)
		}
		return true, "disable_ipv6=1 (sysctl)"
	}
	return true, "disable_ipv6=1"
}

// ipv6GuardRuleArgs returns the match/target arguments of one IPv6 drop rule.
// dir is "-i" (packets arriving on the interface) or "-o" (packets leaving
// through it).
func ipv6GuardRuleArgs(dir, iface string) []string {
	return []string{dir, iface, "-j", "DROP"}
}

// mssClampIptablesArgs returns the iptables arguments for the forward-chain
// MSS clamp, in check form (-C) or insert form (-I FORWARD 1). The rule only
// matches packets leaving through the tunnel interface, so the clamp value is
// the tunnel's own PMTU (MTU - 40); packets in the other direction keep the
// client's advertised MSS.
func mssClampIptablesArgs(verb, iface string) []string {
	args := []string{"-t", "mangle", verb}
	if verb == "-I" {
		args = append(args, "FORWARD", "1")
	} else {
		args = append(args, "FORWARD")
	}
	return append(args,
		"-o", iface,
		"-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
		"-j", "TCPMSS", "--clamp-mss-to-pmtu",
	)
}

// nftMSSClampRules returns the nft command lines that install (or refresh) the
// forward-chain MSS clamp in table ip upn_mss. The rule matches SYNs and
// SYN-ACKs leaving through the tunnel interface and rewrites the MSS option to
// mss (MTU - 40). nft is the fallback for hosts whose iptables has no TCPMSS
// target (for example kernels built without CONFIG_NETFILTER_XT_TARGET_TCPMSS).
func nftMSSClampRules(iface string, mss int) [][]string {
	return [][]string{
		{"add", "table", "ip", "upn_mss"},
		{"add", "chain", "ip", "upn_mss", "forward", "{ type filter hook forward priority mangle ; }"},
		{"flush", "chain", "ip", "upn_mss", "forward"},
		{"add", "rule", "ip", "upn_mss", "forward", "oifname", strconv.Quote(iface), "tcp", "flags", "syn", "tcp", "option", "maxseg", "size", "set", strconv.Itoa(mss)},
	}
}

// nftIPv6GuardRules returns the nft command lines for the IPv6 guard table
// (table ip6 upn_guard): every IPv6 packet that arrives on or leaves through
// the tunnel interface is dropped in the input, forward and output hooks.
func nftIPv6GuardRules(iface string) [][]string {
	q := strconv.Quote(iface)
	return [][]string{
		{"add", "table", "ip6", "upn_guard"},
		{"add", "chain", "ip6", "upn_guard", "input", "{ type filter hook input priority filter ; }"},
		{"add", "chain", "ip6", "upn_guard", "forward", "{ type filter hook forward priority filter ; }"},
		{"add", "chain", "ip6", "upn_guard", "output", "{ type filter hook output priority filter ; }"},
		{"flush", "chain", "ip6", "upn_guard", "input"},
		{"flush", "chain", "ip6", "upn_guard", "forward"},
		{"flush", "chain", "ip6", "upn_guard", "output"},
		{"add", "rule", "ip6", "upn_guard", "input", "iifname", q, "drop"},
		{"add", "rule", "ip6", "upn_guard", "forward", "iifname", q, "drop"},
		{"add", "rule", "ip6", "upn_guard", "forward", "oifname", q, "drop"},
		{"add", "rule", "ip6", "upn_guard", "output", "oifname", q, "drop"},
	}
}

// ensureRule runs "<bin> <check...>" and, when the rule is missing, inserts it
// with "<bin> <add...>".
func ensureRule(bin string, check, add []string) error {
	if _, err := runCmd(bin, check...); err == nil {
		return nil
	}
	if _, err := runCmd(bin, add...); err != nil {
		return err
	}
	return nil
}

// setupIPv6Guard installs the IPv6 drop rules on the tunnel interface with
// ip6tables (or ip6tables-legacy), falling back to nft. It returns the tool
// that succeeded or "" when none did.
func (s *RawServer) setupIPv6Guard() string {
	iface := s.cfg.Interface
	for _, bin := range []string{"ip6tables", "ip6tables-legacy"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		ok := true
		for _, r := range [][2]string{{"INPUT", "-i"}, {"FORWARD", "-i"}, {"FORWARD", "-o"}, {"OUTPUT", "-o"}} {
			if err := ensureRule(bin, append([]string{"-C", r[0]}, ipv6GuardRuleArgs(r[1], iface)...), append([]string{"-I", r[0], "1"}, ipv6GuardRuleArgs(r[1], iface)...)); err != nil {
				log.Printf("upn: warning: %s IPv6 guard rule (%s %s %s) failed: %v", bin, r[0], r[1], iface, err)
				ok = false
				break
			}
		}
		if ok {
			return bin
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		ok := true
		for _, args := range nftIPv6GuardRules(iface) {
			if _, err := runCmd("nft", args...); err != nil {
				// The table/chain may already exist; only rule lines are fatal.
				if args[0] == "add" && (args[1] == "table" || args[1] == "chain") {
					continue
				}
				log.Printf("upn: warning: nft IPv6 guard rule failed: %v", err)
				ok = false
				break
			}
		}
		if ok {
			return "nft"
		}
	}
	log.Printf("upn: warning: no IPv6 firewall tool (ip6tables, ip6tables-legacy, nft) could install drop rules on %s; RawServer still rejects non-IPv4 packets in software", iface)
	return ""
}

// mssClampForMTU returns the TCP MSS the clamp advertises into the tunnel for
// a tunnel MTU: MTU-40 (IPv4 + TCP header), which is 1240 at the default MTU of
// 1280 and 1060 at the 1100 floor, with a 536-byte minimum.
func mssClampForMTU(mtu int) int {
	mss := mtu - 40
	if mss < 536 {
		mss = 536
	}
	return mss
}

// setupMSSClamp installs the forward-chain TCP MSS clamp for packets entering
// the tunnel, with iptables' TCPMSS target or, when that target is missing
// (kernel built without CONFIG_NETFILTER_XT_TARGET_TCPMSS), with nft.
func (s *RawServer) setupMSSClamp() (string, int) {
	iface := s.cfg.Interface
	mss := mssClampForMTU(s.cfg.MTU)
	if _, err := exec.LookPath("iptables"); err == nil {
		if err := ensureRule("iptables", mssClampIptablesArgs("-C", iface), mssClampIptablesArgs("-I", iface)); err == nil {
			return "iptables", mss
		} else {
			log.Printf("upn: note: iptables TCPMSS clamp unavailable (%v); trying nft", err)
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		ok := true
		for _, args := range nftMSSClampRules(iface, mss) {
			if _, err := runCmd("nft", args...); err != nil {
				if args[0] == "add" && (args[1] == "table" || args[1] == "chain") {
					continue
				}
				log.Printf("upn: warning: nft MSS clamp rule failed: %v", err)
				ok = false
				break
			}
		}
		if ok {
			return "nft", mss
		}
	}
	log.Printf("upn: warning: no forward-chain TCP MSS clamp could be installed on %s (no iptables TCPMSS target, no working nft); clients still advertise MSS %d from their TUN MTU %d and s-N streams clamp TCP_MAXSEG at the socket", iface, mss, s.cfg.MTU)
	return "", mss
}

// dnsInputIptablesArgs returns the iptables INPUT rule that lets tunnel
// clients reach the TCP DNS listener bound on the gateway address. The rule
// is scoped to the tunnel interface, the gateway address and TCP port 53, so
// a host firewall with a default-deny INPUT policy cannot drop the TCP DNS
// fallback (review M4).
func dnsInputIptablesArgs(verb, iface, gateway string) []string {
	args := []string{"-t", "filter", verb}
	if verb == "-I" {
		args = append(args, "INPUT", "1")
	} else {
		args = append(args, "INPUT")
	}
	return append(args,
		"-i", iface,
		"-d", gateway+"/32",
		"-p", "tcp", "--dport", "53",
		"-j", "ACCEPT",
	)
}

// nftDNSInputRules returns the nft command lines for the same accept rule in
// table ip upn_dns.
func nftDNSInputRules(iface, gateway string) [][]string {
	return [][]string{
		{"add", "table", "ip", "upn_dns"},
		{"add", "chain", "ip", "upn_dns", "input", "{ type filter hook input priority filter ; }"},
		{"flush", "chain", "ip", "upn_dns", "input"},
		{"add", "rule", "ip", "upn_dns", "input", "iifname", strconv.Quote(iface), "ip", "daddr", gateway, "tcp", "dport", "53", "accept"},
	}
}

// setupGatewayDNSInput installs the INPUT accept rule for TCP DNS to the
// gateway and returns the tool that succeeded ("" when none did).
func (s *RawServer) setupGatewayDNSInput(gateway string) string {
	iface := s.cfg.Interface
	if _, err := exec.LookPath("iptables"); err == nil {
		if err := ensureRule("iptables", dnsInputIptablesArgs("-C", iface, gateway), dnsInputIptablesArgs("-I", iface, gateway)); err == nil {
			return "iptables"
		} else {
			log.Printf("upn: note: iptables TCP DNS input rule unavailable (%v); trying nft", err)
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		ok := true
		for _, args := range nftDNSInputRules(iface, gateway) {
			if _, err := runCmd("nft", args...); err != nil {
				if args[0] == "add" && (args[1] == "table" || args[1] == "chain") {
					continue
				}
				log.Printf("upn: warning: nft TCP DNS input rule failed: %v", err)
				ok = false
				break
			}
		}
		if ok {
			return "nft"
		}
	}
	return ""
}

// icmpInputIptablesArgs returns the iptables INPUT rule that lets tunnel
// clients ping the gateway address. The WebRTC in-tunnel probe is an ICMP
// echo request from the client's lease to the tunnel gateway; a host firewall
// with a default-deny INPUT policy would drop it before the kernel could
// answer. Like the TCP DNS rule it is scoped to the tunnel interface, the
// gateway address and one ICMP type, so nothing else is opened.
func icmpInputIptablesArgs(verb, iface, gateway string) []string {
	args := []string{"-t", "filter", verb}
	if verb == "-I" {
		args = append(args, "INPUT", "1")
	} else {
		args = append(args, "INPUT")
	}
	return append(args,
		"-i", iface,
		"-d", gateway+"/32",
		"-p", "icmp", "--icmp-type", "echo-request",
		"-j", "ACCEPT",
	)
}

// nftICMPInputRules returns the nft command lines for the same accept rule.
// It uses its own table (ip upn_icmp) because the DNS input rules flush the
// input chain of table ip upn_dns on every start and would wipe a rule that
// shared it.
func nftICMPInputRules(iface, gateway string) [][]string {
	return [][]string{
		{"add", "table", "ip", "upn_icmp"},
		{"add", "chain", "ip", "upn_icmp", "input", "{ type filter hook input priority filter ; }"},
		{"flush", "chain", "ip", "upn_icmp", "input"},
		{"add", "rule", "ip", "upn_icmp", "input", "iifname", strconv.Quote(iface), "ip", "daddr", gateway, "icmp", "type", "echo-request", "accept"},
	}
}

// setupGatewayICMPInput installs the INPUT accept rule for ICMP echo requests
// to the gateway and returns the tool that succeeded ("" when none did).
func (s *RawServer) setupGatewayICMPInput(gateway string) string {
	iface := s.cfg.Interface
	if _, err := exec.LookPath("iptables"); err == nil {
		if err := ensureRule("iptables", icmpInputIptablesArgs("-C", iface, gateway), icmpInputIptablesArgs("-I", iface, gateway)); err == nil {
			return "iptables"
		} else {
			log.Printf("upn: note: iptables ICMP echo input rule unavailable (%v); trying nft", err)
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		ok := true
		for _, args := range nftICMPInputRules(iface, gateway) {
			if _, err := runCmd("nft", args...); err != nil {
				if args[0] == "add" && (args[1] == "table" || args[1] == "chain") {
					continue
				}
				log.Printf("upn: warning: nft ICMP echo input rule failed: %v", err)
				ok = false
				break
			}
		}
		if ok {
			return "nft"
		}
	}
	return ""
}

// applyHardening runs the M6 hardening steps after the interface is up.
// configure() already disabled IPv6 before the link came up; disableIPv6 here
// re-reads the sysctl so the recorded Hardening reflects the real state (and
// retries the write if the pre-up step failed).
func (s *RawServer) applyHardening() Hardening {
	h := Hardening{}
	h.IPv6Disabled, h.IPv6DisabledNote = disableIPv6(s.cfg.Interface)
	if !h.IPv6Disabled {
		log.Printf("upn: warning: IPv6 could not be disabled on %s: %s", s.cfg.Interface, h.IPv6DisabledNote)
	}
	h.IPv6Guard = s.setupIPv6Guard()
	h.MSSClamp, h.MSSClampValue = s.setupMSSClamp()
	if s.gatewayDNS != "" {
		h.DNSInput = s.setupGatewayDNSInput(s.gatewayDNS)
		h.ICMPInput = s.setupGatewayICMPInput(s.gatewayDNS)
	}
	log.Printf("upn: hardening on %s: ipv6_disabled=%v (%s), ipv6_guard=%q, mss_clamp=%q (%d), dns_input=%q, icmp_input=%q", s.cfg.Interface, h.IPv6Disabled, h.IPv6DisabledNote, h.IPv6Guard, h.MSSClamp, h.MSSClampValue, h.DNSInput, h.ICMPInput)
	return h
}

// Hardening returns what was applied when the tunnel interface was configured.
func (s *RawServer) Hardening() Hardening {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hardening
}
