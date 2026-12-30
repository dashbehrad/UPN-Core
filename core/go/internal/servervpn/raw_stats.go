package servervpn

import "sync/atomic"

// Hardening reports which of the M6 network-hardening steps were applied to
// the raw tunnel interface when it was configured. Empty Via fields mean the
// step could not be installed on this host (the reason is logged as a
// warning); the tunnel still works without them, because the client's own TUN
// MTU already bounds what it sends and RawServer rejects non-IPv4 packets.
type Hardening struct {
	// IPv6Disabled is true when IPv6 is off for the tunnel interface: either
	// disable_ipv6=1 was written (the normal case at the default MTU of 1280,
	// where the kernel has IPv6 state for the interface), or the kernel has no
	// IPv6 state for the interface at all (IPv6 disabled system-wide, which
	// also removes its /proc/sys/net/ipv6/conf entry).
	IPv6Disabled bool `json:"ipv6_disabled"`
	// IPv6DisabledNote explains how IPv6 was disabled.
	IPv6DisabledNote string `json:"ipv6_disabled_note,omitempty"`
	// IPv6Guard is the tool that installed the IPv6 drop rules on the tunnel
	// interface ("ip6tables", "ip6tables-legacy", "nft") or "".
	IPv6Guard string `json:"ipv6_guard,omitempty"`
	// MSSClamp is the tool that installed the forward-chain TCP MSS clamp for
	// packets entering the tunnel ("iptables", "nft") or "".
	MSSClamp string `json:"mss_clamp,omitempty"`
	// MSSClampValue is the MSS the clamp forces (MTU - 40) when MSSClamp != "".
	MSSClampValue int `json:"mss_clamp_value,omitempty"`
	// DNSInput is the tool that accepted TCP/53 to the gateway address on the
	// tunnel interface ("iptables", "nft") or "" when none did (review M4).
	DNSInput string `json:"dns_input,omitempty"`
	// ICMPInput is the tool that accepted ICMP echo requests to the gateway
	// address on the tunnel interface ("iptables", "nft") or "" when none did.
	// The client's in-tunnel data-plane probe is such an echo request.
	ICMPInput string `json:"icmp_input,omitempty"`
}

// RawCounters is a snapshot of the RawServer's per-hop counters. They answer
// the audit's "which hop is zero" question for the raw tunnel. The WebRTC tun
// channel reaches RawServer through InjectClientPacket / AttachClientKeepLease.
type RawCounters struct {
	// client -> server
	RxFrames      uint64 `json:"rx_frames"`       // packets handed to handleClientPacket for an attached client
	RxBytes       uint64 `json:"rx_bytes"`        // their total bytes
	RxInvalid     uint64 `json:"rx_invalid"`      // too short or not IPv4
	RxSrcMismatch uint64 `json:"rx_src_mismatch"` // source address != assigned address
	RxPolicyDeny  uint64 `json:"rx_policy_deny"`  // destination denied by the egress policy
	RxNoClient    uint64 `json:"rx_no_client"`    // InjectClientPacket for an address with no attached client
	RxOversize    uint64 `json:"rx_oversize"`     // client packet larger than the tunnel MTU, dropped
	DNSQueries    uint64 `json:"dns_queries"`     // answered by the in-tunnel DNS proxy
	TunWritten    uint64 `json:"tun_written"`     // packets written to the shared TUN
	TunWriteErr   uint64 `json:"tun_write_err"`   // TUN write errors

	// server -> client
	TunRead        uint64 `json:"tun_read"`         // packets read from the TUN
	RouteNoClient  uint64 `json:"route_no_client"`  // read from the TUN, destination has no attached client
	TxQueued       uint64 `json:"tx_queued"`        // queued to a client's channel
	TxQueueDropped uint64 `json:"tx_queue_dropped"` // client channel full, packet dropped
	TxOversize     uint64 `json:"tx_oversize"`      // read from the TUN larger than the tunnel MTU, dropped
	TxDelivered    uint64 `json:"tx_delivered"`     // handed to an AttachClient deliver callback
	TxWritten      uint64 `json:"tx_written"`       // framed and written to a Handle TCP connection
	TxWriteErr     uint64 `json:"tx_write_err"`     // Handle TCP write errors
}

type rawStats struct {
	rxFrames      atomic.Uint64
	rxBytes       atomic.Uint64
	rxInvalid     atomic.Uint64
	rxSrcMismatch atomic.Uint64
	rxPolicyDeny  atomic.Uint64
	rxNoClient    atomic.Uint64
	rxOversize    atomic.Uint64
	dnsQueries    atomic.Uint64
	tunWritten    atomic.Uint64
	tunWriteErr   atomic.Uint64

	tunRead        atomic.Uint64
	routeNoClient  atomic.Uint64
	txQueued       atomic.Uint64
	txQueueDropped atomic.Uint64
	txOversize     atomic.Uint64
	txDelivered    atomic.Uint64
	txWritten      atomic.Uint64
	txWriteErr     atomic.Uint64
}

func (st *rawStats) snapshot() RawCounters {
	return RawCounters{
		RxFrames:       st.rxFrames.Load(),
		RxBytes:        st.rxBytes.Load(),
		RxInvalid:      st.rxInvalid.Load(),
		RxSrcMismatch:  st.rxSrcMismatch.Load(),
		RxPolicyDeny:   st.rxPolicyDeny.Load(),
		RxNoClient:     st.rxNoClient.Load(),
		RxOversize:     st.rxOversize.Load(),
		DNSQueries:     st.dnsQueries.Load(),
		TunWritten:     st.tunWritten.Load(),
		TunWriteErr:    st.tunWriteErr.Load(),
		TunRead:        st.tunRead.Load(),
		RouteNoClient:  st.routeNoClient.Load(),
		TxQueued:       st.txQueued.Load(),
		TxQueueDropped: st.txQueueDropped.Load(),
		TxOversize:     st.txOversize.Load(),
		TxDelivered:    st.txDelivered.Load(),
		TxWritten:      st.txWritten.Load(),
		TxWriteErr:     st.txWriteErr.Load(),
	}
}

// Counters returns a snapshot of the raw server's per-hop counters.
func (s *RawServer) Counters() RawCounters { return s.stats.snapshot() }
