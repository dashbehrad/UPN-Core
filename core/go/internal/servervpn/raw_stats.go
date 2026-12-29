package servervpn

import "sync/atomic"

// RawCounters is a snapshot of the RawServer's per-hop counters. They answer
// the audit's "which hop is zero" question for the raw tunnel, and the same
// walk now covers both the legacy UPN2 transport and the WebRTC tun channel
// (which reaches RawServer through InjectClientPacket / AttachClientKeepLease).
type RawCounters struct {
	// client -> server
	RxFrames      uint64 `json:"rx_frames"`       // packets handed to handleClientPacket for an attached client
	RxBytes       uint64 `json:"rx_bytes"`        // their total bytes
	RxInvalid     uint64 `json:"rx_invalid"`      // too short or not IPv4
	RxSrcMismatch uint64 `json:"rx_src_mismatch"` // source address != assigned address
	RxPolicyDeny  uint64 `json:"rx_policy_deny"`  // destination denied by the egress policy
	RxNoClient    uint64 `json:"rx_no_client"`    // InjectClientPacket for an address with no attached client
	DNSQueries    uint64 `json:"dns_queries"`     // answered by the in-tunnel DNS proxy
	TunWritten    uint64 `json:"tun_written"`     // packets written to the shared TUN
	TunWriteErr   uint64 `json:"tun_write_err"`   // TUN write errors

	// server -> client
	TunRead        uint64 `json:"tun_read"`         // packets read from the TUN
	RouteNoClient  uint64 `json:"route_no_client"`  // read from the TUN, destination has no attached client
	TxQueued       uint64 `json:"tx_queued"`        // queued to a client's channel
	TxQueueDropped uint64 `json:"tx_queue_dropped"` // client channel full, packet dropped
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
	dnsQueries    atomic.Uint64
	tunWritten    atomic.Uint64
	tunWriteErr   atomic.Uint64

	tunRead        atomic.Uint64
	routeNoClient  atomic.Uint64
	txQueued       atomic.Uint64
	txQueueDropped atomic.Uint64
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
		DNSQueries:     st.dnsQueries.Load(),
		TunWritten:     st.tunWritten.Load(),
		TunWriteErr:    st.tunWriteErr.Load(),
		TunRead:        st.tunRead.Load(),
		RouteNoClient:  st.routeNoClient.Load(),
		TxQueued:       st.txQueued.Load(),
		TxQueueDropped: st.txQueueDropped.Load(),
		TxDelivered:    st.txDelivered.Load(),
		TxWritten:      st.txWritten.Load(),
		TxWriteErr:     st.txWriteErr.Load(),
	}
}

// Counters returns a snapshot of the raw server's per-hop counters.
func (s *RawServer) Counters() RawCounters { return s.stats.snapshot() }
