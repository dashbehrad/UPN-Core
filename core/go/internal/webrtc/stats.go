package webrtc

import "sync/atomic"

// SessionCounters are the per-session data-plane counters, named after the
// audit's per-hop table (docs/WEBRTC_MIGRATION_AUDIT.md §10.2) so the same
// "which hop is zero" walk works on the WebRTC path.
type SessionCounters struct {
	// tun channel, client -> server
	RxFrames      uint64 `json:"rx_frames"`
	RxBytes       uint64 `json:"rx_bytes"`
	RxInvalid     uint64 `json:"rx_invalid"`      // too short or not IPv4
	RxSrcMismatch uint64 `json:"rx_src_mismatch"` // source address != lease
	RxUnauthed    uint64 `json:"rx_unauthed"`     // tun/dns/s-N traffic before AUTH_OK

	// tun channel, server -> client
	TxFrames              uint64 `json:"tx_frames"`
	TxBytes               uint64 `json:"tx_bytes"`
	TxDroppedBackpressure uint64 `json:"tx_dropped_backpressure"`
	TxDroppedNoChannel    uint64 `json:"tx_dropped_no_channel"`
	TxErrors              uint64 `json:"tx_errors"`

	// dns channel
	DNSQueries  uint64 `json:"dns_queries"`
	DNSFailures uint64 `json:"dns_failures"`

	// s-N streams
	StreamsOpened   uint64 `json:"streams_opened"`
	StreamsDenied   uint64 `json:"streams_denied"`
	StreamsFailed   uint64 `json:"streams_failed"`
	StreamBytesUp   uint64 `json:"stream_bytes_up"`
	StreamBytesDown uint64 `json:"stream_bytes_down"`

	ResumeHits uint64 `json:"resume_hits"`
}

// Counters is the atomic working set behind SessionCounters.
type Counters struct {
	rxFrames      atomic.Uint64
	rxBytes       atomic.Uint64
	rxInvalid     atomic.Uint64
	rxSrcMismatch atomic.Uint64
	rxUnauthed    atomic.Uint64

	txFrames              atomic.Uint64
	txBytes               atomic.Uint64
	txDroppedBackpressure atomic.Uint64
	txDroppedNoChannel    atomic.Uint64
	txErrors              atomic.Uint64

	dnsQueries  atomic.Uint64
	dnsFailures atomic.Uint64

	streamsOpened   atomic.Uint64
	streamsDenied   atomic.Uint64
	streamsFailed   atomic.Uint64
	streamBytesUp   atomic.Uint64
	streamBytesDown atomic.Uint64

	resumeHits atomic.Uint64
}

// Snapshot returns a plain copy of the counters.
func (c *Counters) Snapshot() SessionCounters {
	return SessionCounters{
		RxFrames:              c.rxFrames.Load(),
		RxBytes:               c.rxBytes.Load(),
		RxInvalid:             c.rxInvalid.Load(),
		RxSrcMismatch:         c.rxSrcMismatch.Load(),
		RxUnauthed:            c.rxUnauthed.Load(),
		TxFrames:              c.txFrames.Load(),
		TxBytes:               c.txBytes.Load(),
		TxDroppedBackpressure: c.txDroppedBackpressure.Load(),
		TxDroppedNoChannel:    c.txDroppedNoChannel.Load(),
		TxErrors:              c.txErrors.Load(),
		DNSQueries:            c.dnsQueries.Load(),
		DNSFailures:           c.dnsFailures.Load(),
		StreamsOpened:         c.streamsOpened.Load(),
		StreamsDenied:         c.streamsDenied.Load(),
		StreamsFailed:         c.streamsFailed.Load(),
		StreamBytesUp:         c.streamBytesUp.Load(),
		StreamBytesDown:       c.streamBytesDown.Load(),
		ResumeHits:            c.resumeHits.Load(),
	}
}

// ListenerCounters is a snapshot of the listener's session-level counters.
type ListenerCounters struct {
	SessionsCreated uint64            `json:"sessions_created"`
	SessionsClosed  uint64            `json:"sessions_closed"`
	AuthOK          uint64            `json:"auth_ok"`
	AuthFailed      uint64            `json:"auth_failed"`
	RejectedByCode  map[string]uint64 `json:"rejected_by_code"`
	UnknownUfrag    uint64            `json:"unknown_ufrag"`
	RateLimited     uint64            `json:"rate_limited"`
	MaxSessions     uint64            `json:"max_sessions_rejected"`
	CreateFailed    uint64            `json:"create_failed"`
	ResumeHits      uint64            `json:"resume_hits"`
	// ResumeMisses counts resume tokens that were presented in AUTH but could
	// not be honoured: unknown, expired after the grace, or belonging to
	// another client. The session gets a fresh lease.
	ResumeMisses uint64 `json:"resume_misses"`
	// ResumeExpired counts leases whose resume grace ran out without a claim;
	// the lease was released and can be allocated again.
	ResumeExpired uint64 `json:"resume_expired"`
	// StunBadIntegrity counts STUN requests for a known ufrag that failed the
	// MESSAGE-INTEGRITY check (review M1): no session is created for them.
	StunBadIntegrity uint64 `json:"stun_integrity_failed"`
	// ClientSessionsEvicted counts sessions closed to make room under the
	// per-client session cap (review H3).
	ClientSessionsEvicted uint64 `json:"client_sessions_evicted"`
}
