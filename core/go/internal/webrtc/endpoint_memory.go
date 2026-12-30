package webrtc

import (
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/upn-network/upn/core/go/internal/netmemory"
	"github.com/upn-network/upn/core/go/internal/transportiface"
)

// endpointKey is the key an endpoint is remembered under: "addr:port", the
// same form SessionInfo.Endpoint reports (net.JoinHostPort).
func endpointKey(ep transportiface.Endpoint) string {
	return net.JoinHostPort(strings.TrimSpace(ep.Address), strconv.Itoa(ep.Port))
}

// applyEndpointMemory returns the endpoints of a profile in the order they
// should be tried on network, using the learned per-network memory and the
// endpoint lock (a port, a host or "host:port").
//
// A strict lock returns only the matching endpoint(s): the caller never falls
// back to another endpoint behind the user's back. A lock that matches
// nothing in this profile is logged and ignored, and the automatic order is
// used. Without a lock, the endpoint that won on this network comes first,
// then the ones that are not cooling down, then the cooling ones. With no
// memory (or a single endpoint) the profile order is kept.
func applyEndpointMemory(mem *netmemory.Memory, network, lock string, endpoints []transportiface.Endpoint) []transportiface.Endpoint {
	if len(endpoints) <= 1 {
		return endpoints
	}
	keys := make([]string, len(endpoints))
	byKey := make(map[string]transportiface.Endpoint, len(endpoints))
	for i, ep := range endpoints {
		k := endpointKey(ep)
		keys[i] = k
		byKey[k] = ep
	}
	if mem != nil {
		order := mem.Order(network, keys, lock)
		out := make([]transportiface.Endpoint, 0, len(order))
		for _, k := range order {
			if ep, ok := byKey[k]; ok {
				out = append(out, ep)
			}
		}
		if len(out) > 0 {
			return out
		}
		return endpoints
	}
	if lock = strings.TrimSpace(lock); lock != "" {
		matched := make([]transportiface.Endpoint, 0, 1)
		for _, k := range keys {
			if netmemory.MatchLock(lock, k) {
				matched = append(matched, byKey[k])
			}
		}
		if len(matched) > 0 {
			return matched
		}
		log.Printf("webrtc: endpoint lock %q does not match any server endpoint of this profile; using automatic ordering", lock)
	}
	return endpoints
}

// recordEndpointFailure records a failed attempt for an endpoint key on
// network. The controller and the mobile session call it when the in-tunnel
// probe fails after the transport itself already recorded the handshake as a
// success, so the endpoint is deprioritised on the next connect.
func recordEndpointFailure(mem *netmemory.Memory, network, key string) {
	if mem == nil || strings.TrimSpace(key) == "" {
		return
	}
	mem.RecordFailure(network, key)
}
