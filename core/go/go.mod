module github.com/upn-network/upn/core/go

go 1.26.0

require (
	github.com/pion/dtls/v3 v3.1.16
	github.com/pion/ice/v4 v4.4.11
	github.com/pion/stun/v4 v4.0.1
	github.com/pion/transport/v5 v5.1.7
	github.com/pion/webrtc/v4 v4.2.32
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	gvisor.dev/gvisor v0.0.0-20260401053414-479e1cc2c3d9
)

require (
	github.com/google/btree v1.1.2 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/pion/datachannel v1.6.4 // indirect
	github.com/pion/interceptor v0.1.53 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/mdns/v2 v2.2.2 // indirect
	github.com/pion/randutil v0.1.0 // indirect
	github.com/pion/rtcp v1.2.21 // indirect
	github.com/pion/rtp v1.10.6 // indirect
	github.com/pion/sctp v1.12.4 // indirect
	github.com/pion/sdp/v3 v3.0.20 // indirect
	github.com/pion/srtp/v3 v3.1.3 // indirect
	github.com/pion/turn/v5 v5.1.5 // indirect
	github.com/wlynxg/anet v0.0.5 // indirect
	golang.org/x/exp v0.0.0-20231110203233-9a3e6036ecaa // indirect
	golang.org/x/mobile v0.0.0-20261210021432-8278c22f72ca // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/time v0.14.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
)

replace github.com/wlynxg/anet => ./third_party/anet

tool golang.org/x/mobile/cmd/gobind

replace github.com/pion/webrtc/v4 => ./third_party/pion-webrtc
