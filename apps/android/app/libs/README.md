# mobile.aar — gomobile-bound Go core

The Android app uses the WebRTC client from `core/go/mobile` through gomobile.
The generated `mobile.aar` (package `mobile`, Java API `Mobile`, `Config`,
`Session`, `Stream`, `Protector`, `Events`, `TunSink`) is **not checked in**;
build it before Gradle compiles the app. Gradle stops with a message pointing
here when the file is missing.

## Prerequisites

- Go 1.26 or newer (the module's `go` directive is 1.26.0) and the Android NDK
  (r26 or newer) with `ANDROID_HOME` / `ANDROID_NDK_HOME` set. `gomobile bind`
  only supports x86_64 hosts and needs an NDK for the target ABIs.
- `golang.org/x/mobile` is already in the module graph (`core/go/go.mod`, tool
  dependency `golang.org/x/mobile/cmd/gobind`), which recent gomobile versions
  require.

## Build

```sh
cd core/go
go install golang.org/x/mobile/cmd/gomobile@v0.0.0-20261210021432-8278c22f72ca
go install golang.org/x/mobile/cmd/gobind@v0.0.0-20261210021432-8278c22f72ca
"$(go env GOPATH)/bin/gomobile" init          # only needed if ANDROID_HOME/NDK are not already configured
"$(go env GOPATH)/bin/gomobile" bind -target=android/arm64 -androidapi=26 -javapkg= -o ../../apps/android/app/libs/mobile.aar ./mobile
```

`-javapkg=` (empty) keeps the Java package as `mobile`, which is what
`WebrtcBridge` imports. `android/arm64` covers current phones; add
`-target=android/arm,android/arm64` for 32-bit devices (the AAR grows by
roughly the same size again).

## Verify without an NDK

`gobind` alone needs no NDK and catches binding problems (for example a Go
method that gomobile cannot express and would silently skip):

```sh
cd core/go
go run golang.org/x/mobile/cmd/gobind -lang=java -outdir /tmp/gobind-out ./mobile
```

The generated Java API this app is written against:

- `mobile.Mobile.version()`, `Mobile.importProfile(uri, password)` → JSON import
  summary, `Mobile.connect(profileJson, Config)` → `Session`
- `mobile.Config`: `setProtector`, `setEvents`, `setTunSink`, `setLocalIP`,
  `setInterfaceName`, `setInterfaceIndex`, `setInterfaceMTU`, `setMTU`
- `mobile.Session`: `sendTun(byte[])`, `info()`, `stats()`, `resolve(name, qtype)`,
  `openStream(target)`, `redial(localIP, ifaceName, ifaceIndex, ifaceMtu)`, `close()`
- `mobile.Protector.protect(fd)` → boolean (wired to `VpnService.protect(int)`)
- `mobile.Events.onState(state, stage, detail)`, `mobile.TunSink.onTunPacket(byte[])`
