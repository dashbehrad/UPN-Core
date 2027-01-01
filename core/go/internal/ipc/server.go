package ipc

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/upn-network/upn/core/go/internal/clienthello"
	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/controller"
	"github.com/upn-network/upn/core/go/internal/dns"
	"github.com/upn-network/upn/core/go/internal/smarttun"
)

const ProtocolVersion = 1

type Request struct {
	RequestID       string          `json:"request_id"`
	ProtocolVersion uint32          `json:"protocol_version"`
	AuthToken       string          `json:"auth_token"`
	Operation       string          `json:"operation"`
	Payload         json.RawMessage `json:"payload"`
}

type StructuredError struct {
	Code       string `json:"code"`
	MessageKey string `json:"message_key"`
	Detail     string `json:"detail,omitempty"`
}

type Response struct {
	RequestID       string           `json:"request_id"`
	ProtocolVersion uint32           `json:"protocol_version"`
	Success         bool             `json:"success"`
	Result          any              `json:"result,omitempty"`
	Error           *StructuredError `json:"error,omitempty"`
}

const (
	maxAuthFailures    = 5
	maxConcurrentConns = 64
)

type Server struct {
	ctrl      *controller.Controller
	authToken string
	version   string
	listener  net.Listener
	mu        sync.Mutex
	slots     chan struct{}
	// portPath overrides where the Windows loopback IPC listener advertises
	// its TCP port (default %LOCALAPPDATA%\UPN\ipc-port). UAC self-elevation
	// passes the invoking user's path so the desktop app still finds the
	// port when the elevated daemon runs as another administrator (M21).
	portPath string
	// loopback / loopbackPort / loopbackPortFile track the Windows loopback
	// TCP IPC listener so Close can stop it and remove the advertised port
	// file (review M14).
	loopback         net.Listener
	loopbackPort     int
	loopbackPortFile string
}

// SetLoopbackPortPath overrides the loopback IPC port file location. It must
// be called before ListenAndServe.
func (s *Server) SetLoopbackPortPath(p string) {
	s.portPath = p
}

func NewServer(ctrl *controller.Controller, authToken string, coreVersion string) *Server {
	return &Server{
		ctrl:      ctrl,
		authToken: authToken,
		version:   coreVersion,
		slots:     make(chan struct{}, maxConcurrentConns),
	}
}

func DefaultSocketPath() string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\upn-core-v1`
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		return filepath.Join(xdg, "upn", "upnd.sock")
	}
	// Fall back to a per-user private directory instead of a predictable
	// world-writable /tmp path.
	return filepath.Join(os.TempDir(), fmt.Sprintf("upn-%d", os.Getuid()), "upnd.sock")
}

func DefaultTokenPath() string {
	if runtime.GOOS == "windows" {
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			return filepath.Join(local, "UPN", "upn-ipc.token")
		}
		return filepath.Join(os.TempDir(), "upn-ipc.token")
	}
	return filepath.Join(filepath.Dir(DefaultSocketPath()), "upn-ipc.token")
}

func (s *Server) ListenAndServeUnix(socketPath string) error {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := secureTokenDir(dir); err != nil {
		return err
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket path %s", socketPath)
		}
		// Refuse to steal the socket of a live daemon; only remove stale ones.
		if conn, derr := net.DialTimeout("unix", socketPath, 300*time.Millisecond); derr == nil {
			_ = conn.Close()
			return fmt.Errorf("another upnd instance is already listening on %s", socketPath)
		}
		_ = os.Remove(socketPath)
	} else if !os.IsNotExist(err) {
		return err
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.handleConn(conn)
			}()
		default:
			// Too many local clients; reject instead of spawning unbounded goroutines.
			_ = conn.Close()
		}
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	if s.loopback != nil {
		if err := s.loopback.Close(); err != nil {
			firstErr = err
		}
		s.loopback = nil
	}
	// Review M14: remove the advertised port file on shutdown, but only when it
	// still names our port (another instance may have replaced it already).
	if s.loopbackPortFile != "" {
		if raw, err := os.ReadFile(s.loopbackPortFile); err == nil && strings.TrimSpace(string(raw)) == strconv.Itoa(s.loopbackPort) {
			_ = os.Remove(s.loopbackPortFile)
		}
		s.loopbackPortFile = ""
	}
	if s.listener != nil {
		if err := s.listener.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.listener = nil
	}
	return firstErr
}

// loopbackHello is the first line the server writes on the loopback TCP IPC
// transport, and loopbackAuth is the client's answer (review M14).
type loopbackHello struct {
	Hello int    `json:"upn_ipc_hello"`
	Nonce string `json:"nonce"`
}

type loopbackAuth struct {
	Auth string `json:"upn_ipc_auth"`
}

type loopbackAuthResult struct {
	OK bool `json:"upn_ipc_ok"`
}

const loopbackHandshakeTimeout = 5 * time.Second

// LoopbackAuthMAC is the HMAC-SHA256 (hex) a loopback IPC client must return
// for a server nonce. The token is the HMAC key, so a local process that grabs
// a stale loopback port cannot answer the challenge and never receives the
// token.
func LoopbackAuthMAC(token, nonceHex string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(nonceHex))
	return hex.EncodeToString(mac.Sum(nil))
}

// readLineByteBounded reads one '\n'-terminated line without buffering past
// it, so bytes of the following request are never swallowed.
func readLineByteBounded(r io.Reader, max int) ([]byte, error) {
	buf := make([]byte, 0, 128)
	var b [1]byte
	for len(buf) < max {
		n, err := r.Read(b[:])
		if n == 1 {
			buf = append(buf, b[0])
			if b[0] == '\n' {
				return buf, nil
			}
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, errors.New("loopback IPC line too long")
}

// loopbackHandshake makes the server prove knowledge of the IPC token before
// the client sends any authenticated request (review M14). A squatter on a
// stale loopback port cannot produce HMAC(token, nonce), so the client aborts
// without disclosing the token.
func loopbackHandshake(conn net.Conn, authToken string) error {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	nonceHex := hex.EncodeToString(nonce)
	_ = conn.SetDeadline(time.Now().Add(loopbackHandshakeTimeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	enc := json.NewEncoder(conn)
	if err := enc.Encode(loopbackHello{Hello: 1, Nonce: nonceHex}); err != nil {
		return err
	}
	line, err := readLineByteBounded(conn, 4096)
	if err != nil {
		return err
	}
	var a loopbackAuth
	if err := json.Unmarshal(line, &a); err != nil {
		_ = enc.Encode(loopbackAuthResult{OK: false})
		return errors.New("invalid loopback auth line")
	}
	if subtle.ConstantTimeCompare([]byte(a.Auth), []byte(LoopbackAuthMAC(authToken, nonceHex))) != 1 {
		_ = enc.Encode(loopbackAuthResult{OK: false})
		return errors.New("loopback client failed the token challenge")
	}
	return enc.Encode(loopbackAuthResult{OK: true})
}

func (s *Server) handleConn(conn io.ReadWriteCloser) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	enc := json.NewEncoder(conn)
	authFailures := 0

	for scanner.Scan() {
		var req Request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			_ = enc.Encode(Response{
				ProtocolVersion: ProtocolVersion,
				Success:         false,
				Error:           &StructuredError{Code: "InvalidRequest", MessageKey: "error.invalid_request", Detail: err.Error()},
			})
			continue
		}
		if req.ProtocolVersion != ProtocolVersion {
			_ = enc.Encode(Response{
				RequestID:       req.RequestID,
				ProtocolVersion: ProtocolVersion,
				Success:         false,
				Error:           &StructuredError{Code: "CoreVersionMismatch", MessageKey: "error.core_version_mismatch"},
			})
			continue
		}
		if subtle.ConstantTimeCompare([]byte(req.AuthToken), []byte(s.authToken)) != 1 {
			authFailures++
			_ = enc.Encode(Response{
				RequestID:       req.RequestID,
				ProtocolVersion: ProtocolVersion,
				Success:         false,
				Error:           &StructuredError{Code: "PermissionDenied", MessageKey: "error.permission_denied"},
			})
			if authFailures >= maxAuthFailures {
				return
			}
			continue
		}

		if req.Operation == "subscribe_events" {
			ch := s.ctrl.Subscribe()
			defer s.ctrl.Unsubscribe(ch)
			if err := enc.Encode(Response{
				RequestID:       req.RequestID,
				ProtocolVersion: ProtocolVersion,
				Success:         true,
				Result:          map[string]string{"subscribed": "ok"},
			}); err != nil {
				return
			}
			// The connection is now a one-way event stream. Watch its read
			// side too (L6): before this the goroutine only noticed a dead
			// client when a write failed, so idle subscribers whose process
			// had exited held their connection slots until an event happened.
			// scanner.Scan returns on EOF or a read error (client gone) and
			// this handler returns, releasing the slot.
			gone := make(chan struct{})
			go func() {
				defer close(gone)
				for scanner.Scan() {
					// A subscriber sends nothing after subscribing; stray
					// lines are ignored, EOF ends the subscription.
				}
			}()
			for {
				select {
				case <-gone:
					return
				case ev, ok := <-ch:
					if !ok {
						return
					}
					if err := enc.Encode(ev); err != nil {
						return
					}
				}
			}
		}

		resp := s.dispatch(req)
		_ = enc.Encode(resp)
	}
}

func (s *Server) dispatch(req Request) Response {
	okResp := func(res any) Response {
		return Response{
			RequestID:       req.RequestID,
			ProtocolVersion: ProtocolVersion,
			Success:         true,
			Result:          res,
		}
	}
	errResp := func(code, key, detail string) Response {
		return Response{
			RequestID:       req.RequestID,
			ProtocolVersion: ProtocolVersion,
			Success:         false,
			Error:           &StructuredError{Code: code, MessageKey: key, Detail: detail},
		}
	}

	switch req.Operation {
	case "get_status":
		return okResp(s.ctrl.Status())
	case "get_stats":
		return okResp(s.ctrl.Stats())
	case "get_endpoint_memory":
		return okResp(s.ctrl.EndpointMemory())
	case "set_endpoint_lock":
		var p struct {
			Lock string `json:"lock"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		if err := s.ctrl.SetEndpointLock(p.Lock); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		return okResp(s.ctrl.EndpointMemory())
	case "set_clienthello":
		var p struct {
			Profile string `json:"profile"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		if err := s.ctrl.SetClientHello(p.Profile); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		return okResp(map[string]any{
			"clienthello": s.ctrl.ClientHello(),
			"profiles":    clienthello.Profiles(),
		})
	case "get_clienthello":
		return okResp(map[string]any{
			"clienthello": s.ctrl.ClientHello(),
			"profiles":    clienthello.Profiles(),
		})
	case "get_smarttun":
		return okResp(s.ctrl.SmartTunConfig())
	case "test_smarttun":
		var payload smartTunTestPayload
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &payload); err != nil {
				return errResp("InvalidRequest", "error.invalid_request", err.Error())
			}
		}
		return okResp(s.testSmartTun(payload))
	case "set_smarttun":
		var cfg smarttun.Config
		if err := json.Unmarshal(req.Payload, &cfg); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		if err := s.ctrl.SetSmartTunConfig(cfg); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		return okResp(s.ctrl.SmartTunConfig())
	case "connect":
		var p struct {
			ProfileID string `json:"profile_id"`
		}
		_ = json.Unmarshal(req.Payload, &p)
		if err := s.ctrl.Connect(p.ProfileID); err != nil {
			return errResp("TransportUnavailable", "error.connect_failed", err.Error())
		}
		return okResp(s.ctrl.Status())
	case "disconnect":
		if err := s.ctrl.Disconnect(); err != nil {
			return errResp("TransportUnavailable", "error.disconnect_failed", err.Error())
		}
		return okResp(s.ctrl.Status())
	case "cancel_connect":
		if err := s.ctrl.CancelConnect(); err != nil {
			return errResp("InvalidRequest", "error.cancel_failed", err.Error())
		}
		return okResp(s.ctrl.Status())
	case "list_profiles":
		return okResp(s.ctrl.Profiles().List())
	case "import_profile":
		var p struct {
			Profile  config.CanonicalProfile `json:"profile"`
			URI      string                  `json:"uri"`
			Password string                  `json:"password"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("InvalidConfiguration", "error.invalid_configuration", err.Error())
		}
		prof := p.Profile
		if p.URI != "" {
			decoded, err := config.DecryptURI(p.URI, p.Password)
			if err != nil {
				return errResp("InvalidConfiguration", "error.invalid_configuration", err.Error())
			}
			prof = *decoded
		}
		sum, err := s.ctrl.Profiles().Import(prof)
		if err != nil {
			return errResp("InvalidConfiguration", "error.invalid_configuration", err.Error())
		}
		return okResp(sum)
	case "remove_profile":
		var p struct {
			ProfileID string `json:"profile_id"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		if err := s.ctrl.Profiles().Remove(p.ProfileID); err != nil {
			return errResp("InvalidRequest", "error.remove_profile_failed", err.Error())
		}
		return okResp(map[string]string{"removed": p.ProfileID})
	case "select_profile":
		var p struct {
			ProfileID string `json:"profile_id"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		if err := s.ctrl.Profiles().Select(p.ProfileID); err != nil {
			return errResp("InvalidRequest", "error.select_profile_failed", err.Error())
		}
		return okResp(s.ctrl.Status())
	case "get_metrics":
		return okResp(s.ctrl.Metrics())
	case "set_dns":
		var cfg dns.Config
		if err := json.Unmarshal(req.Payload, &cfg); err != nil {
			return errResp("DNSConfigurationFailed", "error.dns_failed", err.Error())
		}
		connected := controller.IsOperational(s.ctrl.Status().State)
		if err := s.ctrl.DNS().Set(cfg, connected); err != nil {
			return errResp("DNSConfigurationFailed", "error.dns_failed", err.Error())
		}
		return okResp(s.ctrl.DNS().Get())
	case "get_dns":
		return okResp(s.ctrl.DNS().Get())
	case "set_mode":
		var p struct {
			Mode controller.ConnectionMode `json:"mode"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		if err := s.ctrl.SetMode(p.Mode); err != nil {
			return errResp("TunnelInitializationFailed", "error.mode_switch_failed", err.Error())
		}
		return okResp(s.ctrl.Status())
	case "set_split":
		var p struct {
			Mode     string   `json:"mode"`
			Selected []string `json:"selected"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		if err := s.ctrl.SetSplit(p.Mode, p.Selected); err != nil {
			return errResp("InvalidRequest", "error.invalid_request", err.Error())
		}
		return okResp(s.ctrl.Status())
	case "get_mode":
		tun := s.ctrl.TUN().Status()
		return okResp(map[string]any{
			"mode":             s.ctrl.Mode(),
			"local_proxy_addr": s.ctrl.Status().LocalProxyAddr,
			"tun_adapter":      tun.AdapterName,
			"is_admin":         tun.IsAdmin,
			"wintun_available": tun.WintunAvailable,
		})
	case "run_diagnostics":
		return okResp(s.ctrl.RunDiagnostics())
	case "ping":
		return okResp(s.ctrl.Ping())
	case "get_core_version":
		return okResp(map[string]any{
			"core_version":     s.version,
			"protocol_version": ProtocolVersion,
			"go_version":       runtime.Version(),
			"os":               runtime.GOOS,
			"arch":             runtime.GOARCH,
		})
	default:
		return errResp("InvalidRequest", "error.unknown_operation", fmt.Sprintf("unknown operation %q", req.Operation))
	}
}
