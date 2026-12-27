package ipc

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/controller"
	"github.com/upn-network/upn/core/go/internal/dns"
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

type Server struct {
	ctrl      *controller.Controller
	authToken string
	version   string
	listener  net.Listener
	mu        sync.Mutex
}

func NewServer(ctrl *controller.Controller, authToken string, coreVersion string) *Server {
	return &Server{
		ctrl:      ctrl,
		authToken: authToken,
		version:   coreVersion,
	}
}

func DefaultSocketPath() string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\upn-core-v1`
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		return filepath.Join(xdg, "upn", "upnd.sock")
	}
	return "/tmp/upn-core-v1.sock"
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
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(socketPath)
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
		go s.handleConn(conn)
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func (s *Server) handleConn(conn io.ReadWriteCloser) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	enc := json.NewEncoder(conn)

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
			_ = enc.Encode(Response{
				RequestID:       req.RequestID,
				ProtocolVersion: ProtocolVersion,
				Success:         false,
				Error:           &StructuredError{Code: "PermissionDenied", MessageKey: "error.permission_denied"},
			})
			continue
		}

		if req.Operation == "subscribe_events" {
			ch := s.ctrl.Subscribe()
			_ = enc.Encode(Response{
				RequestID:       req.RequestID,
				ProtocolVersion: ProtocolVersion,
				Success:         true,
				Result:          map[string]string{"subscribed": "ok"},
			})
			for ev := range ch {
				if err := enc.Encode(ev); err != nil {
					break
				}
			}
			s.ctrl.Unsubscribe(ch)
			return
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
			Profile config.CanonicalProfile `json:"profile"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return errResp("InvalidConfiguration", "error.invalid_configuration", err.Error())
		}
		sum, err := s.ctrl.Profiles().Import(p.Profile)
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
		connected := s.ctrl.Status().State == controller.StateConnected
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
