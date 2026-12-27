package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/upn-network/upn/core/go/internal/controller"
	"github.com/upn-network/upn/core/go/internal/ipc"
)

const CoreVersion = "1.0.0"

type serverFileConfig struct {
	QuicPort     *uint16 `json:"quic_port"`
	TcpTlsPort   *uint16 `json:"tcp_tls_port"`
	WsPort       *uint16 `json:"ws_port"`
	RelayPort    *uint16 `json:"relay_port"`
	ServerPeerID string  `json:"server_peer_id"`
}

type clientRecord struct {
	ClientID string `json:"client_id"`
	Revoked  bool   `json:"revoked"`
}

func isAuthorizedClient(clientsPath, clientID string) bool {
	if clientID == "" {
		return false
	}
	raw, err := os.ReadFile(clientsPath)
	if err != nil {
		return false
	}
	var recs []clientRecord
	if err := json.Unmarshal(raw, &recs); err != nil {
		return false
	}
	for _, r := range recs {
		if r.ClientID == clientID && !r.Revoked {
			return true
		}
	}
	return false
}

func handleServerTunnelConn(c net.Conn, expectedPeerID, clientsPath string) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) != 4 || parts[0] != "UPN1" {
		_, _ = c.Write([]byte("ERR invalid_header\n"))
		return
	}
	peerID, clientID, target := parts[1], parts[2], parts[3]
	if expectedPeerID != "" && peerID != expectedPeerID {
		_, _ = c.Write([]byte("ERR invalid_peer\n"))
		return
	}
	if !isAuthorizedClient(clientsPath, clientID) {
		_, _ = c.Write([]byte("ERR unauthorized_client\n"))
		return
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	remote, err := dialer.Dial("tcp", target)
	if err != nil {
		_, _ = c.Write([]byte("ERR dial_failed\n"))
		return
	}
	defer remote.Close()

	if _, err := c.Write([]byte("OK\n")); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, br)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, remote)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func startServerListeners(cfgPath string) {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		log.Printf("warning: cannot read server config %s: %v", cfgPath, err)
		return
	}
	var cfg serverFileConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Printf("warning: invalid server config %s: %v", cfgPath, err)
		return
	}
	clientsPath := filepath.Join(filepath.Dir(cfgPath), "clients.json")

	listenTCP := func(port uint16, label string) {
		addr := fmt.Sprintf("0.0.0.0:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("warning: failed to listen %s TCP on %s: %v", label, addr, err)
			return
		}
		log.Printf("upnd server listening %s TCP on %s", label, addr)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go handleServerTunnelConn(conn, cfg.ServerPeerID, clientsPath)
			}
		}()
	}

	if cfg.QuicPort != nil && *cfg.QuicPort > 0 {
		addr := fmt.Sprintf("0.0.0.0:%d", *cfg.QuicPort)
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			log.Printf("warning: failed to listen QUIC UDP on %s: %v", addr, err)
		} else {
			log.Printf("upnd server listening QUIC UDP on %s", addr)
			go func() {
				buf := make([]byte, 2048)
				for {
					n, raddr, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					if n > 0 {
						_, _ = pc.WriteTo(buf[:n], raddr)
					}
				}
			}()
		}
		listenTCP(*cfg.QuicPort, "primary")
	}
	if cfg.TcpTlsPort != nil && *cfg.TcpTlsPort > 0 {
		listenTCP(*cfg.TcpTlsPort, "tcp_tls")
	}
	if cfg.WsPort != nil && *cfg.WsPort > 0 {
		listenTCP(*cfg.WsPort, "ws_tls")
	}
	if cfg.RelayPort != nil && *cfg.RelayPort > 0 {
		listenTCP(*cfg.RelayPort, "relay")
	}
}

func loadOrCreateToken(tokenPath string) (string, error) {
	if b, err := os.ReadFile(tokenPath); err == nil && len(b) >= 64 {
		return string(b[:64]), nil
	}
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(raw)
	if err := os.WriteFile(tokenPath, []byte(tok), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

func main() {
	socketPath := flag.String("socket", ipc.DefaultSocketPath(), "IPC socket or named pipe path")
	tokenPath := flag.String("token-file", ipc.DefaultTokenPath(), "IPC authentication token file")
	serverConfigPath := flag.String("server-config", "", "Optional path to UPN server.json for server listener mode")
	flag.Parse()

	tok, err := loadOrCreateToken(*tokenPath)
	if err != nil {
		log.Fatalf("failed to initialize IPC token: %v", err)
	}

	if *serverConfigPath != "" {
		startServerListeners(*serverConfigPath)
	}

	ctrl := controller.NewController()
	srv := ipc.NewServer(ctrl, tok, CoreVersion)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = ctrl.Disconnect()
		_ = srv.Close()
		os.Exit(0)
	}()

	log.Printf("upnd %s listening on %s", CoreVersion, *socketPath)
	if err := srv.ListenAndServe(*socketPath); err != nil {
		log.Fatalf("IPC server error: %v", err)
	}
}
