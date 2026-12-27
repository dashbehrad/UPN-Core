package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/upn-network/upn/core/go/internal/controller"
	"github.com/upn-network/upn/core/go/internal/ipc"
)

const CoreVersion = "1.0.0"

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
	tokenPath := flag.String("token-file", filepath.Join(filepath.Dir(ipc.DefaultSocketPath()), "upn-ipc.token"), "IPC authentication token file")
	flag.Parse()

	tok, err := loadOrCreateToken(*tokenPath)
	if err != nil {
		log.Fatalf("failed to initialize IPC token: %v", err)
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
	if err := srv.ListenAndServeUnix(*socketPath); err != nil {
		log.Fatalf("IPC server error: %v", err)
	}
}
