//go:build !windows

package ipc

func (s *Server) ListenAndServe(socketPath string) error {
	return s.ListenAndServeUnix(socketPath)
}
