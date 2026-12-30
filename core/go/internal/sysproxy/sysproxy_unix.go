//go:build !windows

package sysproxy

// noopBackend keeps system-proxy management inert on platforms where UPN
// does not modify OS proxy configuration yet.
type noopBackend struct{}

func newPlatformBackend() backend { return noopBackend{} }

func (noopBackend) Read() (snapshot, error)     { return snapshot{}, nil }
func (noopBackend) Apply(string) error          { return ErrUnsupported }
func (noopBackend) Restore(snapshot) error      { return nil }
func (noopBackend) Notify()                     {}
func (noopBackend) ReadBackup() ([]byte, error) { return nil, errNoBackup }
func (noopBackend) WriteBackup([]byte) error    { return nil }
func (noopBackend) DeleteBackup() error         { return nil }
