//go:build !windows

package sysproxy

func Enable(_ string) error {
	return nil
}

func Disable() error {
	return nil
}
