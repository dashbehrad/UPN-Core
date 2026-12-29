package main

import (
	"fmt"
	"strings"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/profile"
)

// importProfileURI decodes a upn:// (v1) or upn://v2 profile URI and stores it
// in the profile store. The v2 decoder accepts both the password-protected
// form and the legacy v1 envelope.
func importProfileURI(store *profile.Store, uri, password string) (profile.Summary, error) {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return profile.Summary{}, fmt.Errorf("empty profile URI")
	}
	p, err := config.DecryptURI(uri, password)
	if err != nil {
		return profile.Summary{}, err
	}
	return store.Import(*p)
}
