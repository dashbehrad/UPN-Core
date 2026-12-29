package main

import (
	"fmt"
	"strings"

	"github.com/upn-network/upn/core/go/internal/config"
	"github.com/upn-network/upn/core/go/internal/profile"
)

// importProfileURI decodes a upn://v2 profile URI and stores it in the
// profile store. A upn://v1 URI is rejected by config.DecryptURI with the
// "reissue from the server" message (the v1 format was removed in M8).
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
