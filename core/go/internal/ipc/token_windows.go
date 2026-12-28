//go:build windows

package ipc

import (
	"log"

	"golang.org/x/sys/windows"
)

// restrictToCurrentUser replaces the object's DACL with a protected DACL that
// grants full control only to the current user.
func restrictToCurrentUser(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := user.User.Sid
	entries := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil,
	)
}

func secureTokenDir(dir string) error {
	// The directory lives inside the per-user profile, so ACL tightening is
	// best-effort: a failure must never stop the core from serving IPC.
	if err := restrictToCurrentUser(dir); err != nil {
		log.Printf("warning: restrict IPC token directory ACL: %v", err)
	}
	return nil
}

func secureTokenFile(path string) error {
	if err := restrictToCurrentUser(path); err != nil {
		log.Printf("warning: restrict IPC token ACL: %v", err)
	}
	return nil
}
