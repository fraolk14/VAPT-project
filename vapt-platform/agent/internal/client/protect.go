package client

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Secrets at rest. The agent key is stored DPAPI-encrypted (machine scope, so the SYSTEM service
// and an administrator running "vap-agent enroll" can both read it) and the registry key and
// config.json are restricted to SYSTEM and Administrators, so a standard local user can neither
// read the ciphertext nor decrypt it.

const protectedPrefix = "dpapi:"

// Only SYSTEM (SY) and built-in Administrators (BA) get access; inheritance from the parent is cut.
const registrySDDL = "D:PAI(A;CI;KA;;;SY)(A;CI;KA;;;BA)"
const fileSDDL = "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)"

func protectSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	in := []byte(plain)
	inBlob := windows.DataBlob{Size: uint32(len(in)), Data: &in[0]}
	var out windows.DataBlob
	desc, _ := windows.UTF16PtrFromString("VAP agent key")
	if err := windows.CryptProtectData(&inBlob, desc, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", fmt.Errorf("DPAPI protect: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	cipher := unsafe.Slice(out.Data, out.Size)
	return protectedPrefix + base64.StdEncoding.EncodeToString(cipher), nil
}

// unprotectSecret returns the plaintext and whether the stored value was still unencrypted.
func unprotectSecret(stored string) (string, bool, error) {
	if stored == "" {
		return "", false, nil
	}
	if !strings.HasPrefix(stored, protectedPrefix) {
		return stored, true, nil // written by an older agent; re-saved encrypted on next save
	}
	cipher, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, protectedPrefix))
	if err != nil || len(cipher) == 0 {
		return "", false, fmt.Errorf("stored agent key is corrupt")
	}
	inBlob := windows.DataBlob{Size: uint32(len(cipher)), Data: &cipher[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", false, fmt.Errorf("DPAPI unprotect: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return string(unsafe.Slice(out.Data, out.Size)), false, nil
}

func restrictACL(objectName string, objectType windows.SE_OBJECT_TYPE, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(objectName, objectType,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func restrictRegistryKey() error {
	return restrictACL(`MACHINE\SOFTWARE\VAP\Agent`, windows.SE_REGISTRY_KEY, registrySDDL)
}

func restrictFile(path string) error {
	return restrictACL(path, windows.SE_FILE_OBJECT, fileSDDL)
}
