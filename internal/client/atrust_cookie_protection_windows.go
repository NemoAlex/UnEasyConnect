package client

import (
	"bytes"
	"unsafe"

	"golang.org/x/sys/windows"
)

func protectATrustCookies(plain, binding []byte) ([]byte, error) {
	return aTrustCookieDPAPI(plain, binding, true)
}

func unprotectATrustCookies(sealed, binding []byte) ([]byte, error) {
	return aTrustCookieDPAPI(sealed, binding, false)
}

// DPAPI uses the current Windows user. Bind the profile identity as optional
// entropy, and never display UI from a connection or background refresh.
func aTrustCookieDPAPI(data, binding []byte, protect bool) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(data)), Data: unsafe.SliceData(data)}
	scope := windows.DataBlob{Size: uint32(len(binding)), Data: unsafe.SliceData(binding)}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&in, nil, &scope, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, &scope, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	raw := unsafe.Slice(out.Data, out.Size)
	defer clear(raw)
	return bytes.Clone(raw), nil
}
