package client

import (
	"os"

	"golang.org/x/sys/windows"
)

func preserveProfileOwner(*os.File, os.FileInfo) error { return nil }

// MoveFileEx can reject replacement while the destination is open, even
// with FILE_SHARE_DELETE. Hold a separate lock through the revision check
// and rename. CREATE_NEW ensures we never delete a pre-existing file.
func lockProfile(path string) (*os.File, error) {
	lockPath := path + ".uneasyconnect.lock"
	name, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE|windows.DELETE, 0, nil,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), lockPath), nil
}
