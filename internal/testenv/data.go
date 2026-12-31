// Package testenv isolates client and desktop test data from the user's home.
package testenv

import "os"

func WithDataDir(run func() int) int {
	dir, err := os.MkdirTemp("", "uneasyconnect-test-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	for _, key := range []string{"HOME", "XDG_DATA_HOME", "LOCALAPPDATA"} {
		if err := os.Setenv(key, dir); err != nil {
			panic(err)
		}
	}
	os.Unsetenv("SUDO_UID")
	return run()
}
