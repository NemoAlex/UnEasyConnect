package client

import "os"

func preserveProfileOwner(*os.File, os.FileInfo) error { return nil }
