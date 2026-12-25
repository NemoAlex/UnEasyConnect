//go:build !linux && !darwin && !windows

package auth

import "runtime"

func platformFacts() endpointFacts {
	return endpointFacts{family: runtime.GOOS, subOS: runtime.GOOS}
}
