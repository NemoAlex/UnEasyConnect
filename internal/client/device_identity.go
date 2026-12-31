package client

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
)

func validateDeviceID(s string) (string, error) {
	b, e := hex.DecodeString(s)
	if e != nil || len(b) != 16 {
		return "", errors.New("invalid VPN device identity; expected 32 hex characters")
	}
	return s, nil
}

func persistentDeviceID(explicit, profile string, kind LocalDataKind) (string, error) {
	if explicit != "" {
		return validateDeviceID(explicit)
	}
	var id string
	_, err := updateLocalData(profile, func(d *localData) error {
		dst := &d.ATrustDeviceID
		if kind == LocalTopsecID {
			dst = &d.TopsecDeviceID
		}
		if *dst == "" {
			var raw [16]byte
			if _, err := rand.Read(raw[:]); err != nil {
				return err
			}
			*dst = hex.EncodeToString(raw[:])
		}
		id = *dst
		return nil
	})
	return id, err
}
