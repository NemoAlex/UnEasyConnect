package auth

import "testing"

func TestLinuxEndpointValues(t *testing.T) {
	if kernelVersion.FindString("6.8.0-52-generic") != "6.8.0" || kernelVersion.FindString("5.15.12-custom") != "5.15.12" {
		t.Error("unexpected kernel version")
	}
	if distribution("NAME=\"Ubuntu Linux\"\nID=ubuntu\n") != "Ubuntu" || distribution("NAME=\"Debian GNU/Linux\"") != "Debian GNU/Linux" {
		t.Error("unexpected distribution")
	}
}
