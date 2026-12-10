package app

import "testing"

func TestSpreadRouteConsent(t *testing.T) {
	for _, tc := range [][3]string{{"auto", "auto", "auto"}, {"auto", "tor", "tor"}, {"auto", "relay", "relay"}, {"tor", "auto", "tor"}, {"relay", "auto", "relay"}, {"relay", "tor", ""}, {"tor", "relay", ""}, {"direct", "auto", ""}, {"auto", "auto-direct", ""}, {"", "tor", ""}} {
		if got := spreadRoute(tc[0], tc[1]); got != tc[2] {
			t.Fatalf("owner %q, local %q: got %q", tc[0], tc[1], got)
		}
	}
}
