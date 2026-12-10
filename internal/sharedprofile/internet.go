package sharedprofile

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	Internet = "internet"
	TorRelay = "tor-relay"
	TorMesh  = "tor-mesh"
)

var onionName = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)

func (n Network) OnionHosts() []string {
	if n.Transport != TorRelay {
		return nil
	}
	return append([]string{n.OnionHost}, n.ExtraOnions...)
}

func validateOnion(n Network) error {
	hosts := n.OnionHosts()
	if len(hosts) == 0 || len(hosts) > 8 || len(n.Bootstrap) != len(hosts) || len(n.Relays) != len(hosts) {
		return errors.New("Tor profile must pair each onion host with one pinned relay identity")
	}
	seen := make(map[string]bool)
	for i, h := range hosts {
		if !onionName.MatchString(h) || seen[h] || n.Bootstrap[i] != n.Relays[i] {
			return errors.New("invalid or duplicate onion relay")
		}
		base := "/ip4/127.0.0.1/tcp/" + strconv.Itoa(31082+i) + "/p2p/"
		id := strings.TrimPrefix(n.Relays[i], base)
		if id == n.Relays[i] || !peerID.MatchString(id) || seen[id] {
			return errors.New("invalid or duplicate Tor bridge endpoint")
		}
		seen[id], seen[h] = true, true
	}
	return nil
}

var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20"),
}

func publicIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	for _, block := range specialNetworks {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

func validateInternet(n Network) error {
	for _, endpoints := range [][]string{n.Bootstrap, n.Relays} {
		if len(endpoints) == 0 || len(endpoints) > 8 {
			return errors.New("provide between one and eight public bootstrap and relay endpoints")
		}
		seen := make(map[string]bool)
		for _, raw := range endpoints {
			p := strings.Split(raw, "/")
			if len(p) != 7 || p[0] != "" || p[3] != "tcp" || p[5] != "p2p" || !peerID.MatchString(p[6]) || seen[raw] {
				return errors.New("invalid or duplicate public bootstrap or relay multiaddress")
			}
			ip, err := netip.ParseAddr(p[2])
			if err != nil || ip.String() != p[2] || !publicIP(ip) || (p[1] != "ip4" || !ip.Is4()) && (p[1] != "ip6" || !ip.Is6()) {
				return errors.New("public endpoints require canonical, globally routable IP addresses")
			}
			port, err := strconv.ParseUint(p[4], 10, 16)
			if err != nil || port == 0 || strconv.FormatUint(port, 10) != p[4] {
				return errors.New("invalid public endpoint port")
			}
			seen[raw] = true
		}
	}
	return nil
}
