package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// Addresses a cloud scanner must never be pointed at: they are either
// unreachable from here (private/internal), the scanner itself (loopback),
// or not real hosts (reserved/documentation/multicast).
var blockedNets = mustCIDRs(
	"0.0.0.0/8",       // "this" network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // carrier-grade NAT
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local (incl. cloud metadata 169.254.169.254)
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved + broadcast
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
)

// Largest network one job may sweep (IPv4 /22 = 1024 addresses, IPv6 /118).
const (
	minPrefixV4 = 22
	minPrefixV6 = 118
)

var errInvalidTarget = errors.New("invalid target")

// validateTarget cleans a queue org_ip value and refuses targets the scanner
// must not touch. allowed lists internal ranges explicitly permitted (e.g. the
// scanner's own test lab). Returns the cleaned target to pass to ewnaf.
func validateTarget(raw string, allowed []*net.IPNet) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: empty", errInvalidTarget)
	}
	if strings.ContainsAny(s, " ,;") || strings.Count(s, "-") > 0 {
		return "", fmt.Errorf("%w %q: give one IP or one CIDR (ranges and lists are not supported)", errInvalidTarget, s)
	}

	var network *net.IPNet
	if ip := net.ParseIP(s); ip != nil {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		network = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	} else {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return "", fmt.Errorf("%w %q: not an IP address or CIDR", errInvalidTarget, s)
		}
		network = n
		ones, bits := n.Mask.Size()
		if (bits == 32 && ones < minPrefixV4) || (bits == 128 && ones < minPrefixV6) {
			return "", fmt.Errorf("%w %q: network too large (max /%d for IPv4)", errInvalidTarget, s, minPrefixV4)
		}
	}

	for _, a := range allowed {
		if contains(a, network) {
			return s, nil
		}
	}
	for _, b := range blockedNets {
		if b.Contains(network.IP) || network.Contains(b.IP) {
			return "", fmt.Errorf("%w %q: %s address, not reachable or not allowed from the cloud scanner",
				errInvalidTarget, s, describe(b))
		}
	}
	return s, nil
}

// contains reports whether network n lies entirely inside outer.
func contains(outer, n *net.IPNet) bool {
	oOnes, oBits := outer.Mask.Size()
	nOnes, nBits := n.Mask.Size()
	return oBits == nBits && nOnes >= oOnes && outer.Contains(n.IP)
}

func describe(n *net.IPNet) string {
	switch n.String() {
	case "127.0.0.0/8", "::1/128":
		return "loopback"
	case "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7":
		return "private"
	case "169.254.0.0/16", "fe80::/10":
		return "link-local"
	case "100.64.0.0/10":
		return "carrier-grade NAT"
	case "224.0.0.0/4", "ff00::/8":
		return "multicast"
	}
	return "reserved"
}

// parseAllowed reads ALLOWED_PRIVATE_TARGETS ("172.30.0.0/24,10.9.0.0/24").
func parseAllowed(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("ALLOWED_PRIVATE_TARGETS: %q is not a CIDR", part)
		}
		out = append(out, n)
	}
	return out, nil
}

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}
