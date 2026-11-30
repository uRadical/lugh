package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// trustedNets are the proxies whose X-Forwarded-For lugh believes.
type trustedNets []*net.IPNet

func parseTrustedProxies(entries []string) (trustedNets, error) {
	var nets trustedNets
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if !strings.Contains(e, "/") {
			ip := net.ParseIP(e)
			if ip == nil {
				return nil, fmt.Errorf("server.trusted_proxies: %q is not an IP or CIDR", e)
			}
			bits := 128
			if v4 := ip.To4(); v4 != nil {
				ip, bits = v4, 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(e)
		if err != nil {
			return nil, fmt.Errorf("server.trusted_proxies: %w", err)
		}
		nets = append(nets, n)
	}
	return nets, nil
}

func (t trustedNets) contains(ip net.IP) bool {
	for _, n := range t {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// hostOnly strips a port, if there is one, from an address.
func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// fromTrusted says whether the request's peer is a trusted proxy.
func (t trustedNets) fromTrusted(r *http.Request) bool {
	if len(t) == 0 {
		return false
	}
	ip := net.ParseIP(hostOnly(r.RemoteAddr))
	return ip != nil && t.contains(ip)
}

// clientIP is the address of whoever made the request, without a port.
//
// From an untrusted peer that is the peer itself. From a trusted proxy it is the rightmost
// X-Forwarded-For entry that isn't another trusted proxy: entries further left were written by
// the client and can say anything.
func (t trustedNets) clientIP(r *http.Request) string {
	peer := hostOnly(r.RemoteAddr)
	if !t.fromTrusted(r) {
		return peer
	}

	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		ip := net.ParseIP(hostOnly(strings.TrimSpace(hops[i])))
		if ip == nil {
			break // garbage from here leftwards; the last good hop is the best we know
		}
		client = ip.String()
		if !t.contains(ip) {
			break
		}
	}
	return client
}
