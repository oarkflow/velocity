package replication

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// isLoopbackAddr fails closed: empty host (all interfaces), unresolvable
// hostnames, and hostnames resolving to ANY non-loopback address are all
// treated as non-loopback.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return false
		}
	}
	return true
}
func listenerIsLoopback(ln net.Listener) bool {
	if ln == nil {
		return false
	}
	a := ln.Addr()
	if a == nil {
		return false
	}
	if ta, ok := a.(*net.TCPAddr); ok {
		return ta.IP != nil && ta.IP.IsLoopback()
	}
	return isLoopbackAddr(a.String())
}
func refuseNonLoopback(kind, addr string, authed, allow bool) error {
	if authed || allow || isLoopbackAddr(addr) {
		return nil
	}
	return fmt.Errorf("%s: refusing non-loopback bind %q without authentication (configure auth, bind loopback, or set allow_unauthenticated=true explicitly)", kind, addr)
}
