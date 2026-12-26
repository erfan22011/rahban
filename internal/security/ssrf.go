package security

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

// SafeDialContext blocks connections to loopback, private, link-local, and multicast IPs
// unless explicitly allowed. Used to prevent SSRF in webhooks and generic OOB endpoints.
func SafeDialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return errors.New("invalid resolved IP")
			}
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				return errors.New("blocked private or loopback destination (SSRF protection)")
			}
			return nil
		},
	}
	return d.DialContext
}
