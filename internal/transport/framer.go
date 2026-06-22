// Package transport provides a raw, instrumented HTTP/2 transport layer.
// It operates below golang.org/x/net/http2's high-level client so we can
// observe every wire frame without the library hiding handshake details.
package transport

import (
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"golang.org/x/net/http2"
)

// DialTLS opens a TLS-over-TCP connection and negotiates "h2" via ALPN.
// It returns the raw net.Conn so callers can wrap it with an http2.Framer.
//
// RFC 7540 §3.3 — HTTP/2 over TLS uses the "h2" ALPN protocol identifier.
func DialTLS(addr string, timeout time.Duration) (net.Conn, error) {
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", addr, err)
	}

	tlsCfg := &tls.Config{
		ServerName: host,
		// Advertise only h2; fall back is intentionally absent so the
		// connection fails loudly if the server does not support HTTP/2.
		NextProtos: []string{"h2"},
		MinVersion: tls.VersionTLS12, // RFC 7540 §9.2 — TLS 1.2 minimum
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("tls dial %s: %w", addr, err)
	}

	if proto := conn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		_ = conn.Close()
		return nil, fmt.Errorf("ALPN negotiated %q, not h2; server may not support HTTP/2", proto)
	}

	return conn, nil
}

// NewFramer wraps conn in golang.org/x/net/http2's Framer and applies the
// settings recommended for diagnostic/inspection use:
//
//   - AllowIllegalWrites = false   (enforce RFC 7540 frame size limits)
//   - ReadMetaHeaders decoder       = nil (raw fragments; caller decodes HPACK)
//
// The Framer is NOT goroutine-safe; callers must serialize reads and writes.
func NewFramer(conn net.Conn) *http2.Framer {
	fr := http2.NewFramer(conn, conn)
	fr.AllowIllegalWrites = false
	// SetMaxReadFrameSize to the RFC 7540 §4.2 default (16 384 bytes) guards
	// against servers advertising a larger value before we process SETTINGS.
	fr.SetMaxReadFrameSize(16384)
	return fr
}
