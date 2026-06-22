// Package inspector orchestrates a full, RFC 7540-compliant HTTP/2 client
// conversation while emitting detailed frame-level traces.
//
// Connection lifecycle (RFC 7540 §3.5 and §6.5):
//
//  1. TCP + TLS handshake; ALPN negotiates "h2"
//  2. Send client connection preface (PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n)
//  3. Send client SETTINGS frame
//  4. Read and acknowledge server SETTINGS
//  5. Send HEADERS frame for the request on stream 1
//  6. Drain response frames until stream is closed or server sends GOAWAY
//  7. Send GOAWAY with NO_ERROR and close the connection
package inspector

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/d3f4lt/http2-inspector/internal/frames"
	"github.com/d3f4lt/http2-inspector/internal/transport"
)

// Config holds all tunable parameters for a single inspection run.
type Config struct {
	// Target is the full URL to fetch.  Only "https" scheme is supported.
	Target string

	// ExtraHeaders are appended after the mandatory HTTP/2 pseudo-headers.
	// Keys should be lower-case; the inspector canonicalises them before sending.
	ExtraHeaders http.Header

	// DialTimeout is the TLS dial deadline.  Zero → 10 s.
	DialTimeout time.Duration

	// ReadTimeout is the per-ReadFrame deadline.  Zero → 15 s.
	ReadTimeout time.Duration

	// MaxFrames caps how many response frames are consumed (0 = unlimited).
	MaxFrames int

	// Out is where frame traces are written.  Must not be nil.
	Out io.Writer
}

// Inspector runs a single HTTP/2 diagnostic session.
// Each Inspector is single-use; construct a new one for each Run.
type Inspector struct {
	cfg Config
	log *frames.Logger
}

// New returns an Inspector configured by cfg.
func New(cfg Config) *Inspector {
	return &Inspector{
		cfg: cfg,
		// Match the HEADER_TABLE_SIZE we advertise in client SETTINGS (65536)
		// so the receive-side HPACK decoder can accept the server's table updates.
		log: frames.NewLogger(cfg.Out, 65536),
	}
}

// Run executes the full HTTP/2 handshake + request/response and returns the
// raw response body bytes.  Frame traces are written to cfg.Out throughout.
func (ins *Inspector) Run(ctx context.Context) ([]byte, error) {
	u, err := url.Parse(ins.cfg.Target)
	if err != nil {
		return nil, fmt.Errorf("parse target URL: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("only https:// targets supported (got %q)", u.Scheme)
	}

	// Build the host:port string for dialling.
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}

	// ── Step 1: TLS dial ────────────────────────────────────────────────────
	ins.log.LogEvent(frames.Outbound,
		fmt.Sprintf("dialling %s  (ALPN: h2)", addr))

	conn, err := transport.DialTLS(addr, ins.cfg.DialTimeout)
	if err != nil {
		return nil, fmt.Errorf("TLS dial: %w", err)
	}
	defer conn.Close()
	ins.log.LogEvent(frames.Inbound, "TLS handshake complete — h2 negotiated via ALPN")

	fr := transport.NewFramer(conn)

	// ── Step 2: Client connection preface  (RFC 7540 §3.5) ─────────────────
	// The 24-octet magic string MUST be sent before any other data.
	ins.log.LogEvent(frames.Outbound,
		`sending connection preface: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`)
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		return nil, fmt.Errorf("write connection preface: %w", err)
	}

	// ── Step 3: Client SETTINGS  (RFC 7540 §6.5) ───────────────────────────
	// Announce our capabilities.  These values are illustrative; a production
	// client would negotiate them based on server feedback.
	clientSettings := []http2.Setting{
		// HEADER_TABLE_SIZE — HPACK dynamic table in bytes (§6.5.2)
		{ID: http2.SettingHeaderTableSize, Val: 65536},
		// ENABLE_PUSH — disable server push for this diagnostic client (§6.5.2)
		{ID: http2.SettingEnablePush, Val: 0},
		// INITIAL_WINDOW_SIZE — stream-level flow-control window (§6.5.2)
		{ID: http2.SettingInitialWindowSize, Val: 1 << 20}, // 1 MiB
		// MAX_FRAME_SIZE — largest frame payload we can receive (§6.5.2, default 16384)
		{ID: http2.SettingMaxFrameSize, Val: 16384},
	}
	if err := fr.WriteSettings(clientSettings...); err != nil {
		return nil, fmt.Errorf("write client SETTINGS: %w", err)
	}
	// Log what we sent by reconstructing a SettingsFrame-equivalent trace.
	ins.logOutboundSettings(clientSettings)

	// ── Step 4: Wait for server SETTINGS and ACK it  (RFC 7540 §6.5) ───────
	// The first frame from the server MUST be SETTINGS (§3.5).
	// We loop until we receive a non-ACK SETTINGS so we can ACK it and
	// also safely consume any WINDOW_UPDATE frames the server may send first.
	if err := ins.awaitAndAckServerSettings(ctx, conn, fr); err != nil {
		return nil, err
	}

	// ── Step 5: HEADERS frame  (RFC 7540 §8.1, §8.1.2) ────────────────────
	// Client-initiated streams use odd IDs starting at 1  (RFC 7540 §5.1.1).
	const streamID = uint32(1)

	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	// §8.1.2.3 — HTTP/2 request pseudo-headers MUST precede regular headers.
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	mustEncodeHeader(enc, ":method", "GET")
	mustEncodeHeader(enc, ":scheme", "https")
	mustEncodeHeader(enc, ":authority", u.Host)
	mustEncodeHeader(enc, ":path", path)

	// Standard request headers.
	mustEncodeHeader(enc, "user-agent",
		"http2-inspector/1.0 (RFC 7540 diagnostic client; github.com/d3f4lt/http2-inspector)")
	mustEncodeHeader(enc, "accept", "*/*")
	mustEncodeHeader(enc, "accept-encoding", "identity") // avoid gzip so body is human-readable

	// Caller-supplied extra headers (lower-cased per §8.1.2).
	for name, vals := range ins.cfg.ExtraHeaders {
		lname := strings.ToLower(name)
		for _, v := range vals {
			mustEncodeHeader(enc, lname, v)
		}
	}

	block := hbuf.Bytes()
	headersFlags := http2.FlagHeadersEndStream | http2.FlagHeadersEndHeaders

	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: block,
		EndStream:     true, // GET carries no request body
		EndHeaders:    true, // no CONTINUATION frames follow
	}); err != nil {
		return nil, fmt.Errorf("write HEADERS: %w", err)
	}
	// Use a separate decoder for outbound so the receive-side HPACK state is
	// not disturbed.
	ins.log.LogHeaderBlock(frames.Outbound, streamID, block, headersFlags)

	// ── Step 6: Drain response frames ──────────────────────────────────────
	body, err := ins.drainStream(ctx, conn, fr, streamID)
	if err != nil {
		return nil, err
	}

	// ── Step 7: Graceful shutdown  (RFC 7540 §6.8) ─────────────────────────
	_ = fr.WriteGoAway(streamID, http2.ErrCodeNo, nil)
	ins.log.LogEvent(frames.Outbound,
		fmt.Sprintf("GOAWAY sent  lastStream=%d errCode=NO_ERROR", streamID))

	return body, nil
}

// awaitAndAckServerSettings reads frames until it encounters a non-ACK
// SETTINGS from the server, then sends a SETTINGS ACK (RFC 7540 §6.5).
// Any WINDOW_UPDATE frames received before SETTINGS are logged and ignored.
func (ins *Inspector) awaitAndAckServerSettings(
	ctx context.Context,
	conn net.Conn,
	fr *http2.Framer,
) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		f, err := ins.readFrame(conn, fr)
		if err != nil {
			return fmt.Errorf("awaiting server SETTINGS: %w", err)
		}
		ins.log.LogFrame(frames.Inbound, f)

		sf, ok := f.(*http2.SettingsFrame)
		if !ok {
			// RFC §3.5 says the first frame MUST be SETTINGS, but some servers
			// send a connection-level WINDOW_UPDATE immediately after.  Tolerate it.
			continue
		}
		if sf.IsAck() {
			// This is the server ACKing our SETTINGS; keep waiting for the
			// server's own SETTINGS.
			continue
		}

		// We have the server's SETTINGS.  ACK it.
		if err := fr.WriteSettingsAck(); err != nil {
			return fmt.Errorf("write SETTINGS ACK: %w", err)
		}
		ins.log.LogEvent(frames.Outbound, "SETTINGS ACK sent")
		return nil
	}
}

// drainStream reads frames until streamID is fully closed or a GOAWAY is
// received, accumulating DATA frame payloads into the returned byte slice.
func (ins *Inspector) drainStream(
	ctx context.Context,
	conn net.Conn,
	fr *http2.Framer,
	streamID uint32,
) ([]byte, error) {
	var body bytes.Buffer
	count := 0

	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if ins.cfg.MaxFrames > 0 && count >= ins.cfg.MaxFrames {
			ins.log.LogEvent(frames.Inbound,
				fmt.Sprintf("MaxFrames=%d reached; stopping drain", ins.cfg.MaxFrames))
			break
		}

		f, err := ins.readFrame(conn, fr)
		if err != nil {
			if isEOF(err) {
				break
			}
			return nil, fmt.Errorf("read response frame: %w", err)
		}
		ins.log.LogFrame(frames.Inbound, f)
		count++

		switch v := f.(type) {

		case *http2.DataFrame:
			if v.Header().StreamID == streamID {
				body.Write(v.Data())
				if v.StreamEnded() {
					return body.Bytes(), nil
				}
			}

		case *http2.HeadersFrame:
			// Response trailers or end-of-stream HEADERS.
			if v.StreamEnded() && v.Header().StreamID == streamID {
				return body.Bytes(), nil
			}

		case *http2.RSTStreamFrame:
			if v.Header().StreamID == streamID {
				return nil, fmt.Errorf("stream %d reset by server: %s",
					streamID, v.ErrCode)
			}

		case *http2.GoAwayFrame:
			ins.log.LogEvent(frames.Inbound,
				fmt.Sprintf("GOAWAY  lastStream=%d errCode=%s debug=%q",
					v.LastStreamID, v.ErrCode, v.DebugData()))
			return body.Bytes(), nil

		case *http2.SettingsFrame:
			// ACK any mid-connection SETTINGS the server sends.
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
				ins.log.LogEvent(frames.Outbound, "SETTINGS ACK sent (mid-connection)")
			}
		}
	}

	return body.Bytes(), nil
}

// readFrame sets a per-frame read deadline and delegates to the Framer.
func (ins *Inspector) readFrame(conn net.Conn, fr *http2.Framer) (http2.Frame, error) {
	d := ins.cfg.ReadTimeout
	if d == 0 {
		d = 15 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(d))
	return fr.ReadFrame()
}

// logOutboundSettings reconstructs a trace line for the SETTINGS we just sent.
func (ins *Inspector) logOutboundSettings(settings []http2.Setting) {
	var parts []string
	for _, s := range settings {
		parts = append(parts, fmt.Sprintf("%s=%d", s.ID, s.Val))
	}
	fmt.Fprintf(ins.cfg.Out, "[outbound] → [conn ] SETTINGS        {%s}\n",
		strings.Join(parts, " "))
}

func mustEncodeHeader(enc *hpack.Encoder, name, value string) {
	if err := enc.WriteField(hpack.HeaderField{Name: name, Value: value}); err != nil {
		panic(fmt.Sprintf("hpack: cannot encode %s=%q: %v", name, value, err))
	}
}

func isEOF(err error) bool {
	if err == nil {
		return false
	}
	return err == io.EOF || strings.Contains(err.Error(), "EOF")
}
