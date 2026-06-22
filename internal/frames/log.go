// Package frames provides RFC 7540-aware frame-level logging for HTTP/2
// connections. Every frame type from §6 (DATA through CONTINUATION) produces a
// structured, human-readable one-liner with timestamp, direction, stream id,
// frame type, and the most relevant fields from the spec.
package frames

import (
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Direction annotates whether a frame was sent or received.
type Direction string

const (
	Inbound  Direction = "←"
	Outbound Direction = "→"
)

// Logger writes structured HTTP/2 frame traces to an io.Writer.
// It holds a stateful HPACK decoder for the receive direction; callers that
// also need to decode sent HEADERS should instantiate a second Logger or call
// LogHeaderBlock directly.
type Logger struct {
	out  io.Writer
	hDec *hpack.Decoder
}

// NewLogger returns a Logger writing to out.
// maxHeaderBytes sets the HPACK dynamic table size (0 → RFC default 4096).
func NewLogger(out io.Writer, maxHeaderBytes uint32) *Logger {
	if maxHeaderBytes == 0 {
		maxHeaderBytes = 4096
	}
	return &Logger{
		out:  out,
		hDec: hpack.NewDecoder(maxHeaderBytes, nil),
	}
}

func (l *Logger) ts() string {
	return time.Now().UTC().Format("15:04:05.000")
}

func (l *Logger) line(dir Direction, streamID uint32, typ, detail string) {
	sid := "conn "
	if streamID != 0 {
		sid = fmt.Sprintf("s%-4d", streamID)
	}
	fmt.Fprintf(l.out, "[%s] %s [%s] %-14s %s\n", l.ts(), dir, sid, typ, detail)
}

// LogFrame dispatches any golang.org/x/net/http2.Frame to the right handler.
func (l *Logger) LogFrame(dir Direction, f http2.Frame) {
	if f == nil {
		return
	}
	h := f.Header()

	switch v := f.(type) {

	// RFC 7540 §6.1
	case *http2.DataFrame:
		l.line(dir, h.StreamID, "DATA",
			fmt.Sprintf("len=%d endStream=%v", len(v.Data()), v.StreamEnded()))

	// RFC 7540 §6.2
	case *http2.HeadersFrame:
		fields, err := l.hDec.DecodeFull(v.HeaderBlockFragment())
		var hparts []string
		if err == nil {
			for _, hf := range fields {
				hparts = append(hparts, hf.Name+": "+hf.Value)
			}
		} else {
			hparts = []string{"(hpack error: " + err.Error() + ")"}
		}
		l.line(dir, h.StreamID, "HEADERS",
			fmt.Sprintf("flags=[%s] %s", headerFlagStr(h.Flags),
				strings.Join(hparts, " | ")))

	// RFC 7540 §6.3
	case *http2.PriorityFrame:
		l.line(dir, h.StreamID, "PRIORITY",
			fmt.Sprintf("dep=%d weight=%d exclusive=%v",
				v.StreamDep, v.Weight, v.Exclusive))

	// RFC 7540 §6.4
	case *http2.RSTStreamFrame:
		l.line(dir, h.StreamID, "RST_STREAM",
			fmt.Sprintf("errCode=%s", v.ErrCode))

	// RFC 7540 §6.5
	case *http2.SettingsFrame:
		if v.IsAck() {
			l.line(dir, h.StreamID, "SETTINGS", "ACK")
			return
		}
		var parts []string
		v.ForeachSetting(func(s http2.Setting) error {
			parts = append(parts, fmt.Sprintf("%s=%d", s.ID, s.Val))
			return nil
		})
		l.line(dir, h.StreamID, "SETTINGS", "{"+strings.Join(parts, " ")+"}")

	// RFC 7540 §6.6
	case *http2.PushPromiseFrame:
		l.line(dir, h.StreamID, "PUSH_PROMISE",
			fmt.Sprintf("promisedStream=%d", v.PromiseID))

	// RFC 7540 §6.7
	case *http2.PingFrame:
		mark := ""
		if v.IsAck() {
			mark = " ACK"
		}
		l.line(dir, h.StreamID, "PING",
			fmt.Sprintf("data=%x%s", v.Data, mark))

	// RFC 7540 §6.8
	case *http2.GoAwayFrame:
		l.line(dir, h.StreamID, "GOAWAY",
			fmt.Sprintf("lastStream=%d errCode=%s debug=%q",
				v.LastStreamID, v.ErrCode, v.DebugData()))

	// RFC 7540 §6.9
	case *http2.WindowUpdateFrame:
		l.line(dir, h.StreamID, "WINDOW_UPDATE",
			fmt.Sprintf("increment=%d", v.Increment))

	// RFC 7540 §6.10
	case *http2.ContinuationFrame:
		l.line(dir, h.StreamID, "CONTINUATION",
			fmt.Sprintf("len=%d endHeaders=%v", h.Length, v.HeadersEnded()))

	default:
		l.line(dir, h.StreamID, "UNKNOWN",
			fmt.Sprintf("type=0x%02x length=%d flags=0x%02x",
				h.Type, h.Length, h.Flags))
	}
}

// LogEvent emits a free-form annotated line (TLS/connection lifecycle events).
func (l *Logger) LogEvent(dir Direction, msg string) {
	fmt.Fprintf(l.out, "[%s] %s [conn ] %-14s %s\n", l.ts(), dir, "EVENT", msg)
}

// LogHeaderBlock decodes block using a fresh HPACK decoder and logs the result.
// Use this for outbound HEADERS where the stateful receive decoder must not be
// advanced.
func (l *Logger) LogHeaderBlock(dir Direction, streamID uint32, block []byte, flags http2.Flags) {
	dec := hpack.NewDecoder(65536, nil)
	fields, err := dec.DecodeFull(block)
	var hparts []string
	if err == nil {
		for _, hf := range fields {
			hparts = append(hparts, hf.Name+": "+hf.Value)
		}
	} else {
		hparts = []string{"(hpack error: " + err.Error() + ")"}
	}
	l.line(dir, streamID, "HEADERS",
		fmt.Sprintf("flags=[%s] %s", headerFlagStr(flags),
			strings.Join(hparts, " | ")))
}

func headerFlagStr(flags http2.Flags) string {
	var parts []string
	if flags&http2.FlagHeadersEndStream != 0 {
		parts = append(parts, "END_STREAM")
	}
	if flags&http2.FlagHeadersEndHeaders != 0 {
		parts = append(parts, "END_HEADERS")
	}
	if flags&http2.FlagHeadersPadded != 0 {
		parts = append(parts, "PADDED")
	}
	if flags&http2.FlagHeadersPriority != 0 {
		parts = append(parts, "PRIORITY")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}
