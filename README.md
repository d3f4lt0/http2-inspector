# HTTP/2 Protocol Inspector

> **Portfolio Day 1** — A low-level HTTP/2 diagnostic client in Go.

A native Go tool that establishes a raw HTTP/2 connection, drives the full
RFC 7540 handshake by hand, and prints every wire frame with timing,
direction, stream ID, and decoded field values.

Designed for learning, debugging, and protocol analysis — not as a
general-purpose HTTP client.

---

## What it does

```
────────────────────────────────────────────────────────────────────────
  HTTP/2 Protocol Inspector  ·  RFC 7540 diagnostic client
  Target : https://http2.golang.org/reqinfo
────────────────────────────────────────────────────────────────────────

[22:03:35.550] → [conn ] EVENT          dialling http2.golang.org:443  (ALPN: h2)
[22:03:35.604] ← [conn ] EVENT          TLS handshake complete — h2 negotiated via ALPN
[22:03:35.604] → [conn ] EVENT          sending connection preface: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
[outbound] → [conn ] SETTINGS        {HEADER_TABLE_SIZE=65536 ENABLE_PUSH=0 INITIAL_WINDOW_SIZE=1048576 MAX_FRAME_SIZE=16384}
[22:03:35.614] ← [conn ] SETTINGS       {MAX_CONCURRENT_STREAMS=100 INITIAL_WINDOW_SIZE=1048576 MAX_HEADER_LIST_SIZE=65536}
[22:03:35.614] → [conn ] EVENT          SETTINGS ACK sent
[22:03:35.614] → [s1   ] HEADERS        flags=[END_STREAM|END_HEADERS] :method: GET | :scheme: https | :authority: ...
[22:03:35.614] ← [conn ] WINDOW_UPDATE  increment=983041
[22:03:35.614] ← [conn ] SETTINGS       ACK
[22:03:35.682] ← [s1   ] HEADERS        flags=[END_HEADERS] :status: 302 | content-type: text/html | ...
[22:03:35.682] ← [s1   ] DATA           len=45 endStream=true
[22:03:35.682] → [conn ] EVENT          GOAWAY sent  lastStream=1 errCode=NO_ERROR
```

---

## Project layout

```
http2-inspector/
├── cmd/inspector/
│   └── main.go               CLI entry point, flag parsing, banner
├── internal/
│   ├── frames/
│   │   └── log.go            RFC 7540 §6 frame-type dispatcher + HPACK logging
│   ├── inspector/
│   │   └── inspector.go      Full HTTP/2 connection lifecycle orchestrator
│   └── transport/
│       └── framer.go         TLS dial (ALPN h2) + http2.Framer factory
├── go.mod
└── README.md
```

---

## RFC 7540 compliance notes

| Step | Section | What the inspector does |
|------|---------|------------------------|
| TLS + ALPN | §3.3 | Dials with `NextProtos: ["h2"]`; fails loudly if server declines |
| Connection preface | §3.5 | Sends the 24-byte magic string before any frame |
| SETTINGS negotiation | §6.5 | Sends client SETTINGS, reads server SETTINGS, sends ACK |
| HEADERS encoding | §8.1.2 | Pseudo-headers first (`:`-prefix), then regular headers, HPACK-encoded |
| Stream IDs | §5.1.1 | Client-initiated streams start at 1, odd-numbered |
| Flow control | §6.9 | Announces a 1 MiB initial window; logs WINDOW_UPDATE frames |
| GOAWAY | §6.8 | Sends `NO_ERROR` GOAWAY before closing the connection |
| Frame types logged | §6 | DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION |

---

## Build & run

```bash
# Build
go build -o inspector ./cmd/inspector

# Basic usage
./inspector https://http2.golang.org/reqinfo

# With response body
./inspector -body https://nghttp2.org/httpbin/get

# Custom headers
./inspector -header "accept-language: en-US,en;q=0.9" \
            -header "x-request-id: debug-42" \
            -body https://example.com/

# Limit frames captured (useful on streaming endpoints)
./inspector -max-frames 20 https://example.com/

# Write trace to file
./inspector -out trace.log -body https://example.com/

# All flags
./inspector -help
```

**Requirements:** Go 1.22+, outbound port 443, server must support HTTP/2.

---

## Dependencies

| Package | Purpose |
|---------|---------|
| `golang.org/x/net/http2` | Framer, frame types, HPACK |
| `golang.org/x/net/http2/hpack` | HPACK encoder/decoder |

No third-party dependencies beyond the standard `x/net` extension library.

---

## Extending

- **Multiple streams / multiplexing demo** — send several HEADERS frames with
  stream IDs 1, 3, 5 before reading responses; observe interleaved DATA frames.
- **Server Push inspection** — set `ENABLE_PUSH=1` and handle incoming
  PUSH_PROMISE frames in `drainStream`.
- **PING round-trip timing** — send a PING frame after SETTINGS and measure the
  ACK latency.
- **HTTP/2 cleartext (h2c)** — replace `transport.DialTLS` with a plain TCP
  dial + HTTP Upgrade per RFC 7540 §3.2.
