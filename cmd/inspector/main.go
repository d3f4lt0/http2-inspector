// cmd/inspector is the CLI entry point for the HTTP/2 Protocol Inspector.
//
// Usage:
//
//	inspector [flags] <url>
//
// Flags:
//
//	-header "Name: Value"    Add a custom request header (repeatable)
//	-max-frames  N           Stop reading after N response frames (0 = unlimited)
//	-dial-timeout  duration  TLS dial timeout (default 10s)
//	-read-timeout  duration  Per-frame read timeout (default 15s)
//	-body                    Print the decoded response body after the trace
//	-out  path               Write frame trace to a file instead of stdout
//
// Example:
//
//	inspector -header "accept-language: en" -body https://http2.golang.org/reqinfo
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/d3f4lt/http2-inspector/internal/inspector"
)

// headerFlag is a repeatable -header flag collector.
type headerFlag []string

func (h *headerFlag) String() string { return strings.Join(*h, ", ") }
func (h *headerFlag) Set(v string) error {
	*h = append(*h, v)
	return nil
}

func main() {
	var (
		rawHeaders  headerFlag
		maxFrames   int
		dialTimeout time.Duration
		readTimeout time.Duration
		printBody   bool
		outFile     string
	)

	flag.Var(&rawHeaders, "header",
		`custom request header in "Name: Value" format (repeatable)`)
	flag.IntVar(&maxFrames, "max-frames", 0,
		"stop reading after N response frames; 0 = unlimited")
	flag.DurationVar(&dialTimeout, "dial-timeout", 10*time.Second,
		"TLS dial timeout")
	flag.DurationVar(&readTimeout, "read-timeout", 15*time.Second,
		"per-frame read timeout")
	flag.BoolVar(&printBody, "body", false,
		"print the response body after the frame trace")
	flag.StringVar(&outFile, "out", "",
		"write frame trace to this file instead of stdout")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: inspector [flags] <https-url>\n\nFlags:\n")
		flag.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\nExamples:")
		fmt.Fprintln(os.Stderr, "  inspector https://http2.golang.org/reqinfo")
		fmt.Fprintln(os.Stderr, "  inspector -body -header 'x-debug: 1' https://nghttp2.org/httpbin/get")
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(1)
	}
	target := flag.Arg(0)

	// ── parse extra headers ────────────────────────────────────────────────
	extra := make(http.Header)
	for _, raw := range rawHeaders {
		idx := strings.Index(raw, ":")
		if idx < 1 {
			fatalf("invalid -header %q: expected 'Name: Value'", raw)
		}
		name := strings.TrimSpace(raw[:idx])
		value := strings.TrimSpace(raw[idx+1:])
		extra.Add(name, value)
	}

	// ── output destination ─────────────────────────────────────────────────
	out := os.Stdout
	if outFile != "" {
		f, err := os.Create(outFile)
		if err != nil {
			fatalf("cannot open output file %q: %v", outFile, err)
		}
		defer f.Close()
		out = f
	}

	// ── banner ─────────────────────────────────────────────────────────────
	separator := strings.Repeat("─", 72)
	fmt.Fprintf(out, "\n%s\n", separator)
	fmt.Fprintf(out, "  HTTP/2 Protocol Inspector  ·  RFC 7540 diagnostic client\n")
	fmt.Fprintf(out, "  Target : %s\n", target)
	fmt.Fprintf(out, "%s\n\n", separator)

	// ── run ────────────────────────────────────────────────────────────────
	ins := inspector.New(inspector.Config{
		Target:       target,
		ExtraHeaders: extra,
		DialTimeout:  dialTimeout,
		ReadTimeout:  readTimeout,
		MaxFrames:    maxFrames,
		Out:          out,
	})

	body, err := ins.Run(context.Background())

	fmt.Fprintf(out, "\n%s\n", separator)
	if err != nil {
		fmt.Fprintf(out, "  ERROR: %v\n", err)
		fmt.Fprintf(out, "%s\n\n", separator)
		os.Exit(1)
	}
	fmt.Fprintf(out, "  Done — %d response body bytes received\n", len(body))
	fmt.Fprintf(out, "%s\n\n", separator)

	if printBody && len(body) > 0 {
		fmt.Fprintf(out, "── Response Body ─────────────────────────────────────────────────────\n")
		fmt.Fprintf(out, "%s\n", body)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "inspector: "+format+"\n", args...)
	os.Exit(1)
}
