package sanitize

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	benchSize10KiB  = 10 * 1024
	benchSize100KiB = 100 * 1024
	benchSize1MiB   = 1 << 20
)

type benchCase struct {
	name       string
	size       int
	payload    string
	withSecret bool
}

func TestQualificationSanitizerBenchmarks(t *testing.T) {
	if os.Getenv("DOUVE_QUALIFICATION_BENCH") != "1" {
		t.Skip("set DOUVE_QUALIFICATION_BENCH=1 to run qualification benchmarks")
	}

	sanitizer := newTestSanitizer(t, Config{
		MaxResponseBytes:   4 << 20,
		MaxConcurrentCalls: 16,
	})
	cases := []benchCase{
		{name: "text-10k-no-secret", size: benchSize10KiB, payload: "text", withSecret: false},
		{name: "text-10k-secret", size: benchSize10KiB, payload: "text", withSecret: true},
		{name: "text-100k-no-secret", size: benchSize100KiB, payload: "text", withSecret: false},
		{name: "text-100k-secret", size: benchSize100KiB, payload: "text", withSecret: true},
		{name: "text-1m-no-secret", size: benchSize1MiB, payload: "text", withSecret: false},
		{name: "text-1m-secret", size: benchSize1MiB, payload: "text", withSecret: true},
		{name: "json-10k-no-secret", size: benchSize10KiB, payload: "json", withSecret: false},
		{name: "json-10k-secret", size: benchSize10KiB, payload: "json", withSecret: true},
		{name: "json-100k-no-secret", size: benchSize100KiB, payload: "json", withSecret: false},
		{name: "json-100k-secret", size: benchSize100KiB, payload: "json", withSecret: true},
		{name: "json-1m-no-secret", size: benchSize1MiB, payload: "json", withSecret: false},
		{name: "json-1m-secret", size: benchSize1MiB, payload: "json", withSecret: true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			iterations := benchmarkIterations(tc.size)
			input := benchmarkInput(t, tc.payload, tc.size, tc.withSecret)
			raw := input.Content[0].(*mcp.TextContent).Text
			if len(raw) != tc.size {
				t.Fatal("benchmark payload has incorrect size")
			}
			checked, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
			if err != nil || checked == nil {
				t.Fatal("benchmark payload was rejected")
			}
			clean := checked.Content[0].(*mcp.TextContent).Text
			if !strings.Contains(clean, "INC-2026-12015") ||
				tc.withSecret && (strings.Contains(clean, "synthetic-qualification-secret-42") || !strings.Contains(clean, defaultReplacement)) {
				t.Fatal("benchmark payload was not correctly sanitized")
			}
			p50, p95, err := sampledLatency(sanitizer, input, iterations, 1)
			if err != nil {
				t.Fatal(err)
			}
			allocs := testing.AllocsPerRun(5, func() {
				result, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
				if err != nil || result == nil {
					t.Fatalf("sanitize failed: %v", err)
				}
			})

			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			for i := 0; i < iterations; i++ {
				if _, err := sanitizer.SanitizeToolResult(context.Background(), input, nil); err != nil {
					t.Fatalf("sanitize failed: %v", err)
				}
			}
			runtime.ReadMemStats(&after)
			avgBytes := int64(after.TotalAlloc-before.TotalAlloc) / int64(iterations)

			t.Logf("BENCH sanitizer mode=single size=%d payload=%s secret=%t iterations=%d p50_ms=%.3f p95_ms=%.3f allocs_per_op=%.2f avg_alloc_bytes=%d",
				tc.size, tc.payload, tc.withSecret, iterations, durationMillis(p50), durationMillis(p95), allocs, avgBytes)

			cp50, cp95, err := sampledLatency(sanitizer, input, iterations, 4)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("BENCH sanitizer mode=concurrent-4 size=%d payload=%s secret=%t iterations=%d p50_ms=%.3f p95_ms=%.3f",
				tc.size, tc.payload, tc.withSecret, iterations, durationMillis(cp50), durationMillis(cp95))
		})
	}
}

func benchmarkIterations(size int) int {
	switch size {
	case benchSize10KiB:
		return 30
	case benchSize100KiB:
		return 20
	default:
		return 10
	}
}

func benchmarkInput(t *testing.T, payload string, size int, withSecret bool) *mcp.CallToolResult {
	t.Helper()
	const (
		incidentID   = "INC-2026-12015"
		timestamp    = "2026-12-15T10:21:05Z"
		errorCode    = "HTTP_503"
		secretMarker = "synthetic-qualification-secret-42"
	)
	switch payload {
	case "json":
		content := map[string]any{
			"incident_id": incidentID,
			"timestamp":   timestamp,
			"error_code":  errorCode,
			"message":     "upstream timeout while listing resources",
			"payload":     "",
		}
		if withSecret {
			content["password"] = secretMarker
		}
		empty, err := json.Marshal(content)
		if err != nil || len(empty) > size {
			t.Fatal("invalid benchmark size")
		}
		content["payload"] = strings.Repeat("x", size-len(empty))
		raw, err := json.Marshal(content)
		if err != nil {
			t.Fatalf("encode benchmark payload: %v", err)
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}},
		}
	case "text":
		line := fmt.Sprintf("ts=%s incident=%s code=%s message=\"upstream-timeout\"",
			timestamp, incidentID, errorCode)
		if withSecret {
			line += " DATABASE_PASSWORD=synthetic-qualification-secret-42"
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: sizedTextWithPrefix(line, size)},
			},
		}
	default:
		t.Fatalf("unsupported payload kind %q", payload)
		return nil
	}
}

func sizedTextWithPrefix(prefix string, size int) string {
	if len(prefix) >= size {
		return prefix[:size]
	}
	return prefix + "\n" + strings.Repeat("x", size-len(prefix)-1)
}

func sampledLatency(sanitizer *Sanitizer, input *mcp.CallToolResult, iterations, workers int) (time.Duration, time.Duration, error) {
	if iterations <= 0 || workers <= 0 {
		return 0, 0, fmt.Errorf("invalid benchmark configuration")
	}
	durations := make([]time.Duration, 0, iterations)
	work := make(chan struct{}, iterations)
	results := make(chan time.Duration, iterations)
	errs := make(chan error, workers)
	for i := 0; i < iterations; i++ {
		work <- struct{}{}
	}
	close(work)
	for i := 0; i < workers; i++ {
		go func() {
			for range work {
				started := time.Now()
				result, err := sanitizer.SanitizeToolResult(context.Background(), input, nil)
				if err != nil || result == nil {
					errs <- fmt.Errorf("sanitize failed: %w", err)
					return
				}
				results <- time.Since(started)
			}
			errs <- nil
		}()
	}
	for i := 0; i < workers; i++ {
		if err := <-errs; err != nil {
			return 0, 0, err
		}
	}
	close(results)
	for d := range results {
		durations = append(durations, d)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	return percentile(durations, 0.50), percentile(durations, 0.95), nil
}

func percentile(samples []time.Duration, ratio float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	index := int(math.Ceil(float64(len(samples))*ratio)) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(samples) {
		index = len(samples) - 1
	}
	return samples[index]
}

func durationMillis(value time.Duration) float64 {
	return float64(value) / float64(time.Millisecond)
}
