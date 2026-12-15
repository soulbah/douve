package proxy

import (
	"context"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/policy"
	"github.com/soulbah/douve/internal/transport"
)

func TestQualificationProxyBenchmarks(t *testing.T) {
	if os.Getenv("DOUVE_QUALIFICATION_BENCH") != "1" {
		t.Skip("set DOUVE_QUALIFICATION_BENCH=1 to run qualification benchmarks")
	}

	config := loadProxyPolicy(t, 8, "10s")
	hostEnv := []string{"PATH=/usr/bin:/bin"}

	singleStartup, singleMemBytes := measureStartup(t, config, hostEnv)
	t.Logf("BENCH proxy startup mode=single startup_ms=%.3f heap_alloc_bytes=%d", durationMillis(singleStartup), singleMemBytes)

	multiStartup, multiMemBytes := measureMultiStartup(t, config, hostEnv, 4)
	t.Logf("BENCH proxy startup mode=multi-4 startup_ms=%.3f heap_alloc_bytes=%d", durationMillis(multiStartup), multiMemBytes)

	proxySession, _, closeProxy := startProxy(t, config, hostEnv)
	defer closeProxy()
	proxyP50, proxyP95 := sampleToolLatency(t, proxySession, 100)
	t.Logf("BENCH proxy calls mode=single p50_ms=%.3f p95_ms=%.3f iterations=%d", durationMillis(proxyP50), durationMillis(proxyP95), 100)

	proxyConcurrentP50, proxyConcurrentP95 := sampleToolLatencyConcurrent(t, proxySession, 100, 4)
	t.Logf("BENCH proxy calls mode=concurrent-4 p50_ms=%.3f p95_ms=%.3f iterations=%d", durationMillis(proxyConcurrentP50), durationMillis(proxyConcurrentP95), 100)

	directSession, closeDirect := startDirectUpstream(t)
	defer closeDirect()
	directP50, directP95 := sampleToolLatency(t, directSession, 100)
	t.Logf("BENCH upstream calls mode=single p50_ms=%.3f p95_ms=%.3f iterations=%d", durationMillis(directP50), durationMillis(directP95), 100)
}

func measureStartup(t *testing.T, config *policy.Config, hostEnv []string) (time.Duration, int64) {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	session, _, closeProxy := startProxy(t, config, hostEnv)
	defer closeProxy()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := session.ListTools(ctx, nil); err != nil {
		t.Fatalf("list tools during startup benchmark: %v", err)
	}
	elapsed := time.Since(started)
	runtime.GC()
	runtime.ReadMemStats(&after)
	return elapsed, int64(after.HeapAlloc) - int64(before.HeapAlloc)
}

func measureMultiStartup(t *testing.T, config *policy.Config, hostEnv []string, instances int) (time.Duration, int64) {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	type handle struct {
		session   *mcp.ClientSession
		closeFunc func()
	}
	handles := make([]handle, 0, instances)
	for i := 0; i < instances; i++ {
		session, _, closeProxy := startProxy(t, config, hostEnv)
		handles = append(handles, handle{session: session, closeFunc: closeProxy})
	}
	for _, h := range handles {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := h.session.ListTools(ctx, nil); err != nil {
			cancel()
			t.Fatalf("list tools during multi startup benchmark: %v", err)
		}
		cancel()
	}
	elapsed := time.Since(started)
	runtime.GC()
	runtime.ReadMemStats(&after)
	for _, h := range handles {
		h.closeFunc()
	}
	return elapsed, int64(after.HeapAlloc) - int64(before.HeapAlloc)
}

func startDirectUpstream(t *testing.T) (*mcp.ClientSession, func()) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "test"}, &mcp.ClientOptions{
		Capabilities:   &mcp.ClientCapabilities{},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	session, err := client.Connect(ctx, &transport.Command{
		Lifetime: ctx,
		Path:     executable,
		Args:     []string{"-test.run=^TestProxyChild$", "--", "proxy-child"},
		Env:      []string{"PATH=/usr/bin:/bin"},
		Limits: transport.Limits{
			ReadBytes:  2 << 20,
			WriteBytes: 2 << 20,
			ReadDepth:  256,
			WriteDepth: 256,
		},
		Grace: 200 * time.Millisecond,
	}, nil)
	if err != nil {
		cancel()
		t.Fatalf("connect direct upstream: %v", err)
	}
	return session, func() {
		_ = session.Close()
		cancel()
	}
}

func sampleToolLatency(t *testing.T, session *mcp.ClientSession, iterations int) (time.Duration, time.Duration) {
	t.Helper()
	durations := make([]time.Duration, 0, iterations)
	for i := 0; i < iterations; i++ {
		started := time.Now()
		result := callProxyTool(t, session, "echo", map[string]any{"value": "SYNTHETIC_ALLOWED"})
		if result == nil || result.IsError {
			t.Fatal("echo call failed during latency benchmark")
		}
		durations = append(durations, time.Since(started))
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	return percentile(durations, 0.50), percentile(durations, 0.95)
}

func sampleToolLatencyConcurrent(t *testing.T, session *mcp.ClientSession, iterations, workers int) (time.Duration, time.Duration) {
	t.Helper()
	if workers <= 0 {
		t.Fatal("workers must be positive")
	}
	durations := make([]time.Duration, 0, iterations)
	work := make(chan int, iterations)
	results := make(chan time.Duration, iterations)
	errs := make(chan error, workers)
	for i := 0; i < iterations; i++ {
		work <- i
	}
	close(work)
	for w := 0; w < workers; w++ {
		go func() {
			for i := range work {
				started := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				result, err := session.CallTool(ctx, &mcp.CallToolParams{
					Name:      "echo",
					Arguments: map[string]any{"value": "SYNTHETIC_ALLOWED"},
				})
				cancel()
				if err != nil || result == nil || result.IsError {
					errs <- fmt.Errorf("concurrent call %d failed", i)
					return
				}
				content, ok := result.StructuredContent.(map[string]any)
				if !ok || content["value"] != "SYNTHETIC_ALLOWED" {
					errs <- fmt.Errorf("concurrent call %d returned invalid content", i)
					return
				}
				results <- time.Since(started)
			}
			errs <- nil
		}()
	}
	for i := 0; i < workers; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	close(results)
	for d := range results {
		durations = append(durations, d)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	return percentile(durations, 0.50), percentile(durations, 0.95)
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
