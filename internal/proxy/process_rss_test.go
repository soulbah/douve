package proxy

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/soulbah/douve/internal/transport"
)

type rssProcess struct {
	cmd     *exec.Cmd
	session *mcp.ClientSession
	cancel  context.CancelFunc
}

func TestQualificationProcessRSS(t *testing.T) {
	if os.Getenv("DOUVE_QUALIFICATION_RSS") != "1" {
		t.Skip("set DOUVE_QUALIFICATION_RSS=1 to measure proxy process RSS")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "douve")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if err := exec.Command("go", "build", "-trimpath", "-o", binary, "../../cmd/douve").Run(); err != nil {
		t.Fatalf("build synthetic proxy: %v", err)
	}
	fixture, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, instances := range []int{1, 4} {
		t.Run(strconv.Itoa(instances), func(t *testing.T) {
			processes := make([]rssProcess, 0, instances)
			t.Cleanup(func() {
				for _, p := range processes {
					_ = p.session.Close()
					if err := p.cmd.Wait(); err != nil {
						t.Errorf("proxy process failed: %v", err)
					}
					p.cancel()
				}
			})
			for i := 0; i < instances; i++ {
				processes = append(processes, startRSSProcess(t, binary, fixture))
			}
			idle, err := combinedRSS(processes)
			if err != nil {
				t.Fatal(err)
			}
			payload := strings.Repeat("x", 100<<10)
			var wg sync.WaitGroup
			errs := make(chan error, instances)
			start := make(chan struct{})
			for _, p := range processes {
				wg.Add(1)
				go func(p rssProcess) {
					defer wg.Done()
					<-start
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					result, err := p.session.CallTool(ctx, &mcp.CallToolParams{
						Name: "echo", Arguments: map[string]any{"value": payload},
					})
					if err != nil || result == nil || result.IsError {
						errs <- fmt.Errorf("synthetic load call failed")
						return
					}
					content, ok := result.StructuredContent.(map[string]any)
					if !ok || content["value"] != payload {
						errs <- fmt.Errorf("synthetic load result was incorrect")
					}
				}(p)
			}
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			close(start)
			peak := idle
		sampling:
			for {
				select {
				case <-done:
					break sampling
				case <-time.After(20 * time.Millisecond):
					rss, err := combinedRSS(processes)
					if err != nil {
						t.Fatal(err)
					}
					peak = max(peak, rss)
				}
			}
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}
			t.Logf("RSS instances=%d idle_kib=%d sampled_peak_kib=%d payload_kib=100", instances, idle, peak)
		})
	}
}

func startRSSProcess(t *testing.T, binary, fixture string) rssProcess {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary, "--", fixture, "-test.run=^TestProxyChild$", "--", "proxy-child")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stderr = io.Discard
	input, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "test"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
	})
	connect, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	session, err := client.Connect(connect, &transport.IO{
		Reader: output, Writer: input,
		Limits: transport.Limits{ReadBytes: 2 << 20, WriteBytes: 2 << 20, ReadDepth: 256, WriteDepth: 256},
	}, nil)
	if err != nil {
		cancel()
		_ = cmd.Wait()
		t.Fatal("synthetic proxy initialization failed")
	}
	return rssProcess{cmd: cmd, session: session, cancel: cancel}
}

func combinedRSS(processes []rssProcess) (int, error) {
	total := 0
	for _, p := range processes {
		output, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(p.cmd.Process.Pid)).Output()
		if err != nil {
			return 0, fmt.Errorf("read proxy RSS: %w", err)
		}
		rss, err := strconv.Atoi(strings.TrimSpace(string(output)))
		if err != nil || rss <= 0 {
			return 0, fmt.Errorf("invalid proxy RSS")
		}
		total += rss
	}
	return total, nil
}
