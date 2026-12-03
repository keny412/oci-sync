// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// ChildArg is the subcommand that runs a scan child.
	ChildArg    = "scan-child"
	maxResponse = 512 << 20
)

// Runner starts scan children.
type Runner struct {
	Work      string // scratch space; each child gets its own directory in it
	MaxMemory int64
	Timeout   time.Duration
	// NoSandbox runs without Landlock. Only for kernels that lack it, and only
	// when the operator says so.
	NoSandbox bool
	// Command overrides the binary. Tests use it.
	Command []string
}

// ErrScan marks a failure inside the child: the image's fault, not ours.
var ErrScan = errors.New("scan failed")

func (r *Runner) Analyze(ctx context.Context, a Analyze) (*Analysis, error) {
	resp, err := r.run(ctx, request{Analyze: &a})
	if err != nil {
		return nil, err
	}
	if resp.Analysis == nil || len(resp.Analysis.SPDX) == 0 || len(resp.Analysis.Target) == 0 {
		return nil, fmt.Errorf("%w: empty analysis", ErrScan)
	}
	return resp.Analysis, nil
}

func (r *Runner) Match(ctx context.Context, m Match) (*Matches, error) {
	resp, err := r.run(ctx, request{Match: &m})
	if err != nil {
		return nil, err
	}
	if resp.Matches == nil {
		return nil, fmt.Errorf("%w: empty result", ErrScan)
	}
	return resp.Matches, nil
}

// Chart reads and checks a chart archive. Dir holds only chart.tgz.
func (r *Runner) Chart(ctx context.Context, c Chart) (*ChartInfo, error) {
	resp, err := r.run(ctx, request{Chart: &c})
	if err != nil {
		return nil, err
	}
	if resp.Chart == nil || resp.Chart.Name == "" || resp.Chart.Version == "" || len(resp.Chart.Metadata) == 0 {
		return nil, fmt.Errorf("%w: empty result", ErrScan)
	}
	return resp.Chart, nil
}

func (r *Runner) run(ctx context.Context, req request) (*response, error) {
	if err := os.MkdirAll(r.Work, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(r.Work, "scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	req.Work, req.Sandbox = dir, !r.NoSandbox
	in, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	argv := r.Command
	if len(argv) == 0 {
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		argv = []string{self, ChildArg}
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	// Nothing is inherited: no database URL, no keys, no proxy settings.
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "XDG_CACHE_HOME=" + dir, "PATH=/nonexistent", "GOTRACEBACK=none",
		"GOMEMLIMIT=" + strconv.FormatInt(r.MaxMemory*8/10, 10)}
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	cmd.Stdin = bytes.NewReader(in)
	out := &bounded{max: maxResponse}
	cmd.Stdout = out
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done, watched := make(chan struct{}), make(chan struct{})
	var tooBig atomic.Bool
	go func() {
		defer close(watched)
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if rss(cmd.Process.Pid) > r.MaxMemory {
					tooBig.Store(true)
					_ = cmd.Process.Kill()
					return
				}
			}
		}
	}()
	err = cmd.Wait()
	close(done)
	<-watched
	switch {
	case tooBig.Load():
		return nil, fmt.Errorf("%w: the scanner used more memory than allowed", ErrScan)
	case ctx.Err() == context.DeadlineExceeded:
		return nil, fmt.Errorf("%w: the scan took too long", ErrScan)
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case out.over:
		return nil, fmt.Errorf("%w: the result is too large", ErrScan)
	case err != nil:
		return nil, fmt.Errorf("%w: the scanner stopped unexpectedly", ErrScan)
	}
	var resp response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("%w: unreadable result", ErrScan)
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("%w: %s", ErrScan, clean(resp.Error))
	}
	return &resp, nil
}

// clean makes a child's message, which may quote hostile content, safe to show.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r > 0x2fff {
			return ' '
		}
		return r
	}, s)
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}

func rss(pid int) int64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.ParseInt(f[1], 10, 64)
	return n * int64(os.Getpagesize())
}

type bounded struct {
	bytes.Buffer
	max  int
	over bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		b.over = true
		return 0, errors.New("too large")
	}
	return b.Buffer.Write(p)
}
