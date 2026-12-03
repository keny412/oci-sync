// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strconv"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"golang.org/x/sys/unix"

	tlog "github.com/aquasecurity/trivy/pkg/log"
)

type request struct {
	Work    string   `json:"work"` // the only writable directory
	Sandbox bool     `json:"sandbox"`
	Analyze *Analyze `json:"analyze,omitempty"`
	Match   *Match   `json:"match,omitempty"`
	Chart   *Chart   `json:"chart,omitempty"`
	// Probe reports what the sandbox still allows. Tests use it.
	Probe []string `json:"probe,omitempty"`
}

type response struct {
	Error    string            `json:"error,omitempty"`
	Analysis *Analysis         `json:"analysis,omitempty"`
	Matches  *Matches          `json:"matches,omitempty"`
	Chart    *ChartInfo        `json:"chart,omitempty"`
	Probe    map[string]string `json:"probe,omitempty"`
}

// ChildMain is the scan-child command: one request on stdin, one answer on stdout.
func ChildMain(in io.Reader, out io.Writer) error {
	var req request
	if err := json.NewDecoder(in).Decode(&req); err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.DiscardHandler))
	tlog.SetDefault(tlog.New(slog.DiscardHandler))
	var resp response
	if err := confine(req); err != nil {
		resp.Error = "sandbox: " + err.Error()
	} else {
		resp = handle(req)
	}
	return json.NewEncoder(out).Encode(resp)
}

func handle(req request) (resp response) {
	defer func() {
		if v := recover(); v != nil {
			resp = response{Error: "a scanner crashed on this image"}
		}
	}()
	var err error
	switch {
	case req.Analyze != nil:
		resp.Analysis, err = analyze(context.Background(), *req.Analyze)
	case req.Match != nil:
		resp.Matches, err = match(context.Background(), *req.Match)
	case req.Chart != nil:
		resp.Chart, err = inspectChart(context.Background(), *req.Chart)
	case req.Probe != nil:
		resp.Probe = probe(req.Probe)
	default:
		err = errors.New("empty request")
	}
	if err != nil {
		resp = response{Error: err.Error()}
	}
	return resp
}

// confine drops everything this process does not need. After it, even code
// execution inside a scanner can read only the image and the databases, write
// only its scratch directory, and connect only to the Maven proxy.
func confine(req request) error {
	for _, l := range []struct {
		res int
		max uint64
	}{{unix.RLIMIT_CORE, 0}, {unix.RLIMIT_NOFILE, 4096}, {unix.RLIMIT_FSIZE, 64 << 30}} {
		if err := unix.Setrlimit(l.res, &unix.Rlimit{Cur: l.max, Max: l.max}); err != nil {
			return err
		}
	}
	if !req.Sandbox {
		return nil
	}
	ro, port := []string{}, uint16(0)
	if a := req.Analyze; a != nil {
		ro = append(ro, a.Layout, a.JavaDB)
		// The layout links to the shared blob directory.
		if target, err := os.Readlink(a.Layout + "/blobs"); err == nil {
			ro = append(ro, target)
		}
		if u, err := url.Parse(a.MavenURL); err == nil && u.Port() != "" {
			n, err := strconv.ParseUint(u.Port(), 10, 16)
			if err != nil {
				return err
			}
			port = uint16(n)
		}
	}
	if m := req.Match; m != nil {
		ro = append(ro, m.TrivyDB, m.OSVDB)
	}
	if c := req.Chart; c != nil {
		ro = append(ro, c.Dir, c.Checks)
	}
	rules := []landlock.Rule{landlock.RWDirs(req.Work), landlock.RWFiles("/dev/null")}
	for _, d := range ro {
		if d != "" {
			rules = append(rules, landlock.RODirs(d))
		}
	}
	if req.Match != nil {
		// osv-scanner walks from the root to its input. Listing directories does
		// not allow reading files, and matching does not touch image content.
		rules = append(rules, landlock.PathAccess(llsyscall.AccessFSReadDir, "/"))
	}
	// Files must be confined, or the scan does not run. Network and the rest
	// depend on the kernel: the pod's NetworkPolicy covers older ones.
	if err := landlock.V1.RestrictPaths(rules...); err != nil {
		return fmt.Errorf("this kernel cannot confine the scanners (Landlock): %w", err)
	}
	if port != 0 {
		rules = append(rules, landlock.ConnectTCP(port))
	}
	return landlock.V6.BestEffort().Restrict(rules...)
}
