// SPDX-License-Identifier: Apache-2.0

// Package maven fetches POMs for the scan child. syft treats every status but
// 404 as success, so a rate limit would silently cut the dependency tree short.
// This proxy sits in between, and reports every request that did not work.
package maven

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxPOM      = 8 << 20
	maxCached   = 64 << 20
	maxRequests = 20_000
	attempts    = 3
	maxWait     = 10 * time.Second
)

// Doer performs upstream requests. egress.Client implements it.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Proxy is shared by all scans, and caches POMs, which never change.
type Proxy struct {
	Mirrors        []string // base URLs, tried in order
	User, Password string
	Client         Doer

	mu    sync.Mutex
	cache map[string][]byte // nil value: not found
	size  int
}

// Session serves one scan.
type Session struct {
	URL string

	p    *Proxy
	srv  *http.Server
	mu   sync.Mutex
	n    int
	fail map[string]bool
}

var pomPath = regexp.MustCompile(`^(?:[A-Za-z0-9_.+-]+/){3,40}[A-Za-z0-9_.+-]+\.pom$`)

// Open starts a proxy on a random port, below an unguessable path.
func (p *Proxy) Open() (*Session, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Session{p: p, fail: map[string]bool{}}
	prefix := "/" + rand.Text() + "/maven2/"
	s.URL = "http://" + ln.Addr().String() + strings.TrimSuffix(prefix, "/")
	s.srv = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := strings.CutPrefix(r.URL.Path, prefix)
		if !ok || r.Method != http.MethodGet || !pomPath.MatchString(path) || strings.Contains(path, "..") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s.mu.Lock()
		s.n++
		over := s.n > maxRequests
		s.mu.Unlock()
		var body []byte
		err := errors.New("too many requests")
		if !over {
			body, err = p.get(r.Context(), path)
		}
		switch {
		case err != nil:
			s.mu.Lock()
			s.fail[err.Error()] = true
			s.mu.Unlock()
			w.WriteHeader(http.StatusBadGateway)
		case body == nil:
			w.WriteHeader(http.StatusNotFound)
		default:
			_, _ = w.Write(body)
		}
	})}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// Close stops the proxy and says why the dependency tree may be incomplete.
func (s *Session) Close() []string {
	_ = s.srv.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	for f := range s.fail {
		out = append(out, "Maven: "+f)
	}
	return out
}

// get returns a POM, or nil when no mirror has it.
func (p *Proxy) get(ctx context.Context, path string) ([]byte, error) {
	p.mu.Lock()
	body, ok := p.cache[path]
	p.mu.Unlock()
	if ok {
		return body, nil
	}
	for _, base := range p.Mirrors {
		body, err := p.fetch(ctx, strings.TrimSuffix(base, "/")+"/"+path)
		if err != nil {
			return nil, err // another mirror's 404 would hide this
		}
		if body != nil {
			p.mu.Lock()
			if p.cache == nil || p.size+len(body) > maxCached {
				p.cache, p.size = map[string][]byte{}, 0
			}
			p.cache[path] = body
			p.size += len(body)
			p.mu.Unlock()
			return body, nil
		}
	}
	return nil, nil
}

func (p *Proxy) fetch(ctx context.Context, url string) (body []byte, err error) {
	wait := time.Second
	for i := range attempts {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, errors.New("interrupted")
			case <-time.After(min(wait, maxWait)):
			}
			wait *= 2
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if e != nil {
			return nil, errors.New("bad request")
		}
		req.Header.Set("User-Agent", "oci-sync")
		if p.User != "" {
			req.SetBasicAuth(p.User, p.Password)
		}
		resp, e := p.Client.Do(req)
		if e != nil {
			err = errors.New("the repository cannot be reached")
			continue
		}
		body, e = io.ReadAll(io.LimitReader(resp.Body, maxPOM+1))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotFound:
			return nil, nil
		case resp.StatusCode == http.StatusOK && e == nil && len(body) > maxPOM:
			return nil, errors.New("a POM is too large")
		case resp.StatusCode == http.StatusOK && e == nil && len(body) == 0:
			err = errors.New("the repository sent an empty POM")
		case resp.StatusCode == http.StatusOK && e == nil:
			return body, nil
		case resp.StatusCode == http.StatusOK:
			err = errors.New("the repository cannot be reached")
		default:
			err = fmt.Errorf("the repository answered %d", resp.StatusCode)
			if n, e := strconv.Atoi(resp.Header.Get("Retry-After")); e == nil && n > 0 {
				wait = time.Duration(min(n, 60)) * time.Second
			}
			if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return nil, err
			}
		}
	}
	return nil, err
}
