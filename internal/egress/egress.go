// SPDX-License-Identifier: Apache-2.0

// Package egress is the only way OCI Sync talks to upstream hosts. Every client
// is HTTPS-only, refuses internal addresses, caps what it reads, sends
// credentials only where they belong, and records the hosts it contacted.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	ErrBlocked    = errors.New("this address is not allowed")
	ErrNoProxy    = errors.New("no platform proxy is configured")
	ErrNotHTTPS   = errors.New("only https is allowed")
	ErrTooLarge   = errors.New("the server sent more data than allowed")
	ErrCredential = errors.New("the server tried to send credentials to another host")
)

// Factory holds the platform-wide network settings.
type Factory struct {
	ProxyURL *url.URL // nil: no platform proxy
	ProxyCA  []byte   // PEM, also trusted for TLS-inspecting proxies

	// allowLoopback exists for tests, which serve on 127.0.0.1.
	allowLoopback bool
	extraCAs      []*x509.Certificate
}

// NewFactory parses the platform proxy settings.
func NewFactory(proxy string, proxyCA []byte) (*Factory, error) {
	f := &Factory{ProxyCA: proxyCA}
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, errors.New("the proxy URL is not valid") // it may hold a password
		}
		f.ProxyURL = u
	}
	if len(proxyCA) > 0 && !x509.NewCertPool().AppendCertsFromPEM(proxyCA) {
		return nil, errors.New("the proxy CA file holds no PEM certificate")
	}
	return f, nil
}

// AllowLoopbackForTests lets tests reach servers on 127.0.0.1.
func (f *Factory) AllowLoopbackForTests() *Factory { f.allowLoopback = true; return f }

// TrustForTests adds a CA to every client.
func (f *Factory) TrustForTests(c *x509.Certificate) { f.extraCAs = append(f.extraCAs, c) }

// Options describe one client.
type Options struct {
	Direct       bool
	AllowPrivate bool   // permit RFC 1918 and ULA addresses
	CA           []byte // PEM; empty means system CAs
	MaxBytes     int64  // budget over the client's lifetime; 0 means unlimited
	// CredentialHost is the registry host. Basic credentials go only there, or
	// to the token service it names in its own challenge.
	CredentialHost string
}

// Client is an http.Client plus what it learned.
type Client struct {
	*http.Client
	t *transport
}

func (f *Factory) Client(o Options) (*Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if len(o.CA) > 0 {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(o.CA) {
			return nil, errors.New("the CA is not a PEM certificate")
		}
	}
	for _, c := range f.extraCAs {
		pool.AddCert(c)
	}
	base := &http.Transport{
		TLSClientConfig:        &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    15 * time.Second,
		ResponseHeaderTimeout:  60 * time.Second,
		IdleConnTimeout:        90 * time.Second,
		MaxIdleConnsPerHost:    8,
		MaxResponseHeaderBytes: 1 << 20,
	}
	t := &transport{base: base, f: f, o: o, hosts: map[string]bool{}, realms: map[string]bool{}}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if o.Direct {
		// Checked on the resolved address at connect time, so a DNS answer that
		// changes between check and use cannot get through.
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return f.CheckAddr(ap.Addr(), o.AllowPrivate)
		}
	} else {
		if f.ProxyURL == nil {
			return nil, ErrNoProxy
		}
		if len(f.ProxyCA) > 0 {
			pool.AppendCertsFromPEM(f.ProxyCA)
		}
		base.Proxy = http.ProxyURL(f.ProxyURL)
	}
	base.DialContext = dialer.DialContext
	return &Client{Client: &http.Client{Transport: t}, t: t}, nil
}

// CheckAddr refuses addresses an upstream registry has no business using.
func (f *Factory) CheckAddr(a netip.Addr, allowPrivate bool) error {
	a = a.Unmap()
	switch {
	case a.IsLoopback():
		if f.allowLoopback {
			return nil
		}
	case a.IsLinkLocalUnicast(), a.IsMulticast(), a.IsUnspecified(), a.IsInterfaceLocalMulticast(),
		metadataV6 == a, cgnat.Contains(a), nat64.Contains(a), sixToFour.Contains(a), thisNet.Contains(a), reserved.Contains(a):
	case a.IsPrivate():
		if allowPrivate {
			return nil
		}
	default:
		return nil
	}
	return fmt.Errorf("%w: %s", ErrBlocked, a)
}

var (
	metadataV6 = netip.MustParseAddr("fd00:ec2::254")
	cgnat      = netip.MustParsePrefix("100.64.0.0/10") // includes 100.100.100.200
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	thisNet    = netip.MustParsePrefix("0.0.0.0/8")
	reserved   = netip.MustParsePrefix("240.0.0.0/4")
)

// Hosts lists every host contacted so far, sorted.
func (c *Client) Hosts() []string {
	c.t.mu.Lock()
	defer c.t.mu.Unlock()
	out := make([]string, 0, len(c.t.hosts))
	for h := range c.t.hosts {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

type transport struct {
	base *http.Transport
	f    *Factory
	o    Options
	read atomic.Int64

	mu     sync.Mutex
	hosts  map[string]bool
	realms map[string]bool
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, fmt.Errorf("%w: %s", ErrNotHTTPS, r.URL.Host)
	}
	// Behind a proxy the proxy resolves names, so only literal addresses can be
	// checked here.
	if a, err := netip.ParseAddr(strings.Trim(r.URL.Hostname(), "[]")); err == nil {
		if err := t.f.CheckAddr(a, t.o.AllowPrivate); err != nil {
			return nil, err
		}
	} else if h := strings.ToLower(strings.TrimSuffix(r.URL.Hostname(), ".")); (h == "localhost" || strings.HasSuffix(h, ".localhost")) && !t.f.allowLoopback {
		return nil, fmt.Errorf("%w: %s", ErrBlocked, h)
	}
	if r.Header.Get("Authorization") != "" && t.o.CredentialHost != "" && !t.mayReceive(r) {
		// Go keeps Authorization when a redirect goes to a subdomain or another
		// port. CDNs do not need it, so drop it. Outside a redirect, something
		// the server sent is steering us: refuse.
		if r.Response == nil {
			return nil, fmt.Errorf("%w: %s", ErrCredential, r.URL.Host)
		}
		r = r.Clone(r.Context())
		r.Header.Del("Authorization")
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.hosts[r.URL.Host] = true
	if strings.EqualFold(r.URL.Host, t.o.CredentialHost) && resp.StatusCode == http.StatusUnauthorized {
		for _, h := range resp.Header.Values("Www-Authenticate") {
			if realm := realmHost(h); realm != "" {
				t.realms[realm] = true
			}
		}
	}
	t.mu.Unlock()
	if t.o.MaxBytes > 0 {
		resp.Body = &limited{ReadCloser: resp.Body, t: t}
	}
	return resp, nil
}

func (t *transport) mayReceive(r *http.Request) bool {
	if strings.EqualFold(r.URL.Host, t.o.CredentialHost) {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.realms[strings.ToLower(r.URL.Host)]
}

// realmHost extracts the token service from a Bearer challenge.
func realmHost(h string) string {
	i := strings.Index(h, `realm="`)
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") || i < 0 {
		return ""
	}
	v, _, ok := strings.Cut(h[i+len(`realm="`):], `"`)
	u, err := url.Parse(v)
	if !ok || err != nil || u.Scheme != "https" {
		return ""
	}
	return strings.ToLower(u.Host)
}

type limited struct {
	io.ReadCloser
	t *transport
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.ReadCloser.Read(p)
	if l.t.read.Add(int64(n)) > l.t.o.MaxBytes {
		return n, ErrTooLarge
	}
	return n, err
}

// Resolve looks a host up and checks every answer. Use only for direct access.
func (f *Factory) Resolve(ctx context.Context, host string, allowPrivate bool) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if err := f.CheckAddr(a, allowPrivate); err != nil {
			return nil, err
		}
	}
	return addrs, nil
}
