// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/google/uuid"
	"github.com/regclient/regclient"
	rcconfig "github.com/regclient/regclient/config"
	"github.com/regclient/regclient/scheme/reg"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/errs"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"helm.sh/helm/v3/pkg/repo"

	"ocisync/internal/db/gen"
	"ocisync/internal/egress"
	"ocisync/internal/secrets"
)

const (
	maxIndexBytes = 128 << 20
	maxTags       = 100_000
	defaultUser   = "token"
)

// SecretStore reads ciphertexts. db.Store implements it.
type SecretStore interface {
	SecretByID(ctx context.Context, id uuid.UUID) ([]byte, error)
}

// Connector opens registries. Only the builder has one, because it decrypts.
type Connector struct {
	Egress  *egress.Factory
	Secrets secrets.Decrypter
	Store   SecretStore

	// Overridden in tests.
	gcpTokenURL string
	awsEndpoint string

	mu     sync.Mutex
	tokens map[string]cachedToken
}

type cachedToken struct {
	user, pass string
	expires    time.Time
}

// session is one open registry: an HTTP client bound to it, and credentials.
type session struct {
	conn       Connection
	http       *egress.Client
	user, pass string
}

func (c *Connector) open(ctx context.Context, conn Connection, secretID *uuid.UUID, maxBytes int64) (*session, error) {
	client, err := c.Egress.Client(egress.Options{Direct: conn.Direct, AllowPrivate: conn.AllowPrivate,
		CA: []byte(conn.CA), MaxBytes: maxBytes, CredentialHost: conn.Host()})
	if err != nil {
		return nil, err
	}
	s := &session{conn: conn, http: client}
	s.user, s.pass, err = c.credentials(ctx, conn, secretID)
	return s, err
}

func (c *Connector) credentials(ctx context.Context, conn Connection, secretID *uuid.UUID) (user, pass string, err error) {
	var secret []byte
	if conn.NeedsSecret() {
		if secretID == nil {
			return "", "", errors.New("the credential is missing")
		}
		ct, err := c.Store.SecretByID(ctx, *secretID)
		if err != nil {
			return "", "", fmt.Errorf("reading the credential: %w", err)
		}
		if secret, err = c.Secrets.Decrypt(ctx, secretID.String(), ct); err != nil {
			return "", "", fmt.Errorf("decrypting the credential: %w", err)
		}
	}
	switch conn.Auth {
	case AuthBasic:
		return conn.Username, string(secret), nil
	case AuthToken:
		if conn.Username == "" {
			return defaultUser, string(secret), nil
		}
		return conn.Username, string(secret), nil
	case AuthECR:
		return c.cached("ecr|"+conn.URL+"|"+conn.RoleARN+"|"+conn.ExternalID, func() (cachedToken, error) { return c.ecrToken(ctx, conn) })
	case AuthGCP:
		return c.cached("gcp|"+secretID.String(), func() (cachedToken, error) { return c.gcpToken(ctx, conn, secret) })
	}
	return "", "", nil
}

// cached refreshes short-lived tokens five minutes before they expire.
func (c *Connector) cached(key string, mint func() (cachedToken, error)) (string, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t, ok := c.tokens[key]; ok && time.Until(t.expires) > 5*time.Minute {
		return t.user, t.pass, nil
	}
	t, err := mint()
	if err != nil {
		return "", "", err
	}
	if c.tokens == nil {
		c.tokens = map[string]cachedToken{}
	}
	c.tokens[key] = t
	return t.user, t.pass, nil
}

func (c *Connector) ecrToken(ctx context.Context, conn Connection) (cachedToken, error) {
	hc, err := c.Egress.Client(egress.Options{Direct: conn.Direct, MaxBytes: 1 << 20})
	if err != nil {
		return cachedToken{}, err
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(ecrRE.FindStringSubmatch(conn.URL)[1]),
		awsconfig.WithHTTPClient(hc.Client))
	if err != nil {
		return cachedToken{}, err
	}
	if c.awsEndpoint != "" {
		cfg.BaseEndpoint = aws.String(c.awsEndpoint)
	}
	if conn.RoleARN != "" {
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), conn.RoleARN,
			func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = "oci-sync"
				if conn.ExternalID != "" {
					o.ExternalID = aws.String(conn.ExternalID)
				}
			}))
	}
	out, err := ecr.NewFromConfig(cfg).GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
	if err != nil {
		return cachedToken{}, fmt.Errorf("ECR token: %w", err)
	}
	if len(out.AuthorizationData) == 0 || out.AuthorizationData[0].AuthorizationToken == nil || out.AuthorizationData[0].ExpiresAt == nil {
		return cachedToken{}, errors.New("ECR returned no token")
	}
	d := out.AuthorizationData[0]
	raw, err := base64.StdEncoding.DecodeString(*d.AuthorizationToken)
	user, pass, ok := strings.Cut(string(raw), ":")
	if err != nil || !ok {
		return cachedToken{}, errors.New("ECR returned a malformed token")
	}
	return cachedToken{user, pass, *d.ExpiresAt}, nil
}

const gcpTokenURL = "https://oauth2.googleapis.com/token"

func (c *Connector) gcpToken(ctx context.Context, conn Connection, key []byte) (cachedToken, error) {
	j, err := google.JWTConfigFromJSON(key, "https://www.googleapis.com/auth/devstorage.read_only", "https://www.googleapis.com/auth/cloud-platform.read-only")
	if err != nil {
		return cachedToken{}, errors.New("the credential is not a GCP service account key")
	}
	// The key file names its own token endpoint. Never trust it.
	j.TokenURL = gcpTokenURL
	if c.gcpTokenURL != "" {
		j.TokenURL = c.gcpTokenURL
	}
	hc, err := c.Egress.Client(egress.Options{Direct: conn.Direct, MaxBytes: 1 << 20})
	if err != nil {
		return cachedToken{}, err
	}
	t, err := j.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, hc.Client)).Token()
	if err != nil {
		return cachedToken{}, fmt.Errorf("GCP token: %w", err)
	}
	return cachedToken{"oauth2accesstoken", t.AccessToken, t.Expiry}, nil
}

// regclient builds a client for this one registry. It ignores Docker's own
// configuration, so it can use no credential we did not give it.
func (s *session) regclient() *regclient.RegClient {
	h := rcconfig.HostNewName(s.conn.URL)
	h.User, h.Pass = s.user, s.pass
	return regclient.New(regclient.WithConfigHost(*h), regclient.WithUserAgent("oci-sync"),
		regclient.WithSlog(slog.New(slog.DiscardHandler)), regclient.WithRetryLimit(3),
		regclient.WithRegOpts(reg.WithHTTPClient(s.http.Client)))
}

// Failure is a listing error the UI can explain.
type Failure struct{ Status, Message string }

func (f *Failure) Error() string { return f.Message }

// Tags lists a repository's tags, or a chart's versions. An empty repository
// lists the repositories themselves.
func (c *Connector) Tags(ctx context.Context, r gen.Registry, repository string) (tags, hosts []string, err error) {
	res, err := c.Resolve(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	if repository == "" {
		tags, err = res.Repositories(ctx)
	} else {
		tags, err = res.Tags(ctx, repository)
	}
	return tags, res.Hosts(), err
}

// Decode reads a stored connection.
func Decode(raw []byte) (Connection, error) {
	var c Connection
	err := json.Unmarshal(raw, &c)
	return c, err
}

// ref names a repository exactly as it is written. The client would expand
// docker.io/busybox to docker.io/library/busybox, so one repository would have
// two names, and a trust policy for one of them would not see the other.
func (s *session) ref(repository string) (ref.Ref, error) {
	r, err := ref.New(s.conn.URL + "/" + repository)
	if err != nil {
		return r, err
	}
	if r.Repository != repository {
		return ref.Ref{}, &Failure{"not_found", "not the full name of a repository"}
	}
	return r, nil
}

func (s *session) repoTags(ctx context.Context, repository string) ([]string, error) {
	r, err := s.ref(repository)
	if err != nil {
		return nil, &Failure{"not_found", "not a valid repository path"}
	}
	list, err := s.regclient().TagList(ctx, r)
	if err != nil {
		return nil, explain(err)
	}
	tags, err := list.GetTags()
	if err != nil {
		return nil, err
	}
	slices.Sort(tags)
	return slices.Compact(tags), nil
}

func explain(err error) error {
	switch {
	case errors.Is(err, errs.ErrNotFound):
		return &Failure{"not_found", "this repository does not exist"}
	case errors.Is(err, errs.ErrHTTPRateLimit):
		return &Failure{"error", "the registry's rate limit was reached, try again later"}
	case errors.Is(err, errs.ErrHTTPUnauthorized), errors.Is(err, errs.ErrEmptyChallenge), errors.Is(err, errs.ErrHTTPStatus) && strings.Contains(err.Error(), "403"):
		return &Failure{"denied", "access is denied, or this repository does not exist"}
	}
	return err
}

func (s *session) authorize(req *http.Request) {
	switch {
	case s.conn.Auth == AuthToken && s.conn.Username == "":
		req.Header.Set("Authorization", "Bearer "+s.pass)
	case s.pass != "":
		req.SetBasicAuth(s.user, s.pass)
	}
}

func (s *session) index(ctx context.Context) (*repo.IndexFile, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.conn.URL+"/index.yaml", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "oci-sync")
	s.authorize(req)
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, &Failure{"denied", "access to the chart repository is denied"}
	case http.StatusNotFound:
		return nil, &Failure{"not_found", "there is no index.yaml at this URL"}
	case http.StatusTooManyRequests:
		return nil, &Failure{"error", "the repository's rate limit was reached, try again later"}
	default:
		return nil, fmt.Errorf("index.yaml: status %d", resp.StatusCode)
	}
	// Helm only loads an index from a file.
	f, err := os.CreateTemp("", "index-*.yaml")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = io.Copy(f, resp.Body)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	idx, err := repo.LoadIndexFile(f.Name())
	if err != nil {
		return nil, fmt.Errorf("index.yaml: %w", err)
	}
	return idx, nil
}

// Step is one line of a connection test.
type Step struct {
	Name   string `json:"name"`
	Status string `json:"status"` // passed, failed or skipped
	Detail string `json:"detail"`
}

// Test checks DNS, TLS, authentication and the API, in that order, and stops at
// the first failure. It returns the hosts it contacted.
func (c *Connector) Test(ctx context.Context, conn Connection, secretID *uuid.UUID, sample string) (steps []Step, hosts []string, ok bool) {
	add := func(name, status, detail string) { steps = append(steps, Step{name, status, detail}) }
	fail := func(name string, err error) ([]Step, []string, bool) {
		add(name, "failed", Reason(err))
		return steps, hosts, false
	}

	host := conn.Host()
	bare := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		bare = h
	}
	if conn.Direct {
		addrs, err := c.Egress.Resolve(ctx, bare, conn.AllowPrivate)
		if err != nil {
			return fail("dns", err)
		}
		add("dns", "passed", fmt.Sprintf("%s resolves to %d address(es)", bare, len(addrs)))
	} else {
		add("dns", "skipped", "the proxy resolves names")
	}

	anon, err := c.Egress.Client(egress.Options{Direct: conn.Direct, AllowPrivate: conn.AllowPrivate, CA: []byte(conn.CA), MaxBytes: 1 << 20, CredentialHost: host})
	if err != nil {
		return fail("tls", err)
	}
	probe := "https://" + host + "/v2/"
	if conn.Type == Helm {
		probe = conn.URL + "/index.yaml"
	}
	anonStatus, cert, err := head(ctx, anon, probe, "", "")
	if err != nil {
		return fail("tls", err)
	}
	add("tls", "passed", fmt.Sprintf("certificate from %s, valid until %s", cert.Issuer.CommonName, cert.NotAfter.Format(time.DateOnly)))

	s, err := c.open(ctx, conn, secretID, maxIndexBytes)
	if err != nil {
		return fail("auth", err)
	}
	if conn.Type == Helm {
		idx, err := s.index(ctx)
		hosts = s.http.Hosts()
		if err != nil {
			var f *Failure
			if errors.As(err, &f) && f.Status == "denied" {
				return fail("auth", err)
			}
			return fail("index", err)
		}
		add("auth", "passed", "the repository accepted the request")
		hosts = withChartHosts(hosts, idx)
		add("index", "passed", fmt.Sprintf("index.yaml lists %d chart(s)", len(idx.Entries)))
		return steps, hosts, true
	}

	// An anonymous-friendly registry answers 200 without looking at credentials,
	// so a wrong password would pass. Send it explicitly in that case.
	if s.pass != "" && anonStatus == http.StatusOK {
		st, _, err := head(ctx, s.http, probe, s.user, s.pass)
		if err != nil {
			return fail("auth", err)
		}
		if st == http.StatusUnauthorized || st == http.StatusForbidden {
			return fail("auth", errors.New("the registry rejected these credentials"))
		}
	}
	rc := s.regclient()
	base, err := ref.NewHost(conn.URL)
	if err != nil {
		return fail("auth", err)
	}
	if _, err := rc.Ping(ctx, base); err != nil {
		hosts = s.http.Hosts()
		if errors.Is(err, errs.ErrHTTPUnauthorized) {
			return fail("auth", errors.New("the registry rejected these credentials"))
		}
		return fail("api", fmt.Errorf("/v2/: %w", err))
	}
	if s.pass == "" {
		add("auth", "passed", "anonymous access")
	} else {
		add("auth", "passed", "the registry accepted the credentials")
	}
	add("api", "passed", "/v2/ answers")

	if sample == "" && conn.URL == dockerHub {
		sample = "library/hello-world"
	}
	if sample == "" {
		add("blob", "skipped", "no sample repository given, so blob and CDN hosts are unknown until the first pull")
		return steps, s.http.Hosts(), true
	}
	if err := s.fetchSample(ctx, rc, sample); err != nil {
		hosts = s.http.Hosts()
		return fail("blob", err)
	}
	add("blob", "passed", "downloaded a blob from "+sample)
	return steps, s.http.Hosts(), true
}

// fetchSample downloads one small blob, to learn which hosts serve them.
func (s *session) fetchSample(ctx context.Context, rc *regclient.RegClient, repository string) error {
	if err := ValidRepository(OCI, s.conn.URL, repository); err != nil {
		return err
	}
	r, err := s.ref(repository)
	if err != nil {
		return err
	}
	list, err := rc.TagList(ctx, r)
	if err != nil {
		return explain(err)
	}
	tags, err := list.GetTags()
	if err != nil {
		return err
	}
	if len(tags) == 0 {
		return errors.New("the sample repository has no tags")
	}
	tag := tags[0]
	if slices.Contains(tags, "latest") {
		tag = "latest"
	}
	m, err := rc.ManifestGet(ctx, r.SetTag(tag))
	if err != nil {
		return explain(err)
	}
	if m.IsList() {
		idx, ok := m.(manifest.Indexer)
		if !ok {
			return errors.New("unsupported manifest")
		}
		list, err := idx.GetManifestList()
		if err != nil || len(list) == 0 {
			return errors.New("the sample index is empty")
		}
		if m, err = rc.ManifestGet(ctx, r, regclient.WithManifestDesc(list[0])); err != nil {
			return explain(err)
		}
	}
	img, ok := m.(manifest.Imager)
	if !ok {
		return errors.New("the sample is not an image")
	}
	desc, err := img.GetConfig()
	if err != nil {
		return err
	}
	return fetchBlob(ctx, rc, r, desc)
}

func fetchBlob(ctx context.Context, rc *regclient.RegClient, r ref.Ref, d descriptor.Descriptor) error {
	b, err := rc.BlobGet(ctx, r, d)
	if err != nil {
		return explain(err)
	}
	defer b.Close()
	_, err = io.Copy(io.Discard, b)
	return err
}

// head makes one request and discards the body.
func head(ctx context.Context, c *egress.Client, url, user, pass string) (int, *x509.Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "oci-sync")
	if pass != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return 0, nil, errors.New("no TLS certificate was presented")
	}
	return resp.StatusCode, resp.TLS.PeerCertificates[0], nil
}

// withChartHosts adds the hosts chart archives are downloaded from.
func withChartHosts(hosts []string, idx *repo.IndexFile) []string {
	for _, vs := range idx.Entries {
		for _, v := range vs {
			for _, raw := range v.URLs {
				if rest, ok := strings.CutPrefix(raw, "https://"); ok {
					h, _, _ := strings.Cut(rest, "/")
					if checkHost(h) == nil && !slices.Contains(hosts, h) && len(hosts) < 100 {
						hosts = append(hosts, h)
					}
				}
			}
		}
	}
	slices.Sort(hosts)
	return hosts
}

// Reason turns an error into something safe and useful to show. Messages from
// our own checks pass through. Others are classified, because a raw transport
// error can contain a URL with a token in it.
func Reason(err error) string {
	var (
		f       *Failure
		dns     *net.DNSError
		unknown x509.UnknownAuthorityError
		hostErr x509.HostnameError
		invalid x509.CertificateInvalidError
		alert   tls.AlertError
		netErr  net.Error
	)
	for _, known := range []error{egress.ErrBlocked, egress.ErrNoProxy, egress.ErrNotHTTPS, egress.ErrTooLarge, egress.ErrCredential} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	switch {
	case errors.As(err, &f):
		return f.Message
	case errors.As(err, &dns):
		return "the host name does not resolve"
	case errors.As(err, &unknown):
		return "the certificate is not signed by a trusted CA"
	case errors.As(err, &hostErr):
		return "the certificate is for another host"
	case errors.As(err, &invalid):
		return "the certificate is expired or not valid"
	case errors.As(err, &alert):
		return "the TLS handshake failed"
	case errors.As(err, &netErr) && netErr.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "the connection timed out"
	case errors.As(err, new(*net.OpError)):
		return "the connection failed"
	case errors.Is(err, errs.ErrHTTPStatus):
		return "the registry returned an unexpected status"
	}
	if err == nil || len(err.Error()) > 200 || strings.Contains(err.Error(), "://") {
		return "the request failed"
	}
	return err.Error()
}
