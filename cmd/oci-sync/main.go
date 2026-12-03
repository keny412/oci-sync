// SPDX-License-Identifier: Apache-2.0

// Command oci-sync is the single binary behind every OCI Sync role.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	vault "github.com/hashicorp/vault/api"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/sys/unix"

	"ocisync/internal/auth"
	"ocisync/internal/cache"
	"ocisync/internal/config"
	"ocisync/internal/db"
	"ocisync/internal/egress"
	"ocisync/internal/httpapi"
	"ocisync/internal/jobs"
	"ocisync/internal/maven"
	"ocisync/internal/metrics"
	"ocisync/internal/notify"
	"ocisync/internal/pipeline"
	"ocisync/internal/registry"
	"ocisync/internal/scan"
	"ocisync/internal/secrets"
	"ocisync/internal/signing"
	"ocisync/internal/target"
	"ocisync/internal/ui"
	"ocisync/internal/vulndb"
)

const usage = `usage: oci-sync <command>

  api                     serve the REST API
  builder                 run background work: pulls, scans, signing
  keygen                  print a new HPKE key pair for registry credentials
  migrate [app-role]      apply migrations and grant the service role
  breakglass <username>   set the break-glass password, read from stdin
  htpasswd <username>     print a password file line for Zot, password from stdin
`

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 1 && args[0] == "api":
		err = runAPI(ctx)
	case len(args) == 1 && args[0] == "builder":
		err = runBuilder(ctx)
	case len(args) == 1 && args[0] == scan.ChildArg:
		err = scan.ChildMain(os.Stdin, os.Stdout)
	case len(args) == 1 && args[0] == "keygen":
		err = runKeygen()
	case (len(args) == 1 || len(args) == 2) && args[0] == "migrate":
		err = runMigrate(ctx, args[1:])
	case len(args) == 2 && args[0] == "breakglass":
		err = runBreakGlass(ctx, args[1])
	case len(args) == 2 && args[0] == "htpasswd":
		err = runHtpasswd(args[1])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		slog.Error("failed", "error", err)
		os.Exit(1)
	}
}

func runMigrate(ctx context.Context, args []string) error {
	url, err := config.DatabaseURL()
	if err != nil {
		return err
	}
	role := ""
	if len(args) == 1 {
		role = args[0]
	}
	return db.Migrate(ctx, url, role)
}

func runBreakGlass(ctx context.Context, username string) error {
	url, err := config.DatabaseURL()
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Scan()
	store, err := db.Open(ctx, url)
	if err != nil {
		return err
	}
	defer store.Pool.Close()
	return auth.SetBreakGlass(ctx, store, username, strings.TrimRight(sc.Text(), "\r\n"))
}

func runHtpasswd(username string) error {
	if username == "" || strings.ContainsAny(username, ": \t") {
		return errors.New("not a usable username")
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Scan()
	if sc.Text() == "" {
		return errors.New("no password on stdin")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(strings.TrimRight(sc.Text(), "\r\n")), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	fmt.Printf("%s:%s\n", username, h)
	return nil
}

func runAPI(ctx context.Context) error {
	cfg, err := config.Load(config.API)
	if err != nil {
		return err
	}
	store, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer store.Pool.Close()

	var dir auth.Directory
	if cfg.LDAP != nil {
		if dir, err = auth.NewLDAP(*cfg.LDAP); err != nil {
			return err
		}
	} else {
		slog.Warn("no LDAP configured: only the break-glass account can sign in")
	}

	enc, err := encrypter(ctx, cfg.Secrets)
	if err != nil {
		return err
	}
	inserter, err := jobs.NewInserter(store.Pool)
	if err != nil {
		return err
	}
	reg := newRegistry()
	handler, err := httpapi.New(httpapi.Options{Store: store, Auth: auth.New(store, dir),
		Secrets: enc, Jobs: inserter, TagTTL: cfg.TagTTL, RegistryHost: cfg.RegistryHost,
		InsecureHTTP: cfg.InsecureHTTP, TrustedProxies: cfg.TrustedProxies, Metrics: reg})
	if err != nil {
		return err
	}

	web, err := ui.Handler(!cfg.InsecureHTTP)
	if err != nil {
		slog.Warn("serving the API only", "reason", err)
		web = http.NotFoundHandler()
	}
	root := http.NewServeMux()
	root.Handle("/api/", handler)
	root.Handle("/", web)

	var draining atomic.Bool
	ops := opsHandler(reg, &draining, store)

	main, opsSrv := newServer(cfg.Listen, root), newServer(cfg.MetricsListen, ops)
	errc := make(chan error, 2)
	go func() { errc <- opsSrv.ListenAndServe() }()
	go func() {
		if cfg.InsecureHTTP {
			slog.Warn("serving plain HTTP: local development only")
			errc <- main.ListenAndServe()
		} else {
			errc <- main.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		}
	}()
	slog.Info("started", "listen", cfg.Listen, "metrics", cfg.MetricsListen)

	select {
	case err = <-errc:
	case <-ctx.Done():
		err = nil
	}
	draining.Store(true)
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	return errors.Join(err, main.Shutdown(c), opsSrv.Shutdown(c))
}

func runBuilder(ctx context.Context) error {
	cfg, err := config.Load(config.Builder)
	if err != nil {
		return err
	}
	store, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer store.Pool.Close()
	dec, err := decrypter(ctx, cfg.Secrets)
	if err != nil {
		return err
	}
	eg, err := egress.NewFactory(cfg.ProxyURL, cfg.ProxyCA)
	if err != nil {
		return err
	}
	if eg.ProxyURL == nil {
		slog.Warn("no platform proxy configured: only registries marked direct are reachable")
	}
	// Scanners run as children of this process under the same user. Being
	// undumpable keeps them out of its memory and environment.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	unlock, err := lockDir(cfg.Scan.DataDir)
	if err != nil {
		return err
	}
	defer unlock()
	conn := &registry.Connector{Egress: eg, Secrets: dec, Store: store}
	work, err := newWork(ctx, cfg, store, conn, eg)
	if err != nil {
		return err
	}
	client, err := jobs.NewBuilder(store, conn, work)
	if err != nil {
		return err
	}
	if err := client.Start(context.WithoutCancel(ctx)); err != nil {
		return err
	}
	var draining atomic.Bool
	reg := newRegistry()
	reg.MustRegister(metrics.New(store))
	opsSrv := newServer(cfg.MetricsListen, opsHandler(reg, &draining, store))
	errc := make(chan error, 1)
	go func() { errc <- opsSrv.ListenAndServe() }()
	slog.Info("builder started", "metrics", cfg.MetricsListen)

	select {
	case err = <-errc:
	case <-ctx.Done():
		err = nil
	}
	draining.Store(true)
	// Let running jobs finish, then cancel whatever is left.
	soft, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if stopErr := client.Stop(soft); stopErr != nil {
		hard, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err = errors.Join(err, client.StopAndCancel(hard))
	}
	return errors.Join(err, opsSrv.Shutdown(soft))
}

// lockDir keeps a second builder away from a directory: it would empty the first
// one's work files. The kernel releases the lock when the process ends.
func lockDir(dir string) (unlock func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("the data directory is not writable: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the data directory is not writable: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another builder uses the data directory")
	}
	return func() { _ = f.Close() }, nil
}

func runKeygen() error {
	pub, priv, err := secrets.GenerateHPKE()
	if err != nil {
		return err
	}
	fmt.Printf("OCISYNC_HPKE_PUBLIC_KEY=%s\nOCISYNC_HPKE_PRIVATE_KEY=%s\n", pub, priv)
	return nil
}

func encrypter(ctx context.Context, c config.Secrets) (secrets.Encrypter, error) {
	switch c.Provider {
	case "vault":
		return secrets.NewVaultTransit(c.VaultAddr, c.VaultCAFile, c.VaultMount, c.VaultKey, c.VaultTokenFile)
	case "awskms":
		return awsKMS(ctx, c)
	}
	return secrets.NewHPKEEncrypter(c.HPKEPublic)
}

func decrypter(ctx context.Context, c config.Secrets) (secrets.Decrypter, error) {
	switch c.Provider {
	case "vault":
		return secrets.NewVaultTransit(c.VaultAddr, c.VaultCAFile, c.VaultMount, c.VaultKey, c.VaultTokenFile)
	case "awskms":
		return awsKMS(ctx, c)
	}
	return secrets.NewHPKEDecrypter(c.HPKEPrivate)
}

func awsKMS(ctx context.Context, c config.Secrets) (secrets.AWSKMS, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(c.KMSRegion))
	return secrets.AWSKMS{Client: kms.NewFromConfig(cfg), KeyID: c.KMSKeyID}, err
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
}

func newRegistry() *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return reg
}

// opsHandler serves health and metrics on their own port, so ingress never
// exposes them.
func opsHandler(reg *prometheus.Registry, draining *atomic.Bool, store *db.Store) http.Handler {
	ops := http.NewServeMux()
	ops.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	ops.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	ops.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		c, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if draining.Load() || store.Pool.Ping(c) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	return ops
}

// newWork assembles the pull, scan and gate pipeline.
func newWork(ctx context.Context, cfg *config.Config, store *db.Store, conn *registry.Connector, eg *egress.Factory) (*jobs.Work, error) {
	s := cfg.Scan
	ca, err := cache.Open(ctx, s.CacheDir, store)
	if err != nil {
		return nil, err
	}
	mvn, err := eg.Client(egress.Options{Direct: s.MavenDirect, AllowPrivate: s.MavenDirect, CA: s.MavenCA})
	if err != nil {
		return nil, fmt.Errorf("maven: %w", err)
	}
	internal, err := eg.Client(egress.Options{Direct: true, AllowPrivate: true, CA: s.RegistryCA, CredentialHost: cfg.RegistryHost})
	if err != nil {
		return nil, fmt.Errorf("internal registry: %w", err)
	}
	src := vulndb.Defaults()
	for _, o := range []struct {
		dst *string
		v   string
	}{{&src.TrivyDB, s.TrivyDB}, {&src.JavaDB, s.JavaDB}, {&src.Checks, s.Checks}, {&src.OSV, s.OSV}, {&src.NVD, s.NVD}, {&src.KEV, s.KEV}, {&src.EPSS, s.EPSS}} {
		if o.v != "" {
			*o.dst = o.v
		}
	}
	if len(s.Ecosystems) > 0 {
		src.Ecosystems = s.Ecosystems
	}
	feeds := &vulndb.Mirror{Store: store, Egress: eg, Options: egress.Options{Direct: s.FeedsDirect, AllowPrivate: s.FeedsDirect}, Sources: src, Dir: s.FeedDir, Now: time.Now, Backoff: 5 * time.Second,
		Internal: &vulndb.Internal{Host: cfg.RegistryHost, Project: s.FeedProject, User: s.RegistryUser, Password: s.RegistryPassword, Client: internal.Client}}
	if s.NoSandbox {
		slog.Warn("OCISYNC_SCAN_NO_SANDBOX is set: scanners run unconfined")
	}
	sender := &notify.Sender{Store: store, Secrets: conn.Secrets, Egress: eg, From: s.SMTPFrom,
		Options: egress.Options{Direct: s.WebhooksDirect, AllowPrivate: s.WebhooksDirect && s.WebhooksPrivate}}
	if s.SMTPHost != "" {
		if sender.Mail, err = notify.NewMail(s.SMTPHost, int(s.SMTPPort), s.SMTPUser, s.SMTPPassword, s.SMTPTLS == "implicit", s.SMTPCA); err != nil {
			return nil, fmt.Errorf("mail: %w", err)
		}
	}
	signers, err := newSigners(ctx, cfg.Sign, eg)
	if err != nil {
		return nil, err
	}
	ends := endpoints{store: store, cfg: cfg, feeds: feeds, maven: mvn, proxied: eg.ProxyURL != nil}
	if err := ends.configured(ctx); err != nil {
		return nil, err
	}
	return &jobs.Work{Endpoints: ends.seen, Cache: ca, Feeds: feeds, Notify: sender, Pipeline: &pipeline.Pipeline{Store: store, Conn: conn, Cache: ca, Feeds: feeds,
		Runner:   &scan.Runner{Work: s.WorkDir, MaxMemory: s.MaxMemory, Timeout: s.Timeout, NoSandbox: s.NoSandbox},
		Maven:    &maven.Proxy{Mirrors: s.MavenURLs, User: s.MavenUser, Password: s.MavenPassword, Client: mvn},
		MaxImage: s.MaxImage, MaxUnpacked: s.MaxUnpacked, Signers: signers,
		Target: &target.Registry{Host: cfg.RegistryHost, User: s.RegistryUser, Password: s.RegistryPassword, Client: internal.Client}}}, nil
}

// newSigners connects the key services that are configured. Their keys never
// leave them.
func newSigners(ctx context.Context, c config.Sign, eg *egress.Factory) (*signing.Signers, error) {
	out := &signing.Signers{Backends: map[string]signing.Backend{}}
	if c.VaultAddr != "" {
		hc, err := eg.Client(egress.Options{Direct: true, AllowPrivate: true, CA: c.VaultCA})
		if err != nil {
			return nil, fmt.Errorf("signing: %w", err)
		}
		vc, err := vault.NewClient(&vault.Config{Address: c.VaultAddr, HttpClient: hc.Client, MaxRetries: 2, Timeout: 30 * time.Second, DisableRedirects: true})
		if err != nil {
			return nil, fmt.Errorf("signing: %w", err)
		}
		out.Backends[signing.Vault] = &signing.VaultBackend{Client: vc, TokenFile: c.VaultTokenFile}
	}
	if c.AWS || c.Azure {
		hc, err := eg.Client(egress.Options{Direct: eg.ProxyURL == nil})
		if err != nil {
			return nil, fmt.Errorf("signing: %w", err)
		}
		if c.AWS {
			ac, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithHTTPClient(hc.Client))
			if err != nil {
				return nil, fmt.Errorf("signing: %w", err)
			}
			out.Backends[signing.AWSKMS] = &signing.KMSBackend{Client: func(region string) *kms.Client {
				return kms.NewFromConfig(ac, func(o *kms.Options) { o.Region = region })
			}}
		}
		if c.Azure {
			cred, err := azidentity.NewWorkloadIdentityCredential(&azidentity.WorkloadIdentityCredentialOptions{ClientOptions: azcore.ClientOptions{Transport: hc.Client}})
			if err != nil {
				return nil, fmt.Errorf("signing: %w", err)
			}
			out.Backends[signing.Azure] = &signing.AzureBackend{Credential: cred, Transport: hc.Client}
		}
	}
	if c.PKCS11Socket != "" {
		out.Backends[signing.PKCS11] = &signing.SocketBackend{Path: c.PKCS11Socket}
	}
	if len(out.Backends) == 0 {
		slog.Warn("no key service is configured, so nothing can be signed or pushed")
	}
	return out, nil
}
