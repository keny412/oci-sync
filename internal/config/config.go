// SPDX-License-Identifier: Apache-2.0

// Package config reads settings from the environment. Any variable NAME can
// instead be given as NAME_FILE, so secrets can stay in mounted files.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type LDAP struct {
	URL, CAFile, BindDN, BindPassword, BaseDN, UserFilter string
	UsernameAttr, DisplayNameAttr, EmailAttr              string
	Timeout                                               time.Duration
	// Groups are off without a base DN. GroupFilter finds a group by its
	// name, MemberFilter the groups whose member a user's DN is.
	GroupBaseDN, GroupFilter, MemberFilter, GroupNameAttr string
}

type Config struct {
	DatabaseURL           string
	Listen, MetricsListen string
	TLSCert, TLSKey       string
	InsecureHTTP          bool
	TrustedProxies        []netip.Prefix
	RegistryHost          string
	LDAP                  *LDAP
	TagTTL                time.Duration
	ProxyURL              string
	ProxyCA               []byte
	Secrets               Secrets
	Scan                  Scan
	Sign                  Sign
}

// Sign says which key services the builder may use. None is needed to start.
type Sign struct {
	VaultAddr, VaultTokenFile string
	VaultCA                   []byte
	AWS, Azure                bool
	PKCS11Socket              string
}

// Scan is the builder's pipeline configuration.
type Scan struct {
	DataDir                              string
	CacheDir, WorkDir, FeedDir           string
	MaxMemory, MaxImage, MaxUnpacked     int64
	Timeout                              time.Duration
	NoSandbox                            bool
	MavenURLs                            []string
	MavenUser, MavenPassword             string
	MavenDirect                          bool
	MavenCA                              []byte
	RegistryUser, RegistryPassword       string
	RegistryCA                           []byte
	FeedProject                          string
	FeedsDirect                          bool
	TrivyDB, JavaDB, OSV, NVD, KEV, EPSS string
	Checks                               string
	Ecosystems                           []string

	SMTPHost, SMTPUser, SMTPPassword, SMTPFrom, SMTPTLS string
	SMTPPort                                            int64
	SMTPCA                                              []byte
	WebhooksDirect, WebhooksPrivate                     bool
}

// Secrets selects how registry credentials are encrypted.
type Secrets struct {
	Provider                string // hpke, vault or awskms
	HPKEPublic, HPKEPrivate string

	VaultAddr, VaultCAFile, VaultMount, VaultKey, VaultTokenFile string

	KMSKeyID, KMSRegion string
}

func get(name, def string) (string, error) {
	if p := os.Getenv(name + "_FILE"); p != "" {
		if os.Getenv(name) != "" {
			return "", fmt.Errorf("set %s or %s_FILE, not both", name, name)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return def, nil
}

// DatabaseURL is all that the migrate and breakglass commands need.
func DatabaseURL() (string, error) {
	v, err := get("OCISYNC_DATABASE_URL", "")
	if err == nil && v == "" {
		err = errors.New("OCISYNC_DATABASE_URL is required")
	}
	return v, err
}

// Roles of the binary that Load configures.
const (
	API     = "api"
	Builder = "builder"
)

// Load reads one role's configuration and reports every problem at once.
func Load(role string) (*Config, error) {
	var errs []error
	g := func(name, def string) string {
		v, err := get("OCISYNC_"+name, def)
		if err != nil {
			errs = append(errs, err)
		}
		return v
	}
	c := &Config{
		Listen:        g("LISTEN", ":8443"),
		MetricsListen: g("METRICS_LISTEN", ":9090"),
		TLSCert:       g("TLS_CERT", ""),
		TLSKey:        g("TLS_KEY", ""),
		InsecureHTTP:  g("INSECURE_HTTP", "") == "true",
		RegistryHost:  g("REGISTRY_HOST", "registry.internal"),
	}
	var err error
	if c.DatabaseURL, err = DatabaseURL(); err != nil {
		errs = append(errs, err)
	}
	if role == API && (c.TLSCert == "" || c.TLSKey == "") && !c.InsecureHTTP {
		errs = append(errs, errors.New("OCISYNC_TLS_CERT and OCISYNC_TLS_KEY are required (or OCISYNC_INSECURE_HTTP=true for local development)"))
	}
	for _, s := range strings.FieldsFunc(g("TRUSTED_PROXIES", ""), func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("OCISYNC_TRUSTED_PROXIES: %w", err))
			continue
		}
		c.TrustedProxies = append(c.TrustedProxies, p)
	}
	if c.TagTTL, err = time.ParseDuration(g("TAG_TTL", "1h")); err != nil || c.TagTTL < time.Minute {
		errs = append(errs, errors.New("OCISYNC_TAG_TTL must be a duration of at least 1m"))
	}
	c.Secrets = Secrets{Provider: g("SECRETS_PROVIDER", "hpke"), HPKEPublic: g("HPKE_PUBLIC_KEY", ""),
		VaultAddr: g("VAULT_ADDR", ""), VaultCAFile: g("VAULT_CA_FILE", ""), VaultMount: g("VAULT_MOUNT", "transit"),
		VaultKey: g("VAULT_KEY", "oci-sync"), VaultTokenFile: g("VAULT_TOKEN_PATH", ""),
		KMSKeyID: g("KMS_KEY_ID", ""), KMSRegion: g("KMS_REGION", "")}
	sec := &c.Secrets
	if role == Builder {
		sec.HPKEPrivate = g("HPKE_PRIVATE_KEY", "")
		c.ProxyURL = g("PROXY_URL", "")
		if f := g("PROXY_CA_FILE", ""); f != "" {
			if c.ProxyCA, err = os.ReadFile(f); err != nil {
				errs = append(errs, fmt.Errorf("OCISYNC_PROXY_CA_FILE: %w", err))
			}
		}
	} else if os.Getenv("OCISYNC_HPKE_PRIVATE_KEY") != "" || os.Getenv("OCISYNC_HPKE_PRIVATE_KEY_FILE") != "" {
		errs = append(errs, errors.New("the API must not be given OCISYNC_HPKE_PRIVATE_KEY: only the builder decrypts"))
	}
	if role == Builder {
		size := func(name, def string) int64 {
			n, err := strconv.ParseInt(g(name, def), 10, 64)
			if err != nil || n < 1 {
				errs = append(errs, fmt.Errorf("OCISYNC_%s must be a positive number", name))
			}
			return n
		}
		pem := func(name string) []byte {
			f := g(name, "")
			if f == "" {
				return nil
			}
			b, err := os.ReadFile(f)
			if err != nil {
				errs = append(errs, fmt.Errorf("OCISYNC_%s: %w", name, err))
			}
			return b
		}
		list := func(s string) []string {
			out := strings.Split(s, ",")
			for i := range out {
				out[i] = strings.TrimSpace(out[i])
			}
			return slices.DeleteFunc(out, func(s string) bool { return s == "" })
		}
		base := g("DATA_DIR", "/var/lib/oci-sync")
		c.Scan = Scan{DataDir: base, CacheDir: base + "/cache", WorkDir: base + "/work", FeedDir: base + "/feeds",
			MaxMemory: size("SCAN_MEMORY_MB", "4096") << 20, MaxImage: size("MAX_IMAGE_GB", "20") << 30, MaxUnpacked: size("MAX_UNPACKED_GB", "60") << 30,
			NoSandbox: g("SCAN_NO_SANDBOX", "") == "true",
			MavenURLs: list(g("MAVEN_URLS", "https://repo1.maven.org/maven2")), MavenUser: g("MAVEN_USER", ""), MavenPassword: g("MAVEN_PASSWORD", ""),
			MavenDirect: g("MAVEN_DIRECT", "") == "true", MavenCA: pem("MAVEN_CA_FILE"),
			RegistryUser: g("REGISTRY_USER", ""), RegistryPassword: g("REGISTRY_PASSWORD", ""), RegistryCA: pem("REGISTRY_CA_FILE"),
			FeedProject: g("FEED_PROJECT", "oci-sync-db"), FeedsDirect: g("FEEDS_DIRECT", "") == "true",
			TrivyDB: g("FEED_TRIVY_DB", ""), JavaDB: g("FEED_TRIVY_JAVA_DB", ""), Checks: g("FEED_TRIVY_CHECKS", ""), OSV: g("FEED_OSV", ""), NVD: g("FEED_NVD", ""),
			KEV: g("FEED_KEV", ""), EPSS: g("FEED_EPSS", ""), Ecosystems: list(g("FEED_OSV_ECOSYSTEMS", ""))}
		c.Scan.SMTPHost, c.Scan.SMTPUser, c.Scan.SMTPPassword = g("SMTP_HOST", ""), g("SMTP_USER", ""), g("SMTP_PASSWORD", "")
		c.Scan.SMTPFrom, c.Scan.SMTPTLS, c.Scan.SMTPPort, c.Scan.SMTPCA = g("SMTP_FROM", ""), g("SMTP_TLS", "starttls"), size("SMTP_PORT", "587"), pem("SMTP_CA_FILE")
		c.Scan.WebhooksDirect, c.Scan.WebhooksPrivate = g("WEBHOOKS_DIRECT", "") == "true", g("WEBHOOKS_PRIVATE", "") == "true"
		if c.Scan.SMTPHost != "" && (c.Scan.SMTPFrom == "" || c.Scan.SMTPTLS != "starttls" && c.Scan.SMTPTLS != "implicit") {
			errs = append(errs, errors.New("OCISYNC_SMTP_FROM is required with OCISYNC_SMTP_HOST, and OCISYNC_SMTP_TLS is starttls or implicit"))
		}
		c.Sign = Sign{VaultAddr: g("SIGN_VAULT_ADDR", ""), VaultTokenFile: g("SIGN_VAULT_TOKEN_PATH", ""), VaultCA: pem("SIGN_VAULT_CA_FILE"),
			AWS: g("SIGN_AWS_KMS", "") == "true", Azure: g("SIGN_AZURE", "") == "true", PKCS11Socket: g("SIGN_PKCS11_SOCKET", "")}
		if (c.Sign.VaultAddr == "") != (c.Sign.VaultTokenFile == "") || c.Sign.VaultAddr != "" && !strings.HasPrefix(c.Sign.VaultAddr, "https://") {
			errs = append(errs, errors.New("OCISYNC_SIGN_VAULT_ADDR must be https, and needs OCISYNC_SIGN_VAULT_TOKEN_PATH"))
		}
		if c.Scan.Timeout, err = time.ParseDuration(g("SCAN_TIMEOUT", "20m")); err != nil || c.Scan.Timeout < time.Minute {
			errs = append(errs, errors.New("OCISYNC_SCAN_TIMEOUT must be a duration of at least 1m"))
		}
		if len(c.Scan.MavenURLs) == 0 {
			errs = append(errs, errors.New("OCISYNC_MAVEN_URLS is required: Maven dependencies must be resolved"))
		}
		for _, u := range c.Scan.MavenURLs {
			if !strings.HasPrefix(u, "https://") {
				errs = append(errs, errors.New("OCISYNC_MAVEN_URLS must be https"))
			}
		}
		if c.Scan.RegistryUser == "" || c.Scan.RegistryPassword == "" {
			errs = append(errs, errors.New("OCISYNC_REGISTRY_USER and _REGISTRY_PASSWORD are required"))
		}
	}
	switch {
	case sec.Provider == "hpke" && role == API && sec.HPKEPublic == "":
		errs = append(errs, errors.New("OCISYNC_HPKE_PUBLIC_KEY is required (create a pair with `oci-sync keygen`)"))
	case sec.Provider == "hpke" && role == Builder && sec.HPKEPrivate == "":
		errs = append(errs, errors.New("OCISYNC_HPKE_PRIVATE_KEY is required"))
	case sec.Provider == "vault" && (sec.VaultAddr == "" || sec.VaultTokenFile == ""):
		errs = append(errs, errors.New("OCISYNC_VAULT_ADDR and OCISYNC_VAULT_TOKEN_PATH are required"))
	case sec.Provider == "awskms" && (sec.KMSKeyID == "" || sec.KMSRegion == ""):
		errs = append(errs, errors.New("OCISYNC_KMS_KEY_ID and OCISYNC_KMS_REGION are required"))
	case sec.Provider != "hpke" && sec.Provider != "vault" && sec.Provider != "awskms":
		errs = append(errs, fmt.Errorf("unknown OCISYNC_SECRETS_PROVIDER %q", sec.Provider))
	}
	if url := g("LDAP_URL", ""); role == API && url != "" {
		l := &LDAP{
			URL: url, CAFile: g("LDAP_CA_FILE", ""), BindDN: g("LDAP_BIND_DN", ""),
			BindPassword: g("LDAP_BIND_PASSWORD", ""), BaseDN: g("LDAP_BASE_DN", ""),
			UserFilter:      g("LDAP_USER_FILTER", "(&(objectClass=person)(uid=%s))"),
			UsernameAttr:    g("LDAP_USERNAME_ATTR", "uid"),
			DisplayNameAttr: g("LDAP_DISPLAY_NAME_ATTR", "cn"),
			EmailAttr:       g("LDAP_EMAIL_ATTR", "mail"),
			Timeout:         5 * time.Second,
			GroupBaseDN:     g("LDAP_GROUP_BASE_DN", ""),
			GroupFilter:     g("LDAP_GROUP_FILTER", "(&(objectClass=groupOfNames)(cn=%s))"),
			MemberFilter:    g("LDAP_MEMBER_FILTER", "(&(objectClass=groupOfNames)(member=%s))"),
			GroupNameAttr:   g("LDAP_GROUP_NAME_ATTR", "cn"),
		}
		if l.BindDN == "" || l.BindPassword == "" || l.BaseDN == "" {
			errs = append(errs, errors.New("OCISYNC_LDAP_BIND_DN, _BIND_PASSWORD and _BASE_DN are required with OCISYNC_LDAP_URL"))
		}
		if strings.Count(l.UserFilter, "%s") != 1 {
			errs = append(errs, errors.New("OCISYNC_LDAP_USER_FILTER must contain %s exactly once"))
		}
		for _, f := range [][2]string{{"GROUP_FILTER", l.GroupFilter}, {"MEMBER_FILTER", l.MemberFilter}} {
			if l.GroupBaseDN != "" && strings.Count(f[1], "%s") != 1 {
				errs = append(errs, fmt.Errorf("OCISYNC_LDAP_%s must contain %%s exactly once", f[0]))
			}
		}
		c.LDAP = l
	}
	return c, errors.Join(errs...)
}
