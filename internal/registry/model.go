// SPDX-License-Identifier: Apache-2.0

// Package registry talks to upstream registries and Helm repositories: testing
// connections, listing tags, and respecting limits.
package registry

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	OCI  = "oci"
	Helm = "helm"

	AuthAnonymous = "anonymous"
	AuthBasic     = "basic"
	AuthToken     = "token"
	AuthECR       = "ecr"
	AuthGCP       = "gcp"
)

// Connection is everything that decides where we connect and as whom. It holds
// no secret. It is stored as JSON and copied from a passed test.
type Connection struct {
	Type         string `json:"type"`
	URL          string `json:"url"` // OCI: host[:port]. Helm: https URL.
	Auth         string `json:"auth"`
	Username     string `json:"username,omitempty"`
	RoleARN      string `json:"roleArn,omitempty"`
	ExternalID   string `json:"externalId,omitempty"`
	Direct       bool   `json:"direct,omitempty"`
	AllowPrivate bool   `json:"allowPrivate,omitempty"`
	CA           string `json:"ca,omitempty"`
}

// NeedsSecret reports whether the method has a stored credential. ECR uses the
// builder's own AWS identity.
func (c Connection) NeedsSecret() bool {
	return c.Auth == AuthBasic || c.Auth == AuthToken || c.Auth == AuthGCP
}

// SameCredentials reports whether a secret stored for o may be reused for c. A
// new target must never receive an old secret: that would let someone read a
// write-only credential by pointing the registry at their own server.
func (c Connection) SameCredentials(o Connection) bool {
	return c.Type == o.Type && c.URL == o.URL && c.Auth == o.Auth && c.Username == o.Username
}

// Host is where credentials belong.
func (c Connection) Host() string {
	if c.Type == OCI {
		if c.URL == dockerHub {
			return "registry-1.docker.io"
		}
		return c.URL
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return ""
	}
	return u.Host
}

const dockerHub = "docker.io"

// Destination is the path of a repository in the internal registry. Docker Hub's
// official images lose "library/", as in docker pull: names without a
// namespace are refused, so no other repository gets that path. Elsewhere,
// library is a namespace like any other.
func Destination(project, alias, url, repository string) string {
	if name, ok := strings.CutPrefix(repository, "library/"); ok && url == dockerHub && !strings.Contains(name, "/") {
		repository = name
	}
	return project + "/" + alias + "/" + repository
}

var (
	hostRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
	repoRE = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)
	// Helm chart names: the chart conventions plus upper case and underscores,
	// which exist in the wild. No slash, so no path tricks.
	chartRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,249}$`)
	ecrRE   = regexp.MustCompile(`^[0-9]{12}\.dkr\.ecr(?:-fips)?\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$`)
	gcpRE   = regexp.MustCompile(`^(?:(?:[a-z]+\.)?gcr\.io|[a-z0-9-]+-docker\.pkg\.dev)$`)
	roleRE  = regexp.MustCompile(`^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
)

// ValidRepository checks a repository path or chart name. On Docker Hub, it must
// be the full one: library/busybox, which docker pull lets people shorten.
func ValidRepository(kind, url, repo string) error {
	switch {
	case repo == "" || len(repo) > 255:
		return errors.New("the name must have 1 to 255 characters")
	case kind == Helm && !chartRE.MatchString(repo):
		return errors.New("not a valid chart name")
	case kind == OCI && !repoRE.MatchString(repo):
		return errors.New("not a valid repository path: use lowercase letters, digits and . _ - between slashes, without a tag")
	case kind == OCI && url == dockerHub && !strings.Contains(repo, "/"):
		return errors.New("Docker Hub needs the full name: use library/" + repo)
	}
	return nil
}

// Normalize validates c and rewrites it into its canonical form, so that
// duplicates compare equal.
func (c *Connection) Normalize(internalRegistry string) error {
	c.URL = strings.TrimSpace(c.URL)
	switch c.Type {
	case OCI:
		h := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(c.URL, "https://"), "/"))
		if err := checkHost(h); err != nil {
			return err
		}
		h = strings.TrimSuffix(h, ":443")
		if h == "index.docker.io" || h == "registry-1.docker.io" || h == "registry.hub.docker.com" {
			h = dockerHub
		}
		c.URL = h
	case Helm:
		u, err := url.Parse(c.URL)
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("the URL must be https, without credentials, query or fragment")
		}
		host := strings.ToLower(u.Host)
		if err := checkHost(host); err != nil {
			return err
		}
		if strings.Contains(u.Path, "..") {
			return errors.New("the URL path is not valid")
		}
		c.URL = "https://" + strings.TrimSuffix(host, ":443") + strings.TrimSuffix(strings.TrimSuffix(u.Path, "index.yaml"), "/")
	default:
		return errors.New("unknown registry type")
	}
	if strings.EqualFold(c.Host(), internalRegistry) {
		return errors.New("the internal registry cannot be a source")
	}

	if c.Auth != AuthBasic && c.Auth != AuthToken {
		c.Username = ""
	}
	if c.Auth != AuthECR {
		c.RoleARN, c.ExternalID = "", ""
	}
	switch c.Auth {
	case AuthAnonymous, AuthToken:
	case AuthBasic:
		if c.Username == "" {
			return errors.New("a username is required")
		}
	case AuthECR:
		// Minted tokens go to this host, so it must really be ECR.
		if c.Type != OCI || !ecrRE.MatchString(c.URL) {
			return errors.New("ECR authentication needs an ECR registry host")
		}
		if c.RoleARN != "" && !roleRE.MatchString(c.RoleARN) {
			return errors.New("the role ARN is not valid")
		}
	case AuthGCP:
		if c.Type != OCI || !gcpRE.MatchString(c.URL) {
			return errors.New("GCP authentication needs a gcr.io or pkg.dev host")
		}
	default:
		return errors.New("unknown authentication method")
	}
	if strings.ContainsAny(c.Username, ":\r\n") {
		return errors.New("the username cannot contain a colon or a line break")
	}
	if !c.Direct {
		c.AllowPrivate = false
	}
	return nil
}

func checkHost(h string) error {
	name, port, hasPort := strings.Cut(h, ":")
	if hasPort {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("the port is not valid")
		}
	}
	if len(name) > 253 || !hostRE.MatchString(name) || (!strings.Contains(name, ".") && name != "localhost") {
		return fmt.Errorf("%q is not a valid registry host", h)
	}
	return nil
}

// Extra lists hosts an authentication method or provider needs besides the
// registry itself, as the provider documents them.
func (c Connection) Extra() []string {
	switch c.Auth {
	case AuthECR:
		if m := ecrRE.FindStringSubmatch(c.URL); m != nil {
			return []string{"api.ecr." + m[1] + ".amazonaws.com", "sts." + m[1] + ".amazonaws.com", "prod-" + m[1] + "-starport-layer-bucket.s3." + m[1] + ".amazonaws.com"}
		}
	case AuthGCP:
		return []string{"oauth2.googleapis.com"}
	}
	return nil
}
