// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	osexec "os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

// containers runs everything in containers, with the images that compose uses
// and the platform's own image, as confined as in a cluster.
type containers struct {
	t     *testing.T
	ctx   context.Context
	f     *files
	net   string
	img   map[string]string
	c     map[string]testcontainers.Container
	feed  int
	owner string
}

func newContainers(t *testing.T) (stack, *files) {
	s := &containers{t: t, ctx: context.Background(), img: map[string]string{}, c: map[string]testcontainers.Container{}}
	s.f = newFiles(t, []string{"localhost", "upstream.test", "internal.test", "openbao", "ldap", "api", testcontainers.HostInternal}, []net.IP{net.IPv4(127, 0, 0, 1)})
	b, err := os.ReadFile("../../deploy/compose/compose.yaml")
	must(t, err)
	for _, m := range regexp.MustCompile(`(?m)image: (\S+@sha256:[0-9a-f]{64})$`).FindAllStringSubmatch(string(b), -1) {
		name := m[1][strings.LastIndex(m[1][:strings.Index(m[1], "@")], "/")+1:]
		s.img[name[:strings.IndexAny(name, ":@")]] = m[1]
	}
	for _, n := range []string{"postgres", "zot", "glauth", "openbao"} {
		if s.img[n] == "" {
			t.Fatal("compose has no image for " + n)
		}
	}
	n, err := network.New(s.ctx)
	must(t, err)
	testcontainers.CleanupNetwork(t, n)
	s.net = n.Name
	return s, s.f
}

func (s *containers) service(name string, r testcontainers.ContainerRequest) testcontainers.Container {
	// A source registry's host needs a dot.
	r.Networks, r.NetworkAliases = []string{s.net}, map[string][]string{s.net: {name, name + ".test"}}
	c, err := testcontainers.GenericContainer(s.ctx, testcontainers.GenericContainerRequest{ContainerRequest: r, Started: true})
	testcontainers.CleanupContainer(s.t, c)
	if err != nil {
		s.t.Fatalf("%s: %v\n%s", name, err, s.logs(c))
	}
	s.c[name] = c
	return c
}

func (s *containers) logs(c testcontainers.Container) string {
	if c == nil {
		return ""
	}
	r, err := c.Logs(s.ctx)
	if err != nil {
		return err.Error()
	}
	defer r.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

// mounted gives a container the shared directory. It cannot be copied into one
// whose file system is read-only.
func (s *containers) mounted(h *container.HostConfig) {
	h.Binds = append(h.Binds, s.f.dir+":/state:ro")
}

func (s *containers) prepare(f *files) {
	f.config("/state", [2]string{"0.0.0.0:5000", "0.0.0.0:5000"}, [2]string{"/tmp/registry", "/tmp/registry"}, "0.0.0.0:8200", "0.0.0.0:3893")
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	must(s.t, err)
	s.feed = ln.Addr().(*net.TCPAddr).Port
	f.serveFeeds(ln)
	s.owner = "owner-password-51c8"
	s.service("postgres", testcontainers.ContainerRequest{Image: s.img["postgres"], ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "owner", "POSTGRES_PASSWORD": s.owner, "POSTGRES_DB": "ocisync"},
		Files:      []testcontainers.ContainerFile{{Reader: strings.NewReader("CREATE ROLE e2e_app LOGIN PASSWORD '" + dbPassword + "';"), ContainerFilePath: "/docker-entrypoint-initdb.d/role.sql", FileMode: 0o444}},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(2 * time.Minute)})
	for _, n := range []string{"upstream", "internal"} {
		s.service(n, testcontainers.ContainerRequest{Image: s.img["zot"], Cmd: []string{"serve", "/state/" + n + ".json"}, ExposedPorts: []string{"5000/tcp"}, HostConfigModifier: s.mounted, WaitingFor: wait.ForListeningPort("5000/tcp").SkipInternalCheck()})
	}
	s.service("openbao", testcontainers.ContainerRequest{Image: s.img["openbao"], Entrypoint: []string{"bao", "server", "-config=/state/bao.hcl"}, ExposedPorts: []string{"8200/tcp"}, HostConfigModifier: s.mounted, WaitingFor: wait.ForListeningPort("8200/tcp").SkipInternalCheck()})
	s.service("ldap", testcontainers.ContainerRequest{Image: s.img["glauth"], Entrypoint: []string{"/app/glauth", "-c", "/state/glauth.cfg"}, ExposedPorts: []string{"3893/tcp"}, HostConfigModifier: s.mounted, WaitingFor: wait.ForListeningPort("3893/tcp").SkipInternalCheck()})
}

func (s *containers) outside(name, port string) string {
	h, err := s.c[name].PortEndpoint(s.ctx, port+"/tcp", "")
	must(s.t, err)
	_, p, err := net.SplitHostPort(h)
	must(s.t, err)
	return "localhost:" + p
}

func (s *containers) upstream() place {
	return place{s.outside("upstream", "5000"), "upstream.test:5000"}
}
func (s *containers) internal() place {
	return place{s.outside("internal", "5000"), "internal.test:5000"}
}
func (s *containers) openbao() place  { return place{s.outside("openbao", "8200"), "openbao:8200"} }
func (s *containers) feeds() string   { return fmt.Sprintf("%s:%d", testcontainers.HostInternal, s.feed) }
func (s *containers) api() string     { return "https://" + s.outside("api", "8443") }
func (s *containers) metrics() string { return "http://" + s.outside("builder", "9090") }
func (s *containers) ldapURL() string { return "ldaps://ldap:3893" }
func (s *containers) dir() string     { return "/state" }

func (s *containers) databaseURL(owner bool) string {
	u := "e2e_app:" + dbPassword
	if owner {
		u = "owner:" + s.owner
	}
	return "postgres://" + u + "@postgres:5432/ocisync?sslmode=disable"
}

func (s *containers) platform(env map[string]string, cmd []string) testcontainers.ContainerRequest {
	e := map[string]string{}
	for k, v := range env {
		if !strings.HasPrefix(k, "SSL_") {
			k = "OCISYNC_" + k
		}
		e[k] = v
	}
	image := os.Getenv("OCISYNC_E2E_IMAGE")
	if image == "" {
		image = "oci-sync:dev" // `make e2e` builds it
	}
	return testcontainers.ContainerRequest{
		Image: image, Cmd: cmd, Env: e,
		HostConfigModifier: func(h *container.HostConfig) {
			s.mounted(h)
			h.ReadonlyRootfs = true
			h.CapDrop = []string{"ALL"}
			h.SecurityOpt = []string{"no-new-privileges:true"}
			h.Tmpfs = map[string]string{"/tmp": "mode=1777", "/var/lib/oci-sync": "mode=0700,uid=65532,gid=65532,exec"}
		},
	}
}

func (s *containers) run(env map[string]string, args ...string) string {
	r := s.platform(env, args)
	r.WaitingFor = wait.ForExit().WithExitTimeout(5 * time.Minute)
	r.Networks = []string{s.net}
	c, err := testcontainers.GenericContainer(s.ctx, testcontainers.GenericContainerRequest{ContainerRequest: r, Started: true})
	testcontainers.CleanupContainer(s.t, c)
	must(s.t, err)
	st, err := c.State(s.ctx)
	must(s.t, err)
	if st.ExitCode != 0 {
		s.t.Fatalf("oci-sync %v: %s", args, s.logs(c))
	}
	return s.logs(c)
}

// breakglass runs on this machine: testcontainers cannot give a command its stdin.
func (s *containers) breakglass(user, password string) {
	c := osexec.Command("go", "run", "../../cmd/oci-sync", "breakglass", user)
	c.Env = append(os.Environ(), "OCISYNC_DATABASE_URL=postgres://e2e_app:"+dbPassword+"@"+s.outside("postgres", "5432")+"/ocisync?sslmode=disable")
	c.Stdin = strings.NewReader(password + "\n")
	out, err := c.CombinedOutput()
	if err != nil {
		s.t.Fatalf("breakglass: %v\n%s", err, out)
	}
}

func (s *containers) start(role string, env map[string]string) func() string {
	r := s.platform(env, []string{role})
	r.ExposedPorts = []string{"9090/tcp"}
	if role == "builder" {
		r.HostAccessPorts = []int{s.feed}
	} else {
		r.ExposedPorts = append(r.ExposedPorts, "8443/tcp")
	}
	r.WaitingFor = wait.ForHTTP("/readyz").WithPort("9090/tcp").WithStartupTimeout(2 * time.Minute)
	c := s.service(role, r)
	return func() string { return s.logs(c) }
}
