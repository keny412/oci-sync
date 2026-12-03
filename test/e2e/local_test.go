// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// local runs everything as processes, where there is no container runtime.
// OCISYNC_TEST_DATABASE_URL, _ZOT, _BAO and _GLAUTH say where things are, and
// OCISYNC_E2E_BINARY is the platform.
type local struct {
	t     *testing.T
	f     *files
	ip    string
	ports map[string]string
	db    string
	bin   string
	admin *pgx.ConnConfig
}

func need(t *testing.T, name string) string {
	v := os.Getenv(name)
	if v == "" {
		t.Fatal(name + " is not set")
	}
	return v
}

// address is one that is not loopback, which the platform never connects to.
func address(t *testing.T) string {
	list, err := net.InterfaceAddrs()
	must(t, err)
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			return n.IP.String()
		}
	}
	t.Fatal("this machine has no private address")
	return ""
}

func newLocal(t *testing.T) (stack, *files) {
	s := &local{t: t, ip: address(t), ports: map[string]string{}, bin: need(t, "OCISYNC_E2E_BINARY")}
	s.f = newFiles(t, []string{"localhost"}, []net.IP{net.ParseIP(s.ip), net.IPv4(127, 0, 0, 1)})
	for _, n := range []string{"upstream", "internal", "bao", "bao-cluster", "ldap", "api", "api-ops", "builder-ops"} {
		l, err := net.Listen("tcp", s.ip+":0")
		must(t, err)
		s.ports[n] = l.Addr().String()
		l.Close()
	}
	return s, s.f
}

func (s *local) spawn(name string, env []string, bin string, args ...string) func() string {
	log := filepath.Join(s.t.TempDir(), name+".log")
	w, err := os.Create(log)
	must(s.t, err)
	c := exec.Command(bin, args...)
	c.Env, c.Stdout, c.Stderr = append([]string{"HOME=" + s.t.TempDir(), "PATH=/nonexistent"}, env...), w, w
	must(s.t, c.Start())
	read := func() string { b, _ := os.ReadFile(log); return string(b) }
	s.t.Cleanup(sync.OnceFunc(func() {
		_ = c.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		select {
		case err := <-done:
			if err != nil && (name == "api" || name == "builder") {
				s.t.Errorf("%s ended badly: %v\n%s", name, err, read())
			}
		case <-time.After(40 * time.Second):
			s.t.Errorf("%s does not stop", name)
			_ = c.Process.Kill()
		}
		_ = w.Close()
		if s.t.Failed() {
			s.t.Logf("%s:\n%s", name, tail(read()))
		}
	}))
	return read
}

func tail(s string) string {
	if len(s) > 6000 {
		return "..." + s[len(s)-6000:]
	}
	return s
}

func (s *local) prepare(f *files) {
	data := s.t.TempDir()
	f.config(f.dir, [2]string{s.ports["upstream"], s.ports["internal"]}, [2]string{data + "/up", data + "/in"}, s.ports["bao"], s.ports["ldap"])
	zot := need(s.t, "OCISYNC_TEST_ZOT")
	s.spawn("upstream", nil, zot, "serve", f.dir+"/upstream.json")
	s.spawn("internal", nil, zot, "serve", f.dir+"/internal.json")
	s.spawn("bao", nil, need(s.t, "OCISYNC_TEST_BAO"), "server", "-config="+f.dir+"/bao.hcl")
	s.spawn("glauth", nil, need(s.t, "OCISYNC_TEST_GLAUTH"), "-c", f.dir+"/glauth.cfg")
	for _, n := range []string{"upstream", "internal", "bao", "ldap"} {
		eventually(s.t, n, func() (bool, string) {
			c, err := net.Dial("tcp", s.ports[n])
			if err != nil {
				return false, err.Error()
			}
			c.Close()
			return true, ""
		})
	}
	ln, err := net.Listen("tcp", s.ip+":0")
	must(s.t, err)
	s.ports["feeds"] = ln.Addr().String()
	f.serveFeeds(ln)

	// A database of its own, and the role that the platform uses.
	s.admin, err = pgx.ParseConfig(need(s.t, "OCISYNC_TEST_DATABASE_URL"))
	must(s.t, err)
	s.db = fmt.Sprintf("e2e_%d", time.Now().UnixNano())
	s.sql("DROP ROLE IF EXISTS e2e_app")
	s.sql("CREATE ROLE e2e_app LOGIN PASSWORD '" + dbPassword + "'")
	s.sql("CREATE DATABASE " + s.db)
	s.t.Cleanup(func() {
		s.sql("DROP DATABASE " + s.db + " WITH (FORCE)")
		s.sql("DROP ROLE e2e_app")
	})
}

func (s *local) sql(q string) {
	ctx := context.Background()
	c, err := pgx.ConnectConfig(ctx, s.admin)
	must(s.t, err)
	defer c.Close(ctx)
	_, err = c.Exec(ctx, q)
	must(s.t, err)
}

func (s *local) databaseURL(owner bool) string {
	user := "e2e_app password=" + dbPassword
	if owner {
		user = s.admin.User
	}
	return fmt.Sprintf("host=%s port=%d user=%s dbname=%s", s.admin.Host, s.admin.Port, user, s.db)
}

func (s *local) at(n string) place { return place{s.ports[n], s.ports[n]} }
func (s *local) upstream() place   { return s.at("upstream") }
func (s *local) internal() place   { return s.at("internal") }
func (s *local) openbao() place    { return s.at("bao") }
func (s *local) feeds() string     { return s.ports["feeds"] }
func (s *local) api() string       { return "https://" + s.ports["api"] }
func (s *local) metrics() string   { return "http://" + s.ports["builder-ops"] }
func (s *local) ldapURL() string   { return "ldaps://" + s.ports["ldap"] }
func (s *local) dir() string       { return s.f.dir }

func list(env map[string]string) (out []string) {
	for k, v := range env {
		if !strings.HasPrefix(k, "SSL_") {
			k = "OCISYNC_" + k
		}
		out = append(out, k+"="+v)
	}
	return
}

func (s *local) run(env map[string]string, args ...string) string {
	return s.command("", env, args...)
}

func (s *local) breakglass(user, password string) {
	s.command(password+"\n", map[string]string{"DATABASE_URL": s.databaseURL(false)}, "breakglass", user)
}

func (s *local) command(stdin string, env map[string]string, args ...string) string {
	c := exec.Command(s.bin, args...)
	c.Env, c.Stdin = list(env), strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	if err != nil {
		s.t.Fatalf("oci-sync %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func (s *local) start(role string, env map[string]string) func() string {
	e := append(list(env), "OCISYNC_LISTEN="+s.ports["api"], "OCISYNC_METRICS_LISTEN="+s.ports[role+"-ops"])
	if role == "builder" {
		e = append(e, "OCISYNC_DATA_DIR="+s.t.TempDir())
	}
	return s.spawn(role, e, s.bin, role)
}
