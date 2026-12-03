// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

type kube struct {
	t    *testing.T
	dir  string
	conf string
}

// startKube runs a real API server and etcd. OCISYNC_TEST_KUBE names a directory
// with the binaries; the test is skipped without it. There are no nodes, so
// nothing runs, but everything is validated and admitted as in a cluster.
func startKube(t *testing.T) *kube {
	bin := os.Getenv("OCISYNC_TEST_KUBE")
	if bin == "" {
		t.Skip("OCISYNC_TEST_KUBE is not set")
	}
	k := &kube{t, bin, ""}
	dir := t.TempDir()
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
	}
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(name string, args ...string) *bytes.Buffer {
		c, out := exec.Command(filepath.Join(bin, name), args...), &bytes.Buffer{}
		c.Dir, c.Stdout, c.Stderr = dir, out, out
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		return out
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	sa := write("sa.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
	client, peer, port := "http://127.0.0.1:"+free(), "http://127.0.0.1:"+free(), free()
	run("etcd", "--data-dir", filepath.Join(dir, "etcd"), "--listen-client-urls", client, "--advertise-client-urls", client, "--listen-peer-urls", peer, "--initial-advertise-peer-urls", peer, "--initial-cluster", "default="+peer)
	log := run("kube-apiserver", "--etcd-servers", client, "--secure-port", port, "--bind-address", "127.0.0.1", "--cert-dir", filepath.Join(dir, "certs"), "--service-account-signing-key-file", sa, "--service-account-key-file", sa,
		"--service-account-issuer", "https://kubernetes.default.svc", "--authorization-mode", "AlwaysAllow", "--token-auth-file", write("tokens", "test-token,admin,1,system:masters\n"), "--service-cluster-ip-range", "10.96.0.0/16")
	k.conf = write("kubeconfig", `{"apiVersion":"v1","kind":"Config","current-context":"t","clusters":[{"name":"t","cluster":{"server":"https://127.0.0.1:`+port+`","insecure-skip-tls-verify":true}}],"users":[{"name":"t","user":{"token":"test-token"}}],"contexts":[{"name":"t","context":{"cluster":"t","user":"t","namespace":"oci-sync"}}]}`)
	for i := 0; ; i++ {
		if _, err := k.run("", "get", "--raw", "/readyz"); err == nil {
			break
		}
		if i > 300 {
			t.Fatal("the API server did not start: " + log.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	return k
}

func (k *kube) run(stdin string, args ...string) (string, error) {
	c := exec.Command(filepath.Join(k.dir, "kubectl"), append([]string{"--kubeconfig", k.conf}, args...)...)
	c.Env = append(os.Environ(), "HOME="+k.t.TempDir())
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	return string(out), err
}

func (k *kube) must(stdin string, args ...string) string {
	k.t.Helper()
	out, err := k.run(stdin, args...)
	if err != nil {
		k.t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func TestOnKubernetes(t *testing.T) {
	k := startKube(t)
	// The strictest standard, enforced: what violates it is refused.
	k.must(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"oci-sync","labels":{"pod-security.kubernetes.io/enforce":"restricted","pod-security.kubernetes.io/warn":"restricted","pod-security.kubernetes.io/enforce-version":"latest"}}}`, "create", "-f", "-")
	k.must(`{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default","namespace":"oci-sync"}}`, "apply", "-f", "-")
	k.must(`{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"high"},"value":1000}`, "create", "-f", "-")
	bad := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"bad"},"spec":{"containers":[{"name":"x","image":"x"}]}}`
	if out, err := k.run(bad, "create", "-f", "-"); err == nil || !strings.Contains(out, "PodSecurity") {
		t.Fatalf("the standard is not enforced, so this test proves nothing: %s", out)
	}
	for _, v := range []struct{ name, values string }{{"minimal", base}, {"upgrade to everything", strings.Replace(everything, "persistence: {storageClass: fast}", "persistence: {}", 1)}, {"and back", base}} {
		r := load(t, v.values)
		var docs []string
		for _, d := range strings.Split(r.raw, "\n---") {
			if apiVersion.MatchString(d) && !strings.Contains(d, "monitoring.coreos.com") {
				if strings.Contains(d, "kind: Job") { // a Helm hook is deleted before it is made again
					k.must("", "delete", "job", "t-migrate", "--ignore-not-found", "--cascade=background", "--wait=false")
				}
				docs = append(docs, d)
			}
		}
		out := k.must(strings.Join(docs, "\n---\n"), "apply", "--server-side", "--force-conflicts", "--validate=strict", "-f", "-")
		if strings.Contains(strings.ToLower(out), "warning") {
			t.Errorf("%s: %s", v.name, out)
		}
		// Controllers would make these pods; here the test does.
		for n, p := range r.pods() {
			pod, _ := yaml.Marshal(corev1.Pod{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}, ObjectMeta: metav1.ObjectMeta{Name: "try-" + n, Labels: p.Labels}, Spec: p.Spec})
			if out, err := k.run(string(pod), "create", "--validate=strict", "-f", "-"); err != nil || strings.Contains(strings.ToLower(out), "warning") {
				t.Errorf("%s: the %s pod is refused: %s", v.name, n, out)
			}
			k.must("", "delete", "pod", "try-"+n, "--force", "--grace-period=0")
		}
	}
	if out := k.must("", "get", "all,networkpolicy,ingress,pdb", "-o", "name"); strings.Count(out, "networkpolicy") != 3 {
		t.Error(out)
	}
}

// The example policy lets nothing in that is not from the internal registry.
func TestAdmissionExample(t *testing.T) {
	k := startKube(t)
	k.must(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"app"}}`, "create", "-f", "-")
	for _, ns := range []string{"app", "kube-system"} {
		k.must(`{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default"}}`, "-n", ns, "apply", "-f", "-")
	}
	out := k.must("", "apply", "--validate=strict", "-f", "../examples/cluster/only-internal-registry.yaml")
	if strings.Contains(strings.ToLower(out), "warning") {
		t.Error(out)
	}
	// An expression that cannot be evaluated refuses, too.
	if got := k.must("", "get", "validatingadmissionpolicy", "oci-sync-internal-registry", "-o", "jsonpath={.spec.failurePolicy}"); got != "Fail" {
		t.Error(got)
	}
	n := 0
	pod := func(ns, spec string) (string, error) {
		n++
		return k.run(fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p%d"},"spec":{%s}}`, n, spec), "-n", ns, "create", "--validate=strict", "-f", "-")
	}
	good, bad := `"containers":[{"name":"c","image":"registry.internal/team/app:1"}]`, `"containers":[{"name":"c","image":"docker.io/library/nginx:1"}]`
	for i := 0; ; i++ { // it takes a moment to become active
		if _, err := pod("app", bad); err != nil {
			break
		}
		if i > 100 {
			t.Fatal("the policy does nothing")
		}
		time.Sleep(200 * time.Millisecond)
	}
	for name, c := range map[string]struct {
		ns, spec string
		ok       bool
	}{
		"internal":                  {"app", good, true},
		"another registry":          {"app", bad, false},
		"no registry":               {"app", `"containers":[{"name":"c","image":"nginx"}]`, false},
		"a look-alike":              {"app", `"containers":[{"name":"c","image":"registry.internal.evil.example/x"}]`, false},
		"a path that looks like it": {"app", `"containers":[{"name":"c","image":"evil.example/registry.internal/x"}]`, false},
		"one of two":                {"app", `"containers":[{"name":"c","image":"registry.internal/a"},{"name":"d","image":"nginx"}]`, false},
		"an init container":         {"app", good + `,"initContainers":[{"name":"i","image":"nginx"}]`, false},
		"internal init container":   {"app", good + `,"initContainers":[{"name":"i","image":"registry.internal/x"}]`, true},
		"an image volume":           {"app", good + `,"volumes":[{"name":"v","image":{"reference":"nginx"}}]`, false},
		"another volume":            {"app", good + `,"volumes":[{"name":"v","emptyDir":{}}]`, true},
		"the cluster's own":         {"kube-system", bad, true},
	} {
		out, err := pod(c.ns, c.spec)
		if (err == nil) != c.ok || err != nil && !strings.Contains(out, "images must come from registry.internal") && !strings.Contains(out, `unknown field "spec.volumes[0].image"`) {
			t.Errorf("%s: %s", name, out)
		}
	}
	// An ephemeral container is added later, through a subresource.
	if out, err := pod("app", good); err != nil {
		t.Fatal(out)
	}
	name := fmt.Sprintf("p%d", n)
	for image, ok := range map[string]bool{"nginx": false, "registry.internal/tools": true} {
		out, err := k.run("", "-n", "app", "patch", "pod", name, "--subresource=ephemeralcontainers", "--type=strategic", "-p", `{"spec":{"ephemeralContainers":[{"name":"e","image":"`+image+`"}]}}`)
		if (err == nil) != ok {
			t.Errorf("ephemeral %s: %s", image, out)
		}
	}
	// Replacing the image of a running pod is an update.
	if out, err := k.run("", "-n", "app", "patch", "pod", name, "-p", `{"spec":{"containers":[{"name":"c","image":"nginx"}]}}`); err == nil {
		t.Error(out)
	}
}
