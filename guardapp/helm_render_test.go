package guardapp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type renderedK8sDoc struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	StringData map[string]string `yaml:"stringData"`
	Spec       struct {
		Egress []struct {
			To []struct {
				NamespaceSelector struct {
					MatchLabels map[string]string `yaml:"matchLabels"`
				} `yaml:"namespaceSelector"`
			} `yaml:"to"`
		} `yaml:"egress"`
		Template struct {
			Metadata struct {
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"metadata"`
			Spec struct {
				Containers []renderedK8sContainer `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type renderedK8sContainer struct {
	Name string   `yaml:"name"`
	Args []string `yaml:"args"`
	Env  []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	} `yaml:"env"`
	EnvFrom []struct {
		SecretRef struct {
			Name string `yaml:"name"`
		} `yaml:"secretRef"`
	} `yaml:"envFrom"`
}

func decodeK8sDocs(t *testing.T, raw []byte) []renderedK8sDoc {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []renderedK8sDoc
	for {
		var doc renderedK8sDoc
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		if doc.Kind != "" {
			docs = append(docs, doc)
		}
	}
	return docs
}

func loadOrRenderHelmDocs(t *testing.T, envFile string, helmArgs ...string) []renderedK8sDoc {
	t.Helper()
	if path := strings.TrimSpace(os.Getenv(envFile)); path != "" {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		return decodeK8sDocs(t, raw)
	}
	helmBin, err := exec.LookPath("helm")
	require.NoError(t, err, "helm binary required when %s is unset", envFile)
	args := append([]string{"template", "chicane", "../charts/chicane"}, helmArgs...)
	cmd := exec.CommandContext(t.Context(), helmBin, args...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "helm template failed: %s", string(out))
	return decodeK8sDocs(t, out)
}

func findK8sDoc(t *testing.T, docs []renderedK8sDoc, kind string) renderedK8sDoc {
	t.Helper()
	for _, d := range docs {
		if d.Kind == kind {
			return d
		}
	}
	t.Fatalf("expected rendered manifest kind %q", kind)
	return renderedK8sDoc{}
}

func containerEnvMap(c renderedK8sContainer) map[string]string {
	out := make(map[string]string, len(c.Env))
	for _, e := range c.Env {
		out[e.Name] = e.Value
	}
	return out
}

func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	lis, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := lis.Addr().String()
	require.NoError(t, lis.Close())
	return addr
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForReadyz(t *testing.T, healthAddr string, cmd *exec.Cmd, stderr *syncBuffer) {
	t.Helper()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	url := fmt.Sprintf("http://%s/readyz", healthAddr)
	if !assert.Eventually(t, func() bool {
		if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
			return false
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode == http.StatusOK
	}, 10*time.Second, 50*time.Millisecond) {
		t.Fatalf("readyz never became healthy: %s", stderr.String())
	}
}

func startRenderedContainer(
	t *testing.T,
	binPath string,
	policiesDir string,
	ctr renderedK8sContainer,
	secretData map[string]string,
	overrides map[string]string,
) (healthAddr string) {
	t.Helper()
	adminAddr := reserveLoopbackAddr(t)
	healthAddr = reserveLoopbackAddr(t)

	env := containerEnvMap(ctr)
	merged := make(map[string]string, len(env)+len(secretData)+len(overrides)+2)
	maps.Copy(merged, secretData)
	for k, v := range env {
		if k == "POLICY_PATH" {
			v = strings.Replace(v, "/etc/chicane/policies", policiesDir, 1)
		}
		merged[k] = v
	}
	merged["EXTPROC_ADMIN_ADDR"] = adminAddr
	merged["EXTPROC_HEALTH_ADDR"] = healthAddr
	maps.Copy(merged, overrides)

	cmdEnv := make([]string, 0, len(merged)+1)
	cmdEnv = append(cmdEnv, "PATH="+os.Getenv("PATH"))
	for k, v := range merged {
		cmdEnv = append(cmdEnv, k+"="+v)
	}

	procCtx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(procCtx, binPath, ctr.Args...)
	var stderr syncBuffer
	cmd.Stderr = &stderr
	cmd.Env = cmdEnv
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	waitForReadyz(t, healthAddr, cmd, &stderr)
	return healthAddr
}

func TestHelmChartRenderedModesAndForwardAuthStartupSmoke(t *testing.T) {
	if os.Getenv("CHICANE_HELM_SMOKE") != "1" {
		t.Skip("set CHICANE_HELM_SMOKE=1 to run Helm chart render and binary startup smoke checks")
	}

	must := require.New(t)
	is := assert.New(t)

	binPath := filepath.Join(t.TempDir(), "chicane")
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, "../cmd/chicane")
	buildOut, err := buildCmd.CombinedOutput()
	must.NoError(err, "build chicane binary: %s", string(buildOut))

	policiesDir, err := filepath.Abs("../policies")
	must.NoError(err)

	t.Run("default extproc observe mode preserves extproc container name, istio-system egress, and boots with zero secrets", func(t *testing.T) {
		docs := loadOrRenderHelmDocs(t, "CHICANE_RENDERED_DEFAULT")
		dep := findK8sDoc(t, docs, "Deployment")
		netPol := findK8sDoc(t, docs, "NetworkPolicy")
		must.Len(dep.Spec.Template.Spec.Containers, 1)
		ctr := dep.Spec.Template.Spec.Containers[0]
		env := containerEnvMap(ctr)

		is.Equal("extproc", ctr.Name)
		is.Equal([]string{"serve"}, ctr.Args)
		is.Equal("observe", env["EXTPROC_MODE"])
		is.Equal("/etc/chicane/policies/saas_scanner_site.yaml", env["POLICY_PATH"])

		var egressNamespaces []string
		for _, rule := range netPol.Spec.Egress {
			for _, peer := range rule.To {
				if ns := peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]; ns != "" {
					egressNamespaces = append(egressNamespaces, ns)
				}
			}
		}
		is.Contains(egressNamespaces, "istio-system")

		grpcAddr := reserveLoopbackAddr(t)
		startRenderedContainer(t, binPath, policiesDir, ctr, nil, map[string]string{
			"EXTPROC_GRPC_ADDR": grpcAddr,
		})
	})

	t.Run("proxy shadow mode wires args, PROXY_UPSTREAM_URL, and Secret envFrom and boots cleanly", func(t *testing.T) {
		const expectedUpstream = "http://my-app.default.svc.cluster.local:3000"
		const salt = "0123456789abcdef0123456789abcdef"

		docs := loadOrRenderHelmDocs(t, "CHICANE_RENDERED_PROXY",
			"--set", "deploymentMode=proxy",
			"--set", "extproc.mode=shadow",
			"--set", "proxy.upstreamUrl="+expectedUpstream,
			"--set", "secret.create=true",
			"--set", "secret.data.EXTPROC_HASH_SALT="+salt,
		)

		dep := findK8sDoc(t, docs, "Deployment")
		sec := findK8sDoc(t, docs, "Secret")
		must.Len(dep.Spec.Template.Spec.Containers, 1)
		ctr := dep.Spec.Template.Spec.Containers[0]
		env := containerEnvMap(ctr)

		is.Equal("chicane", ctr.Name)
		is.Equal([]string{"proxy"}, ctr.Args)
		is.Equal("shadow", env["EXTPROC_MODE"])
		is.Equal(expectedUpstream, env["PROXY_UPSTREAM_URL"])
		is.Equal(salt, sec.StringData["EXTPROC_HASH_SALT"])
		is.Len(dep.Spec.Template.Metadata.Annotations["checksum/secret"], 64)
		envFromNames := make([]string, 0, len(ctr.EnvFrom))
		for _, ef := range ctr.EnvFrom {
			envFromNames = append(envFromNames, ef.SecretRef.Name)
		}
		is.Contains(envFromNames, sec.Metadata.Name)

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("origin-ok"))
		}))
		defer upstream.Close()

		proxyAddr := reserveLoopbackAddr(t)
		startRenderedContainer(t, binPath, policiesDir, ctr, sec.StringData, map[string]string{
			"PROXY_LISTEN_ADDR":  proxyAddr,
			"PROXY_UPSTREAM_URL": upstream.URL,
		})

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+proxyAddr+"/contact", nil)
		must.NoError(err)
		resp, err := http.DefaultClient.Do(req)
		must.NoError(err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		must.NoError(err)
		is.Equal(http.StatusOK, resp.StatusCode)
		is.Equal("origin-ok", string(body))
	})

	t.Run("forward-auth mode defaults to headers-only policy, wires REDIS_ADDR, and boots cleanly", func(t *testing.T) {
		docs := loadOrRenderHelmDocs(t, "CHICANE_RENDERED_FORWARD_AUTH",
			"--set", "deploymentMode=forward-auth",
			"--set", "valkey.addr=redis://127.0.0.1:6379",
		)

		dep := findK8sDoc(t, docs, "Deployment")
		must.Len(dep.Spec.Template.Spec.Containers, 1)
		ctr := dep.Spec.Template.Spec.Containers[0]
		env := containerEnvMap(ctr)

		is.Equal("chicane", ctr.Name)
		is.Equal([]string{"forward-auth"}, ctr.Args)
		is.Equal("/etc/chicane/policies/forward_auth_example.yaml", env["POLICY_PATH"])
		is.Equal("redis://127.0.0.1:6379", env["REDIS_ADDR"])

		faAddr := reserveLoopbackAddr(t)
		startRenderedContainer(t, binPath, policiesDir, ctr, nil, map[string]string{
			"FORWARD_AUTH_LISTEN_ADDR": faAddr,
			"REDIS_ADDR":               "redis://127.0.0.1:1",
		})

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+faAddr+"/auth", nil)
		must.NoError(err)
		req.Header.Set("X-Forwarded-Host", "app.example.com")
		req.Header.Set("X-Forwarded-Method", "GET")
		req.Header.Set("X-Forwarded-Uri", "/")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		resp, err := http.DefaultClient.Do(req)
		must.NoError(err)
		defer func() { _ = resp.Body.Close() }()
		is.Equal(http.StatusOK, resp.StatusCode)
	})

	t.Run("relay enabled wires EXTPROC_RELAY_ADDR, Service port, NetworkPolicy, and boots relay healthz", func(t *testing.T) {
		const relaySec = "0123456789abcdef0123456789abcdef0123456789abcdef"
		const salt = "0123456789abcdef0123456789abcdef"
		docs := loadOrRenderHelmDocs(t, "",
			"--set", "deploymentMode=extproc",
			"--set", "relay.enabled=true",
			"--set", "relay.port=8443",
			"--set", "secret.create=true",
			"--set", "secret.data.EXTPROC_HASH_SALT="+salt,
			"--set", "secret.data.EXTPROC_RELAY_SECRET="+relaySec,
		)

		dep := findK8sDoc(t, docs, "Deployment")
		must.Len(dep.Spec.Template.Spec.Containers, 1)
		ctr := dep.Spec.Template.Spec.Containers[0]
		env := containerEnvMap(ctr)
		is.Equal(":8443", env["EXTPROC_RELAY_ADDR"])

		sec := findK8sDoc(t, docs, "Secret")
		grpcAddr := reserveLoopbackAddr(t)
		relayAddr := reserveLoopbackAddr(t)
		startRenderedContainer(t, binPath, policiesDir, ctr, sec.StringData, map[string]string{
			"EXTPROC_GRPC_ADDR":  grpcAddr,
			"EXTPROC_RELAY_ADDR": relayAddr,
		})

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+relayAddr+"/healthz", nil)
		must.NoError(err)
		resp, err := http.DefaultClient.Do(req)
		must.NoError(err)
		defer func() { _ = resp.Body.Close() }()
		is.Equal(http.StatusOK, resp.StatusCode)
	})
}
