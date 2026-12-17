//go:build integration

// Package envoytest runs the local Envoy bootstrap against test HTTP and ext_proc servers.
package envoytest

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"google.golang.org/grpc"
)

const envoyImage = "envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb"

// Start allows one second per message for tunneling and race instrumentation.
func Start(t *testing.T, configPath string, handler http.Handler, processor extprocv3.ExternalProcessorServer) string {
	t.Helper()
	return start(t, configPath, handler, processor, false)
}

// StartWithLocalTimeout keeps the checked-in 50 ms message budget.
func StartWithLocalTimeout(t *testing.T, configPath string, handler http.Handler, processor extprocv3.ExternalProcessorServer) string {
	t.Helper()
	return start(t, configPath, handler, processor, true)
}

// start returns the HTTP endpoint of a real Envoy container. The caller owns processor.
func start(t *testing.T, configPath string, handler http.Handler, processor extprocv3.ExternalProcessorServer, localTimeout bool) string {
	t.Helper()
	must := require.New(t)
	ctx := t.Context()

	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)
	upstreamAddr, ok := upstream.Listener.Addr().(*net.TCPAddr)
	must.True(ok)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	must.NoError(err)
	grpcServer := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcServer, processor)
	go func() {
		if serveErr := grpcServer.Serve(lis); serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
			t.Errorf("ext_proc server failed: %v", serveErr)
		}
	}()
	t.Cleanup(grpcServer.Stop)
	grpcAddr, ok := lis.Addr().(*net.TCPAddr)
	must.True(ok)

	// WithHostPortAccess tunnels the container's connections to loopback.
	raw, err := os.ReadFile(configPath)
	must.NoError(err)
	config := string(raw)
	must.Equal(2, strings.Count(config, "host.docker.internal"))
	must.Contains(config, "port_value: 8081")
	must.Contains(config, "port_value: 50051")
	must.Contains(config, "message_timeout: 0.05s")
	if !localTimeout {
		config = strings.ReplaceAll(config, "message_timeout: 0.05s", "message_timeout: 1s")
	}
	config = strings.NewReplacer(
		"host.docker.internal", testcontainers.HostInternal,
		"port_value: 8081", fmt.Sprintf("port_value: %d", upstreamAddr.Port),
		"port_value: 50051", fmt.Sprintf("port_value: %d", grpcAddr.Port),
	).Replace(config)

	envoy, err := testcontainers.Run(
		ctx,
		envoyImage,
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithHostPortAccess(upstreamAddr.Port, grpcAddr.Port),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			Reader:            strings.NewReader(config),
			ContainerFilePath: "/etc/envoy/envoy.yaml",
			FileMode:          0o644,
		}),
		testcontainers.WithCmd("-c", "/etc/envoy/envoy.yaml", "--log-level", "warn"),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("8080/tcp").WithStartupTimeout(60*time.Second)),
	)
	testcontainers.CleanupContainer(t, envoy)
	must.NoError(err)

	endpoint, err := envoy.Endpoint(ctx, "http")
	must.NoError(err)
	return endpoint
}
