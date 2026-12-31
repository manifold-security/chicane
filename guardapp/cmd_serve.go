package guardapp

import (
	"fmt"
	"log/slog"
	"net"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/observability"
	"github.com/manifold-security/chicane/processor"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
)

const (
	// 2 MiB strictly exceeds Envoy's default 1 MiB per_connection_buffer_limit_bytes (+ protobuf framing),
	// so buffered writes between 64 KiB and 1 MiB reach handleRequestBodyChunk and fail closed with 413
	// instead of hitting gRPC ResourceExhausted (which would fail-open when failOpen: true).
	grpcMaxRecvMsgSize       = 2 << 20
	grpcMaxConcurrentStreams = 1024
)

type serveCmd struct{}

func (c *serveCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	cfg, err := eff.loadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	logger := observability.SetupLogging(cfg.LogLevel, cfg.LogFormat)
	err = runServe(&cfg, logger, eff)
	if err != nil {
		logger.Error("extproc serve exited with error", "err", err)
	}
	return err
}

func validateServeConfig(cfg *config.Config, router *processor.Router) error {
	if err := router.ValidateExtProcServeCompatibility(cfg.MonitorGatewayStrip); err != nil {
		return err
	}
	return router.ValidateScannerServeCompatibility(cfg.ScannerGatewayStrip)
}

func runServe(cfg *config.Config, logger *slog.Logger, opts Options) error {
	router, mode, err := InitRouter(cfg, logger, opts)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := router.Close(); cerr != nil {
			logger.Warn("close ext_proc router failed", "err", cerr)
		}
	}()
	if err = validateServeConfig(cfg, router); err != nil {
		return err
	}
	if mode.DecoysEnabled() {
		if htmlPols := router.HTMLBreadcrumbPolicies(); len(htmlPols) > 0 {
			logger.Warn(
				"policies configure HTML body breadcrumbs (html_head_link/html_comment); Envoy ext_proc serve mode streams response bodies unbuffered and emits HTTP header breadcrumbs only (use chicane proxy for HTML body injection)",
				"policies", htmlPols,
			)
		}
	}

	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(grpcMaxRecvMsgSize),
		grpc.MaxConcurrentStreams(grpcMaxConcurrentStreams),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge:      5 * time.Minute,
			MaxConnectionAgeGrace: 10 * time.Second,
			Time:                  30 * time.Second,
			Timeout:               10 * time.Second,
		}),
	)
	extprocv3.RegisterExternalProcessorServer(grpcServer, router)

	healthSrv := health.NewServer()
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthSrv.SetServingStatus(extprocv3.ExternalProcessor_ServiceDesc.ServiceName, healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcServer, healthSrv)

	lis, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		return fmt.Errorf("listen grpc %q: %w", cfg.GRPCAddr, err)
	}

	return runWithAdmin(
		cfg,
		router,
		lis,
		logger,
		func() error {
			logger.Info(
				"envoy ext_proc defense filter listening",
				"grpc_addr", cfg.GRPCAddr,
				"admin_addr", cfg.AdminAddr,
				"health_addr", cfg.HealthAddr,
				"policies", router.PolicyNames(),
				"host_routes", router.HostRoutes(),
				"mode", mode,
				"entity_hold_action_override", cfg.EntityHoldAction,
				"require_form_render_override", cfg.RequireFormRender,
				"redis_enabled", router.RedisEnabled(),
				"redis_tls_pq_only", cfg.RedisTLSPQOnly,
				"evaluator_provider", cfg.EvaluatorProvider,
				"evaluator_mode", cfg.EvaluatorMode,
			)
			if err := grpcServer.Serve(lis); err != nil {
				return fmt.Errorf("serve grpc: %w", err)
			}
			return nil
		},
		func() {
			healthSrv.Shutdown()
			time.Sleep(2 * time.Second)

			stopped := make(chan struct{})
			go func() {
				grpcServer.GracefulStop()
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(20 * time.Second):
				logger.Warn("gRPC graceful drain deadline exceeded; forcing Stop")
				grpcServer.Stop()
				<-stopped
			}
		},
	)
}
