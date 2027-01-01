package guardapp

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/manifold-security/chicane/internal/secretfile"
	"github.com/manifold-security/chicane/processor"
)

const (
	relayAuthHeader        = "X-Chicane-Relay-Auth"
	relayResultHeader      = "X-Chicane-Relay-Result"
	relayMaxBodyBytes      = 64 << 10
	relayMaxSkewSeconds    = 60
	relayMinSecretBytes    = 32
	relayMaxPathLen        = 2048
	relayMaxForwardHeaders = 24
)

var reRelaySiteName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

type relayRequest struct {
	Site      string            `json:"site"`
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	Host      string            `json:"host,omitempty"`
	ClientIP  string            `json:"client_ip"`
	UserAgent string            `json:"user_agent,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      string            `json:"body,omitempty"`
}

type relayResponse struct {
	Result     string            `json:"result"`
	Status     int               `json:"status,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	BodyBase64 string            `json:"body_base64,omitempty"`
}

type relayConfig struct {
	secret         []byte
	allowedCIDRs   []netip.Prefix
	allowPrivateIP bool
}

func loadRelayConfig() (relayConfig, error) {
	rawSec, err := secretfile.Read("EXTPROC_RELAY_SECRET")
	if err != nil {
		return relayConfig{}, err
	}
	rawSec = strings.TrimSpace(rawSec)
	if rawSec == "" {
		return relayConfig{}, nil
	}
	if len(rawSec) < relayMinSecretBytes {
		return relayConfig{}, fmt.Errorf("EXTPROC_RELAY_SECRET must be at least %d characters", relayMinSecretBytes)
	}
	var allowed []netip.Prefix
	if rawCIDRs := strings.TrimSpace(os.Getenv("EXTPROC_RELAY_ALLOWED_CIDRS")); rawCIDRs != "" {
		parsed, pErr := processor.ParseAllowlistPrefixes(strings.Split(rawCIDRs, ","))
		if pErr != nil {
			return relayConfig{}, fmt.Errorf("parse EXTPROC_RELAY_ALLOWED_CIDRS: %w", pErr)
		}
		allowed = parsed
	}
	allowPriv := strings.EqualFold(strings.TrimSpace(os.Getenv("EXTPROC_RELAY_ALLOW_PRIVATE_IP")), "true")
	return relayConfig{
		secret:         []byte(rawSec),
		allowedCIDRs:   allowed,
		allowPrivateIP: allowPriv,
	}, nil
}

func newRelayHandler(router *processor.Router, cfg relayConfig, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")

		if len(cfg.secret) == 0 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"relay_disabled","message":"Set EXTPROC_RELAY_SECRET or EXTPROC_RELAY_SECRET_FILE (>= 32 chars) to enable POST /_extproc/relay."}`))
			return
		}
		if len(cfg.allowedCIDRs) > 0 {
			peerHost := strings.TrimSpace(r.RemoteAddr)
			if h, _, splitErr := net.SplitHostPort(peerHost); splitErr == nil {
				peerHost = h
			}
			peerAddr, parseErr := netip.ParseAddr(peerHost)
			if parseErr != nil || !processor.AllowlistContainsAddr(cfg.allowedCIDRs, peerAddr.Unmap()) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"relay_peer_denied","message":"Relay peer address is not in EXTPROC_RELAY_ALLOWED_CIDRS."}`))
				return
			}
		}

		rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, relayMaxBodyBytes+1))
		if readErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"read_failed","message":"Failed to read relay request body."}`))
			return
		}
		if len(rawBody) > relayMaxBodyBytes {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte(`{"error":"body_too_large","message":"Relay payload exceeds 64 KiB limit."}`))
			return
		}

		if err := verifyRelaySignature(r.Header.Get(relayAuthHeader), cfg.secret, rawBody, time.Now().UTC()); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "invalid_relay_auth",
				"message": err.Error(),
			})
			return
		}

		var req relayRequest
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_json","message":"Expected JSON relay request object."}`))
			return
		}
		site := strings.ToLower(strings.TrimSpace(req.Site))
		if !reRelaySiteName.MatchString(site) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_site","message":"site must match ^[a-z0-9][a-z0-9._-]{0,63}$."}`))
			return
		}
		reqPath := strings.TrimSpace(req.Path)
		if !strings.HasPrefix(reqPath, "/") || len(reqPath) > relayMaxPathLen || !isPrintableRelayPath(reqPath) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_path","message":"path must be an origin-form printable ASCII path <= 2048 bytes."}`))
			return
		}
		clientIPStr := strings.TrimSpace(req.ClientIP)
		clientAddr, ipErr := netip.ParseAddr(clientIPStr)
		if ipErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_client_ip","message":"client_ip must be a valid IPv4 or IPv6 address."}`))
			return
		}
		clientAddr = clientAddr.WithZone("").Unmap()
		if !cfg.allowPrivateIP && (clientAddr.IsLoopback() || clientAddr.IsPrivate() || clientAddr.IsLinkLocalUnicast() || clientAddr.IsUnspecified() || clientAddr.IsMulticast()) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"non_public_client_ip","message":"client_ip must be a publicly routable IP unless EXTPROC_RELAY_ALLOW_PRIVATE_IP=true."}`))
			return
		}

		method := strings.ToUpper(cmp.Or(strings.TrimSpace(req.Method), http.MethodGet))
		switch method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_method","message":"Unsupported HTTP method."}`))
			return
		}

		hdrs := make(map[string]string, min(len(req.Headers), relayMaxForwardHeaders)+5)
		added := 0
		for k, v := range req.Headers {
			if added >= relayMaxForwardHeaders {
				break
			}
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "" || isBlockedRelayHeader(lk) {
				continue
			}
			hdrs[lk] = strings.TrimSpace(v)
			added++
		}
		host := strings.ToLower(strings.TrimSpace(req.Host))
		if host != "" {
			hdrs["host"] = host
			hdrs[":authority"] = host
		}
		if ua := strings.TrimSpace(req.UserAgent); ua != "" {
			hdrs["user-agent"] = ua
		}
		// Isolate relayed callers into a dedicated adapter-only session hash domain ("sess:relay")
		// so a relayed visitor can never collide with or take over a direct proxy cookie session.
		// Leave VerifiedClientIP empty (with VerifiedClientIPSet=true) so an app-relayed client_ip
		// can never claim CIDR-based scanner-allowlist exemptions.
		hdrs["x-envoy-external-address"] = clientAddr.String()

		endOfStream := len(req.Body) == 0
		srv, rc, decRes := router.EvaluateHTTPHeadersWithOptions(host, method, reqPath, hdrs, endOfStream, processor.HTTPRequestOptions{
			Context:             r.Context(),
			ClientIP:            clientAddr.String(),
			ClientIPResolved:    true,
			VerifiedClientIP:    "",
			VerifiedClientIPSet: true,
			RelaySessionKey:     site + "|" + clientAddr.String(),
		})
		if decRes.BufferBody && !endOfStream {
			decRes = srv.EvaluateHTTPBody(rc, []byte(req.Body), false)
		}
		srv.ReleaseStreamInflight(rc)

		if decRes.Action == processor.HTTPActionImmediate && decRes.Immediate != nil && decRes.Immediate.StatusCode != http.StatusMisdirectedRequest {
			outHdrs := make(map[string]string, len(decRes.Immediate.Headers))
			for hk, hv := range decRes.Immediate.Headers {
				lhk := strings.ToLower(hk)
				// Never leak internal defense/proxy headers or cookies through a customer PaaS app.
				if strings.HasPrefix(lhk, "x-defense-") || strings.HasPrefix(lhk, "x-decoy-") || lhk == "set-cookie" || lhk == "connection" || lhk == "transfer-encoding" {
					continue
				}
				outHdrs[lhk] = hv
			}
			w.Header().Set(relayResultHeader, "hit")
			w.WriteHeader(http.StatusOK)
			outResp := relayResponse{
				Result:  "hit",
				Status:  cmp.Or(decRes.Immediate.StatusCode, http.StatusOK),
				Headers: outHdrs,
			}
			if utf8.Valid(decRes.Immediate.Body) {
				outResp.Body = string(decRes.Immediate.Body)
			} else {
				outResp.BodyBase64 = base64.StdEncoding.EncodeToString(decRes.Immediate.Body)
			}
			if err := json.NewEncoder(w).Encode(outResp); err != nil {
				logger.Warn("write relay hit response failed", "err", err)
			}
			return
		}

		w.Header().Set(relayResultHeader, "miss")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"result":"miss"}`))
	}
}

func newDedicatedRelayServer(addr string, router *processor.Router, cfg relayConfig, logger *slog.Logger) (net.Listener, *http.Server, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, nil, nil
	}
	if len(cfg.secret) == 0 {
		return nil, nil, errors.New("dedicated relay listener requires EXTPROC_RELAY_SECRET or EXTPROC_RELAY_SECRET_FILE (>= 32 chars)")
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen relay %q: %w", addr, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /_extproc/relay", newRelayHandler(router, cfg, logger))
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 15,
	}
	return lis, srv, nil
}

func verifyRelaySignature(headerVal string, secret, rawBody []byte, now time.Time) error {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		return errors.New("missing X-Chicane-Relay-Auth header")
	}
	parts := strings.Split(trimmed, ";")
	if len(parts) != 3 || strings.TrimSpace(parts[0]) != "v1" {
		return errors.New("X-Chicane-Relay-Auth must use format v1;ts=<unix>;sig=<hex>")
	}
	tsK, tsV, okTS := strings.Cut(strings.TrimSpace(parts[1]), "=")
	sigK, sigV, okSig := strings.Cut(strings.TrimSpace(parts[2]), "=")
	if !okTS || tsK != "ts" || !okSig || sigK != "sig" {
		return errors.New("X-Chicane-Relay-Auth missing ts or sig parameter")
	}
	tsSec, err := strconv.ParseInt(tsV, 10, 64)
	if err != nil {
		return errors.New("invalid relay auth timestamp")
	}
	skew := now.Unix() - tsSec
	if skew < -relayMaxSkewSeconds || skew > relayMaxSkewSeconds {
		return errors.New("relay auth timestamp outside allowed 60s skew window")
	}
	gotSig, err := hex.DecodeString(sigV)
	if err != nil || len(gotSig) != sha256.Size {
		return errors.New("invalid relay auth hex signature")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("v1:"))
	_, _ = mac.Write([]byte(tsV))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write(rawBody)
	expected := mac.Sum(nil)
	if !hmac.Equal(gotSig, expected) {
		return errors.New("relay auth signature mismatch")
	}
	return nil
}

func isPrintableRelayPath(p string) bool {
	for i := range len(p) {
		if p[i] < 0x21 || p[i] > 0x7e {
			return false
		}
	}
	return true
}

func isBlockedRelayHeader(lk string) bool {
	switch lk {
	case "host", ":authority", "cookie", "x-real-ip", "x-forwarded-for", "x-forwarded-proto",
		"x-forwarded-host", "forwarded", "true-client-ip", "cf-connecting-ip", "x-ja4", "x-tls-ja4":
		return true
	}
	for _, pfx := range []string{"x-envoy-", "x-kya-", "x-chicane-", "x-defense-", "x-decoy-", "x-guard-", "cloudfront-"} {
		if strings.HasPrefix(lk, pfx) {
			return true
		}
	}
	return false
}
