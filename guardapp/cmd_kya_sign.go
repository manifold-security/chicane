package guardapp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/manifold-security/chicane/processor"
)

type kyaSignCmd struct {
	Policy    string `name:"policy" required:"" help:"Target policy name / audience (e.g. saas-scanner-example or marketing-site-example)."`
	KeyID     string `name:"key-id" required:"" help:"KYA key identifier matching EXTPROC_KYA_POLICY_KEYS / EXTPROC_KYA_KEYS."`
	Principal string `name:"principal" optional:"" help:"Optional initiating human/service principal bound into the KYA v2 MAC via X-KYA-Principal."`
	Scope     string `name:"scope" optional:"" help:"Optional delegated permission scope bound into the KYA v2 MAC via X-KYA-Scope."`
	Method    string `name:"method" default:"GET" help:"HTTP request method."`
	Path      string `name:"path" default:"/" help:"Raw HTTP request path including any query string."`
	Body      string `name:"body" optional:"" help:"Optional inline request body string (prefer --body-file or '-' stdin for sensitive payloads)."`
	BodyFile  string `name:"body-file" optional:"" help:"Optional path to request body file (or '-' to read exact bytes from stdin without exposing payloads in argv)."`
	Nonce     string `name:"nonce" optional:"" help:"Optional explicit request nonce (defaults to CSPRNG nonce)."`
	Format    string `name:"format" default:"json" enum:"json,curl" help:"Output format: json or curl."`
}

func (c *kyaSignCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	return c.runWith(eff.Stdin, eff.Stdout, time.Now)
}

func (c *kyaSignCmd) runWith(in io.Reader, out io.Writer, nowFn func() time.Time) error {
	secret := os.Getenv("EXTPROC_KYA_SECRET")
	if secret == "" {
		return errors.New("EXTPROC_KYA_SECRET environment variable is required (never pass secrets via CLI flags)")
	}
	if c.Body != "" && c.BodyFile != "" {
		return errors.New("--body and --body-file are mutually exclusive")
	}
	bodyBytes := []byte(c.Body)
	if c.BodyFile != "" {
		var err error
		if c.BodyFile == "-" {
			if in == nil {
				return errors.New("stdin reader is nil for --body-file -")
			}
			bodyBytes, err = io.ReadAll(io.LimitReader(in, processor.MaxInspectBodyBytes+1))
			if err != nil {
				return fmt.Errorf("read request body from stdin: %w", err)
			}
		} else {
			f, openErr := os.Open(c.BodyFile) // #nosec G304 -- explicit operator CLI input path
			if openErr != nil {
				return fmt.Errorf("open request body file %q: %w", c.BodyFile, openErr)
			}
			bodyBytes, err = io.ReadAll(io.LimitReader(f, processor.MaxInspectBodyBytes+1))
			_ = f.Close()
			if err != nil {
				return fmt.Errorf("read request body file %q: %w", c.BodyFile, err)
			}
		}
	}
	if len(bodyBytes) > processor.MaxInspectBodyBytes {
		return fmt.Errorf("request body exceeds maximum inspectable size of %d bytes", processor.MaxInspectBodyBytes)
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	hdrs, err := processor.SignKYAV2HeadersWithDelegation(c.Policy, c.KeyID, secret, c.Method, c.Path, bodyBytes, nowFn(), c.Nonce, processor.KYADelegation{
		Principal: c.Principal,
		Scope:     c.Scope,
	})
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(hdrs)
	case "curl":
		keys := make([]string, 0, len(hdrs))
		for k := range hdrs {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			v := strings.ReplaceAll(hdrs[k], "'", `'\''`)
			parts = append(parts, fmt.Sprintf("-H '%s: %s'", k, v))
		}
		_, err := fmt.Fprintln(out, strings.Join(parts, " "))
		return err
	default:
		return fmt.Errorf("unsupported format %q: expected json or curl", c.Format)
	}
}
