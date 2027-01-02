# Getting started

Chicane protects the routes you tell it about. Without a policy file it watches three built-in decoys and leaves every real route alone. To get fake confirmations and fake data on your own app, you give Chicane a policy file that names your session cookie, the routes to protect and the requests that look like attacks.

The steps below use `chicane proxy` on one machine. The same policy works with Docker, Envoy and Kubernetes, which the [deployment guides](deployment-guides.md) cover.

## 1. Install Chicane

You need [Go](https://go.dev/dl/) 1.27 or newer.

```bash
go install github.com/manifold-security/chicane/cmd/chicane@main
export PATH="$PATH:$(go env GOPATH)/bin"
chicane --version
```

To look around first, run `chicane demo --open`. It starts a sample app and attacks it.

If you have an NGINX, Apache or Cloudflare access log, run `chicane check-log access.log`. It [shows who asked for decoy paths](deployment-guides.md#check-your-logs-first-chicane-check-log) and what they did next.

## 2. Let Chicane draft a policy

Start Chicane in front of your app with `--learn`. In this mode it only watches and changes nothing:

```bash
chicane proxy --upstream http://127.0.0.1:3000 \
  --listen 127.0.0.1:8080 \
  --learn chicane-policy.yaml
```

Send traffic to port `8080`. Use your app the way a customer would: sign in, browse, and submit the forms and API calls you care about. On a live site, a day of traffic also shows which paths scanners ask for.

Chicane writes `chicane-policy.yaml` with your session cookie, the write routes to protect and decoys for paths that scanners probe. It keeps the file current while traffic arrives. Press Ctrl-C when you're done to see a summary, then delete anything in the file you don't want. [Learn a policy from traffic](learn-policy.md) explains what Chicane records.

If you have an OpenAPI spec, `chicane scaffold-policy --openapi spec.yaml --out chicane-policy.yaml` drafts a policy without traffic. Check `session.cookie_name` in the result, because it defaults to `session_id`.

## 3. Review the policy

Here is a complete policy for an imaginary shop. Save it as `chicane-policy.yaml` if you'd rather start by hand.

```yaml
name: my-app
hosts:
  - app.example.com

session:
  cookie_name: sessionid

routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/orders
      action: create_order
      require_form_render: false
    - method: PATCH
      path: /api/orders/{id}
      action: update_order
      require_form_render: false
    - method: POST
      path: /api/account
      action: update_account
      require_form_render: false

rules:
  - id: account-role-change
    action: shadow
    quarantine: session
    when: 'method == "POST" && path == "/api/account" && hasBodyField(body_fields, "role")'
  - id: export-everything
    action: shadow
    quarantine: session
    when: 'method == "GET" && path == "/api/export" && decoded_query.lowerAscii().contains("all=true")'

decoys:
  - id: env-file
    type: text_template
    read_only: true
    paths:
      - /.env
      - /.env.production
    content_type: text/plain; charset=utf-8
    body: |
      APP_ENV=production
      INTERNAL_API_KEY=svc_{{canary_token}}
      INTERNAL_EXPORT_URL=/api/internal/export

  - id: internal-export
    type: paginated_labyrinth
    paths:
      - /api/internal/export
    labyrinth:
      hop_paths:
        - /api/internal/export
        - /api/internal/archive
      page_size: 5
      omit_cursor_header: true

  - id: fake-order
    type: stateful_shadow_crud
    paths:
      - /api/orders
    write_methods: [POST]
    allow_get_readback: false
    confirmation_prefix: ORD-
    persist_fields: [item, quantity]
    success_status: 201

  - id: fake-export
    type: stateful_shadow_crud
    paths:
      - /api/export
    allow_get_readback: true
    default_get:
      orders:
        - id: ORD-10482
          item: desk-lamp
          quantity: 2
```

### Name your host and session cookie

Put your public hostname under `hosts`. Chicane builds the domains inside some decoys from it. Without a public hostname, those decoys use `corp.internal`. With a single policy, requests for other hostnames still use that policy.

`session.cookie_name` is how Chicane tells visitors apart. Find it in your browser's developer tools under cookies, for example `sessionid` in Django, `connect.sid` in Express or `JSESSIONID` in Java. If the name is wrong, Chicane falls back to the IP address and browser type. It then either loses track of a flagged visitor or treats several visitors as one.

For APIs that use tokens, add `session.credential_header: authorization` (or `x-api-key`) and use `quarantine: credential` on rules. In plain `shadow` mode a decoy hit doesn't carry over to that token. [Phantom mode](#8-turn-on-phantom-mode-optional) does carry it over.

### Choose the routes to protect

List the routes that change something under `routing.protected_writes`. `{id}` matches one path segment. Normal visitors reach your app as usual. A flagged visitor gets a fake confirmation such as `{"confirmation_id":"PROD-158e9b1691","status":"saved"}`, and your app never sees the request.

- Set `require_form_render: false` unless you want the check described [below](#require-a-page-load-before-writes). It defaults to `true`.
- Routes you don't list stay open to flagged visitors in `shadow` mode.
- Leave out sign-in, sign-out, webhooks from other services, and file uploads. In `shadow` mode Chicane rejects bodies over 64 KiB on protected routes with `413`, for every visitor.
- Fake confirmations are JSON. They suit API calls better than classic HTML form posts.
- For a GraphQL endpoint, add `graphql_mutations_only: true` so that read-only queries pass.

### Place decoys

A decoy is a path your app doesn't serve and your users never open. Opening one flags the visitor's session for about 30 minutes. Mention your other decoys inside the first one, as the `/.env` file above does, so that attackers find them.

`{{canary_token}}` becomes a different value for each visitor. If that value comes back in a later request, Chicane flags the sender too, even from a new session.

Check that your app really returns `404` on each decoy path. In `shadow` mode the decoy replaces whatever your app would have served there. Ready-made sets for common frameworks are in [`policies/packs/`](../policies/packs/README.md).

## 4. Add rules for your app

Decoys catch visitors who go looking for secrets. Rules catch misuse of your real routes. In our [benchmark](attacker-lab-benchmark.md), a rule was the first thing to fire in most attacks. `--learn` doesn't write rules. You know which requests your app should never receive.

Good rules describe something your own frontend never sends:

- a field users can't set, such as `role`, `is_admin` or `price`
- an export or listing option reserved for staff
- a debug or legacy header your app still accepts
- an internal hostname in a URL your server will fetch

```yaml
rules:
  - id: account-role-change
    action: shadow
    quarantine: session
    when: 'method == "POST" && path == "/api/account" && hasBodyField(body_fields, "role")'
```

Without `quarantine`, a rule affects only the matching request, and the attacker's next attempt reaches your app if the rule misses it. With `quarantine: session`, the session stays flagged. Use it only on rules that a real user can't trigger, including by following a link on your own site.

When you write rules:

- `body_fields` works on protected routes and reads JSON, URL-encoded forms and multipart form fields. It also reads [common variations](configuration-and-integrations.md#4-policies-rules-and-decoys) such as UTF-16 JSON or form data sent as `text/plain`. It unpacks `gzip` and `deflate` bodies, but no other compression. Have your app reject content types and encodings it doesn't expect. Keep enforcing permissions in the app itself.
- Match query values with `decoded_query`.
- A `shadow` rule on a `GET` route needs a fake answer for that route, as `fake-export` provides above. Without one, and without the route in `protected_writes`, the request goes through to your app.
- Start a new rule with `action: observe` to see how often it matches before it does anything. Remove `quarantine` while it's in that state.

The [configuration reference](configuration-and-integrations.md#4-policies-rules-and-decoys) lists every variable and function.

### Make fake answers believable

Add a `stateful_shadow_crud` decoy on a protected route to control the confirmation's prefix, status code and echoed fields. For reads, `default_get` sets the fake data. Keep the two consistent. In our tests, attackers who got a success message and then saw unchanged data elsewhere kept digging.

### Require a page load before writes

With `require_form_render: true`, Chicane expects the session to have loaded one of the pages in `routing.form_render_routes` before it writes. A write without that gets a `422` challenge. This suits browser forms. It breaks mobile apps, API clients and pages served from a CDN cache, and `observe` mode doesn't report which writes it would have stopped.

## 5. Check the policy offline

```bash
chicane validate-policy chicane-policy.yaml
chicane verify-cutoff chicane-policy.yaml
chicane audit-stealth chicane-policy.yaml
```

`validate-policy` catches mistakes in the file. `verify-cutoff` plays an attacker and a normal user against the policy in memory and confirms that only the attacker is diverted. `audit-stealth` looks for details that give decoys away.

## 6. Watch real traffic

```bash
chicane proxy --upstream http://127.0.0.1:3000 \
  --listen 127.0.0.1:8080 \
  --policy chicane-policy.yaml \
  --ui-no-auth
```

`--ui-no-auth` opens the dashboard without a token to anyone on the same machine. On a shared or production host, leave it out and set `EXTPROC_ADMIN_TOKEN` to a random value instead.

`observe` is the default mode. Chicane logs what it would have done and forwards everything unchanged. Leave it running through a normal busy period, then look at the counters:

```bash
curl -s http://127.0.0.1:9090/_extproc/stats
```

| Counter | Meaning |
| --- | --- |
| `canary_intercepts` | Requests for a decoy path |
| `cel_rule_matches` | Requests that matched one of your rules |
| `oversized_bodies` | Writes over 64 KiB on protected routes, which `shadow` mode would reject |

Each match also appears in Chicane's log with `defense.action` set to `canary_hit` or `cel_rule_matched`, and `defense.rule_id` naming the decoy or rule. If real users show up there, fix the rule or move the decoy. Add your own security scanners to [`scanner_allowlist`](deployment-guides.md#allowlisting-customer-security-scanners-and-pentests-scanner_allowlist).

## 7. Turn on protection

Create a secret and keep it. Chicane uses it to recognize sessions and its own fake tokens.

```bash
export EXTPROC_HASH_SALT="$(openssl rand -hex 32)"

chicane proxy --upstream http://127.0.0.1:3000 \
  --listen 127.0.0.1:8080 \
  --policy chicane-policy.yaml \
  --mode shadow
```

For a quick local trial you can pass `--ephemeral-secrets` in place of the secret. If you want to serve decoys before touching real routes, use `--mode decoy_alert` first.

Test it with a made-up session, using your own cookie name and routes:

```bash
# Fetch a decoy. This flags the test session.
curl -s -b 'sessionid=test-attacker-1' http://127.0.0.1:8080/.env

# The same session now gets a fake confirmation.
curl -si -b 'sessionid=test-attacker-1' \
  -H 'Content-Type: application/json' \
  -d '{"item":"lamp","quantity":1}' \
  http://127.0.0.1:8080/api/orders
```

Then use the app normally in a browser and confirm that your changes are saved. Avoid opening decoy paths in that browser. `chicane sim` sends only `GET` requests by default. They still open decoy paths and can set off your alerts. Add `--allow-writes` to include its test writes. Some of those can reach your app, so use that flag only for the demo and staging.

Chicane reads the policy at startup. Restart it after each change. To roll back, restart without `--mode shadow`.

## 8. Turn on phantom mode (optional)

In `shadow` mode a flagged visitor can still read any route you haven't covered. Phantom mode cuts that visitor off from the whole app. Add this to the policy and keep running in `shadow` mode:

```yaml
phantom_origin:
  enabled: true
  auto_on_taint: true
  site_name: My App
  ttl_seconds: 1800
```

With `auto_on_taint: true`, opening a decoy, reusing a fake token, or matching a rule with `quarantine: session` moves that session into the fake site. To choose rule by rule, leave `auto_on_taint` off and set `quarantine: phantom` on the rules you trust.

Inside the fake site:

- Decoys, protected writes and `stateful_shadow_crud` routes keep answering.
- `/`, `/login`, `/signin`, `/portal` and `/dashboard` show a generic page. Supply your own HTML in `landing_html` so it resembles your app.
- Signing in at `/login` or `/signin` fails, and every other path returns `404`.

The cutoff lasts `ttl_seconds` (30 minutes by default, up to 24 hours) and applies to one session cookie or API token. It never applies to an IP address alone, so other people on the same network are unaffected. It also means a visitor without that cookie isn't cut off, and an attacker who signs in again starts fresh.

A real user caught by mistake loses access to your app until the cutoff expires or they clear their cookies. Run `shadow` mode for a while and review what it flagged before you enable this. `phantom_origin_hits` in `/_extproc/stats` counts the requests served this way.

## 9. Put it in production

`chicane proxy` speaks plain HTTP. Put it behind the server or load balancer that handles HTTPS, and make sure visitors can't reach your app directly.

Behind another proxy, every request appears to come from that proxy's address. Have the front proxy pass the visitor's address in `X-Envoy-External-Address`, overwriting any value the visitor sent, and start Chicane with `PROXY_TRUSTED_PROXY=true`. Leave `session.trusted_xff_hops` at `0`.

Caddy:

```caddy
app.example.com {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Envoy-External-Address {remote_host}
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
        header_up -X-JA4
        header_up -X-TLS-JA4
    }
}
```

NGINX:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Envoy-External-Address $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-JA4 "";
    proxy_set_header X-TLS-JA4 "";
}
```

If a CDN sits in front of that server, configure the server to restore the visitor's address first. Only set `PROXY_TRUSTED_PROXY=true` when Chicane is reachable through that proxy alone.

Before you go live:

- Store `EXTPROC_HASH_SALT` in your secret manager. Every replica needs the same value.
- Set `EXTPROC_ADMIN_TOKEN` and keep port `9090` private. Reach the dashboard through an SSH tunnel: `ssh -L 9090:127.0.0.1:9090 your-server`.
- Set `PROXY_PRESERVE_HOST=true` if your app needs the original `Host` header.
- Send Chicane's logs to your log storage. The dashboard keeps only recent activity in memory. To get alerts, set [`EXTPROC_INTEL_WEBHOOK_URL`](configuration-and-integrations.md#attacker-intel-_extprocintel-chicane-export-intel).
- If you run more than one replica, add [Valkey or Redis](configuration-and-integrations.md#valkey--redis-and-shared-decision-bus) so they share flagged sessions.

The [deployment guides](deployment-guides.md#1-standalone-http-reverse-proxy-chicane-proxy) have systemd, Docker and Helm examples.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Chicane exits asking for `--policy` | Every mode except `observe` needs a policy file, unless you pass `--ephemeral-secrets` |
| Chicane exits mentioning `EXTPROC_HASH_SALT` | Set a secret of at least 32 characters |
| The dashboard asks for a token | Pass `--ui-no-auth` locally, or paste your `EXTPROC_ADMIN_TOKEN` |
| A flagged visitor's writes still reach the app | The route or method isn't in `protected_writes`, or `session.cookie_name` is wrong |
| A real user was trapped | They opened a decoy path. [Allow them from the dashboard](deployment-guides.md#stop-trapping-or-allow-a-visitor), then remove that path from the policy |
| Real users get `422` with `idempotency_key_required` | A protected route is missing `require_form_render: false` |
| Uploads fail with `413` | Remove that route from `protected_writes` |
| A rule on `body_fields` never matches | The route isn't in `protected_writes`, the body uses a compression other than `gzip` or `deflate`, or it isn't JSON or a form |
| Startup warns about a fallback domain | Add your public hostname under `hosts`. Until then, decoys use `corp.internal` |
