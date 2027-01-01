# Guided setup

Guided setup watches traffic to your app while Chicane runs in observe mode and proposes a policy for it. You review the proposal in the dashboard, choose what to keep, and approve it. Chicane then gives you a policy file and the command that starts protection.

## Run it

Start the proxy with `--setup`:

```bash
chicane proxy --upstream http://127.0.0.1:3000 --setup --setup-out chicane-policy.yaml --ui-no-auth
```

Open `http://127.0.0.1:9090/ui` and follow the Guided setup link, or go straight to `http://127.0.0.1:9090/ui/setup`. Then use your app through the proxy. Sign in, browse, and change some data. The page updates every few seconds as traffic arrives. A longer observation period, ideally covering a normal day of use, gives a better proposal.

| Flag | Meaning |
| --- | --- |
| `--setup` | Turns learning on. It is off by default because it keeps route paths in memory, which the regular activity feed hides. |
| `--setup-out FILE` | Optional. The file that approval writes. It must end in `.yaml` or `.yml` and must not exist yet. Without this flag the page offers the policy as a download. |

The setup page uses the same access rules as the dashboard. Set `EXTPROC_ADMIN_TOKEN` and enter it when asked, or pass `--ui-no-auth` when the admin listener is bound to a loopback address.

`--setup` works only in observe mode with a single policy, and it always builds on the built-in starter policy. Chicane refuses to start if you combine it with another mode, with `EXTRA_POLICY_PATHS`, or with your own policy in `--policy` or `POLICY_PATH`. When `--setup` is on and you name no policy, Chicane uses the starter policy even if the bundled demo policy is present on disk.

## What it learns

### Session cookie

Chicane looks at the cookies your app sets and the cookies clients send on successful requests. It ranks them by known framework names such as `sessionid`, `JSESSIONID`, `PHPSESSID`, `connect.sid`, `laravel_session` and `ASP.NET_SessionId`, by words in the name, by the HttpOnly flag, and by how many distinct values and clients it saw. Chicane ignores analytics, consent, CSRF, load balancer and CDN cookies.

You can pick another candidate or type a name. If no likely cookie turns up, the policy keeps the default `session_id` and Chicane tells visitors apart by IP address and browser.

When most write requests carry an `Authorization` or `X-API-Key` header and no session cookie, Chicane proposes `session.credential_header` for that header. On its own this setting changes little. Chicane follows the credential when you add [rules](getting-started.md#4-add-rules-for-your-app) with `quarantine: credential`, or turn on [`phantom_origin`](getting-started.md#8-turn-on-phantom-mode-optional) by hand.

### Write routes

Each `POST`, `PUT`, `PATCH` and `DELETE` route that your app answered with a 2xx or 3xx status becomes a candidate for `routing.protected_writes`. Chicane replaces numbers, UUIDs and token-like path segments with `{id}`, so `/api/orders/17` and `/api/orders/18` turn into `/api/orders/{id}`. Every entry sets `require_form_render: false` so that API clients keep working. GraphQL endpoints also get `graphql_mutations_only: true`.

In shadow mode, a visitor who has opened a decoy gets a fake confirmation on these routes and the request never reaches your app. Other visitors reach your app as usual.

Chicane lists some routes but leaves them unchecked: sign-in and sign-out, health checks, webhooks and callbacks, telemetry and analytics, uploads, streaming, and search-style queries. It also leaves a templated route unchecked when it would cover one of those.

Chicane leaves out routes that received a request body larger than 64 KiB. Chicane rejects bodies over that size on protected routes, for every visitor. Keep this limit in mind before you protect a route that sometimes receives large uploads.

### Decoys

Chicane proposes decoys on paths that your app answered with 404. A 403 counts only for hidden files such as `/.env` and `/.git/config`, because on other paths it usually means the route exists and needs permission. Known targets include `/.env` variants, `/.git/`, `/wp-login.php`, `/phpmyadmin`, `/actuator/`, `/config.json`, backup files, `/openapi.json`, `/swagger.json` and `/server-status`. A known target needs at least two requests. Targets of the same kind share one decoy. If visitors mostly reach a known target through links on your own site, it starts unchecked.

Other missing paths appear only after five requests from at least two clients, and they start unchecked. Chicane skips paths that visitors mostly reach through links on your own site. It also skips common missing files such as favicons, images, fonts, source maps and `/.well-known/`.

Each decoy gets content that fits its path, for example a secrets file, a git config, a backup listing, an admin console notice or a JSON config. Decoys never ask for a password. Every new decoy contains a canary token and a link to the labyrinth, the fake API whose pages never end. Chicane builds host names inside new decoys from your own host, or uses the reserved `.internal` suffix when your host is `localhost` or an IP address.

Chicane also proposes one hidden link. It adds a `response_breadcrumbs` entry that puts a `Link` header on the responses of a busy page. The header points to a decoy, which in turn points to the labyrinth. The page content and its caching stay as they are. The built-in `/.env` decoy also gets a link to the labyrinth.

Chicane never proposes a decoy on a path your app has served or answered with another error such as 401 or 405, or on a path that fits a learned route template. If a built-in decoy sits on such a path, Chicane proposes removing it. If your app first serves that path while you review, approval asks you to check the list again. In that case it moves the built-in labyrinth to a free path.

Some apps, often single-page apps, answer 200 for every path. Chicane warns you when it sees this, because it can't tell probes from real pages.

### Host

Chicane fills in the host name it saw most often on successful requests. You can edit it.

### Phantom mode

Phantom mode sends a flagged visitor to a fully fake site. You can turn it on when Chicane has detected a session cookie. This sets `phantom_origin` with `auto_on_taint` and is off by default. If Chicane flags a real user by mistake, that user also sees only the fake site for 30 minutes.

## What it stores

Guided setup keeps these in memory:

- Cookie names, whether they were HttpOnly, and how often they appeared.
- Route templates, missing paths, and request counts.
- Host names and request counts.
- A few flags per route, such as whether it received uploads or large bodies.
- Salted hashes of cookie values and of each client's IP address and User-Agent. Chicane uses them only to count distinct values and clients. The salt is random for each process.

It doesn't store query strings, request or response bodies, header values, cookie values or raw IP addresses. Before storing a path, Chicane replaces segments that look like email addresses, tokens or long random strings with `{id}`. It can keep readable words in paths, such as a username in `/users/alice`, so check the preview before you share the file.

In learned paths, cookie names and host names, Chicane accepts only letters, digits and a few safe punctuation characters.

## Approve and go live

1. Review each group and adjust the checkboxes. The preview shows the exact policy.
2. Select Approve. Chicane validates the policy and writes it to the `--setup-out` file with owner-only permissions, or offers it as a download.
3. Stop Chicane.
4. Run the command on the page. It looks like this:

```bash
export EXTPROC_HASH_SALT="$(openssl rand -hex 32)"
chicane proxy --upstream http://127.0.0.1:3000 --listen :8080 --admin 127.0.0.1:9090 --policy chicane-policy.yaml --mode shadow --ui-no-auth
```

Save the value of `EXTPROC_HASH_SALT` somewhere safe and reuse it on later restarts. If `EXTPROC_HASH_SALT` or `EXTPROC_HASH_SALT_FILE` was already set when setup started, the command leaves that line out so you keep your existing value. Carry over any other environment variables your deployment uses.

Approval doesn't change the running proxy. You can approve again to replace a file that the same process wrote. Chicane won't overwrite a file it didn't write or one you edited afterwards.

You can check the file yourself with `chicane validate-policy chicane-policy.yaml`. Before you expose it to real traffic, [add rules](getting-started.md#4-add-rules-for-your-app) and [watch what they match](getting-started.md#6-watch-real-traffic) in observe mode.

## API

The page uses these endpoints on the admin listener.

| Endpoint | Purpose |
| --- | --- |
| `GET /_extproc/setup` | Returns the current proposals and a `plan` id. |
| `POST /_extproc/setup/preview` | Returns the policy YAML for a selection. |
| `POST /_extproc/setup/approve` | Writes or returns the policy and the restart command. |

Both POST endpoints take a JSON body of up to 32 KiB:

```json
{"plan": "<id>", "proposals": ["write-0123456789ab"], "cookie_name": "sessionid", "host": "app.example.com"}
```

All fields are optional. `credential_header` accepts `authorization` or `x-api-key` in place of `cookie_name`. The server builds the policy itself and accepts no YAML from the client. Send `Content-Type: application/json` and `X-Chicane-Setup: 1`. With `--ui-no-auth`, the `Origin` header must also match the admin address, including the port.

## Limits

- Chicane keeps what it learns in memory and loses it on restart.
- Guided setup works only with `chicane proxy`.
- It can't extend an existing policy file.
- It writes no `rules`, so the generated policy flags only visitors who open a decoy. Add rules by hand after approval.
- It only knows the routes it has seen. A rarely used page that received no traffic during learning can end up behind a decoy, and a rarely used write route stays unprotected.
- It tracks up to 64 cookie names, 256 write routes, 4,096 served routes, 1,024 missing paths and 32 host names. Distinct counts stop at 32. It ignores routes longer than 160 characters or deeper than 10 segments.
- It proposes at most 50 recommended write routes, 15 unchecked write routes, and up to 17 decoys.
- Chicane tells clients apart by IP address and User-Agent, so it counts users behind one address with the same browser once.
- Anyone who can send traffic to your app during learning can influence the proposals. Review them before you approve.
