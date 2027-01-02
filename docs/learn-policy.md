# Learn a policy from traffic

`chicane proxy --learn` watches traffic to your app in observe mode and writes a draft policy for it. You review the file, edit it, and restart Chicane with it.

## Run it

```bash
chicane proxy --upstream http://127.0.0.1:3000 --learn chicane-policy.yaml
```

Use your app through the proxy. Sign in, browse, and change some data. Chicane creates the file once traffic arrives and updates it every five seconds when it learns something new. A longer observation period, ideally covering a normal day of use, gives a better draft.

Stop Chicane with Ctrl-C or `SIGTERM` when you're done. It saves the latest draft and prints a summary with the command that starts protection.

The file name must end in `.yaml` or `.yml`, and the file must not exist yet. Chicane creates it with owner-only permissions. If you edit or delete the file while Chicane is still learning, Chicane stops updating it and leaves your version alone. If no traffic arrives, Chicane writes no file. If Chicane can no longer build or save a safe draft, it removes the outdated one and tries again after more traffic arrives.

`--learn` works only in observe mode with a single policy, and it always builds on the built-in starter policy. Chicane refuses to start if you combine it with another mode, with `EXTRA_POLICY_PATHS`, or with your own policy in `--policy` or `POLICY_PATH`. With `--learn`, Chicane uses the starter policy even if the bundled demo policy is present on disk.

Comments in the file explain why each entry is there. Entries that Chicane considered and left out are listed at the end of the file and in the summary.

## What it learns

### Session cookie

Chicane looks at the cookies your app sets and the cookies clients send on successful requests. It ranks them by known framework names such as `sessionid`, `JSESSIONID`, `PHPSESSID`, `connect.sid`, `laravel_session` and `ASP.NET_SessionId`, by words in the name, by the HttpOnly flag, and by how many distinct values and clients it saw. Chicane ignores analytics, consent, CSRF, load balancer and CDN cookies.

A comment lists the other cookies it saw, in case you want a different one. If no likely cookie turns up, the policy keeps the default `session_id` and Chicane tells visitors apart by IP address and browser.

When most write requests carry an `Authorization` or `X-API-Key` header and no session cookie, Chicane sets `session.credential_header` for that header. On its own this setting changes little. Chicane follows the credential when you add [rules](getting-started.md#4-add-rules-for-your-app) with `quarantine: credential`, or turn on [`phantom_origin`](getting-started.md#8-turn-on-phantom-mode-optional) by hand.

### Write routes

Each `POST`, `PUT`, `PATCH` and `DELETE` route that your app answered with a 2xx or 3xx status is added to `routing.protected_writes`. Chicane replaces numbers, UUIDs and token-like path segments with `{id}`, so `/api/orders/17` and `/api/orders/18` turn into `/api/orders/{id}`. Every entry sets `require_form_render: false` so that API clients keep working. GraphQL endpoints also get `graphql_mutations_only: true`.

In shadow mode, a visitor who has opened a decoy gets a fake confirmation on these routes and the request never reaches your app. Other visitors reach your app as usual.

Chicane leaves some routes out: sign-in and sign-out, health checks, webhooks and callbacks, telemetry and analytics, uploads, streaming, and search-style queries. It also leaves out a templated route when it would cover one of those.

Chicane leaves out routes that received a request body larger than 64 KiB. Chicane rejects bodies over that size on protected routes, for every visitor. Keep this limit in mind before you protect a route that sometimes receives large uploads.

### Decoys

Chicane adds decoys on paths that your app answered with 404. A 403 counts only for hidden files such as `/.env` and `/.git/config`, because on other paths it usually means the route exists and needs permission. Known targets include `/.env` variants, `/.git/`, `/wp-login.php`, `/phpmyadmin`, `/actuator/`, `/config.json`, backup files, `/openapi.json`, `/swagger.json` and `/server-status`. A known target needs at least two requests. Targets of the same kind share one decoy. Chicane leaves out a known target that visitors mostly reach through links on your own site, and common paths such as `/admin` that real visitors sometimes type.

Other missing paths are never added. After five requests from at least two clients, Chicane lists them as possible decoys. Chicane skips paths that visitors mostly reach through links on your own site. It also skips common missing files such as favicons, images, fonts, source maps and `/.well-known/`.

Each decoy gets content that fits its path, for example a secrets file, a git config, a backup listing, an admin console notice or a JSON config. Decoys never ask for a password. Every new decoy contains a canary token and a link to the labyrinth, the fake API whose pages never end. Chicane builds host names inside new decoys from your own host, or uses the reserved `.internal` suffix when your host is `localhost` or an IP address.

Chicane also adds one hidden link. It adds a `response_breadcrumbs` entry that puts a `Link` header on the responses of a busy page. The header points to a decoy, which in turn points to the labyrinth. The page content and its caching stay as they are. The built-in `/.env` decoy also gets a link to the labyrinth.

Chicane never adds a decoy on a path your app has served or answered with another error such as 401 or 405, or on a path that fits a learned route template. If a built-in decoy sits on such a path, Chicane removes it. It moves the built-in labyrinth to a free path, because Chicane needs one.

Some apps, often single-page apps, answer 200 for every path. Chicane warns you when it sees this, because it can't tell probes from real pages. In that case it keeps a built-in decoy such as `/.env` when the page there looks like the fallback page, and still moves the labyrinth.

### Host

Chicane fills in the host name it saw most often on successful requests.

### Phantom mode

Phantom mode sends a flagged visitor to a fully fake site. When Chicane has detected a session cookie, the file ends with a commented-out `phantom_origin` block that sets `auto_on_taint`. Uncomment it to turn phantom mode on. If Chicane flags a real user by mistake, that user also sees only the fake site for 30 minutes.

## What it stores

While learning, Chicane keeps these in memory:

- Cookie names, whether they were HttpOnly, and how often they appeared.
- Route templates, missing paths, and request counts.
- Host names and request counts.
- A few flags per route, such as whether it received uploads or large bodies.
- Salted hashes of cookie values and of each client's IP address and User-Agent. Chicane uses them only to count distinct values and clients. The salt is random for each process.

It doesn't store query strings, request or response bodies, header values, cookie values or raw IP addresses. Before storing a path, Chicane replaces segments that look like email addresses, tokens or long random strings with `{id}`. It can keep readable words in paths, such as a username in `/users/alice`, so check the file before you share it.

In learned paths, cookie names and host names, Chicane accepts only letters, digits and a few safe punctuation characters.

## Review and go live

1. Read the file. Remove routes and decoys you don't want, and add any left-out entry you do want.
2. [Add rules](getting-started.md#4-add-rules-for-your-app) for your app.
3. Check the file with `chicane validate-policy chicane-policy.yaml`.
4. Before you expose it to real traffic, [watch what it matches](getting-started.md#6-watch-real-traffic) in observe mode.
5. Run the command from the summary. It looks like this:

```bash
export EXTPROC_HASH_SALT="$(openssl rand -hex 32)"
chicane proxy --upstream http://127.0.0.1:3000 --listen :8080 --admin 127.0.0.1:9090 --policy chicane-policy.yaml --mode shadow
```

Save the value of `EXTPROC_HASH_SALT` somewhere safe and reuse it on later restarts. If `EXTPROC_HASH_SALT` or `EXTPROC_HASH_SALT_FILE` was already set when learning started, the command leaves that line out so you keep your existing value. If that value is too short for shadow mode, the summary warns you. Carry over any other environment variables your deployment uses.

## Limits

- Chicane can't resume learning. The draft survives a restart, but a new run starts over in a new file.
- `--learn` works only with `chicane proxy`.
- It can't extend an existing policy file.
- It writes no `rules`, so the generated policy flags only visitors who open a decoy. Add rules by hand afterwards.
- It only knows the routes it has seen. A rarely used page that received no traffic during learning can end up behind a decoy, and a rarely used write route stays unprotected.
- It tracks up to 64 cookie names, 256 write routes, 4,096 served routes, 1,024 missing paths and 32 host names. Distinct counts stop at 32. It ignores routes longer than 160 characters or deeper than 10 segments.
- It adds at most 50 write routes and 12 decoys. It lists up to 15 left-out write routes and 5 possible decoys.
- Chicane tells clients apart by IP address and User-Agent, so it counts users behind one address with the same browser once.
- Anyone who can send traffic to your app during learning can influence the draft. Review it before you use it.
