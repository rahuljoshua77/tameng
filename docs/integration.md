# Connect an existing application

Tameng is a reverse proxy, so it works with any backend that speaks HTTP, in any language. You change one line in front of the application. One optional header lets Tameng protect records that belong to somebody.

```mermaid
flowchart LR
    V([Visitors]) --> P[nginx, load balancer or CDN]
    P -->|was: application| T[Tameng :8080]
    T --> A([Your application :3000])
    O([Operator]) -.-> D[Dashboard :9797]
    T --- D
```

The dashboard has the same steps under **Connect**. It fills in your real addresses and shows which steps are done, based on the traffic it sees.

![The Connect page: seven steps with their state and ready-made configuration](images/connect.png)

## 1. Send the traffic through Tameng

```sh
export TAMENG_UPSTREAM=http://127.0.0.1:3000   # your application
tameng check-config && tameng serve
```

It starts in observe mode: everything is forwarded, nothing is refused. Then point whatever stands in front of the application at Tameng:

<details open>
<summary>nginx</summary>

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;  # was: http://127.0.0.1:3000
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

The complete file with WebSockets and a fallback is deploy/nginx/tameng.conf.

</details>

<details>
<summary>Caddy</summary>

```caddy
www.example.com {
    reverse_proxy 127.0.0.1:8080  # was: http://127.0.0.1:3000
}
```

Caddy already passes the visitor's address on.

</details>

<details>
<summary>Apache</summary>

```apache
ProxyPreserveHost On
# was: http://127.0.0.1:3000/
ProxyPass        / http://127.0.0.1:8080/
ProxyPassReverse / http://127.0.0.1:8080/
RequestHeader set X-Forwarded-Proto "https"
```

Needs mod_proxy_http and mod_headers.

</details>

<details>
<summary>Docker Compose</summary>

```yaml
services:
  tameng:
    image: ghcr.io/rahuljoshua77/tameng:latest
    environment:
      TAMENG_UPSTREAM: http://app:3000
    ports: ["80:8080"]  # moved here from app
    volumes: ["tameng-data:/data"]
  app:
    # your application as before, without published ports
volumes:
  tameng-data:
```

The complete file is deploy/docker-compose.yml.

</details>

<details>
<summary>Kubernetes</summary>

```yaml
# 1. Set the upstream in deploy/kubernetes/tameng.json, then:
#    kubectl apply -k deploy/kubernetes
# 2. In your Ingress, change the backend:
backend:
  service:
    name: tameng  # was: your application
    port: { number: 80 }
```

Also see docs/deployment.md.

</details>

<details>
<summary>No proxy</summary>

```sh
export TAMENG_LISTEN=0.0.0.0:80
export TAMENG_UPSTREAM=http://127.0.0.1:3000
tameng serve
```

Tameng can face the internet itself. Set tls_cert and tls_key for HTTPS.

</details>

The application should no longer be reachable directly, or attackers will simply go around Tameng.

## Or let your web server ask

If the route must stay as it is, nginx, Traefik or Caddy can ask Tameng about each request and act on the answer:

```json
{ "listen": "off", "auth_listen": "127.0.0.1:9799" }
```

<details open>
<summary>nginx</summary>

```nginx
location / {
    auth_request /_tameng;
    # ... as before
}
location = /_tameng {
    internal;
    proxy_pass http://127.0.0.1:9799;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $host;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Uri "";     # these three would come from the visitor
    proxy_set_header X-Forwarded-Method "";
    proxy_set_header X-Original-URL "";
    proxy_connect_timeout 1s;
    proxy_read_timeout 3s;
    error_page 502 504 = @tameng_down;
}
location @tameng_down { return 204; }  # stay online without Tameng
```

Needs "auth_listen": "127.0.0.1:9799" in the configuration of Tameng. nginx cannot show a puzzle, so doubtful visitors are only slowed down.

</details>

<details>
<summary>Traefik</summary>

```yaml
http:
  middlewares:
    tameng:
      forwardAuth:
        address: "http://127.0.0.1:9799"
        forwardBody: true          # Traefik 3.3 or newer; without it, bodies are not inspected
        maxBodySize: 1048576       # larger requests are refused by Traefik
  routers:
    website:
      middlewares: [tameng]  # and the rest as before
```

Needs "auth_listen" in the configuration of Tameng. If Tameng is down, Traefik refuses all requests.

</details>

<details>
<summary>Caddy</summary>

```caddy
www.example.com {
    forward_auth 127.0.0.1:9799 {
        uri /
    }
    reverse_proxy http://127.0.0.1:3000
}
```

Needs "auth_listen" in the configuration of Tameng. If Tameng is down, Caddy refuses all requests.

</details>

<details>
<summary>Envoy, Istio and other gateways made of it</summary>

```yaml
http_filters:
- name: envoy.filters.http.ext_authz
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    http_service:
      server_uri: { uri: "http://tameng", cluster: tameng, timeout: 3s }
      path_prefix: /envoy                      # exactly this
    allowed_headers: { patterns: [{ safe_regex: { regex: ".*" } }] }
    with_request_body: { max_request_bytes: 262144, allow_partial_message: true }
    failure_mode_allow: true                   # stay online without Tameng
```

Needs "auth_listen" in the configuration of Tameng and a cluster `tameng` with that address. The body is inspected up to `max_request_bytes`.

</details>

<details>
<summary>Only logs</summary>

```sh
tameng watch                    # shows who attacks
sudo tameng watch -firewall     # blocks them (Linux)
# or name the logs, and keep a block list for another firewall:
tameng watch -list /var/lib/tameng/blocked.nft -format nftables /var/log/nginx/access.log journald
```

Without file names Tameng looks for the usual logs of web servers, logins and the firewall.

</details>

Tameng then sees no answers, so a leak goes unnoticed. Behind Traefik and Envoy it sees bodies as shown above, behind nginx and Caddy it does not, and an attack in a form field goes unnoticed. Use the full route where you can, or [run Tameng inside Caddy](#or-run-it-inside-the-server). Together with the [access log](logs.md) it also learns how the application answered, which is how it notices scans and guessed passwords.

The nginx example was run against nginx 1.29, also with Tameng switched off. The Traefik example was run against Traefik 3 and the one for Envoy against Envoy 1.34, both with attacks in bodies. The Caddy example follows its documentation and has not been run yet. Only your own web server may reach this port, because Tameng believes what it says about the visitor.

## Or run it inside the server

There is then no second connection and no second port, and requests and answers are inspected in full.

**In Caddy**, also in front of PHP or files:

```sh
git clone https://github.com/rahuljoshua77/tameng.git
xcaddy build --with github.com/rahuljoshua77/tameng/caddy=./tameng/caddy --with github.com/rahuljoshua77/tameng=./tameng
```

```caddy
{
    order tameng first
}
www.example.com {
    tameng {
        config /etc/tameng/tameng.json
    }
    reverse_proxy 127.0.0.1:3000
}
```

**In a Go program:**

```go
t, err := embed.New("tameng.json") // github.com/rahuljoshua77/tameng/embed
if err != nil { log.Fatal(err) }
defer t.Close()
http.ListenAndServe(":8080", t.Protect(mux))
```

The settings `listen`, `upstream`, `tls_cert` and `platform` have no meaning there. `data_dir` belongs to this one program. `t.Dashboard()` is the page for operators; serve it on a loopback address. If Tameng fails, it fails with the program around it.

nginx and Apache are written in C, so Tameng cannot run inside them. Let them ask, or put Tameng behind them.

## 2. Tell visitors apart

If a proxy, load balancer or CDN stands in front of Tameng, list its address:

```json
{ "trusted_proxies": ["127.0.0.1", "10.0.0.0/8"] }
```

Without it, all visitors seem to share one address. The dashboard warns when it sees a proxy that is not listed. Never list an address that visitors can use themselves, because Tameng believes the `X-Forwarded-For` header it sends. The proxy must also pass on the original `Host`, as the examples above do.

Your application receives the real address in `X-Forwarded-For`, the visitor's scheme in `X-Forwarded-Proto`, and `X-Request-Id` with the same reference that a refused visitor sees.

## 3. Say whose session it is

Many serious leaks are simple: a signed-in user changes a number in the URL and reads somebody else's record. Tameng learns who owns which record and refuses this, even when the application forgets to check. It only needs to know the account behind a session.

Add the response header `X-Tameng-Account` with the id of the signed-in account. Tameng removes it before the visitor sees it, and stores only a pseudonym.

<details open>
<summary>Express</summary>

```js
// after the middleware that sets req.user
app.use((req, res, next) => {
  if (req.user) res.set('X-Tameng-Account', String(req.user.id));
  next();
});
```

</details>

<details>
<summary>Laravel</summary>

```php
// app/Http/Middleware/TamengAccount.php, added to the web and api groups
public function handle($request, Closure $next)
{
    $response = $next($request);
    if ($user = $request->user()) {
        $response->headers->set('X-Tameng-Account', $user->getAuthIdentifier());
    }
    return $response;
}
```

</details>

<details>
<summary>Django</summary>

```python
# in MIDDLEWARE, after AuthenticationMiddleware
def tameng_account(get_response):
    def middleware(request):
        response = get_response(request)
        if request.user.is_authenticated:
            response["X-Tameng-Account"] = str(request.user.pk)
        return response
    return middleware
```

</details>

<details>
<summary>FastAPI</summary>

```python
# your login dependency stores the user in request.state.user
@app.middleware("http")
async def tameng_account(request, call_next):
    response = await call_next(request)
    if user := getattr(request.state, "user", None):
        response.headers["X-Tameng-Account"] = str(user.id)
    return response
```

</details>

<details>
<summary>Spring Boot</summary>

```java
@Component  // runs after Spring Security
class TamengAccount extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res,
            FilterChain chain) throws ServletException, IOException {
        if (req.getUserPrincipal() != null)
            res.setHeader("X-Tameng-Account", req.getUserPrincipal().getName());
        chain.doFilter(req, res);
    }
}
```

</details>

<details>
<summary>Rails</summary>

```ruby
# app/controllers/application_controller.rb
after_action do
  response.set_header("X-Tameng-Account", current_user.id.to_s) if current_user
end
```

</details>

<details>
<summary>Go</summary>

```go
// where the session has been checked, before the body is written
w.Header().Set("X-Tameng-Account", user.ID)
```

</details>

<details>
<summary>ASP.NET Core</summary>

```csharp
// after app.UseAuthentication()
app.Use(async (context, next) =>
{
    if (context.User.FindFirst(ClaimTypes.NameIdentifier) is { } id)
        context.Response.Headers["X-Tameng-Account"] = id.Value;
    await next();
});
```

</details>

<details>
<summary>JWT</summary>

```json
{ "sub": "12345", "exp": 1790000000 }
```

Nothing to add. If the login is a bearer token or cookie with a sub claim, Tameng reads the account from it.

</details>

Without this step such access is recorded, but not refused.

The Express, Django and FastAPI examples were run in small applications behind Tameng. The Laravel, Spring Boot, Rails and ASP.NET Core examples have not been run yet, so check that step 3 of the Connect page turns green.

Support staff and administrators open other people's records as part of their work. Allow them under **Blocks** or [through the API](#operator-api), otherwise they will be refused.

## 4. Watch, then block

Leave Tameng in observe mode for a week or two. Mark false positives in the dashboard. Then press **Start blocking**. The same button takes you back at once. [Deployment](deployment.md#roll-out) describes the full roll-out.

## What the application will notice

- **Uploads and downloads** stream through. Bodies above `max_body_bytes` (20 MB) get a 413. When an attack is found behind the first 256 KB of a body, the connection is cut, so process an upload only once it is complete, as frameworks do by default.
- **Compressed request bodies** are inspected when they use gzip or deflate. Others, such as Brotli, cannot be read and are refused in enforce mode.
- **Pages that receive HTML, code or recorded pages,** such as an editor or a session recorder, may need an [exception](configuration.md#exceptions). They show up as false positives while you observe.
- **A puzzle for browsers.** A visitor who may be a program, because of a scan or a [listed address](rules.md#suspicious-addresses), gets a page that the browser solves by itself in about a second, once in 12 hours. Data requests, forms and verified search engines never get one. Set `challenge` to `off` to do without.
- **WebSockets, server-sent events and long polling** work. WebSocket messages are not inspected.
- **gRPC** is not supported. Route it around Tameng.
- **Slow answers:** the application has 60 seconds to start answering, see `upstream_timeout_seconds`.
- **Refused requests** never reach the application. The visitor gets a 403 with a short reference, as JSON or as a page depending on the `Accept` header. Support can paste that reference into the search field under **Incidents**.
- **Forwarding headers** such as `X-Original-URL` are removed when they come from a visitor.

## Operator API

Everything in the dashboard is also available over HTTP on the dashboard's port, for example for a fraud check or a chat bot. Send the admin token, and `X-Tameng: 1` with every change.

```sh
api() { curl -sS -H "Authorization: Bearer $TAMENG_ADMIN_TOKEN" -H "X-Tameng: 1" "$@"; }

# Block an address or an account
api -X POST http://127.0.0.1:9797/api/blocks -d '{"address":"203.0.113.7","minutes":60,"reason":"reported by the fraud team"}'

# Let a support account open other people's records
api -X POST http://127.0.0.1:9797/api/staff -d '{"account":"4711","days":90}'

# Change a setting; it is validated, saved and applied at once
api -X PATCH http://127.0.0.1:9797/api/config -d '{"trusted_proxies":["10.0.0.0/8"]}'
```

| Request | Purpose |
|---|---|
| `GET /api/overview` | Totals, mode and health |
| `GET /api/series?range=1h` | Requests, outcomes and added time; `15m`, `1h`, `6h` or `24h` |
| `GET /api/events` | The latest 100 decisions |
| `GET /api/incidents?status=open` | Incidents, the most urgent first |
| `GET /api/campaigns` | Visitors that seem to be one attacker, what ties them together, and how far they came |
| `GET /api/exposures` | What your own site reveals: credentials in scripts, source maps, functions without a login |
| `POST /api/decoys` | `{"place": "android-app"}` makes a [decoy credential](autonomous-attackers.md#what-you-can-do) |
| `GET /api/incidents/{id}/capture` | What [capture](configuration.md#capture-for-follow-up) kept of the requests of an incident: address, device and request. Every call is logged |
| `POST /api/incidents/{id}/resolve` | `{"attack": true}`, or `false` for a false positive |
| `GET`, `POST /api/blocks` | List blocks, or add one: `address` or `account`, `minutes`, `reason` |
| `DELETE /api/blocks/{key}` | Lift a block |
| `GET`, `POST /api/staff`, `DELETE /api/staff/{key}` | Accounts that may open records of others |
| `GET /api/patches`, `POST /api/patches/{id}/reject` | Virtual patches |
| `GET /api/rules`, `POST /api/rules/{id}/restore` | Trust in rules |
| `GET`, `PATCH /api/config` | Settings that can change while running |
| `POST /api/mode` | `{"enforce": true}` or `false` |
| `GET /metrics` | Prometheus metrics |
| `GET /healthz`, `GET /readyz` | Alive, and ready for traffic; no token needed |

The API may still change before version 1.0.

## Webhook

Set `TAMENG_WEBHOOK_URL` to be told about incidents of level P2 and above. Choose `"format": "slack"` in [`notify`](configuration.md#notify) for Slack and compatible chats. `tameng check-webhook` sends a test message.

```json
{
  "event": "incident",
  "time": "2026-01-05T08:00:00Z",
  "text": "P1: BOLA / IDOR (INC-00042, priority 90)",
  "incident": "INC-00042",
  "level": "P1",
  "priority": 90,
  "method": "bola",
  "requests": 4,
  "refused": 3,
  "routes": ["GET /api/v1/orders/{int}"],
  "why": ["BOLA / IDOR: severity 9 of 10, confidence 93%, impact stage"]
}
```

`event` says what it is about:

| Event | When |
|---|---|
| `incident` | An incident reaches P2 or P1, or turns out to have succeeded |
| `campaign` | Three or more visitors who attack turn out to be one attacker, or one of several has succeeded |
| `records_shared` | Many accounts open records of others on one function, and the application allows it. Perhaps they are meant to be shared |
| `rule_limited` | A rule hit established users, so it was limited in one place |
| `exposed` | Something of your own site can be used by others, such as a key in a script |
| `test` | `tameng check-webhook` |

A message never contains evidence, addresses or anything else a visitor typed. With `TAMENG_WEBHOOK_SECRET` set, check the signature before you trust a message:

```python
import hashlib, hmac, time

def genuine(secret: bytes, headers, body: bytes) -> bool:
    stamp = headers["X-Tameng-Timestamp"]
    wanted = "sha256=" + hmac.new(secret, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(wanted, headers["X-Tameng-Signature"]) and abs(time.time() - int(stamp)) < 300
```
