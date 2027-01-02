# Connect an existing application

Tameng is a reverse proxy, so it works with any backend that speaks HTTP, in any language. You change one line in front of the application. One optional header lets Tameng protect records that belong to somebody.

This page has two halves. The first connects an application (steps 1 to 4). The second, [Connect clouds, identity services and gateways](#connect-clouds-identity-services-and-gateways), sends what the systems around it write down (AWS, Google Cloud, Azure, Keycloak, Kong and others) to the [platform](platform/getting-started.md).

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
<summary>Kong</summary>

```yaml
_format_version: "3.0"
services:
  - name: shop
    url: http://127.0.0.1:8080  # was: http://127.0.0.1:3000
    routes:
      - name: shop
        paths: ["/"]
        preserve_host: true
```

For Kong 3. Add the address of Kong to `trusted_proxies` in the configuration of Tameng. Kong already passes the visitor's address on in `X-Forwarded-For`. `preserve_host` makes Tameng see the `Host` of the visitor. To protect all services of Kong at once, put Tameng in front of Kong instead, see [Kong](#kong) below.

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

Inside the container the dashboard listens on port 9797, and its token is in `/data/admin.token`. Publish that port on a private address only, for example `127.0.0.1:9797:9797`.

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

The nginx example was run against nginx 1.29, also with Tameng switched off. The Traefik example was run against Traefik 3 and the one for Envoy against Envoy 1.34, both with attacks in bodies. The Caddy example follows its documentation and has not been run yet. Only your own web server may reach this port, because Tameng believes what it says about the visitor. For that reason `auth_listen` must be a loopback or private address.

Tameng answers 200 for yes and 403 for no (429 when somebody sent too many requests), and in observe mode always yes. The web server has to send the address of the request in `X-Original-URI` or `X-Forwarded-Uri`, or Tameng answers 400.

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

The settings `listen`, `admin`, `upstream`, `tls_cert`, `tls_key`, `auth_listen`, `logs`, `firewall`, `peers` and `platform` have no meaning there. Neither has `verify_crawlers`: search engines are not checked. `data_dir` belongs to this one program. `t.Dashboard()` is the page for operators; serve it on a loopback address and sign in with the token in `data_dir/admin.token`. It cannot save settings: the mode button holds until the program restarts, and everything else is changed in the file. The Caddy module has no dashboard; read what it recorded with `tameng journal` on the files in `data_dir/journal`, or set a [webhook](#webhook). If Tameng fails, it fails with the program around it.

nginx and Apache are written in C, so Tameng cannot run inside them. Let them ask, or put Tameng behind them.

## 2. Tell visitors apart

If a proxy, load balancer or CDN stands in front of Tameng, list its address:

```json
{ "trusted_proxies": ["127.0.0.1", "10.0.0.0/8"] }
```

Without it, all visitors seem to share one address. The dashboard warns when it sees a proxy that is not listed. Never list an address that visitors can use themselves, because Tameng believes the `X-Forwarded-For` header it sends. The proxy must also pass on the original `Host`, as the examples above do.

What to list depends on what stands in front of Tameng. Name it as narrowly as it is: a whole private range also lets every other machine in it speak for visitors ([why](configuration.md#gateway)).

| In front of Tameng | List in `trusted_proxies` | Remarks |
|---|---|---|
| nginx, Caddy or Apache on the same machine | `127.0.0.1` | |
| Kong | The address of Kong | Kong writes the visitor into `X-Forwarded-For` |
| AWS Application Load Balancer | The subnets in which the load balancer lives | Its nodes connect from there. It adds the visitor to `X-Forwarded-For` |
| AWS CloudFront | Its ranges, the managed prefix list `com.amazonaws.global.cloudfront.origin-facing`, and the subnets of a load balancer between | |
| Google Cloud external Application Load Balancer | The ranges `130.211.0.0/22` and `35.191.0.0/16` from the documentation of Google, and the external address of the load balancer | Google adds the visitor and then its own address to `X-Forwarded-For`. Without the second, that address is taken for the visitor |
| Azure Application Gateway | Its subnet | It writes the address with a port; Tameng reads that |
| Cloudflare | The ranges at cloudflare.com/ips | Also set `client_ip_header` to `CF-Connecting-IP`, which needs a restart |

A proxy that signs visitors in also sets headers that say who they are: the OIDC login of an AWS load balancer (`X-Amzn-Oidc-*`), Google IAP (`X-Goog-Authenticated-User-*`), authentication of Azure App Service (`X-Ms-Client-Principal*`), or oauth2-proxy in front of Keycloak (`X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Access-Token`). Tameng warns about them, because a visitor could send the same header. If the proxy really sets them, and overwrites what visitors send, list them in **Settings, Headers that your proxy really sets** (`app.proxy_headers`).

Your application receives the real address in `X-Forwarded-For`, the host that the visitor asked for in `X-Forwarded-Host`, the visitor's scheme in `X-Forwarded-Proto`, and `X-Request-Id` with the same reference that a refused visitor sees.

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

Without this step such access is recorded, but not refused. An application with its own safeguard, such as a chat with a language model, can also say when it has refused something, with `X-Tameng-Refused: 1`; see [what you can do](autonomous-attackers.md#what-you-can-do).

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
- **Refused requests** never reach the application. The visitor gets a 403 with a short reference, as JSON or as a page depending on the `Accept` header, and the reference is also in `X-Request-Id`. The answer is 429 with `Retry-After` when somebody sent too many requests. Support can paste the reference into the search field under **Incidents**.
- **Forwarding headers** such as `X-Original-URL` are removed when they come from a visitor.

## Connect clouds, identity services and gateways

The [platform](platform/getting-started.md) collects what other systems write down: the audit logs of clouds, the events of login services, the logs of API gateways. The same rules find attacks in all of them. A failed login in Keycloak counts for the rules about guessing passwords, as one in AWS does.

The server fetches nothing from a cloud. Every source delivers by itself, in one of these ways:

| Way | Fits |
|---|---|
| An agent reads a file | A system on a machine of yours: Keycloak, Kong, a Kubernetes API server |
| `POST /api/v1/ingest` | Anything that can send HTTP. For a cloud, a small relay: a Lambda function, a Cloud Function or a script |
| Syslog | Firewalls, switches and devices that can only send syslog, see [`syslog`](platform/configuration.md#server) |

| System | Decoder | Way |
|---|---|---|
| [AWS](#aws): CloudTrail, load balancers, CloudFront | `cloudtrail`, `web-access` | Relay from S3 |
| [Google Cloud](#google-cloud): audit logs, load balancers | `gcp-audit`, `web-access` | Relay from Cloud Logging |
| [Azure and Microsoft Entra](#azure-and-microsoft-entra) | `azure` | Relay from a storage account or an event hub |
| [Keycloak](#keycloak) | `keycloak` | An agent reads its log |
| [Kong](#kong) | `web-access` | Its `http-log` plugin, or an agent reads its log |
| [Okta, GitHub, Google Workspace, Kubernetes](#other-systems) | `okta`, `github-audit`, `google-workspace`, `kubernetes-audit` | A script, or an agent |

### What you need first

1. **A key** with the role *ingest*, under **Settings, API keys**. It is shown once. Make one key for each cloud, so that you can revoke one without touching the others.
2. **The address of the server**, for example `https://soc.example.com:8443`. A function in a cloud only accepts a certificate that a known authority has signed. It cannot check the fingerprint that agents use. So give the server [a certificate of its own](platform/configuration.md#tls), or put it [behind a reverse proxy](platform/deployment.md#behind-a-reverse-proxy).
3. **Repeat after 429 and 503**, and send an `Idempotency-Key` header of 8 to 64 letters, digits, dashes or underscores, so that a delivery that arrives twice counts once.
4. **A decision about personal data.** These logs hold addresses and user names, in Keycloak often e-mail addresses. [Decide how long they are kept and who reads them](platform/security.md#personal-data) before you connect production.

A delivery may have 32 MiB and a record 256 KiB, with one record on each line or as a JSON array. Tameng reads one record as one event. A file that holds many events in one object, such as the `{"Records": [...]}` of CloudTrail, has to be unwrapped first. Delivered as it is with `format=cloudtrail`, it ends up under **System health, Not understood**.

### AWS

**CloudTrail** shows who did what in the account: logging stopped, access keys created, buckets and security groups opened to the world, many secrets read, an account that tries out what it may do. A trail with management events is enough for all the [AWS rules](platform/rule-catalogue.md#cloud-aws). The trail of the whole organisation is best. CloudTrail writes gzip files to an S3 bucket. Try one day first, from a machine that may read the bucket; nothing is stored:

```sh
aws s3 cp s3://<BUCKET>/AWSLogs/<ACCOUNT_ID>/CloudTrail/<REGION>/2026/12/30/ ct/ --recursive
gzip -dc ct/*.json.gz | jq -c '.Records[]' > cloudtrail.jsonl
tameng rules try cloudtrail.jsonl
```

Then deliver the same file. Split a day above 32 MiB with `split -l 50000`:

```sh
curl -sS --fail -H "Authorization: Bearer <API_KEY>" -H "Idempotency-Key: ct-2026-12-30" \
  --data-binary @cloudtrail.jsonl "https://soc.example.com:8443/api/v1/ingest?format=cloudtrail&source=aws-prod"
```

For everything after that, a Lambda function reads each new file:

1. Create a function with the runtime Python 3.12 and the code below. Set `TAMENG_URL` to `https://soc.example.com:8443` and `TAMENG_KEY` to the key. Better take the key from Secrets Manager than from a plain variable.
2. Give its role `s3:GetObject` on the bucket, and a dead-letter queue, so that a refused delivery is not lost.
3. In the bucket, add an event notification for all object create events, with the prefix `AWSLogs/` and the suffix `.json.gz`, to the function.

```python
import gzip, hashlib, json, os, urllib.parse, urllib.request
import boto3

s3 = boto3.client("s3")
URL = os.environ["TAMENG_URL"] + "/api/v1/ingest?format=cloudtrail&source=aws-prod"

def handler(event, context):
    for r in event["Records"]:
        bucket = r["s3"]["bucket"]["name"]
        name = urllib.parse.unquote_plus(r["s3"]["object"]["key"])
        body = s3.get_object(Bucket=bucket, Key=name)["Body"].read()
        records = json.loads(gzip.decompress(body)).get("Records", [])
        for i in range(0, len(records), 500):
            lines = "\n".join(json.dumps(x, separators=(",", ":")) for x in records[i:i + 500])
            request = urllib.request.Request(URL, lines.encode(), {
                "Authorization": "Bearer " + os.environ["TAMENG_KEY"],
                "Idempotency-Key": hashlib.sha256(f"{bucket}/{name}/{i}".encode()).hexdigest()})
            urllib.request.urlopen(request, timeout=20).close()
```

When the server answers 429 or 503, `urlopen` raises an error and Lambda tries the file again, which the idempotency key makes harmless. The files of CloudTrail Insights and digests have no `Records` and are skipped.

**Load balancers and CloudFront.** Their access logs also go to S3 and are read as `web-access`. The lines need no unwrapping:

```sh
aws s3 cp s3://<BUCKET>/<PREFIX>/ alb/ --recursive
gzip -dc alb/*.gz | grep -hv '^#' | curl -sS --fail -H "Authorization: Bearer <API_KEY>" \
  --data-binary @- "https://soc.example.com:8443/api/v1/ingest?format=web-access&source=aws-alb"
```

`grep -v '^#'` leaves out the header lines of CloudFront. Do not send the log of a load balancer behind which Tameng already stands as a gateway: it has seen those requests. To refuse blocked addresses before they reach you, [hand them to AWS WAF](logs.md#hand-the-blocks-to-a-cdn-or-cloud).

### Google Cloud

The audit logs show who did what in a project: keys of service accounts created, firewalls and IAM policies changed, logging impaired, machines created and deleted at once, secrets read. The [rules](platform/rule-catalogue.md#cloud-google-cloud) need *Admin Activity* logs, which are always on. Two of them, tokens made for service accounts and secrets read, need *Data Access* logs of the *IAM Service Account Credentials API* and *Secret Manager*. Those are off until you switch them on under **IAM & Admin, Audit Logs**.

**Files in a bucket** are the simplest way, with a delay of up to an hour. Route the logs to a bucket with a sink, and let it write there:

```sh
gcloud logging sinks create tameng-audit storage.googleapis.com/<BUCKET> \
  --log-filter='logName:"cloudaudit.googleapis.com"'
gcloud storage buckets add-iam-policy-binding gs://<BUCKET> \
  --member="<WRITER_IDENTITY>" --role=roles/storage.objectCreator
```

`<WRITER_IDENTITY>` is the service account that the first command asks you to grant access, written as `serviceAccount:...`; it is also the `writerIdentity` of the sink. For a whole organisation use `--organization=<ORG_ID> --include-children`. Each file has one entry on each line, so there is nothing to unwrap:

```sh
gcloud storage cat "gs://<BUCKET>/cloudaudit.googleapis.com/activity/2026/12/30/*" \
  | curl -sS --fail -H "Authorization: Bearer <API_KEY>" --data-binary @- \
    "https://soc.example.com:8443/api/v1/ingest?format=gcp-audit&source=gcp-prod"
```

**Within seconds**, route the logs to Pub/Sub, and let a Cloud Function pass each message on. Pub/Sub cannot deliver to the server directly: a push wraps the entry in a message with base64, and cannot send the key.

```sh
gcloud pubsub topics create tameng-audit
gcloud logging sinks create tameng-audit pubsub.googleapis.com/projects/<PROJECT>/topics/tameng-audit \
  --log-filter='logName:"cloudaudit.googleapis.com"'
gcloud pubsub topics add-iam-policy-binding tameng-audit \
  --member="<WRITER_IDENTITY>" --role=roles/pubsub.publisher
```

Put the key into Secret Manager as `tameng-ingest-key`, and let the service account of the function read it. The function is `main.py` with `functions-framework` in `requirements.txt`:

```python
import base64, os, urllib.request
import functions_framework

URL = os.environ["TAMENG_URL"] + "/api/v1/ingest?source=gcp-prod"

@functions_framework.cloud_event
def forward(event):
    message = event.data["message"]
    request = urllib.request.Request(URL, base64.b64decode(message["data"]), {
        "Authorization": "Bearer " + os.environ["TAMENG_KEY"],
        "Idempotency-Key": message["messageId"]})
    urllib.request.urlopen(request, timeout=20).close()
```

```sh
gcloud functions deploy tameng-forward --gen2 --region=<REGION> --runtime=python312 \
  --source=. --entry-point=forward --trigger-topic=tameng-audit --retry \
  --set-env-vars="TAMENG_URL=https://soc.example.com:8443" \
  --set-secrets="TAMENG_KEY=tameng-ingest-key:latest"
```

With `--retry`, a message that the server refused is delivered again, which the idempotency key makes harmless. Without `format`, each record is recognised by itself. So the same function also takes the logs of the load balancer, from a second sink with the filter `resource.type="http_load_balancer"`. The decoder for those is `web-access`.

### Azure and Microsoft Entra

Export the activity log of the subscription and the sign-in and audit logs of Entra with **Diagnostic settings** to a storage account, or to an event hub. In a storage account the blobs usually hold one JSON object on each line. If a blob is one `{"records": [...]}` instead, unwrap it with `jq -c '.records[]'`. Download the blobs with `az storage blob download` and deliver the lines with `format=azure`, as the files of Google Cloud above. For an event hub use a function as for Pub/Sub. Failed and successful sign-ins become logins, so the rules about guessing and spraying apply, and a country that is new for a user is noticed.

### Keycloak

Keycloak writes its events into a log, so an agent can read it. There is nothing to deliver by hand. The steps (level of the events, access log, the files for the agent) and the checks are in [Keycloak](platform/keycloak.md). In short:

```sh
kc.sh start --log="console,file" --log-level="info,org.keycloak.events:debug" \
  --http-access-log-enabled=true --http-access-log-file-enabled=true --proxy-headers=xforwarded
```

On Linux the agent already reads `/opt/keycloak/data/log/keycloak.log`. Elsewhere, name the files in the configuration of the agent. A `logs` list replaces the built-in one:

```json
{"logs": [
  {"path": "/srv/keycloak/data/log/keycloak.log", "format": "keycloak"},
  {"path": "/srv/keycloak/data/log/keycloak-http-access.log", "format": "web-access"}
]}
```

Without an agent, send the log lines, or the events of the Admin REST API, to `POST /api/v1/ingest?format=keycloak`. Then run `tameng rules try` on the log once: the first line says `read as: keycloak.events`, and the table in [Keycloak](platform/keycloak.md#try-it-and-check-it) says what a silent rule means.

Two more places where Keycloak meets Tameng:

- **Applications that sign in through Keycloak** send the access token as a bearer token. Tameng reads the account from its `sub` claim, so step 3 needs no code. Set `app.jwt_algorithms` to `["RS256"]`, the default of Keycloak, to refuse tokens with another algorithm.
- **Keycloak behind the gateway.** Keep `/admin` and `/realms/master` away from the internet and limit the token and reset endpoints, as in [Limits at the gateway](platform/keycloak.md#limits-at-the-gateway). List the proxy in `trusted_proxies`, and start Keycloak with `--proxy-headers=xforwarded`.

Signing in to the dashboard of Tameng with Keycloak is not possible: [single sign-on is not there yet](platform/status.md#not-there).

### Kong

Kong gives Tameng two jobs: to stand in its route, and to read its logs.

**In the route.** Tameng can stand in front of Kong, or behind it for one service. In front of Kong protects all services at once:

```sh
# Tameng
export TAMENG_UPSTREAM=http://kong:8000
# Kong: believe the address that Tameng writes into X-Forwarded-For
export KONG_TRUSTED_IPS=<ADDRESS_OF_TAMENG>
export KONG_REAL_IP_HEADER=X-Forwarded-For
export KONG_REAL_IP_RECURSIVE=on
```

Behind Kong, the `url` of the service is the address of Tameng, as in step 1, and `upstream` of Tameng is the application. Name Kong in `trusted_proxies`. Headers that a Kong plugin sets for your application, such as `X-Consumer-Username`, pass through Tameng. Only a short list of [headers that no visitor may send](configuration.md#app), such as `X-Original-URL`, is removed; if Kong really sets one of them, list it in `app.proxy_headers`. Kong has no plugin that asks another service about each request, so the [web server asks](#or-let-your-web-server-ask) way does not exist for it. A Kong Ingress Controller points the backend of the Ingress at the Tameng service, as in the Kubernetes example.

**Logs.** Do not give Tameng the log of Kong for traffic that already passes Tameng. For traffic that does not, the plugin `http-log` sends each request to the platform. Kong sends a JSON array when it batches, and the server takes that as it is:

```yaml
plugins:
  - name: http-log
    config:
      http_endpoint: https://soc.example.com:8443/api/v1/ingest?format=web-access&source=kong
      headers:
        Authorization: Bearer <API_KEY>
      queue:
        max_batch_size: 100
```

The `queue` block is for Kong 3.3 or newer. Without the platform, the plugin `file-log` writes one JSON object on each line, which `tameng watch` reads: `tameng watch /var/log/kong/access.json`. The usual access log of Kong is read too. In a container it goes to the log of Docker, which an agent reads with `{"path": "/var/lib/docker/containers/*/*-json.log", "format": "docker-log"}`. Behind a load balancer, check that the address in the log is the visitor and not the balancer: that is what `KONG_REAL_IP_HEADER` is for.

### Other systems

| System | What to do |
|---|---|
| Okta | The System Log API answers with a JSON array. Run this every minute with the time of the last run in `since`, and follow the `Link` header when there are more than 1,000 events: `curl -sS -H "Authorization: SSWS <OKTA_TOKEN>" "https://<ORG>.okta.com/api/v1/logs?since=2026-12-30T00:00:00Z&limit=1000" \| curl -sS --fail -H "Authorization: Bearer <API_KEY>" --data-binary @- "https://soc.example.com:8443/api/v1/ingest?format=okta&source=okta"`. The token needs a read-only role |
| GitHub | For an organisation on Enterprise Cloud, `GET https://api.github.com/orgs/<ORG>/audit-log` answers with a JSON array, for a token with `read:audit_log`. Deliver it with `format=github-audit`, as Okta above |
| Google Workspace | Share the logs of Workspace with Cloud Logging. The logins then arrive through the Google Cloud route above. The Reports API answers with `{"items": [...]}`: unwrap it with `jq -c '.items[]'` and use `format=google-workspace` |
| Kubernetes | On a cluster that you run, switch on the audit log of the API server (`--audit-policy-file`, `--audit-log-path`) and let an agent read it: `{"path": "/var/log/kubernetes/audit.log", "format": "kubernetes-audit"}`. On a managed cluster, send the audit events with a relay as above |
| Firewalls, switches | Syslog to the address of [`syslog`](platform/configuration.md#server). `syslog.from` must name the networks that may send |
| Your own application | One JSON object on each line to `POST /api/v1/ingest`. Names of the Elastic Common Schema are understood, see [Getting started](platform/getting-started.md#use-it-for-something-real) |

### Check that it arrives

- **System health, Sources** lists every source with its rate and its last event. A source from `/api/v1/ingest` is called `http:` plus the name of the key and the `source` you gave. Set the silence after which you want to hear about it. A source that has gone quiet detects nothing.
- **System health, Not understood** keeps the records that no decoder fitted. Correct the decoder or the format, then press **Process them again**.
- A delivery answers 401 for a wrong key, 403 for a key without the role *ingest*, 413 for a delivery that is too large and 429 or 503 when the server is busy.

The decoders and the rules were tried with records in the documented formats of each product. The functions above and the examples for Kong follow the documentation of their providers and have not been run against a live account yet, so send a test event first and look at **Sources**. [Status](platform/status.md) says what else is not yet verified.

## Operator API

Everything in the dashboard is also available over HTTP on the dashboard's port, for example for a fraud check or a chat bot. Send the admin token as a bearer token, and `X-Tameng: 1` with every change that is not a `GET`. (The dashboard itself signs in with `POST /api/login` and a cookie.) A request that fails gets `{"error": "..."}` with 400, 401 for a missing or wrong token and 403 when `X-Tameng` is missing.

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
| `GET /api/setup` | What Tameng has seen of the application so far, for the Connect page: requests, sessions, logins, an unlisted proxy, the addresses in use |
| `GET /api/series?range=1h` | Requests, outcomes and added time; `15m`, `1h`, `6h` or `24h` |
| `GET /api/events` | The latest 100 decisions |
| `GET /api/incidents?status=open` | Incidents, the most urgent first, at most 300 |
| `GET /api/campaigns` | Visitors that seem to be one attacker, what ties them together, and how far they came |
| `GET /api/exposures` | What your own site reveals: credentials in scripts, source maps, functions without a login |
| `GET /api/catalog` | The methods of the [attack map](attack-map.md), and how often each was seen here |
| `POST /api/decoys` | `{"place": "android-app"}` makes a [decoy credential](autonomous-attackers.md#what-you-can-do) |
| `GET /api/incidents/{id}/capture` | What [capture](configuration.md#capture-for-follow-up) kept of the requests of an incident: address, device and request. Every call is logged |
| `POST /api/incidents/{id}/resolve` | `{"attack": true}`, or `false` for a false positive |
| `GET`, `POST /api/blocks` | List blocks, or add one: `address` (one IP address) or `account`, `minutes` (1 to 43200), `reason` (required). Only a pseudonym of the address or account is kept, unless a block list, `firewall` or connector needs the address: then it is kept encrypted |
| `DELETE /api/blocks/{key}` | Lift a block; `key` is the pseudonym that the list shows |
| `GET`, `POST /api/staff`, `DELETE /api/staff/{key}` | Accounts that may open records of others: `account` and `days` (1 to 365) |
| `GET /api/patches`, `POST /api/patches/{id}/reject` | Virtual patches |
| `GET /api/rules`, `POST /api/rules/{id}/restore` | Trust in rules |
| `GET /api/known` | The built-in rules and your own, the files that are read or written, and the other instances |
| `GET /api/protection` | Every [module and rule](dashboard.md#protection) of the protection, and whether it is on |
| `PATCH /api/protection` | `{"modules": {"xss": false}, "rules": {"sqli.union": true}}` switches the ones that are named; the answer says where it was saved |
| `DELETE /api/protection/override` | Drops `protection.json`, so that the configuration applies again |
| `GET`, `PATCH /api/config` | Settings that can change while running, see [configuration](configuration.md). A setting that an environment variable sets is refused |
| `POST /api/mode` | `{"enforce": true}` or `false`; the answer says whether it was saved to the file |
| `GET /metrics` | Prometheus metrics, [listed here](configuration.md#commands) |
| `GET /healthz`, `GET /readyz` | Alive, and ready for traffic; no token needed. `/readyz` says 503 while Tameng stops |

The API may still change before version 1.0.

## Webhook

Set `TAMENG_WEBHOOK_URL` to an `http` or `https` address to be told about incidents of level P2 and above (`min_level` in [`notify`](configuration.md#notify) changes that). Choose `"format": "slack"` in `notify` for Slack and compatible chats: they get `{"text": "..."}` with the reasons, the link and a count of messages that were left out. `tameng check-webhook` sends a test message.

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

`succeeded` is `true` when the answer of the application showed that the attack worked. With `dashboard_url` set, `url` holds it. `suppressed` is how many messages were left out before this one. `min_level` applies to `incident` and `campaign` (a campaign counts as P2); the other events are sent whatever the level.

A message holds counts, reasons and route templates, never evidence, an address, a query or a body. In a route, numbers, ids, e-mail addresses and long tokens are replaced by markers such as `{int}`, but a word in a path stays as it is, so do not put names into paths that you do not want in a chat. Tameng sends at most one message every two seconds and keeps up to 64 waiting; when more come, the most urgent (P1) take the place of the oldest and the rest are counted in `suppressed` and in `tameng_webhook_lost_total`. A message that gets no 2xx answer because of a network error, 429 or a 5xx is tried twice more. Redirects are not followed.

With `TAMENG_WEBHOOK_SECRET` set, every message carries `X-Tameng-Timestamp` (seconds since 1970) and `X-Tameng-Signature`: `sha256=` and the HMAC-SHA256 in hexadecimal, made with the secret over the timestamp, a dot and the body as it was sent. Check the signature before you trust a message:

```python
import hashlib, hmac, time

def genuine(secret: bytes, headers, body: bytes) -> bool:
    stamp = headers["X-Tameng-Timestamp"]
    wanted = "sha256=" + hmac.new(secret, stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(wanted, headers["X-Tameng-Signature"]) and abs(time.time() - int(stamp)) < 300
```
