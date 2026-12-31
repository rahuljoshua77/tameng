# Deployment

Tameng is one program without dependencies. It needs a directory for its state and a way to reach your application. Read [Connect an existing application](integration.md) first; this page is about running it well.

## Choose a place

| Situation | Layout |
|---|---|
| You already have nginx, Caddy or a load balancer | It keeps TLS and static files, and forwards to Tameng. **Recommended** |
| A load balancer of AWS or Google Cloud, CloudFront, Cloudflare, or Kong | The same. List what stands in front under `trusted_proxies`, or every visitor looks like the load balancer: [what to list for each](integration.md#2-tell-visitors-apart) |
| Kubernetes | Ingress → `tameng` service → your service |
| The route must stay as it is | Your web server [asks Tameng](integration.md#or-let-your-web-server-ask), or Tameng only [reads the logs](logs.md) |
| Nothing in front | Tameng terminates TLS with `tls_cert` and `tls_key`; a renewed certificate is picked up without a restart |

Keep a CDN or a provider that absorbs network floods in front. Tameng does not replace one.

## Docker

```sh
cp .env.example deploy/.env          # set TAMENG_UPSTREAM and TAMENG_OWN_HOSTS
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml exec tameng /tameng health
```

[`deploy/docker-compose.yml`](../deploy/docker-compose.yml) runs it without root, without capabilities and with a read-only file system. The dashboard is published on 127.0.0.1 only. The token is in the volume, or in `TAMENG_ADMIN_TOKEN` if you set it.

## Kubernetes

```sh
kubectl create secret generic tameng \
  --from-literal=TAMENG_SECRET="$(openssl rand -hex 32)" \
  --from-literal=TAMENG_ADMIN_TOKEN="$(openssl rand -hex 24)" \
  --from-literal=TAMENG_PEER_KEY="$(openssl rand -hex 32)"
$EDITOR deploy/kubernetes/tameng.json      # upstream, own_hosts, trusted_proxies
kubectl apply -k deploy/kubernetes
kubectl port-forward statefulset/tameng 9797   # dashboard on http://127.0.0.1:9797
```

Then change the backend of your Ingress to the service `tameng`. The dashboard has no Ingress on purpose.

The configuration comes from a ConfigMap, so the dashboard cannot save settings. A mode set there lasts until the next restart. Make it permanent in `tameng.json` and apply again.

## Linux service

```sh
curl -fsSL https://raw.githubusercontent.com/rahuljoshua77/tameng/main/scripts/install.sh | sudo sh
```

[`scripts/install.sh`](../scripts/install.sh) downloads the latest release, compares its checksum and installs one file. To build it yourself: `make build && sudo install -m 0755 bin/tameng /usr/local/bin/`.

[`deploy/systemd/tameng.service`](../deploy/systemd/tameng.service) starts with the few commands that create the user and the directories. It restarts on failure, checks the configuration before every start and limits what the process may touch.

## Roll-out

1. **Observe.** Start with `"mode": "observe"`. Send a test request and check that it appears on the Overview page.
2. **Check the Connect page.** Visitors must be told apart, and accounts should be known.
3. **Wait one to two weeks,** so that weekly jobs, sales and support work are seen as well. Look again after jobs that run once a month.
4. **Go through the incidents.** Mark false positives, allow support staff, and add your office to `allow_networks` if needed.
5. **Start blocking** at a quiet hour with somebody watching the dashboard. For a careful start, send only part of the traffic through a blocking instance.
6. **Keep the way back open.** "Observe only" takes effect with the next request.

Tameng learns what normal traffic looks like. Records whose owner has not been seen yet cannot be protected, so the protection grows with use. How ownership is decided is explained in [Architecture](architecture.md).

## When Tameng is down

Decide this in advance, because both answers are reasonable:

- **The site stays up without protection.** In nginx, enable the `backup` line in [`deploy/nginx/tameng.conf`](../deploy/nginx/tameng.conf). Attackers may try to bring Tameng down for exactly this reason.
- **The site goes down with it.** Leave the line out, and run more than one instance.

If your web server only asks Tameng, the nginx example lets requests through when there is no answer. Traefik and Caddy refuse them.

Inside Tameng, a crash in a detector lets the request through and is counted as `tameng_inspection_failures_total`.

## Monitoring

Prometheus reads `/metrics` on the dashboard's port with the admin token as bearer token. Example alerts are in [`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml).

| Metric | Watch for |
|---|---|
| `tameng_upstream_up` | `0`: the application does not answer |
| `tameng_enforcing` | `0`: attacks are recorded only |
| `tameng_inspection_failures_total` | any increase is a bug; please report it |
| `tameng_journal_dropped_total` | the disk is full or too slow |
| `tameng_inspection_seconds`, `tameng_response_inspection_seconds` | time added to requests, and work done after the answer |
| `tameng_denied_total`, `tameng_blocked_total` | a sudden jump is an attack or a wrong rule |

`/healthz` tells whether the process lives, `/readyz` whether it should receive traffic. `tameng health` does the same from a shell. Set `TAMENG_LOG=json` for structured logs.

## Size

Measured on an Apple M3 laptop with the load generator and the application on the same machine, answers of 2 KB and four routes:

| Load | Requests per second | Half of requests | 95% of requests | Memory |
|---|---|---|---|---|
| Application alone, 4 connections | 65,000 | 0.05 ms | 0.11 ms | |
| Through Tameng, 4 connections, 5,000 visitors | 18,000 | 0.20 ms | 0.37 ms | 103 MB |
| Through Tameng, 32 connections, 5,000 visitors | 27,000 | 0.86 ms | 3.36 ms | 170 MB |
| Through Tameng, 16 connections, 60,000 visitors | 23,000 | 0.54 ms | 1.62 ms | 281 MB |

The number of visitors in memory is limited to `behaviour.max_actors`, 50,000 by default, and the last row ran at that limit.

Real requests are often larger than the ones in this test. The recorded requests of the [benchmark](benchmark.md), many with long tracking data, took 2.5 ms each on average with all processors busy. Many routes and long fields also need more memory, so start with 2 CPUs and 1 GB, set `GOMEMLIMIT` to about 80% of the memory limit, and watch `tameng_inspection_seconds` and the memory of the process under your own traffic.

## Data and backup

| File in `data_dir` | Content |
|---|---|
| `secret.key` | Key for pseudonyms and encryption, unless `TAMENG_SECRET` is set. **Back it up separately.** Without it, old evidence cannot be read |
| `admin.token` | Dashboard token, unless `TAMENG_ADMIN_TOKEN` is set |
| `state.json` | Incidents, blocks, permissions, rule trust and patches |
| `journal/` | One log per day with encrypted evidence, at most 512 MB each, deleted after `retention_days` |

Only one process may use a directory; a second one refuses to start.

## Upgrade and restart

On `SIGTERM`, Tameng finishes running requests for up to 20 seconds, saves its state and exits. Set `shutdown_delay_seconds` when a load balancer needs a moment to notice that `/readyz` has changed.

Blocks, incidents, permissions and patches survive a restart. **Traffic profiles and record ownership are learned again,** so protection of other people's records is weaker for a while after each restart. Avoid restarting without a reason; most settings change without one.

## More than one instance

Instances can share their blocks. Whoever is blocked by one is blocked by all within about a second, and lifting a block on one dashboard lifts it everywhere.

```json
{ "peers": { "listen": "10.0.0.1:9798", "urls": ["http://10.0.0.2:9798", "http://10.0.0.3:9798"] } }
```

- Set the same `TAMENG_SECRET` on all of them, so that a visitor has the same pseudonym everywhere.
- Set the same `TAMENG_PEER_KEY`, at least 32 characters. Messages are encrypted and authenticated with it, and they contain pseudonyms only, never an address or an account.
- Keep the clocks in sync. Messages that are more than two minutes off are refused.
- Give each instance its own `data_dir`. The StatefulSet does this.
- In Kubernetes, one headless service stands for all replicas. The files in `deploy/kubernetes` are ready for it, so only `replicas` has to change.

If another instance cannot be reached, each one carries on alone and catches up later. The Rules page shows the state of every connection.

**Traffic profiles and record ownership are not shared.** Keep a visitor on the same instance: `ip_hash` in nginx, `sessionAffinity: ClientIP` in Kubernetes (already set), or cookies in a load balancer. The dashboard and its incidents also belong to one instance each.

## Checklist

- [ ] The application can only be reached through Tameng
- [ ] `trusted_proxies` lists your proxies and nothing else
- [ ] `TAMENG_SECRET` is backed up
- [ ] The dashboard port is reachable only over a VPN, SSH or port-forward
- [ ] Alerts are set up, and `tameng check-webhook` arrives
- [ ] You know how to go back: the "Observe only" button, and the old line in the proxy
- [ ] Your legal or compliance team has agreed to what is logged and, if the AI panel is on, to sending masked fragments to OpenRouter
