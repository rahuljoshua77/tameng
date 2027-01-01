# Keycloak

Tameng reads the events of [Keycloak](https://www.keycloak.org) and the requests to it, and finds the attacks on a login service that matter most: guessed passwords, password resets used to take over accounts, administration reached from the internet, rights given, redirect addresses with tricks. It does not scan Keycloak and it does not know its version.

The other systems around an application, such as AWS, Google Cloud and Kong, are in [Connect clouds, identity services and gateways](../integration.md#connect-clouds-identity-services-and-gateways). That page also says what to do for an application that signs in through Keycloak.

## Set it up in three steps

The steps and the rules were run against Keycloak 26.8.4: its console log, its JSON log, its file log and its access log are read without a line that is not understood.

**1. Let Keycloak write its events.** Failed events are logged by default. Events that went well (logins, completed resets, removed factors, administration) are written at level `debug`, which nobody sees. Raise the level of this one category, and nothing else:

```sh
kc.sh start --log="console,file" --log-level="info,org.keycloak.events:debug"   # or KC_LOG and KC_LOG_LEVEL
```

`--log=console,file` also writes `data/log/keycloak.log`. **Never use `trace` for the events**: the log listener then adds the cookies of the visitor to every line. In the admin console, switch on *Realm settings, Events, Admin events settings, Save events* for the administration. The representation of what was changed is only needed for `keycloak-realm-admin-given`; it also needs the option `include-representation` of the `jboss-logging` listener (`--spi-events-listener--jboss-logging--include-representation=true`). Tameng reads it only to see whether the role `realm-admin` is given, and does not keep it. It also removes the `email` detail of an event. See [What Tameng keeps](#what-tameng-keeps) for what stays.

**2. Switch on the access log, or use the one of your proxy.** `--http-access-log-enabled=true --http-access-log-file-enabled=true` writes `data/log/keycloak-http-access.log`. Behind a reverse proxy, use its access log instead. For the addresses of visitors to be right in both logs, Keycloak needs `--proxy-headers=xforwarded` (or `forwarded`).

**3. Let the agent read the files.** On Linux, `tameng agent run` already reads `/opt/keycloak/data/log/keycloak.log`, `/var/log/keycloak/keycloak.log` and `/opt/keycloak/data/log/keycloak-http-access.log`. Elsewhere, name the files. A `logs` list in the configuration of the agent replaces the built-in list, so name the other logs again as well:

```json
{"logs": [
  {"path": "/srv/keycloak/data/log/keycloak.log", "format": "keycloak"},
  {"path": "/srv/keycloak/data/log/keycloak-http-access.log", "format": "web-access"},
  {"path": "/var/log/auth.log", "format": "syslog"}
]}
```

| Keycloak runs | How the events arrive |
|---|---|
| On a machine | The agent reads the files above |
| In Docker | Mount `data/log` as a volume and let the agent read it there. Or read all containers: `{"path": "/var/lib/docker/containers/*/*-json.log", "format": "docker-log"}` |
| In Kubernetes | Mount a volume for `data/log` and read it with an agent, or send lines from your log shipper to `POST /api/v1/ingest?format=keycloak` |
| Without an agent | The events of the Admin REST API (`GET /admin/realms/{realm}/events`, `/admin-events`) also go to `POST /api/v1/ingest?format=keycloak` |

The `keycloak` format reads the line of the log listener, the JSON log of Keycloak (`--log-console-output=json`, where the line sits in `message` and the logger is `org.keycloak.events`) and the JSON of the Admin REST API (one object, or the array that `/events` and `/admin-events` return). The values may be quoted or not. When the format is named, as in the lists above, the rest of the log of Keycloak is kept as plain lines (dataset `keycloak.log`, with the level), so that one file can be read whole. Without a name, only events are taken for Keycloak. A failed login in Keycloak is a failed login for every rule about [guessing and spraying](rule-catalogue.md#logins), with nothing to configure.

## Try it, and check it

```sh
tameng rules try docs/platform/examples/keycloak-sample.log   # invented events: 29 lines, 8 alerts
tameng rules try /opt/keycloak/data/log/keycloak.log          # your own log, nothing is stored
```

The second line starts with `read as: keycloak.events N`. If something is silent, this is why:

| What you see | The cause |
|---|---|
| Only `LOGIN_ERROR`, never `LOGIN` or `RESET_PASSWORD` | Step 1: the level of `org.keycloak.events` is not `debug` |
| Every address is the one of your proxy | Step 2: `--proxy-headers`. The rules about outside addresses then see only the proxy |
| No `keycloak.admin` events | Admin events are not saved in the realm |
| `keycloak-realm-admin-given` is silent, other admin rules work | The representation is not logged (step 1) |
| `keycloak-admin-reached` and `keycloak-redirect-trick` are silent | Step 2: nobody sends the access log |
| `keycloak-log-forged` fires | Somebody put text into a value such as the client id. Keycloak removes quotes and blanks by default (`sanitize`); somebody has switched it off, or a custom listener writes the lines |

Usernames are kept, because a rule must say whose account is attacked. In Keycloak they are often e-mail addresses. They are stored like the data of every other source, in the store of the server.

## What Tameng keeps

An event of Keycloak becomes an event with the same names as every other source:

| Field | From |
|---|---|
| `event.action`, `event.outcome` | `login` for `LOGIN`, `LOGIN_ERROR` and `CLIENT_LOGIN_ERROR`; otherwise the type of the event or the operation. The outcome is a failure when the event has an `error` |
| `source.ip`, `user.name` | `ipAddress`, and the `username` detail, or else the id of the user. A failed login of a client without a name uses the id of the client |
| `keycloak.event`, `keycloak.operation`, `keycloak.resource_type`, `keycloak.resource_path` | The type of an event, and of an admin event the operation and what it touched |
| `keycloak.realm`, `keycloak.client`, `keycloak.user` | The realm (its name, else its id), the client and the id of the user |
| `keycloak.privileged` | `true` when a role mapping gives `realm-admin`, or the role `admin` of the master realm. Needs the representation (step 1) |
| `keycloak.forged` | `true` when a line looks forged, see the last row of the table below. Such an event has no address and no user, so nothing can be blocked because of it |

The events have the datasets `keycloak.events` and `keycloak.admin`, and `log.product` is `keycloak`. The message is the line as Keycloak wrote it, with the representation replaced by `[omitted]` and without the details that name a person: `email`, `first_name`, `last_name`, their `previous_` and `updated_` forms, and `identity_provider_identity`. **Every other detail stays in the message**, for example redirect addresses and other values of a profile that Keycloak writes. Tameng does not know all of them. Look at a few events of that kind before you keep Keycloak events for long, and shorten the time that events are kept if they hold what you do not want to have. See [Personal data](security.md#personal-data).

## What is covered

Researched in the [security advisories of Keycloak](https://github.com/keycloak/keycloak/security/advisories) and its [advice for a reverse proxy](https://www.keycloak.org/server/reverseproxy). Only the common and the critical are here.

| Problem | Rules | Remarks |
|---|---|---|
| Guessing and spraying on the login | `login-brute-force`, `login-spraying`, `login-distributed`, and with a success after them `login-guessed-account`, `login-spraying-success`, `login-distributed-success` | Also for the login of clients (`CLIENT_LOGIN_ERROR`, by the id of the client). The rules for SSH, such as `login-guessed`, do not apply: Keycloak events are not SSH |
| Account takeover through the reset of a password ([GHSA-6qm4-x97f-55fh](https://github.com/keycloak/keycloak/security/advisories/GHSA-6qm4-x97f-55fh), critical, fixed in 26.4.15, 26.6.6 and 26.7.2) | `keycloak-reset-flood`, `keycloak-takeover` | Sees the attempts and what follows. Only the update removes the flaw |
| Second factor deleted with a known password ([GHSA-8g9r-9wjw-37j4](https://github.com/advisories/GHSA-8g9r-9wjw-37j4), moderate) | `keycloak-takeover` | Only when it follows a reset |
| Administrators: rights escalated, realm administrator given ([GHSA-2qxf-v3g6-73v9](https://github.com/keycloak/keycloak/security/advisories/GHSA-2qxf-v3g6-73v9)) | `keycloak-rights-given`, `keycloak-realm-admin-given` | Needs the admin events |
| Registration of clients that leads to rights ([GHSA-95rm-h7g9-rhcf](https://github.com/keycloak/keycloak/security/advisories/GHSA-95rm-h7g9-rhcf), [GHSA-95cx-vmr5-3cmr](https://github.com/keycloak/keycloak/security/advisories/GHSA-95cx-vmr5-3cmr)) | `keycloak-client-registered` | Add the limit below |
| Redirect addresses with tricks, `javascript:` addresses ([GHSA-v3f7-2p4r-mwfw](https://github.com/keycloak/keycloak/security/advisories/GHSA-v3f7-2p4r-mwfw)) | `keycloak-redirect-trick` | Sees the attempt in the request, not whether the client accepted it. Look at the status and the clients with wildcards |
| Administration open to the internet | `keycloak-admin-reached`, `keycloak-admin-outside` | Keycloak advises `/admin` and `/realms/master` for the inside only |
| False lines in the log of events | `keycloak-log-forged` | A value such as the client id can carry text that looks like a field. A forged line gives no address and no user, so nobody is blocked for it |

**Not covered:** flaws that look like a valid request, such as the checks of SAML signatures and assertions ([GHSA-f8m4-v488-rmrm](https://github.com/keycloak/keycloak/security/advisories/GHSA-f8m4-v488-rmrm), [GHSA-794g-x443-36f7](https://github.com/keycloak/keycloak/security/advisories/GHSA-794g-x443-36f7)), the confusion of algorithms in a JWT ([GHSA-j97h-3f8r-mrjr](https://github.com/keycloak/keycloak/security/advisories/GHSA-j97h-3f8r-mrjr)) and the comparison of paths in the policy enforcer. Keep Keycloak up to date and read each advisory for its own version.

## Limits at the gateway

If Keycloak is behind [`tameng protect`](../integration.md), limit the endpoints that attackers use, as [rules of the gateway](../rules.md#limit-the-rate-of-an-endpoint):

```json
[
  {"id": "kc-token", "title": "Keycloak: more than 30 token requests a minute",
   "when": [{"in": "path", "match": "^/realms/[^/]+/protocol/openid-connect/token"}],
   "limit": {"max": 30, "per": "1m"}},
  {"id": "kc-reset", "title": "Keycloak: more than 5 password resets in 10 minutes",
   "when": [{"in": "path", "match": "^/realms/[^/]+/login-actions/reset-credentials"}],
   "limit": {"max": 5, "per": "10m"}},
  {"id": "kc-register", "title": "Keycloak: more than 3 client registrations an hour",
   "when": [{"in": "path", "match": "^/realms/[^/]+/clients-registrations/"}],
   "limit": {"max": 3, "per": "1h", "by": "address"}}
]
```

Do not publish `/admin`, `/realms/master`, `/metrics` and `/health` at all if you can help it. If an administrator has to reach `/admin` from outside, put the [sign-in](../doors.md#sign-in) of the gateway in front of it.
