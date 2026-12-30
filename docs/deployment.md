# Deploying CTIParsor for several analysts

This page covers putting CTIParsor on a Linux machine that more than one person
can reach. Docker is the only supported way to run it (ADR-0054) — this page
assumes the stack is installed as the [README's quick start](../README.md#quick-start)
installs it: a release's image pinned by digest, or one built from a release
tag; see [docs/docker.md](docker.md) for the container reference.

Read [section 2](#2-what-no-authentication-actually-means) before you change the
bind address. It is short, and it is the part that decides which of the three
options below you should pick.

## What you are actually deploying

One process. `api/main.py` mounts the built React app at `/` and the API at
`/api/*`, so a single uvicorn process (inside the `app` container) serves the
whole product on a single port. The frontend calls the API with relative URLs.

Two consequences worth knowing up front:

- **There is no separate frontend server to deploy.** The image's build stage
  builds `frontend/dist/` and the `app` container serves it — nothing to build
  or ship separately.
- **There is no CORS to configure.** Same origin, always: `api/main.py`
  sets no CORS header at all (an earlier `allow_origins=["*"]` was removed),
  and the Vite dev server proxies `/api` so development is same-origin too.
- **The API answers only to the hosts in `API_ALLOWED_HOSTS`** (default
  `localhost,127.0.0.1,[::1]`; the Compose stack adds `app`) and refuses cross-site writes — the DNS
  rebinding and CSRF defences an app without authentication needs. Every
  option below that exposes the app on another name or address says what to
  put there; forgetting it shows as `400 Invalid host header`.

## 1. Choosing the bind address

The listen address is a compose variable, not an app one — `compose.yaml`
forces `API_HOST=0.0.0.0`/`API_PORT=8000` **inside** the container (see
[docs/docker.md §Forced Values](docker.md#forced-values)); what you actually
control is which host address/port the `app` service's port is published on:

```dotenv
# .env
CTI_BIND=0.0.0.0
CTI_PORT=8000
```

```bash
docker compose up -d
```

`CTI_BIND` defaults to `127.0.0.1` — reachable only from the machine itself.
`0.0.0.0` accepts connections on every interface; you can also name a single
interface address, e.g. `CTI_BIND=10.0.5.12`, which is usually what you want.
With `AUTH_MODE=off` (the default), a `CTI_BIND` other than loopback stops the
container at start: turn authentication on first ([Authentication](#authentication)).
`docker compose logs -f app` shows where uvicorn is listening (always
`0.0.0.0:8000` inside the container) — the address that matters is the one
`CTI_BIND` publishes on the host, shown by `docker compose ps`.

## 2. What "no authentication" actually means

With `AUTH_MODE=off` (the default), CTIParsor has no authentication, no sessions,
and no per-user ownership of anything. No route checks who is calling. Every
analyst who can reach the port shares **one** workspace:

- every report, entity and relationship is visible to everyone
- anyone can edit, finalise or **delete** any job, including someone else's
- anyone can change the pipeline policy, which affects everyone's next run
- `POST /api/ingest/url` makes the server fetch a URL that the caller chooses
- `POST /api/settings/corpora` and `/sync` make the server clone git repos

With `AUTH_MODE` set to `local`, `oidc` or `both`, the points above change: a
reader reads reports but changes none; an analyst edits and finalises reports,
fetches URLs, and deletes only the reports they imported; an admin deletes any
report, changes the pipeline policy and the corpora settings. Every signed-in user
still reads every report. See [Authentication](#authentication).

This is not a bug list — it is what a single-user tool looks like once several
people can reach it. Whether that is acceptable depends entirely on who can
route to the port. Among trusted colleagues on a segmented network it is often
fine, and the shared workspace is arguably the point. On anything wider it is
not.

**Do not put this on the internet with `AUTH_MODE=off`.** Options B and C below
narrow who can reach it; the Authentication section narrows who can use it.

## Authentication

`AUTH_MODE` (default `off`) turns authentication on; the section above describes
`off`. The API refuses to start with `AUTH_MODE=off` and an `API_HOST` that is
not loopback, and the start log says which mode runs. To turn it on:

1. Set `AUTH_MODE=local` in `.env` for local accounts, `oidc` for sign-in with an
   identity provider only, or `both` for the two (see
   [Sign-in with an identity provider](#sign-in-with-an-identity-provider-oidc)).
2. Create the first admin. The command prompts for the password twice, or reads it
   from a file; it refuses if an admin exists unless `--force`:

   ```bash
   python -m api.admin create-admin --username alice
   docker compose exec app python -m api.admin create-admin --username alice
   ```

3. Create the other accounts (`create-user --role reader|analyst|admin`; `reader` is the default), and a token for
   each script, shown once, valid 90 days unless `--days` says otherwise:

   ```bash
   python -m api.admin create-token --user alice --name nightly-import --days 30
   curl -H "Authorization: Bearer ctp_..." http://localhost:8000/api/jobs
   ```

`list-users`, `set-password` and `disable` (`--enable` reverses it) complete the
command. Roles: a `reader` reads reports, bundles and coverage; an `analyst` also
imports, records review decisions, finalizes, exports and deletes the reports they
imported; an `admin` also deletes any report and manages settings, the
relationship policy and the thresholds. A report stored before authentication was
turned on has no owner: only an admin deletes it. Five sign-in attempts for a
username in 15 minutes lock that username for 15 minutes. The attempt is counted
before the password is checked, so the lock also stops the account's real owner for
those 15 minutes; `python -m api.admin set-password --username NAME` lifts it at once.
Sign-in is also limited per client address (`LOGIN_RATE_LIMIT`, default `10/minute`).
Rate limits count per signed-in user, or per client address when no user is resolved; sign-in always counts per address.
The counters are in the database, shared by all the API processes, and a restart keeps them. While the database does
not answer, each process counts in its own memory.
`python -m api.admin list-tokens` and `revoke-token --id ID` manage the tokens.

An admin can do the same from the web interface, on the Access page (sidebar): create a
local user, change a role, disable or enable an account, set a password, and create or
revoke any token. Every user has a "My tokens" page for their own tokens. A token is shown
once, when it is created. A new password or a change of role ends the user's sessions and
revokes their tokens. Disabling a user ends their sessions and revokes no token; a
disabled user's tokens are refused until the account is enabled again. An admin cannot
disable or demote their own account, and the last enabled admin cannot be disabled or
demoted. The command line stays available and uses the same functions; it is the way to
create the first admin, and to recover when no admin can sign in: `python -m api.admin
disable` refuses the last enabled admin too (`refused: this is the last enabled admin`,
exit code 1).

Changes of roles and disabled flags are serialised by one database lock, in the same
transaction as the write. Two changes made at the same time are applied one after the
other: a change of the display name does not restore a role or an account that another
admin has just changed, and the last-admin rule is checked on the state the other change
committed. A change to an account that no longer exists is refused, and nothing is written.

Sessions and tokens travel in clear text over plain HTTP. Authentication beyond the
loopback address goes through the `proxy` profile (TLS, option C below): the session
cookie is `Secure` when the request arrived over HTTPS (the scheme, or the proxy's
`X-Forwarded-Proto: https`), and is sent without `Secure` over plain HTTP, because
Safari refuses a `Secure` cookie on `http://localhost`, which is how a Docker published
port is reached. Over plain HTTP anyone on the path can read it.

### Sign-in with an identity provider (OIDC)

`AUTH_MODE=oidc` (identity provider only) or `both` (also local accounts, which is
how the first admin and the API tokens are made) sign people in with any OpenID
Connect provider. The API is a confidential client using the authorization code
flow with PKCE (S256), `state` and `nonce`.

1. At the identity provider, create a client for CTIParsor:
   - type: confidential (it has a secret), standard flow (authorization code) only;
   - valid redirect URI: exactly the callback URL, for example
     `https://cti.example.org/api/auth/oidc/callback`. Use https; the address is the
     one browsers reach CTIParsor on, so behind the `proxy` profile it is the proxy's;
   - scopes `openid profile email`, and a claim that lists the user's groups
     (`groups` by default) in the **ID token**.
2. Write the client secret to a file the API can read, and mount it (a Docker
   secret works). The secret is read from the file at each use; it is never an
   environment variable.
3. Set, in `.env` (all described in [configuration.md](configuration.md#authentication)):

   ```env
   AUTH_MODE=both
   OIDC_ISSUER_URL=https://idp.example.org/realms/cti
   OIDC_CLIENT_ID=ctiparsor
   OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
   OIDC_REDIRECT_URI=https://cti.example.org/api/auth/oidc/callback
   OIDC_ROLE_MAP=cti-admins=admin,cti-analysts=analyst,cti-readers=reader
   ```

   The API refuses to start if any of these is missing, if the issuer or redirect
   URI is not https (`http://localhost` and `http://127.0.0.1` are accepted for
   tests), if the secret file cannot be read or is empty, or if a role in the map is
   not `reader`, `analyst` or `admin`. `OIDC_ISSUER_URL` must be the `issuer` of the
   provider's discovery document, character for character.

How it behaves:

- The web interface sends the browser to `GET /api/auth/oidc/login?next=/path`; after
  the provider authenticates the user, the callback creates the same session and
  cookie as a local sign-in and sends the browser to `next` (a local path only; any
  other value becomes `/`). A refusal sends the browser to `/login?error=<code>`:
  `state`, `token`, `idp`, `denied`, `no_role`, `disabled`, `config`, `busy`, and
  `account` (the account could not be created).
- The sign-in is tied to the browser that started it: `login` sets a cookie `ctiparsor_oidc` (`HttpOnly`, `SameSite=Lax`, 10 minutes) and the callback refuses a request without the matching cookie, so a link to someone else's callback does not sign you in as them.
- The account is created at the first sign-in, named after `preferred_username`
  (`OIDC_USERNAME_CLAIM`), else `email`, else `sub`. It is identified by the issuer
  and `sub`, never by name: a username already taken, by a local account too, gets a
  `-2` suffix, and nobody is signed in to a local account by an identity provider.
- The role is recomputed from the groups at every sign-in; the highest mapped group
  wins. A person with no mapped group is refused, and an existing account that lost
  every group has its sessions ended. Disabling the account in CTIParsor
  (`python -m api.admin disable`) refuses it too. A group removed at the provider
  takes effect at the next sign-in, not in a session already open.
- The last enabled admin is the exception to the group mapping. When a sign-in would
  take the admin role from the only enabled admin of the service (its groups map to
  `analyst` or `reader`), the account keeps the admin role, the sign-in succeeds, and
  the log gets one `[auth]` warning with the username. A second enabled admin, which
  can be a local account, lets the mapping demote the account as usual. A sign-in whose
  groups map to no role is still refused (`no_role`); it changes no role, but its open
  sessions end. The sign-in
  callback is a `GET`, which the audit trail does not record (`api/audit.py`), so the
  warning is the only record of a kept role.
- `POST /api/auth/logout` ends the CTIParsor session only. There is no logout at the
  provider (no RP-initiated logout): the person stays signed in there.
- The session cookie is `SameSite=Strict`, so the browser does not send it on the
  redirect that follows the callback; the web interface asks `GET /api/auth/me` once
  loaded, which carries it.
- The discovery document and the keys are cached for an hour; an ID token with an
  unknown `kid` fetches the keys once more. Only asymmetric signatures are accepted.
  A group name cannot contain a comma. If the provider sends groups outside the ID
  token (Entra ID with many groups), they are not read.

**What is qualified (2026-11-13, #707).** The sign-in above was run end to end
against `ghcr.io/navikt/mock-oauth2-server` 2.1.10, pinned by digest in
`docker/oidc-test/compose.yaml`: a test provider that signs with a key it makes at
start-up and whose login page takes any subject and any claims. With
`AUTH_MODE=oidc` and `OIDC_ROLE_MAP=e2e-readers=reader,e2e-analysts=analyst,e2e-admins=admin`,
the browser signs in through the provider; the groups claim gives the role; a
person in no mapped group is refused at `/login?error=no_role` with no session; a
person moved between groups has the new role at the next sign-in; sign-out ends the
session; an expired session goes back to the sign-in page, and signing in again
works (`scripts/check_browser_e2e.sh --auth oidc`, `frontend/e2e/auth-oidc.spec.ts`,
4 of 4 passed). The issuer was `http://localhost:18080/default`, the redirect URI
`http://127.0.0.1:8765/api/auth/oidc/callback`, the client secret read from a file.
**Not qualified:** Keycloak, Entra ID or any other production provider; an issuer
over https (the code path is the same, but no run was made); the provider's own
logout; a group claim outside the ID token; discovery and key rotation at a real
provider. The provider's login page is not a test of the provider's password or
MFA policy. The commands are in [TESTING.md](../TESTING.md#browser-journey-adr-0094-item-4).

Keycloak: create a client with *Client authentication* on and the callback as valid
redirect URI, add a *Group Membership* mapper to the client scope (token claim name
`groups`, *Full group path* off, added to the ID token), and use
`https://HOST/realms/REALM` as issuer. Entra ID: register a web application with the
callback as redirect URI, create a client secret, set *Groups claim* in *Token
configuration* to the security groups (use *Group ID*, so the map is
`<group object id>=admin`), and use `https://login.microsoftonline.com/TENANT/v2.0`
as issuer.

Start the API with `python run_api.py` or the Compose stack, the only supported
launches: the start guard reads `API_HOST` (or `API_PUBLISHED_HOST`), and a bare
`uvicorn --host ...` gives it nothing to judge (the start log then warns). Each request
is then judged by the address it arrived at: beyond loopback, with settings
the start guard would refuse for that address (`AUTH_MODE=off`, or no declared TLS proxy),
it gets 503, and the log names the setting to change.
`API_PUBLISHED_HOST` is set by Compose from `CTI_BIND`; do not set it by hand.
When authentication is on, a request for `/api` or the interactive docs (`/docs`,
`/redoc`, `/openapi.json`) without a valid session or token gets 401 before its body
is read.

In the Docker stack the `app` container always binds `0.0.0.0`, so the guard judges
the address compose publishes the port on (`CTI_BIND`, passed as `API_PUBLISHED_HOST`):
the default stack, published on `127.0.0.1`, starts with `AUTH_MODE=off` for one
analyst, and a `CTI_BIND` that is not loopback needs `AUTH_MODE=local` (or `oidc`,
`both`) or the container stops. The `proxy` profile (TLS on `CTI_TLS_BIND`) is not seen
by the application: exposing it with `AUTH_MODE=off` leaves the proxy's basic
authentication as the only control, which ADR-0097 does not recommend for a shared
service.

## 3. Three ways to run it

### Option A — stay on loopback, reach it over SSH

No configuration change at all. Leave `CTI_BIND=127.0.0.1` (the default) and
have each analyst forward the port:

```bash
ssh -N -L 8000:127.0.0.1:8000 analyst@cti-host
```

They then open `http://127.0.0.1:8000` on their own machine. Access is governed
by SSH, which you already administer, and nothing new listens on the network.

This is the safest option and the cheapest to set up. Its limit is comfort: each
analyst needs an SSH account and has to remember the tunnel.

### Option B — bind to a private interface, filter with the firewall

Pick the interface facing your analysts and restrict it to their subnet.

```dotenv
# .env
CTI_BIND=10.0.5.12
CTI_PORT=8000
AUTH_MODE=local      # or oidc, or both; the start guard refuses this bind with AUTH_MODE=off
```

```bash
docker compose up -d
sudo ufw allow from 10.0.5.0/24 to any port 8000 proto tcp
```

Simple, and it keeps the port off every other network. It is still plaintext
HTTP, so the session cookie and the tokens travel in clear text inside that
subnet; anyone there who has no account cannot get past the sign-in
([Authentication](#authentication)).

### Option C — TLS + password proxy in front

The practical answer for a small team, and already built into the compose
stack — the `proxy` profile (nginx, unprivileged) in front of `app`, both on
loopback until the proxy takes over the exposed port.

#### Automated setup (`bash setup.sh --https`)

To configure the built-in proxy in one step (certificate, `htpasswd`, `.env`,
and Compose/Nginx validation):

```bash
bash setup.sh --https
docker compose up -d
```

The script:

- keeps `CTI_BIND=127.0.0.1` so the API stays on loopback only and sets
  `CTI_TLS_BIND` (default `0.0.0.0`), `CTI_TLS_PORT` (default `8443`),
  `API_ALLOWED_HOSTS`, `FORWARDED_ALLOW_IPS=*`, and `COMPOSE_PROFILES`
  (appending `proxy` without removing existing profiles such as `monitoring`);
- sets `AUTH_MODE=local` only when unset, empty, or `off` (preserving `local`,
  `oidc`, and `both`), and resets a truthy `ALLOW_PLAINTEXT_HTTP` back to `0`;
- preserves existing `docker/nginx/certs/cti.{crt,key}` and
  `docker/nginx/htpasswd` on re-runs unless replacement files or credentials are
  explicitly supplied, or generates a self-signed RSA-4096 certificate with a
  matching DNS or IP SAN (valid 365 days);
- validates PEM format, RSA/ECDSA key algorithm, public-key match, expiration,
  and SAN/hostname match via OpenSSL, writes `htpasswd` using bcrypt cost 12
  (or `openssl passwd -6` SHA-512-crypt fallback), and sets file permissions
  for unprivileged Nginx (`uid`/`gid` `101`);
- prints the final HTTPS URL, SHA-256 certificate fingerprint, and the
  `docker compose exec app python -m api.admin create-admin --username <user>`
  command.

For non-interactive runs, pass `SETUP_HTTPS_HOST`, `SETUP_HTTPS_BIND`,
`SETUP_HTTPS_PORT`, `SETUP_HTTPS_CERT` + `SETUP_HTTPS_KEY` (or
`SETUP_HTTPS_SELF_SIGNED=1`), `SETUP_HTTPS_USER`, and `SETUP_HTTPS_PASSWORD`.
Do not combine `--https` with `--offline=DIR`: run `--offline=DIR` first, then
`--https`.

**Two-step sign-in.** When `AUTH_MODE` is on, analysts authenticate twice with
independent credentials: first at the Nginx Basic auth gate
(`docker/nginx/htpasswd`), then at the CTIParsor application login screen.

**Trust & renewal.** For a self-signed certificate, distribute
`docker/nginx/certs/cti.crt` out-of-band and have analysts compare its SHA-256
fingerprint before trusting it. To renew or install a CA-issued pair, pass both
files and re-run:

```bash
SETUP_HTTPS_CERT=/path/to/fullchain.pem SETUP_HTTPS_KEY=/path/to/privkey.pem \
  bash setup.sh --https
docker compose up -d
```

**Backup & rollback.** Before modifying `.env`, `setup.sh --https` saves a
mode-`600` copy to `.env.bak.<UTC-timestamp>`. If certificate validation,
`htpasswd` creation, Compose validation, or `nginx -t` fails, it restores
`.env` from that backup, restores any replaced pre-existing cert/key/`htpasswd`,
and removes only newly created files.

#### Manual setup

```dotenv
# .env
CTI_BIND=127.0.0.1
CTI_PORT=8000
FORWARDED_ALLOW_IPS=*
```

```bash
mkdir -p docker/nginx/certs
openssl req -x509 -newkey rsa:4096 -nodes -days 365 \
  -keyout docker/nginx/certs/cti.key -out docker/nginx/certs/cti.crt \
  -subj '/CN=cti.example.internal'
htpasswd -nBC 12 alice > docker/nginx/htpasswd   # bcrypt, prompts for the password (apt install apache2-utils)
chmod 644 docker/nginx/certs/cti.crt docker/nginx/htpasswd
chmod 640 docker/nginx/certs/cti.key && sudo chown 0:101 docker/nginx/certs/cti.key
echo "CTI_TLS_BIND=0.0.0.0" >> .env        # or one address of the host; without it, this machine only
docker compose --profile proxy up -d       # https://<host>:8443
```

Use a long generated password, for example the output of `openssl rand -base64
24`, and keep it in a password manager. nginx limits each client address to 10
requests a second (bursts of 1000, then `429`; clients behind one NAT, or behind
Docker Desktop or rootless Docker, share one address), which slows guessing down but
does not stop it: a short or reused password can still be found, from one
address over time or from many at once.

Without `htpasswd`, `printf 'alice:%s\n' "$(openssl passwd -6)"` writes a
salted SHA-512-crypt entry, which nginx also reads. Do not use
`openssl passwd -apr1`: APR1 is built on MD5. An existing `$apr1$` line still
works; replace it. TLS 1.2 offers only forward-secret ECDHE suites
(`docker/nginx/default.conf`); they need an RSA or ECDSA key, which the
command above makes.

This gives you TLS and a gate, and it is the only option here where the
credential is something other than "can you route to the port". Note what it
does *not* give you. With `AUTH_MODE=off`, nginx authenticates people, but the
application still has one shared workspace behind it: everyone who logs in sees,
and can delete, everyone else's reports. With `AUTH_MODE` on, the application
signs people in too ([Authentication](#authentication)): an analyst deletes only
the reports they imported, an admin deletes any, and a reader deletes none. Every
signed-in user still reads every report.

The nginx config, with the SSE-buffering settings it needs (`proxy_buffering off`,
`proxy_read_timeout 3600s`), is `docker/nginx/default.conf`, already wired into
`compose.yaml`. The `FORWARDED_ALLOW_IPS` reasoning is in
[docs/docker.md §Reaching it from other machines](docker.md#reaching-it-from-other-machines).
`*` holds only while nginx replaces `X-Forwarded-For` (it does, in
`docker/nginx/default.conf`) and the app is reachable only through nginx.
`CTI_BIND=127.0.0.1` above keeps other machines out, not the processes of this
host: one of them can reach the port, choose its `X-Forwarded-For` and dodge the
per-address sign-in limit (the lock after five failures for one username still
holds). On a host you share, do not publish the port. Behind another load
balancer, trust that balancer's address instead of `*` (not tested).

**How the two gates coexist when `AUTH_MODE` is on (#1113).** nginx's password gate
and the application's own authentication are two separate layers, and the
`Authorization` header belongs to the first one. A browser that signed in to
`auth_basic` sends `Authorization: Basic …` on every request, so the delivered
`docker/nginx/default.conf` never forwards that header to the app: a `map` on
`$http_authorization` yields the header unchanged when it is a `Bearer` — an API
token, which the app reads — and the empty string otherwise, which makes nginx
drop the header. Only `location = /metrics` needs the Bearer (the scraper's
`METRICS_TOKEN`), and it gets the same treatment. The app is safe on its own too:
`api/auth/deps.py` reads an `Authorization` header only when its scheme is
`Bearer`, and otherwise lets the session cookie decide, so a `Basic` header that
reaches it anyway (another proxy in front, the published port) no longer fails the
request with 401. Sign in to the app with its own accounts on top of the proxy's
gate; the two passwords are independent.

The proxy accepts a request body of up to 72 MB (`client_max_body_size`). That covers
the largest upload with enrichment on: a 50 MB report, a 20 MB STIX baseline and the
64 KB form. A proxy in front of the API must accept at least 70 MB plus 64 KB too
([api.md](api.md#how-large-a-request-may-be)).

## 4. Running it as a service

Every compose service already declares `restart: unless-stopped` — `app`,
`worker` and `postgres` come back on their own after a crash or a host
reboot (as long as the Docker daemon itself is enabled at boot, the default
on most distributions: `sudo systemctl enable docker`). No systemd unit is
needed for the application itself:

```bash
docker compose up -d
```

If you want one anyway — e.g. to gate startup on something else, or to get
`systemctl status` for the whole stack — wrap `docker compose` rather than
the Python process directly:

```ini
# /etc/systemd/system/ctiparsor.service
[Unit]
Description=CTIParsor (docker compose)
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=true
WorkingDirectory=/opt/ctiparsor
ExecStart=/usr/bin/docker compose up -d
ExecStop=/usr/bin/docker compose down

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now ctiparsor
```

## 5. Workers and memory

Since ADR-0046 the pipeline can run in a process of its own. `CTIPARSOR_ROLE`
decides:

| Role | Who runs the pipeline | Use |
|---|---|---|
| `all` | the API process, through a queue loop in a background thread | one machine, one process — not used by the compose stack |
| `api` | nobody in this process; the routes only queue the report | `app`'s role in `compose.yaml` — reports are processed by separate `worker` containers |
| `worker` | this process, `python -m api.queue_loop`, in the foreground | the `worker` service's role in `compose.yaml`, one or more containers, each with its own memory budget |

The queue is the `jobs` table: a worker claims the oldest `queued` row with an
atomic conditional update, stamps it with its id, and refreshes
`heartbeat_at` every `WORKER_HEARTBEAT_S` (30 s) while the report runs. A
`processing` row whose stamp is older than `WORKER_LEASE_TIMEOUT_S` (180 s)
belonged to a worker that died and is requeued by whichever worker sees it
first; Stage 3 checkpoints make the restart cheap. Several workers therefore
share one PostgreSQL job store safely — a local SQLite file could not have
supported this, which is why the compose stack uses PostgreSQL (and, since
ADR-0053, why PostgreSQL is the only datastore CTIParsor supports at all).
All workers share the same `cti-state` volume as the API (uploads/output).

`app` and `worker` already carry the right `CTIPARSOR_ROLE` in
`compose.yaml` — nothing to configure. Scale workers with:

```bash
docker compose up -d --scale worker=2
```

`API_WORKERS` defaults to `1`. **Leave it there unless you have measured the
memory.**

The concurrent-job limit (`WORKER_MAX_CONCURRENT`) is a counter held in the
process, not in the database. With four workers you get four independent
counters, so the effective limit — and peak model memory, which is what actually
saturates the machine — is multiplied by four. The launcher prints a reminder
when you raise it.

More workers do not help the common case anyway: each report already runs in its
own subprocess, so the API process is not where the time goes.

**`WORKER_MAX_CONCURRENT` defaults to 1**, for a host install as for the
compose worker. Each concurrent report holds roughly 4.4 GB resident with the NER models
loaded (CyNER when `CYNER_ENABLED=true`, GLiNER when `GLINER_ENTITY_TYPES`
names a type, which the default does); with neither, the evaluation runs of November
2026 held in 1.5 to 2.2 GB per process
([eval/ner-swap-2026-11.md](eval/ner-swap-2026-11.md)). The sizing rule below
keeps 4.4 GB as its ceiling: the former default of 10 asked for ~44 GB, and below
about 48 GB of host RAM the OS OOM killer set the real limit by killing the
workers. Raise it only from a measurement, and in the compose stack raise
`CTI_WORKER_MEMORY` by 4.4 GB per extra report.
`scripts/measure_cold_start.py` measures the figure on your host and suggests a
value:

```bash
docker compose run --rm dev python scripts/measure_cold_start.py
```

It exits non-zero and declines to suggest anything if a step fails — a partial
measurement understates the peak RSS and would recommend a pool several times
too large.

### What happens when every slot is busy

A report submitted while all slots are taken is **queued, not dropped**. It sits
at status `queued`; the loop claims it when a report finishes or on its next
poll (`WORKER_POLL_S`, 2 s). There is no broker: the table is the queue.

`API_QUEUE_MAX_DEPTH` (default 50, `0` = unbounded) caps the wait. Past it, the
upload is refused with HTTP 503 rather than accepted and quietly discarded — an
analyst who gets a 503 knows to retry, where a report accepted and never run
looks finished.

Jobs left `processing` by a crash or a redeploy: on a host install
(`CTIPARSOR_ROLE=all`), the API requeues those whose lease has expired when it
starts. In the container stack the API requeues nothing; a worker requeues the job
once its lease expires (`WORKER_LEASE_TIMEOUT_S`, 180 s by default). Either way, a
restart mid-report costs the run, not the submission.

`GET /api/queue/status` lists every worker that runs, busy or idle, and what
waits in the queue; [operations.md](operations.md) says what to watch, and what
each signal does not say.

## 6. Before you expose it

- [ ] The image is a release's, pinned by digest (`CTI_IMAGE` in `.env`), or built
      from a release tag; either way the web UI is built into it
- [ ] `.env` is not world-readable — it holds LLM API keys (`chmod 600 .env`)
- [ ] `DATABASE_URL` is set and reachable (mandatory since ADR-0053 — no
      SQLite fallback); if PostgreSQL's own data directory sits on a mounted
      Windows drive under WSL2, move it to native Linux storage the same way
      `cti_stix.db` used to need — every page fault across a 9p/DrvFs mount
      is paid at query time, and no amount of tuning recovers it
- [ ] You have decided which of options A/B/C applies, and `AUTH_MODE`: with
      `off`, everyone who can reach the port is someone you would let delete any
      report; with `local`, `oidc` or `both`, the first admin is created
      ([Authentication](#authentication))
- [ ] Backups: a dump of the database (both stores, ADR-0053) AND an archive
      of the `cti-state` volume (uploaded sources, exported bundles), taken
      together with `app` and `worker` stopped, and one restore tried into an
      empty project — see [docs/docker.md](docker.md#data-and-backups)

## 7. Air-gapped hosts

Nothing above assumes internet access at run time — the pipeline only calls
the LLM endpoint in `.env`, and the models, indexes and corpora are local
files (or reachable at `http://ollama:11434` when the `ollama` profile is
used, itself on no external network). What needs the network is the
*install*, and ADR-0054 packages it around Docker (supersedes ADR-0040's
wheel/deb bundle):

1. On a connected machine with Docker, the **same CPU architecture** as the
   target, in a clean checkout (no uncommitted changes), run
   `bash scripts/package_offline_docker.sh` (add `--with-llm[=MODEL[,MODEL...]]`
   to bundle local Ollama models, and `--with-proxy` to bundle the TLS front).
   It builds the image, saves every image the
   stack needs, runs `bootstrap --strict` locally to populate the NLP-model/corpus
   cache and the rule store, exports both (a volume tar and a `pg_dump`), and
   packs `dist/cti-parsor-offline-docker-<rev>-<arch>.tar` (+ `.sha256`).
   `--strict` stops the build when a model does not download or does not load
   from the cache with the network off, or when a corpus does not sync. The
   packager downloads even when `.env` says offline: it runs the build with
   `HF_HUB_OFFLINE=0` and `TRANSFORMERS_OFFLINE=0`. The `pg_dump` covers the
   `public` schema, without large objects. It has the schema of every table, but
   the data only of the six rule-store tables and of `schema_migrations`: the
   reports stay on the packaging machine. The packager stops if the table of
   contents of the dump shows the data of any other table, of another schema, or
   a large object. Then archive the source tree at the same commit:
   `git archive --format=tar.gz -o ctiparsor-src.tar.gz HEAD`.
2. Replay it before you carry it over, on a machine you're willing to cut
   network access to: `tar xf
   dist/cti-parsor-offline-docker-*.tar && bash
   scripts/check_offline_bundle_docker.sh offline` loads the images,
   restores the volumes/database, and runs `scripts/docker_smoke.sh` against
   the result plus a rule-count check. The check reads `.env` first, and it
   starts the `ollama` service and checks that each bundled model is in it.
   With a model in the bundle, `.env` must name it (`LLM_PROVIDER=ollama`,
   `OLLAMA_MODEL`, `OLLAMA_BASE_URL=http://ollama:11434`). Without one,
   `LLM_PROVIDER` must be `ollama`, `vllm` or `lmstudio`; `--allow-no-llm`
   lets a bundle with no model through, and then `--job` requires only stages
   2c, 2d and 2e. With `--job`, the job's stage report must show each stage in
   `SMOKE_REQUIRED_STAGES` (default `2c 2d 2e 3`) as run, unless the
   configuration turned it off. The restore refuses a database that holds a row
   outside the rule store, and `--job` leaves a job: a second run on the same host
   needs `docker compose down -v` first, or `OFFLINE_FORCE_RESTORE=1`.
3. On the target, with `ctiparsor-src.tar.gz` and the bundle in one
   directory, check the transfer with `sha256sum -c
   cti-parsor-offline-docker-*.tar.sha256`, then
   `mkdir ctiparsor && tar xzf ctiparsor-src.tar.gz -C ctiparsor`,
   `mkdir bundle && tar xf cti-parsor-offline-docker-*.tar -C bundle`,
   `cd ctiparsor`, then
   `OFFLINE_BUNDLE_DIGEST=<sha256> bash setup.sh --offline=../bundle/offline` (see
   *Where the bundle comes from*, below). The bundle's origin, its checksums and
   the image architecture are verified before anything is loaded;
   `docker compose up -d` is the only step
   left afterward — no `bootstrap` run needed, the data is already restored.
   The archives `cti-cache.tar.gz` and, when the bundle has a model,
   `ollama-models.tar.gz` are required: a missing one stops the install. The
   restore also stops on a database that holds a row outside the rule store (see
   below).
   The source tree must be at the bundle's revision (`BUNDLE_GIT_REV` in
   `bundle/offline/bundle.env`); nothing checks it.

**Where the bundle comes from.** `SHA256SUMS` and the `.tar.sha256` travel with
the files they cover: whoever can change the bundle can rewrite them, so they
only catch accidental damage. `setup.sh --offline`,
`check_offline_bundle_docker.sh` and `update_offline_corpora.sh` therefore load
nothing until one of these holds:

- **A signature.** Package with `OFFLINE_SIGNING_KEY=<SSH private key>` (for
  example one made by `ssh-keygen -t ed25519`): it writes `SHA256SUMS.sig`. On
  the target, `OFFLINE_ALLOWED_SIGNERS=<file>` names an
  [allowed_signers file](https://man.openbsd.org/ssh-keygen#ALLOWED_SIGNERS),
  one line per trusted signer: `alice@example.org ssh-ed25519 AAAA...`. Carry
  that file to the target once, apart from the bundles.
- **A digest.** The packaging script prints the sha256 of `SHA256SUMS`. Send it
  by another channel than the bundle (phone, a signed message) and pass it as
  `OFFLINE_BUNDLE_DIGEST=<sha256>`.
- **Neither.** `OFFLINE_ALLOW_UNVERIFIED=1` installs the bundle anyway, with a
  warning: you are trusting every hand and medium it went through, with code
  that runs on this host.

Where `ssh-keygen` is installed, a signature that does not match `SHA256SUMS`
is refused in every case. A file in the bundle that `SHA256SUMS` does not list is
always refused. Unpack the tarball in an empty directory outside the source tree,
as above: it is unpacked before it can be checked. Keep that directory on a local
disk that only you can write to until the install ends. For a bundle packaged
before this check, run `sha256sum offline/SHA256SUMS` on the machine that built it.
The source archive is not covered by these checks: compare its sha256 by the
same other channel, or take it from the release you trust.

On a host with the classic image store (overlay2 without the containerd
snapshotter), `setup.sh --offline` writes a `compose.override.yaml` next to
`compose.yaml` that names the plain tag of each service whose pinned image
came from the bundle, since `docker load` there restores the tag but not the
digest. Compose reads it on every run in that directory, so delete it once the
host can pull, to go back to the digest pins. `docker info` shows the store:
`driver-type: io.containerd.snapshotter.v1` under Storage Driver means the
containerd store, where no override is needed. A file the script did not write
is never overwritten; setup.sh stops and prints the lines to merge into it.

`setup.sh --offline` writes `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1` into
`.env` when they are absent. The worker loads two Hugging Face models on every
report, and without these switches a Hub lookup there fails or stalls. Measured
on Docker 29.9.2, loading those two models took 20 s online, 156 s with the
connection refused, over 15 minutes (killed) with packets dropped, and 40 s
with packets dropped and the switches set.

The bundled Ollama model, if any, runs as the `ollama` compose profile
(`docker compose --profile ollama up -d`) — no separate systemd unit, no
host-installed `ollama` binary. Its CPU limit, context window and GPU settings
are in [docs/configuration.md](configuration.md#ollama-local-free). Models and
images are frozen at the bundle's build date (`offline/bundle.env` says when),
so a security update needs a new bundle.

`setup.sh --offline` does not restore over a database that holds a row outside the
rule store (a report, a review decision, an override, a cache): it stops before
the restore, because `pg_restore --clean` drops and recreates every table.
`OFFLINE_FORCE_RESTORE=1` overrides that and erases those rows in the database. The `cti-state` volume (uploads and outputs) is not touched. Images,
models and code have no in-place update that keeps the reports; the corpora do
(below). Back up first: the database dump and the `cti-state` archive of
[docs/docker.md](docker.md#data-and-backups); nothing merges that backup back
in.

Corpora can be refreshed without losing reports:
`scripts/package_offline_corpora.sh` on the connected machine, then
`scripts/update_offline_corpora.sh` on the target
(the commands are in the README's offline section; the bundle's origin is proven
the same way as above). It replaces `corpora/` in
the `cti-cache` volume and rebuilds the rule store from the clones, reading them
from disk. The models and the job store are not touched. Run it while no report
is running, because the rebuild commits one statement at a time.

## 8. PostgreSQL for both stores

`DATABASE_URL` is mandatory (ADR-0053 removed SQLite support entirely — the
API and the CLI test suite both refuse to start without it). Point it at a
real PostgreSQL server:

```dotenv
DATABASE_URL=postgresql://ctiparsor@db.example.internal:5432/ctiparsor
PGPASSWORD=...
```

An install still on the pre-ADR-0053 single-file `cti_stix.db` layout copies
its existing rows once, with **both** scripts (they cover different tables —
job-store rows and rule-store rows respectively):

```bash
docker compose run --rm dev python scripts/migrate_jobs_to_postgres.py --dry-run    # counts only
docker compose run --rm dev python scripts/migrate_jobs_to_postgres.py              # one transaction, all or nothing
docker compose run --rm dev python scripts/migrate_rules_to_postgres.py --dry-run   # counts only
docker compose run --rm dev python scripts/migrate_rules_to_postgres.py             # one transaction, all or nothing
```

The detection-rule corpus now lives in the same PostgreSQL database as the
job store — `make detection-index` still rebuilds it, just against
PostgreSQL instead of a local SQLite file. Size the server's
`max_connections` for uvicorn's thread pool plus one connection per running
report; the default 100 is ample for one instance. The compose stack does
all of this for you with a hardened `postgres` service — see
[docs/docker.md](docker.md).

## See also

- [docs/docker.md](docker.md) — the container reference this page builds on
- [SECURITY.md](../SECURITY.md) — full security posture and threat model
- [docs/adr/](adr/) — architecture decisions, including the sandboxing posture
  for URL ingestion (ADR-0029) and the Docker-only install/dev/air-gap
  decision (ADR-0054)
