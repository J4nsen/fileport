# fileport

Share files and folders from existing volumes through links. Self-hosted,
written in Rust, built for Kubernetes.

fileport does one thing: an administrator picks a file or folder that already
exists on a mounted volume and gets a link for it. It does not upload, move or
delete your files, and it does not need to own your storage.

- **Download shares** for single files and whole folders, with sub-folder
  navigation and resumable downloads (HTTP range requests).
- **Folders as ZIP, streamed.** Archives are written on the fly without
  compression and without temporary files. Memory use stays constant
  (about 20 MB while streaming a 15 GB folder) and the exact size is known
  up front, so browsers show real progress. An interrupted ZIP download can
  be resumed like a file (`wget -c`, `curl -C -`, the browser's "resume").
- **Upload shares (file drop).** Recipients can hand in files without seeing
  what is already there. Only possible on volumes explicitly marked writable.
- **Password, expiry date, download limit** per share; links can be revoked
  or replaced at any time.
- **Two separate endpoints.** Share links and the admin interface are served
  on different ports and hostnames. The admin side requires a login:
  through OpenID Connect (Authelia, Keycloak, Dex, ...), with user name and
  password for users listed in the configuration, or either.
- **WebDAV (per share, read-only).** A share can also be offered as a
  network folder, for example to mirror a large folder with `rclone sync`.
  The share page then tells recipients how.
- **Two plugin interfaces** in the code base: storage providers (where
  shared files come from; included: the local file system) and deliveries
  (how they reach the recipient; included: web pages and WebDAV).
- **SQLite or PostgreSQL**, selected by the database URL.
- Audit log, Prometheus metrics, German and English interface, light and
  dark theme.

## How it is put together

One binary, three listeners:

| Listener | Port | Serves | Expose to |
|---|---|---|---|
| public | 8080 | share pages, downloads, ZIP, uploads, WebDAV if enabled | the internet |
| admin | 8081 | login, admin API, admin UI | administrators (optionally behind a forward-auth proxy) |
| ops | 9090 | `/healthz`, `/readyz`, `/metrics` | the cluster only |

The public listener contains no admin routes at all: the separation is made
by separate routers, not by path prefixes.

Share links look like `https://share.example.com/s/<token>`. The token is
256 bits of randomness. Requests are matched against its hash; in addition
the token is stored encrypted with the server's secret key, so that the admin
interface can show a share's link again later ("Show link" in the share
list, recorded in the audit log). A share can also get a new link at any
time; the old one then stops working. Passwords are never stored in a
readable form and are shown only when they are set.

Between a link and the files there are three layers:

```
deliveries    web pages (/s/<token>)   WebDAV (/dav/<token>/)   ...
access        resolve the link, password, expiry, download limit, audit log
providers     local file system   ...
```

Deliveries and providers are plugins. What a link gives access to is decided
in one place, so a share behaves the same whichever way it is used.

## Install on Kubernetes

Requirements: an OpenID Connect provider, and the data you want to share
available as Kubernetes volumes (PVC, NFS, hostPath, ...).

1. Register a client at your identity provider with the redirect URI
   `https://<admin host>/auth/callback` (authorization code flow, PKCE S256,
   client authentication `client_secret_basic`). Without an identity
   provider, see [Login with user name and password](#login-with-user-name-and-password)
   and leave out everything about OIDC below.

2. Create the secret:

   ```sh
   kubectl create namespace fileport
   kubectl -n fileport create secret generic fileport \
     --from-literal=secret-key="$(openssl rand -base64 48)" \
     --from-literal=oidc-client-secret='<client secret>'
   # with PostgreSQL additionally:
   #   --from-literal=database-url='postgres://user:password@host:5432/fileport'
   ```

3. Write a values file:

   ```yaml
   public:
     host: share.example.com
     ingress:
       enabled: true
       className: nginx
       annotations:
         # uploads and large downloads must not be buffered or cut off
         nginx.ingress.kubernetes.io/proxy-body-size: "0"
         nginx.ingress.kubernetes.io/proxy-request-buffering: "off"
         nginx.ingress.kubernetes.io/proxy-buffering: "off"
         nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"
         nginx.ingress.kubernetes.io/proxy-send-timeout: "3600"
   admin:
     host: files-admin.example.com
     ingress:
       enabled: true
       className: nginx

   config:
     # pod network of the ingress controller, so that the real client
     # address is used for rate limits and the audit log
     trustedProxies: ["10.42.0.0/16"]

   oidc:
     issuer: https://auth.example.com
     clientId: fileport
     allowedGroups: [admins]

   secrets:
     existingSecret: fileport

   mounts:
     - name: media
       volume:
         persistentVolumeClaim:
           claimName: media
     - name: inbox
       writable: true          # may receive uploads
       volume:
         persistentVolumeClaim:
           claimName: inbox
   ```

4. Install:

   ```sh
   helm install fileport ./charts/fileport -n fileport -f values.yaml
   ```

Images are published to `ghcr.io/j4nsen/fileport` (amd64 and arm64): `main`
for the latest commit, version numbers for releases. The chart defaults to
the image tag of its own `appVersion`; set `image.tag` to use another one.

Releases also publish the chart itself, with the same version number as the
image: `helm install fileport oci://ghcr.io/j4nsen/charts/fileport --version
<version>`.

### Things to know

- **Gateway API instead of Ingress:** set `public.httpRoute.enabled` /
  `admin.httpRoute.enabled` and the `parentRefs`. Ingress and HTTPRoute can
  be switched per endpoint.
- **Read access to your data:** the container runs as user and group 65532
  with a read-only root file system. If the shared files are not
  world-readable, set `podSecurityContext.runAsUser` / `runAsGroup`, or add
  the owning group to `podSecurityContext.supplementalGroups`.
- **Volumes are mounted read-only** unless the mount has `writable: true`.
- **SQLite** (default) keeps its database on a small PVC and runs as a single
  replica. For several replicas use `database.type: postgres`. Rate limits
  and concurrency limits are then counted per replica.
- **Who is an administrator:** everyone who can log in. Restrict that with
  `oidc.allowedGroups` and/or `oidc.allowedSubjects`; without either, every
  account at your identity provider can create shares. Users under
  `auth.local.users` are administrators as well.
- **Mounts are configuration, not data:** which directories can be shared is
  decided by the deployment. Nobody can add a path through the web interface.
- `networkPolicy.enabled`, `metrics.serviceMonitor.enabled`,
  `metrics.dashboard.enabled` (see [Metrics](#metrics)) and the other
  options are documented in [`charts/fileport/values.yaml`](charts/fileport/values.yaml).

### Authelia

A client definition for Authelia (4.38 or newer; compare it with the
Authelia documentation of your version):

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: fileport
        client_name: fileport
        client_secret: '<digest from: authelia crypto hash generate pbkdf2>'
        public: false
        authorization_policy: two_factor
        require_pkce: true
        pkce_challenge_method: S256
        redirect_uris:
          - https://files-admin.example.com/auth/callback
        scopes: [openid, profile, email, groups]
        token_endpoint_auth_method: client_secret_basic
```

fileport reads name, e-mail and groups from the ID token and, where the
provider only puts them into the UserInfo response (Authelia's default), from
there. To additionally place Authelia's forward-auth in front of the whole
admin hostname, add the corresponding annotations under
`admin.ingress.annotations`. Never put forward-auth in front of the public
hostname: share links are meant to work without an account.

### Login with user name and password

For installations without an identity provider, or as a second way in,
fileport can check passwords itself. The users are part of the
configuration: there is no sign-up, no user management in the web interface
and no way to change a password there. An identity provider remains the
better choice where one exists, because it can ask for a second factor and
fileport cannot.

Create the hash of a password (at least 12 characters; it is asked for
twice and not shown):

```sh
docker run --rm -it ghcr.io/j4nsen/fileport hash-password
# or from a script: printf '%s' "$PASSWORD" | fileport hash-password
```

and list the user in your values:

```yaml
auth:
  local:
    users:
      - username: jan          # letters, digits and . _ - @
        name: Jan              # optional
        passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$..."
```

With `secrets.existingSecret`, leave `passwordHash` out and put the hashes
into that Secret instead, one `username:hash` per line under the key
`local-users`:

```sh
kubectl -n fileport create secret generic fileport \
  --from-literal=secret-key="$(openssl rand -base64 48)" \
  --from-literal=local-users='jan:$argon2id$v=19$m=19456,t=2,p=1$...'
```

Leave `oidc.issuer` empty to offer only this login; with both configured,
the login page offers both. Changing a password means replacing the hash
and restarting the pods (the chart does that itself when it manages the
Secret). That also ends the sessions started with the old password, as does
removing the user. Wrong passwords are limited per client address and per
user name, see `login_attempts_*` under [Configuration file](#configuration-file).

## Configuration file

The chart generates this file. Outside Kubernetes, write it yourself and
start `fileport --config /path/to/config.toml` (`--check` validates it).

```toml
[server]
public_url = "https://share.example.com"
admin_url = "https://files-admin.example.com"
trusted_proxies = ["10.42.0.0/16"]   # proxies whose X-Forwarded-For is trusted
log_format = "json"                   # or "text"
# public_listen = "0.0.0.0:8080", admin_listen = "0.0.0.0:8081", ops_listen = "0.0.0.0:9090"

[database]
url = "sqlite:///data/fileport.db"    # or postgres://user:pass@host/db

[auth]                                # optional, defaults shown
session_idle_minutes = 120            # a session ends after this time without activity
session_max_hours = 12                # and after this time in any case

# At least one of [oidc] and [[auth.local.users]] is required.
[oidc]
issuer = "https://auth.example.com"
client_id = "fileport"
allowed_groups = ["admins"]
# allowed_subjects = [], scopes = ["openid", "profile", "email", "groups"],
# groups_claim = "groups"

[[auth.local.users]]                  # login with user name and password
username = "jan"                      # letters, digits and . _ - @
name = "Jan"                          # optional
password_hash = "$argon2id$v=19$..."  # from `fileport hash-password`

[limits]                              # all optional, defaults shown
requests_per_second = 20              # per client address on the public listener
requests_burst = 100
downloads_per_client = 8              # simultaneous
archives_total = 8                    # simultaneous ZIP downloads
archives_per_client = 2
archive_max_entries = 50000           # larger folders are refused as ZIP (403)
archive_max_bytes = 214748364800      # 200 GiB, likewise
uploads_total = 16
uploads_per_client = 4
upload_max_file_bytes = 10737418240   # 10 GiB, upper bound for every upload share
unlock_attempts_per_client = 10       # wrong passwords per share within the window
unlock_attempts_per_share = 300
unlock_window_seconds = 600
login_attempts_per_client = 10        # wrong passwords of local users within the window
login_attempts_per_user = 100         # per user name, over all client addresses
login_window_seconds = 600
audit_retention_days = 365            # 0 = keep forever

[delivery.webdav]                     # see "WebDAV" below
enabled = true                        # false: cannot be switched on for any share

[[mounts]]
name = "media"
kind = "local"
options = { root = "/mnt/media" }

[[mounts]]
name = "inbox"
kind = "local"
writable = true
options = { root = "/mnt/inbox", show_hidden = false, follow_symlinks = false }
```

Secrets are better passed through the environment: `FILEPORT_SECRET_KEY`
(at least 32 characters; signs the cookies of the public listener and
encrypts the stored share links), `FILEPORT_OIDC_CLIENT_SECRET`,
`FILEPORT_DATABASE_URL` and `FILEPORT_LOCAL_USERS` (the password hashes of
local users, one `username:hash` per line; a user listed there does not
need a `password_hash` in the file, or an entry in the file at all). If the
secret key changes, existing links keep
working, but the admin interface can no longer show them until a new link is
created for the share. `FILEPORT_LOG`
sets the log filter, for example `info` or `fileport_server=debug`.

## WebDAV

WebDAV is switched on share by share: tick "Also offer through WebDAV" when
creating or editing a download share. The share is then also a read-only
WebDAV folder on the public host:

```
https://share.example.com/s/<token>       the share page
https://share.example.com/dav/<token>/    the same share as WebDAV
```

Recipients do not need to be told separately: the share page shows the
address and the rclone command below the files. Shares without the tick do
not exist under `/dav/`. To keep WebDAV out of a server altogether, set
`[delivery.webdav] enabled = false` (Helm: `config.delivery.webdav.enabled`);
the option then disappears from the admin interface.

Mirroring a folder with [rclone](https://rclone.org), which only fetches
what is new or changed on later runs:

```sh
rclone sync :webdav: ./target --webdav-url https://share.example.com/dav/<token>/

# a share with a password: any user name, the share's password
rclone sync :webdav: ./target --webdav-url https://share.example.com/dav/<token>/ \
  --webdav-user x --webdav-pass "$(rclone obscure 'the password')"
```

- Reading only: `OPTIONS`, `PROPFIND` (depth 0 and 1), `GET` with ranges
  and `HEAD`. Nothing can be changed, and upload shares are not reachable
  this way.
- Expiry, revocation and the password apply as on the share page. For the
  **download limit**, everything one client address fetches from a share
  within twelve hours counts as one download; listing folders does not
  count. This is remembered per replica, so after a restart the client is
  counted once more.
- The per-client request rate limit applies (`requests_per_second`,
  `requests_burst`). rclone slows down on its own when it is hit; for
  folders with very many small files raise the limit or lower rclone's
  `--checkers` and `--transfers`.
- Tested with rclone. File managers of desktop systems speak the same
  protocol but have not been tested.

## Metrics

The ops listener serves metrics for Prometheus at `/metrics`. With the
chart, `metrics.serviceMonitor.enabled` has them scraped by the Prometheus
Operator, and `metrics.dashboard.enabled` adds a Grafana dashboard for them
as a ConfigMap that Grafana's dashboard sidecar loads (label
`grafana_dashboard: "1"`, as in kube-prometheus-stack). Without the sidecar,
import [`charts/fileport/dashboards/fileport.json`](charts/fileport/dashboards/fileport.json)
by hand.

| Metric | Labels | Meaning |
|---|---|---|
| `fileport_build_info` | `version` | always 1 |
| `fileport_http_requests_total` | `listener`, `status` | requests answered |
| `fileport_http_request_duration_seconds` | `listener` | histogram of the time until the response headers were ready; sending a download is not included |
| `fileport_http_requests_in_flight` | `listener` | requests whose response headers are not ready yet |
| `fileport_rate_limited_total` | | requests of visitors refused by the rate limit |
| `fileport_shares` | `kind`, `status` | shares in the database |
| `fileport_shares_created_total` | `kind` | shares created |
| `fileport_downloads_total` | `kind` | downloads counted against the limit of a share (`file`, `archive`, `webdav`) |
| `fileport_downloads_active` | `kind` | downloads being sent right now |
| `fileport_sent_bytes_total` | `kind` | bytes of shared files sent |
| `fileport_uploads_total` | | files received through drop shares |
| `fileport_uploads_rejected_total` | `reason` | uploads refused or failed (`too_large`, `quota`, `busy`, …) |
| `fileport_received_bytes_total` | | bytes received through drop shares |
| `fileport_unlock_failed_total` | | wrong passwords for protected shares |
| `fileport_unlock_blocked_total` | | password attempts refused after too many wrong ones |
| `fileport_admin_logins_total` | | administrators signed in |
| `fileport_admin_login_failed_total` | | sign-ins that failed or were not permitted |
| `fileport_admin_login_blocked_total` | | sign-ins with a password refused after too many failed ones |
| `process_*` | | memory, CPU time, open files and start time of the process |

`fileport_shares` comes from the database, so with several replicas each of
them reports the same numbers: read it with `max`, not `sum`. Everything
else is counted per replica. No metric carries a share, a path or a client
address as a label.

## Behaviour worth knowing

- **Download limit:** every started file download and every ZIP counts as
  one. Resuming an interrupted download does not count again, and can still
  be finished from the same browser after the limit has been reached.
- **Resuming a ZIP:** the archive is not stored anywhere; a resumed
  download gets the missing part generated again. The files before that
  point are not sent a second time, but their checksums are needed for the
  end of the archive. The checksums of files that were put into archives
  are remembered, in memory and in the database, where every replica finds
  them and where they survive a restart. They are removed from the database
  seven days after the file last went into an archive. What is not known is
  read from storage in the background while the rest is already being sent:
  that causes read load, but no delay at the start. A file counts as
  unchanged while its size and modification time are. If the folder changed
  in the meantime, the two parts
  do not fit together: clients that send `If-Range` (browsers) get the new
  archive from the start; with tools that do not (`wget -c`) the result is
  a damaged archive that has to be downloaded again.
- **Folders too large for one ZIP** (`archive_max_bytes`,
  `archive_max_entries`) are answered with `403` and a page naming the
  limit. Sub-folders and single files can still be downloaded.
- **Folders are live:** a folder share shows what is in the folder at the
  time of the visit.
- **Hidden files and symbolic links** are neither listed nor served
  (`show_hidden` / `follow_symlinks` change that per mount; links can never
  leave the mount).
- **Uploads never overwrite:** a second `report.pdf` becomes
  `report (1).pdf`. Files appear under their final name only when complete.
- **Expired, revoked, used-up and unknown links** all show the same
  "not found" page.

Security design, threat model and operating advice are in
[SECURITY.md](SECURITY.md).

## Development

Requirements: Rust (stable), Node.js 26, Docker.

```sh
docker compose -f dev/docker-compose.yml up -d dex   # OIDC provider for local logins
(cd web/admin && npm ci && npm run build)            # admin UI, embedded into the binary
mkdir -p dev/data /tmp/fileport-dev/samples /tmp/fileport-dev/inbox
cargo run -p fileport-server -- --config dev/config.toml
```

Admin UI: <http://localhost:8081> (log in through Dex as
`admin@example.com` / `password`, or without Dex as `dev` /
`development-only`), share links: <http://localhost:8080>. For work on the admin UI
with hot reload, additionally run `npm run dev` in `web/admin` and open
<http://localhost:5173>. A [`justfile`](justfile) wraps these commands.

```sh
cargo test --workspace                               # SQLite
FILEPORT_TEST_DATABASE_URL=postgres://... cargo test -p fileport-server --tests
cargo test --release -p fileport-zip --test archive -- --ignored   # ZIP64 > 4 GiB
```

### Layout

```
crates/fileport-core            paths, the StorageProvider trait, registry
crates/fileport-provider-local  local file system provider
crates/fileport-zip             streaming ZIP64 writer (store only)
crates/fileport-server          the binary: public, admin and ops listeners
  src/access.rs                 what a link gives access to (all deliveries)
  src/delivery/                 the Delivery trait, web pages, WebDAV
  src/public/                   the public listener and the web pages' handlers
web/admin                       admin UI (Svelte)
charts/fileport                 Helm chart
```

### Adding a storage provider

Providers are compiled in. Implement `StorageProvider` (`stat`, `list`,
`open_read`, optionally `create` for uploads) and `ProviderFactory` from
`fileport-core` in a new crate, then register the factory in
`provider_registry()` in `crates/fileport-server/src/state.rs` behind a Cargo
feature. A mount selects it with `kind = "<your kind>"`; its `options` table
is passed to the factory. Providers only ever receive validated relative
paths (`VPath`), never raw request input.

### Adding a delivery

A delivery is a protocol through which a share reaches its recipient.
Implement `Delivery` and `DeliveryFactory` from
`crates/fileport-server/src/delivery/mod.rs` and list the factory in
`factories()` behind a Cargo feature. A delivery contributes routes to the
public HTTP listener (`public_routes`), runs a listener of its own for
another protocol (`run`), or both, says which kinds of shares it can serve
(`supports`) and under which address a share is reachable (`link`).

The web pages serve every share. Every other delivery is switched on share
by share: the admin API offers it (`deliveries` in `/api/me`, the
`deliveries` field of a share) and stores the choice, and the delivery
answers only for shares that `delivery::serves` accepts. The configuration
decides what a server offers at all (`[delivery.<kind>] enabled = false`);
further keys of that section are the delivery's options. To tell recipients
about a new delivery, add a hint to the share page like the one for WebDAV
(`templates/webdav.html`).

A delivery must not decide on its own who gets what. It resolves links,
checks passwords and counts downloads through `access.rs` (`resolve`,
`check_password`, `count_download` or `session_download`) and reads files
through the share's storage provider, so that every way to use a link obeys
the same rules. `delivery/webdav.rs` is a complete example.
