# Security

fileport is meant to be reachable from the internet. This document describes
what it protects, how, and what remains your responsibility when operating
it.

## Reporting a vulnerability

Please report security problems privately through GitHub's "Report a
vulnerability" (Security tab of the repository) instead of a public issue.

## What is being protected

1. **Files that were not shared** must not be readable, whatever a visitor
   sends: no path tricks, no escaping the shared folder or the mount.
2. **Shared files** must only be readable with the link (and password), only
   while the share is valid.
3. **Creating and changing shares** must only be possible for administrators.
4. **The server** must stay usable when the public endpoint is abused.

Attackers considered: anonymous visitors of the public endpoint, people who
hold one valid link and try to reach more, malicious web pages opened in an
administrator's browser, and uploaders with a valid upload link.

Not considered: someone with access to the cluster, the database, the
volumes or the identity provider. Whoever controls those controls fileport.

## Design

### Two endpoints

Share links and administration are separate listeners with separate routers.
The public listener has no administrative code path: a bug in the admin API
is not reachable through the public hostname, and the admin hostname can be
restricted on the network level (internal gateway, IP allow list, VPN, an
additional forward-auth proxy) without affecting share links. Health and
metrics are on a third port that is not routed at all.

### File access

- Every path from a request is parsed into a validated relative path before
  it is used: no `..`, no absolute paths, no empty components, no control
  characters. Storage providers never see raw input.
- The local provider opens each mount once as a directory handle and resolves
  everything relative to it through the `cap-std` library, which uses
  `openat2(RESOLVE_BENEATH)` on current Linux kernels: the kernel itself
  refuses any path that would leave the mount, including through symbolic
  links that are swapped in while a request is running.
- Symbolic links are not followed and hidden files are not shown unless a
  mount opts in. Devices, sockets and FIFOs are never served.
- A share is bound to its file or folder; access outside that folder answers
  exactly like a missing file.
- Volumes are mounted read-only in Kubernetes unless a mount is explicitly
  writable. The set of mounts comes from the deployment's configuration and
  cannot be changed through the web interface, so a compromised administrator
  account cannot expose additional directories.

### Share links

- Tokens are 256 random bits. Requests are authenticated against the
  token's SHA-256 hash. So that administrators can look a link up again, the
  database also holds the token encrypted (XChaCha20-Poly1305, bound to its
  share) under a key derived from the server's secret key. The secret key is
  not in the database: a leaked database or backup alone does not contain
  usable links. Together with the secret key it does.
- Looking up a link requires an administrator session and is written to the
  audit log.
- Unknown, expired, revoked and used-up links are indistinguishable (same
  status, same page).
- Tokens are not written to fileport's logs; the request log records the
  route pattern, not the URL. Responses carry `Referrer-Policy: no-referrer`
  and `Cache-Control: no-store`.
- Passwords are stored as Argon2id hashes. A correct password yields a signed
  cookie bound to that share and to its current password, valid for 12 hours;
  changing the password invalidates it. Wrong attempts are limited per client
  address and per share, and the number of parallel hash computations is
  capped so that password guessing cannot exhaust memory or CPU.
- Download limits are enforced atomically in the database, also with several
  replicas.

### Delivering files

- Files are always sent as `Content-Disposition: attachment` with
  `application/octet-stream` and `X-Content-Type-Options: nosniff`. A shared
  HTML or SVG file is never rendered under fileport's own origin.
- The share pages use a strict Content Security Policy
  (`default-src 'none'`, scripts and styles only from the same origin, no
  inline code, `frame-ancestors 'none'`), `X-Frame-Options: DENY` and, over
  HTTPS, HSTS.
- ZIP archives are streamed with a size announced in advance. If a file
  shrinks or disappears during the download, the connection is aborted
  instead of delivering a silently damaged archive.
- A ZIP download can be resumed with a range request. That makes the server
  read the files before the requested position to compute their checksums,
  unless it remembers them, without sending anything. Such a request holds
  one of the client's archive slots until it is answered or the client goes
  away, so the read load a visitor can cause is bounded by the same limits
  as for downloading the archive. The remembered checksums are also kept in
  the database, as the CRC-32 of a file under a hash of its mount, path,
  size and modification time; neither paths nor contents are stored.

### WebDAV (per share)

Off for every share unless an administrator switches it on for that share;
`[delivery.webdav] enabled = false` removes it from the server altogether.
It adds read-only access to a download share at `/dav/<token>/` on the
public listener, and the share page then shows that address. A share
without it answers there like a link that does not exist.

- It goes through the same access checks as the share pages: the link's
  token, expiry, revocation, password, download limit, the audit log, the
  per-client rate and concurrency limits. Paths are validated the same way
  and files are sent with the same headers (`attachment`, `nosniff`), so a
  browser pointed at a WebDAV address does not render shared content either.
- Only `OPTIONS`, `PROPFIND`, `GET` and `HEAD` exist. There is no code path
  that writes, also on writable mounts, and upload shares are not reachable.
  `PROPFIND` is limited to one level per request.
- Passwords arrive as HTTP Basic authentication with every request, so use
  it over HTTPS only. A password found correct is remembered in memory for
  the lifetime of the web pages' unlock cookie, as a keyed hash bound to the
  share's current password; wrong passwords count against the same attempt
  limits as on the share page.
- The token is part of the address a client stores in its configuration,
  for example in an rclone remote.

### Uploads (file drop)

- Only possible on mounts marked writable, and only into the shared folder.
- Blind: uploaders can neither list nor download anything, including their
  own uploads.
- File names are restricted (no path separators, no leading dot, no control
  or direction-override characters, no reserved device names) and existing
  files are never overwritten.
- Size per file, total size and number of files are limited per share, with a
  global upper bound per file. Limits are enforced while the data arrives,
  not after.
- Uploaded files are written to a temporary name and appear under their final
  name only when complete.

### Administration

- Login uses OpenID Connect (authorization code flow with PKCE, state and
  nonce; the ID token's signature, issuer, audience and expiry are verified),
  user name and password, or either, depending on the configuration. There
  is no mode without authentication.
- Users with a password exist only in the configuration, with an Argon2id
  hash of the password. They cannot be created or changed through the web
  interface, so a compromised administrator account can neither add accounts
  nor lock others out. fileport has no second factor of its own; an identity
  provider can add one.
- Wrong passwords are limited per client address and per user name. An
  attempt is counted before the password is checked, so that simultaneous
  guesses cannot outrun the limit. A wrong password and a user that does
  not exist get the same answer, after the same amount of work (for hashes
  with the parameters `fileport hash-password` uses). Failed logins are
  written to the audit log, without what was entered as user name unless it
  names a user.
- Sessions are random identifiers in a `__Host-` cookie (`Secure`,
  `HttpOnly`, `SameSite=Lax`); the database stores only their hash. They end
  after 2 hours of inactivity or 12 hours in total (configurable), and when
  what they were started with is removed from the configuration: the
  identity provider, the user, or the password the user had at that time.
- State-changing requests must come from the admin origin (`Origin` /
  `Sec-Fetch-Site` are checked) and carry a custom header, which browsers do
  not send across origins without permission. The login flow is bound to the
  browser that started it.
- Every share creation, change, revocation, link lookup, login, download,
  upload and failed password attempt is written to the audit log with client
  address.

### Resource limits

Per client address: request rate, parallel downloads, parallel archives,
parallel uploads. Globally: connections per listener, parallel archives and
uploads, archive size and entry count, a timeout for receiving request
headers. `X-Forwarded-For` is only believed when the connection comes from a
configured proxy network.

### Build and runtime

- No `unsafe` code in fileport's own crates (`#![forbid(unsafe_code)]`).
- Dependencies are checked against the RustSec advisory database in CI
  (`cargo deny`). Exceptions are listed with their reason in `deny.toml`.
- The container image is distroless (no shell, no package manager) and runs
  as an unprivileged user. The chart sets a read-only root file system, drops
  all capabilities, enables the default seccomp profile and mounts no service
  account token.

## What you should do

- **Restrict who can log in** with `oidc.allowedGroups` or
  `oidc.allowedSubjects`. Without them, every account at your identity
  provider is an administrator.
- **Set `config.trustedProxies`** to your ingress controller's network.
  Without it all visitors appear as one client, so one abusive visitor can
  use up the limits for everyone; with a too wide range, visitors can forge
  their address.
- **Treat your reverse proxy's access logs as sensitive.** fileport does not
  log share tokens, but the token is part of the URL and ingress controllers
  log URLs by default. Anyone who can read those logs can open
  password-less shares. Mask the path in the proxy's log format or limit
  access to the logs.
- **Use passwords for sensitive shares** and send them through a different
  channel than the link. A link without a password is a bearer secret: it
  ends up in chat histories, mail gateways and browser histories.
- **Prefer expiry dates and download limits** over indefinite links.
- **Keep the admin hostname off the open internet** where you can, or put a
  second factor in front of it (for example Authelia forward-auth on the
  admin Ingress in addition to the OIDC login). This matters most with
  users that log in with a password: nothing but that password stands
  between the internet and the admin interface.
- **Prefer an identity provider over local passwords** where you have one,
  and give local users long, unique passwords. Keep their hashes in a
  Secret rather than in a values file under version control: a hash cannot
  be used to log in, but it can be attacked offline.
- **Protect the secret key and the database, and keep them apart.** The key
  signs password cookies and encrypts the stored share links; the database
  contains those encrypted links, password hashes and the audit log. Do not
  store the key in the same backup as the database. If the key may have
  leaked together with a database copy, change it and create new links for
  the affected shares.
- **Scan uploads yourself** if recipients open them. fileport stores what it
  receives and does not inspect content.
- Enable the `networkPolicy` of the chart if your cluster enforces network
  policies.

## Known limitations

- Rate and concurrency limits are kept in memory per replica. With several
  replicas the effective limits are multiplied by the replica count, and they
  reset on restart. That includes the limits for wrong passwords.
- Whoever can reach the admin login from enough addresses can keep a local
  user from logging in, by using up the attempts for that user name
  (`login_attempts_per_user`). Users of the identity provider are not
  affected.
- A changed or removed local user takes effect when fileport is restarted
  with the new configuration, not before.
- A folder share exposes the folder as it is at the time of the visit,
  including files added after the share was created.
- Anyone holding a link can pass it on; fileport cannot tell recipients
  apart. The audit log shows addresses, not identities.
- Download counting is per started download, not per completed one.
- Through WebDAV a download is counted per client address and share for
  twelve hours, remembered in memory per replica. Clients behind the same
  address share one count, and a client is counted again after a restart or
  on another replica.
