# Deployment

Production HTTPS requests travel through Cloudflare Tunnel to nginx on loopback.
nginx proxies to the Go app on loopback. The self-hosted coturn service handles
STUN/TURN separately.

## 1. App service (systemd)

Install the reviewed unit template. It runs under a dedicated identity, reads
secrets from a root-only env file, cannot see the source checkout or deploy
user's home, and permits writes only below its private state directory:

```bash
sudo useradd --system --home-dir /var/lib/deaddrop --shell /usr/sbin/nologin deaddrop
sudo install -d -o root -g root -m 0755 /opt/deaddrop
sudo install -d -o deaddrop -g deaddrop -m 0700 /var/lib/deaddrop
sudo install -d -o deaddrop -g deaddrop -m 0700 /var/lib/deaddrop/data
sudo install -o root -g root -m 0644 scripts/deaddrop.service /etc/systemd/system/deaddrop.service
sudo systemctl daemon-reload
```

Key settings:

```ini
Environment=PORT=8100
Environment=HOST=127.0.0.1            # loopback only — reachable only via nginx
EnvironmentFile=-/etc/deaddrop.env    # TURN secret etc. (root:root, mode 600)
Restart=always
```

The browser bundle is embedded in the Go binary: loose files under `web/` are
never read at runtime. A deploy therefore cannot mix a new server with stale or
live-edited cryptographic JavaScript. Build only after the committed integrity
manifest passes its read-only check:

```bash
./scripts/deploy.sh
```

`scripts/deploy.sh` additionally requires a clean working tree, runs the Go tests
and Node self-tests, validates `/etc/deaddrop.env` with `deaddrop check-config`, swaps
the binary atomically, checks health, and restores the old binary on failure.

Every push to `main` also has CI build the server and attest it, as the
"Attested deployment candidate" job. Deploying with that candidate adds a check
that does not trust this host alone: the script verifies the attestation names
`ci.yml`, `refs/heads/main` and the checked-out commit, and refuses to continue
unless its own build is byte-identical to the one CI made:

```bash
run=$(gh run list --workflow ci.yml --branch main --commit "$(git rev-parse HEAD)" \
  --json databaseId --jq '.[0].databaseId')
dir=$(mktemp -d)
gh run download "$run" --pattern "deaddrop-candidate-$(git rev-parse HEAD)-*" --dir "$dir"
./scripts/deploy.sh --artifact "$(find "$dir" -name deaddrop-linux-amd64 | head -1)"
```

The candidate is kept for seven days. GitHub keeps attestations only for public
repositories when the owner is a personal account. While the repository is
private, the job is skipped and the release workflow cannot attest either.

### Remove the obsolete integrity watcher

The former watcher rewrote hashes after any live edit. That could turn a
compromised JavaScript file into the new locally “valid” bundle. Embedded assets
make it unnecessary; disable and remove it before using the deploy script:

```bash
sudo systemctl disable --now deaddrop-integrity.service
sudo rm -f /etc/systemd/system/deaddrop-integrity.service
sudo systemctl daemon-reload
```

## 2. Secrets — `/etc/deaddrop.env` (mode 600, root)

```
TURN_SECRET=<openssl rand -hex 32>
TURN_URLS=turn:<PUBLIC_IP>:3478?transport=udp,turn:<PUBLIC_IP>:3478?transport=tcp
STUN_URLS=stun:<PUBLIC_IP>:3478
TURN_REALM=dead.micutu.com
ALLOWED_ORIGINS=https://dead.micutu.com,http://<onion>.onion
OPEN_REGISTRATION=0
INDEXNOW_KEY=<openssl rand -hex 16>
SECURITY_CONTACT=mailto:<an address you read>
```

`TURN_SECRET` must match coturn's `static-auth-secret`. The app never sends it to
the browser — it mints a short-lived `HMAC-SHA1` credential per `/api/turn` request.

`INDEXNOW_KEY` is optional and not a secret: the service answers it at
`/<key>.txt`, which is how Bing, Yandex and the other IndexNow engines know a
submission comes from the site. `./scripts/deploy.sh` tells them which public
pages changed, and `deaddrop indexnow` submits all public pages by hand. What
leaves is the public origin, those pages' addresses and the key. Unset, nothing
is served and nothing is sent.

`SECURITY_CONTACT` is optional: a `mailto:` or `https:` URI where somebody who
finds a vulnerability in *your* deployment can reach you. Set, the service
answers `/.well-known/security.txt` with it; the file expires a year after the
commit the binary was built from, so a deployment nobody updates stops
vouching for its contact. Unset, the path answers 404 — no contact is better
than one nobody reads.

## 3. nginx vhost

The app emits **all** security headers itself; the vhost must NOT include the
shared `snippets/security-headers.conf` (it would duplicate/override them). One
`add_header X-Robots-Tag "noarchive" always;` in the server block breaks
inheritance of the http-level defaults. Keep it to `noarchive`: the app decides
what search engines may index, including the home page and both language
versions of the security page and file-sharing guide. Adding `noindex` here
hides the whole site from them. `doctor`
warns when a public page arrives marked `noindex`. Proxy passes to
`127.0.0.1:8100` with WebSocket upgrade.

The enabled vhost is a symlink to the `sites-available` file; never leave
`*.bak` files in `sites-enabled` (nginx globs them).

### Cloudflare-only HTTPS origin

For Tunnel deployments, configure an explicit hostname route before any
catch-all. For a local HTTPS origin, set the certificate name for the nginx
vhost and enable certificate verification on that route.

```yaml
ingress:
  - hostname: dead.micutu.com
    service: https://127.0.0.1:443
    originRequest:
      originServerName: dead.micutu.com
      noTLSVerify: false
  # Keep the remaining routes and the existing catch-all below this entry.
```

Check the matching rule with `cloudflared tunnel ingress rule https://dead.micutu.com/`
and verify the nginx certificate for that hostname before applying the route.

Do not expose the HTTPS application origin directly. At `http` scope, maintain
a `geo` map named `$from_cloudflare_origin` over `$realip_remote_addr`, allowing
only loopback and Cloudflare's current published IPv4/IPv6 prefixes. Use
`$realip_remote_addr`, not the visitor-rewritten `$remote_addr`, so a forged
`CF-Connecting-IP` or `X-Forwarded-For` header cannot pass the check. Then put
this fail-closed guard in the TLS server block:

```nginx
if ($from_cloudflare_origin = 0) {
    return 444;
}
```

Keep the port-80 Certbot/nginx challenge path outside that TLS-only guard, and
validate before reloading with `sudo nginx -t`. After reload, the Cloudflare URL
and an explicit loopback TLS resolve must return 200, while an explicit resolve
to the public origin IP must fail before HTTP. The app emits
`Cache-Control: no-store, no-transform`; compare public, loopback, and onion
SHA-256 hashes after every deploy to detect CDN HTML rewriting.

## 4. coturn (STUN/TURN)

coturn runs from the same image the install kit pins, coturn 4.19 from Docker
Hub by digest, not from Ubuntu's `coturn` package: that one is 4.6.1 from 2023,
in universe, with no security updates since. `/opt/deaddrop-turn/compose.yaml`:

```yaml
name: deaddrop-turn
services:
  turn:
    # the digest in install/compose.yaml, which Dependabot moves forward:
    # move this one with it
    image: coturn/coturn:4.19.2-alpine@sha256:974824bdefa8759b7aa4508daf5066fdd9f5411e925055b6132fb2904aecca01
    container_name: deaddrop-turn
    restart: unless-stopped
    network_mode: host
    user: "109:112"          # turnserver:turnserver, which may read the secret
    entrypoint: ["/bin/sh", "-c", "exec /usr/bin/turnserver -c /etc/coturn/turnserver.conf --pidfile=/tmp/turnserver.pid"]
    volumes:
      - /etc/turnserver.conf:/etc/coturn/turnserver.conf:ro
    read_only: true
    tmpfs: [/tmp, /var/lib/coturn]
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt: [no-new-privileges:true]
    logging:
      driver: local
      options: { max-size: 1m, max-file: "2" }
```

Two lines there are less obvious than they look. The image's `turnserver`
carries a file capability for low ports, and the kernel refuses to run it at
all ("operation not permitted") when that capability is outside the bounding
set, so `cap_add` has to keep it there. Starting through a shell keeps it from
going further: the shell holds no capability, `no-new-privileges` stops
`turnserver` from gaining one, and the relay runs with none. The secret stays in
the config file (`root:turnserver`, 0640); nothing secret is on a command line,
which every account on the host can read.

`docker compose -f /opt/deaddrop-turn/compose.yaml up -d` starts it, and Docker
starts it again at boot. The packaged service is masked so the two can never
both hold the port: `sudo systemctl disable --now coturn && sudo systemctl mask coturn`.

`/etc/turnserver.conf` highlights:

```
listening-port=3478
listening-ip=<PUBLIC_IP>
relay-ip=<PUBLIC_IP>
external-ip=<PUBLIC_IP>
fingerprint
use-auth-secret
static-auth-secret=<same as TURN_SECRET>
realm=dead.micutu.com
min-port=49160
max-port=49999
user-quota=12
total-quota=1200
no-software-attribute
no-multicast-peers
no-tcp-relay
# anti-abuse: never relay to internal/private/loopback/reserved ranges
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.0.0.0-192.0.0.255
denied-peer-ip=192.0.2.0-192.0.2.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=198.18.0.0-198.19.255.255
denied-peer-ip=198.51.100.0-198.51.100.255
denied-peer-ip=203.0.113.0-203.0.113.255
denied-peer-ip=224.0.0.0-255.255.255.255
denied-peer-ip=::1
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=64:ff9b::-64:ff9b::ffff:ffff
denied-peer-ip=64:ff9b:1::-64:ff9b:1:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=100::-100::ffff:ffff:ffff:ffff
denied-peer-ip=2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
# privacy: coturn logs every client address otherwise
no-stdout-log
log-file=/dev/null
simple-log
stale-nonce=600
no-tls
no-rfc5780
response-origin-only-with-rfc5780
```

coturn 4.19 no longer knows `no-dtls`, `no-tlsv1`, `no-tlsv1_1` and
`no-stun-backward-compatibility` ("Bad configuration format"), and calls `no-cli`
deprecated: the console, DTLS without a certificate and the old STUN are all off
by default now. They came out of this file when the relay moved to 4.19.

Three lines that look right and are not, each found by testing (on 4.6.1, but
there is nothing to gain from them on 4.19 either):

- **`denied-peer-ip=::`** denies *every* IPv4 peer on 4.6.1, and so does an
  IPv4-mapped range (`::ffff:0.0.0.0-…`). Every relay fails with 403. A peer
  given as `::ffff:127.0.0.1` is refused anyway: the relay is IPv4-only, so an
  IPv6 peer gets 440 (address family mismatch).
- **`denied-peer-ip=<PUBLIC_IP>`** looks like sound SSRF hygiene, but with
  "hide IP" on both peers relay through this server, so each relay sends to the
  other relay on that address. Denying it breaks every relay-only session.
- **`no-loopback-peers`** is not an option in 4.6.1 ("Bad configuration
  format"); loopback is covered by the `denied-peer-ip` ranges.

`log-file=/dev/null` needs `simple-log`, or coturn appends a date and tries to
create `/dev/null_YYYY-MM-DD.log`.

The relay range is 840 ports. One two-person session can hold well over a
dozen relay sockets (one per candidate, per peer, while ICE settles); the
former 41-port range ran out with three or four conversations at once.

Firewall: open `3478/udp`, `3478/tcp`, and the relay range `49160:49999/udp`.

Verify a credential actually relays. Use a fresh username each run: allocations
live ten minutes and `user-quota` caps them per username, so a reused name
reports quota and socket errors that look like policy failures.

```bash
SECRET=$(sudo grep '^static-auth-secret=' /etc/turnserver.conf | cut -d= -f2)
U="$(( $(date +%s) + 600 )):check$RANDOM"
P=$(printf '%s' "$U" | openssl dgst -sha1 -hmac "$SECRET" -binary | base64); unset SECRET
uclient() { docker run --rm --network host --entrypoint turnutils_uclient \
  "$(docker inspect -f '{{.Config.Image}}' deaddrop-turn)" "$@"; }
uclient -y -u "$U" -w "$P" -p 3478 -n 5 <PUBLIC_IP>            # expect 0 lost packets
uclient -u "$U" -w "$P" -p 3478 -n 1 -e 10.0.0.1 <PUBLIC_IP>   # expect error 403
```

Logs: coturn itself writes nothing, and `docker logs deaddrop-turn` stays empty
after it starts. journald keeps seven days for everything else
(`/etc/systemd/journald.conf.d/retention.conf`, `MaxRetentionSec=7day`).

TURN over TLS (`turns:` on 5349) is not enabled: it needs a hostname that
resolves straight to this machine rather than through Cloudflare, plus a
certificate coturn's user can read.

> **Privacy note:** TURN requires clients to reach the VPS directly on UDP, so the
> origin IP is disclosed to call participants (Cloudflare cannot proxy TURN). The
> relay-only mode hides endpoint addresses from the other *peer* when TURN
> succeeds. The VPS/TURN operator still sees both client IPs, timing, and volume;
> this is not anonymity.

## 5. Accounts (SRP) & invites

Accounts use SRP-6a: login sends proofs, never the password. No endpoint accepts
a password, so neither the origin nor Cloudflare ever sees one. Registration
requires a single-use invite code by default.

Codes expire 14 days after they are minted. `INVITE_TTL_DAYS` overrides the
window; `0` disables expiry. Codes issued before expiry existed are stored in the
older bare-string form and are read as never-expiring, so nothing already handed
out stops working. Expired codes are pruned the next time the store is written.

Mint invites from the CLI (codes go to stdout, status to stderr, so they pipe cleanly):

```bash
cd /var/lib/deaddrop
sudo -u deaddrop /opt/deaddrop/deaddrop invite                 # mint one
sudo -u deaddrop /opt/deaddrop/deaddrop invite 10              # mint ten at once
sudo -u deaddrop /opt/deaddrop/deaddrop invites list
sudo -u deaddrop /opt/deaddrop/deaddrop invites export backup.json
sudo -u deaddrop /opt/deaddrop/deaddrop invites import backup.json
```

Production does not set `ENABLE_ADMIN_API`, so there is no `ADMIN_TOKEN` in
its env file either: a credential for a disabled endpoint is only something to
leak.

`import` accepts at most 4 MiB, from either the JSON array that `export` writes or plain
newline-separated codes; malformed tokens and duplicates are skipped and reported.
This lets you pre-generate a batch offline and restore or migrate the invite pool.

The network admin endpoint is disabled by default. Prefer the local CLI. If it is
strictly required, set both `ENABLE_ADMIN_API=1` and a random `ADMIN_TOKEN` of at
least 32 characters in `/etc/deaddrop.env`, then use:

```bash
curl -X POST -H "X-Admin-Token: $ADMIN_TOKEN" https://dead.micutu.com/api/admin/invite
```

Invites live in `/var/lib/deaddrop/data/invites.json` (single-use, consumed on registration). With an
empty list, registration is effectively closed. The running server re-reads the file
on each registration, so codes minted/imported by the CLI are usable immediately —
no restart needed.

A users.json carrying a pre-SRP bcrypt credential is refused at startup: delete
the account and re-register it. Failed logins are throttled per account and
source IP (lockout after 5 tries).

## 6. Tor onion service (Cloudflare-free access)

`tor` serves the app as a v3 onion straight to the Go app on loopback, removing
Cloudflare and public DNS from page/API/WebSocket signaling delivery. WebRTC and
TURN use separate network paths and are not automatically anonymized by this.

Tor must target the dedicated `ONION_PORT` listener (`8101` in the shipped
unit), **never** the nginx-facing `PORT`. Both proxies connect from loopback,
but nginx normalizes `X-Real-IP` while tor relays whatever the client wrote —
on the main port an onion visitor could spoof arbitrary source IPs and rotate
past rate limits and login lockout. The `ONION_PORT` listener ignores forwarded
headers entirely and rate-limits all onion traffic as one shared source.

`/etc/tor/torrc`:

```
HiddenServiceDir /var/lib/tor/deaddrop/
HiddenServicePort 80 127.0.0.1:8101
HiddenServiceExportCircuitID haproxy
HiddenServicePoWDefensesEnabled 1
```

and in `/etc/deaddrop.env`:

```
ONION_PROXY_PROTOCOL=1
```

Without circuit IDs every onion visitor arrives from the same loopback socket
and shares one rate-limit bucket and one login lockout per account: a single
visitor could spend everyone's attempts, or lock an account for every onion
user. With them, tor prefixes each connection with a PROXY header naming its
rendezvous circuit, and limits apply per circuit. A circuit is not an identity —
clients can build new ones — so unsafe requests across all circuits share a
ceiling of 120 a minute, and tor's proof-of-work defence makes building
circuits in bulk expensive once the service is under load.

The two settings change together: with `ONION_PROXY_PROTOCOL=1` a connection
without the header is refused, and without it the header would be read as a
malformed request. Restart deaddrop, then reload tor.

The onion address is in `/var/lib/tor/deaddrop/hostname`. Add it to
`ALLOWED_ORIGINS` in `/etc/deaddrop.env` (this env replaces the built-in list):

```
ALLOWED_ORIGINS=https://dead.micutu.com,http://<onion>.onion
```

Plain HTTP is accepted only for loopback development and `.onion`; never list
the public clearnet domain with `http://`. Loopback development origins cannot
be mixed with deployed origins. For a local-only server, omit
`ALLOWED_ORIGINS` and set `ALLOW_LOCAL_ORIGINS=1`.

Once the onion origin is listed there, the clearnet listener sends an
`Onion-Location` header pointing at it, and Tor Browser offers the switch. No
separate setting: the advertised address is always one the signalling server
accepts.

Test through Tor: `curl --socks5-hostname 127.0.0.1:9050 http://<onion>.onion/`.

> **Limitation:** Tor carries TCP only, so the WebRTC P2P data channel (UDP) does
> not establish over the onion — the onion is for **private access** to load the
> app and run signalling without Cloudflare/DNS exposure. Actual peer-to-peer chat
> still needs a non-Tor transport (or TURN-over-TCP, which reveals the relay IP).

## 7. Backups

Account state is three files in `/var/lib/deaddrop/data/`: `users.json` (SRP verifiers and salts),
`invites.json`, and `srp_dummy.key`. Nothing else on the box is irreplaceable —
the binary is rebuilt from the repo, and conversations never touch the disk.

`data/drops/` holds messages left for someone offline: one sealed box per file,
end-to-end encrypted with keys the server never had, deleted when collected or
when it expires (a week at most). The backup leaves it out on purpose — a box
restored from an archive would be one its recipient may already have
collected, kept past the time its sender gave it.

```bash
sudo install -m 0700 scripts/deaddrop-backup /usr/local/sbin/deaddrop-backup
sudo install -d -m 0700 /srv/backups/deaddrop
sudo cp scripts/deaddrop-backup.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now deaddrop-backup.timer
```

Daily at 04:10 UTC. The server writes every state file atomically (temp, fsync,
rename), so a snapshot taken while it runs sees the old file or the new one and
never a torn one — the service does not need to stop.

Each run unpacks what it just wrote and parses it before publishing the archive,
so a backup that cannot be restored fails loudly on the day it is taken rather
than on the day it is needed. Fourteen days are kept.

Account deletion removes the live record and revokes access, but does not rewrite
existing archives. Deleted handles and verifiers can remain in those backups
until retention removes them. Restoring an old archive can restore deleted
accounts or superseded credentials; review that consequence before a restore.

**Restore:**

```bash
sudo systemctl stop deaddrop
cd /srv/backups/deaddrop && sha256sum -c deaddrop-<stamp>.tar.gz.sha256
sudo tar -xzf deaddrop-<stamp>.tar.gz -C /var/lib/deaddrop/data --no-same-owner
sudo chown deaddrop:deaddrop /var/lib/deaddrop/data/*
sudo chmod 600 /var/lib/deaddrop/data/*
sudo systemctl start deaddrop
```

`--no-same-owner` then an explicit `chown`: the archive records root's ownership
because the backup runs as root, and the service reads these as `deaddrop`.

The archive holds SRP verifiers and the anti-enumeration dummy key. Verifiers are
not password-equivalent — that is the point of SRP, and the client applies 600k
PBKDF2 rounds before the server sees anything — but the dummy key would let a
holder tell a real account from a fabricated reply. Keep the backup directory as
restricted as `data/` itself: root-only, mode 0700.

## 8. Releasing

The scoped-storage upgrade (0.8.6) adds a private, per-account seed to
`users.json` on the first start. Take a verified account backup before
promoting it. Binaries before 0.8.6 can read that file but can discard the seed
when they write account changes. A rollback to one of them needs a maintenance
plan for those writes. If a seed is lost, the browser creates a new local scope
for that account and the previous saved contacts and offline keys become
unavailable through the app.

The version lives in `version.go` and nowhere else. To cut a release: bump it,
give it a `CHANGELOG.md` entry headed `## X.Y.Z — date`, commit, push, wait for
CI, deploy, then tag:

```bash
/opt/deaddrop/deaddrop version      # release and served-client digest
git tag -a v0.8.1 -m "0.8.1" && git push origin v0.8.1
```

The tag starts `.github/workflows/release.yml`. It refuses a tag that
`version.go` disagrees with, builds the Linux amd64 and arm64 binaries from the
tagged commit, builds once more to check the bytes repeat, attests each binary
through Sigstore, and publishes the release with the changelog entry as its
notes. Nobody holds a signing key: the attestation is signed by that workflow
run's own identity and records the repository, the workflow and the commit.
Anyone can check a binary with
`gh attestation verify deaddrop-linux-amd64 --repo Alexandru2984/deadDrop`.

Once published, a release cannot change. Rulesets keep `v*` tags from being
moved or deleted, `main` from being force-pushed or deleted, and releases are
immutable (from 0.8.0 on; the setting covers only releases published after
it is turned on), so a tag someone checked last month still names the same
code and files. Run
the workflow by hand (Actions → Release → Run workflow, with the tag) only for
a tag whose release has no binaries yet. Such a run still builds the tagged
commit, and the binary records it (`go version -m deaddrop-linux-amd64` shows
`vcs.revision`), but its attestation names the branch and commit the workflow
ran from, not the tag. Only a release started by pushing its tag has a signed
statement naming the tagged commit itself. 0.8.0's binaries were attached by
hand like this; every later release is started by its tag.

`gh attestation` needs gh 2.49 or later; distributions' packages can be older.

`deaddrop version` prints both halves because a name alone proves nothing. The
build is reproducible — the same commit yields the same binary on any machine
with the same Go version — so anybody can rebuild the tag and compare rather
than trust the number.

## 9. Preflight and monitoring

```bash
cd /home/micu/deaddrop
sudo /bin/bash -c 'set -a; . /etc/deaddrop.env; set +a
  PORT="${PORT:-8100}" HOST="${HOST:-127.0.0.1}" /opt/deaddrop/deaddrop doctor'
```

`check-config` reads the environment and says whether the settings are legal.
That stays true while the service is down, the backup silently stops running, or
the binary serves a bundle nobody recognises. `doctor` asks what is true of the
machine right now:

| Check | What it would catch |
| --- | --- |
| configuration | an env file that will not start |
| served bundle | a binary built from a tampered tree, or an embed that dropped a file |
| service | a process that is up while the hub goroutine is wedged |
| deployed bundle | a running service older than the source tree beside it |
| delivered bundle | a CDN or proxy rewriting the page browsers actually receive |
| backups | a daily timer that has been failing every day |
| relay privacy | coturn logging client addresses again, a deny rule that blocks every relay, journald without retention |
| relay | a relay that is down, no longer shares `TURN_SECRET`, or allocates for anyone without a credential |

The delivered-bundle check is the one that is not about this machine. It fetches
the page and the entry module from the loopback origin and from the public URL
and compares them: everything between the two — Cloudflare, nginx, anything that
terminates TLS — can replace the client, and the client is the whole security
product. The page matters most, because its script tags carry the subresource
integrity hashes that make every other module tamper-evident in the browser.

Section 3 asked for this comparison by hand after every deploy. Do it on a timer
instead — hourly, as root, from the checkout:

```bash
sudo install -m 0644 scripts/deaddrop-doctor.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now deaddrop-doctor.timer
```

A failed run leaves `deaddrop-doctor.service` failed, which `systemctl --failed`
and any unit-state monitor will show; `journalctl -u deaddrop-doctor` says why.

It exits non-zero on failure, so it works as a cron entry or as a gate before
handing out invites: 1 when the service itself is wrong, 2 when only the relay
is. The relay check asks each advertised `TURN_URLS` entry for an allocation, as
a browser would, with a credential this server mints, then releases it. After a
deploy, `scripts/deploy.sh` restores the previous binary on 1 and keeps the new
one on 2, since the old binary would not mend coturn. Run it as root, or the backup check reports that it could
not look rather than that anything is wrong.

`GET /api/health` answers only after a round trip through the goroutine that
routes signaling, so a wedged hub fails it while the page still loads. Point the
uptime monitor there rather than at `/`. It reports liveness and nothing else:
room and peer counts would tell anyone who asks how many people are using the
service and when, so they are not exposed.

## 10. When it breaks

**The site is down.** `systemctl status deaddrop` and `journalctl -u deaddrop -n
50`. The unit restarts on failure, so a process that is *repeatedly* dead is
usually a bad `/etc/deaddrop.env` — `./deaddrop check-config` names the field.

**The page loads but nothing works.** `./deaddrop doctor`. A 404 on `/api/health`
means the running binary predates that endpoint; anything else there means the
hub is not answering and the service needs a restart.

**Calls connect but carry no audio.** Almost always TURN. Re-run the
`turnutils_uclient` check in section 4 — a relay that stops working is invisible
to everyone whose network happens not to need it.

**Is what is running what we meant to ship?** The bundle is embedded, so the
manifest the service serves identifies the client inside the binary exactly.
`doctor` compares it with `web/SHA256SUMS` on disk; a mismatch means the source
moved on and the deploy did not. That is not hypothetical — production ran a
three-day-old binary while every fix since sat unshipped, and nothing said so.

The build is reproducible: `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"
-o deaddrop ./cmd/server/` at a given commit yields the same bytes on any
machine with the same Go version, and CI checks that on every push. The clone
needs the release tags: Go stamps a module version derived from the latest
one, so a shallow clone without them builds different bytes. So the binary can be verified
rather than trusted — rebuild the commit and compare `sha256sum`.

**A bad deploy.** `scripts/deploy.sh` keeps the previous binary and restores it
on a failed health check. To go back by hand: put the old binary in place and
`systemctl restart deaddrop`. The bundle is embedded, so the binary is the whole
client — there is no second thing to roll back.

**Losing account state.** Restore from section 7. Everything else is rebuilt from
the repo, and no message content is ever on the disk to lose.

Both procedures are rehearsed on every push by CI's "Restore and rollback
drill" (`test/restore.drill.mjs`). It backs up a live service with
`scripts/deaddrop-backup` and restores the archive into an empty directory with
the steps above. It then runs the previous release on the restored data and
this build again. Each time it checks that the account logs in with the same
storage scope its browser keeps contacts under, and that the previous release
leaves the account file untouched. To run it locally, build both binaries and
call `DD_NEW=./deaddrop DD_OLD=./deaddrop-previous node test/restore.drill.mjs`.
