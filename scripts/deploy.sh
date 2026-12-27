#!/usr/bin/env bash
#
# Fail-closed deployment from a reviewed, clean working tree. The browser
# bundle is embedded in the binary, so one atomic binary replacement deploys
# server and client together. This script never edits source or generated
# integrity files and never commits or pushes.
set -euo pipefail
ARTIFACT=""
if [ "$#" -ne 0 ]; then
  if [ "$#" -ne 2 ] || [ "$1" != "--artifact" ] || [ ! -f "$2" ]; then
    echo "Usage: $0 [--artifact /path/to/deaddrop-linux-amd64]" >&2
    exit 2
  fi
  ARTIFACT="$(realpath -e -- "$2")"
fi
cd "$(dirname "$0")/.."
CANDIDATE=""
DEPLOY_DIR=/opt/deaddrop
DEPLOYED="$DEPLOY_DIR/deaddrop"
STAGED=""
ROLLBACK=""
HAD_OLD=0

cleanup() {
  [ -z "$CANDIDATE" ] || rm -f "$CANDIDATE"
  [ -z "$STAGED" ] || sudo rm -f "$STAGED"
  [ -z "$ROLLBACK" ] || sudo rm -f "$ROLLBACK"
}
trap cleanup EXIT

if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
  echo "✗ refusing to deploy a dirty or untracked working tree"
  git status --short
  exit 1
fi
REVISION="$(git rev-parse HEAD)"

if [ -n "$ARTIFACT" ]; then
  echo "▸ verifying CI candidate provenance…"
  gh attestation verify "$ARTIFACT" --repo Alexandru2984/deadDrop \
    --signer-workflow Alexandru2984/deadDrop/.github/workflows/ci.yml \
    --source-ref refs/heads/main --source-digest "$REVISION"
fi

if systemctl is-active --quiet deaddrop-integrity.service 2>/dev/null \
    || systemctl is-enabled --quiet deaddrop-integrity.service 2>/dev/null; then
  echo "✗ obsolete deaddrop-integrity.service is still active/enabled"
  echo "  Disable it before deployment; embedded assets make it unnecessary and"
  echo "  an auto-regenerator could legitimize an unreviewed live edit."
  exit 1
fi

echo "▸ checking committed integrity manifest…"
node scripts/gen-integrity.mjs --check

echo "▸ proving the vendored code is upstream's…"
# Before anything else: a modified third-party file must never reach a build.
# This is the only check here that looks outside the repository.
node scripts/verify-vendor.mjs

echo "▸ running pre-deploy tests…"
go vet ./...
go test -race ./...
for suite in crypto lifecycle drops mlkem srp fingerprint config manifest callsignal ice-grace scrub seo property; do
  node "test/$suite.selftest.mjs"
done

echo "▸ checking for known vulnerabilities…"
# The Go patch level is a release gate (README), so it is enforced here rather
# than trusted to CI: an advisory published since the last push would
# otherwise ship. Same pinned scanner as CI.
go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 ./...

echo "▸ building (prod flags)…"
# Keep the output outside the checkout: even an empty untracked candidate
# makes Go stamp vcs.modified=true into an otherwise clean release build.
# Same flags as CI and the release workflow, so this matches CI's candidate of
# the commit byte for byte (with cgo it would also depend on the host's C
# toolchain). A release built later from its tag differs only in the module
# version Go stamps from that tag.
CANDIDATE="$(mktemp "${TMPDIR:-/tmp}/deaddrop-build.XXXXXX")"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$CANDIDATE" ./cmd/server/
if [ -n "$ARTIFACT" ] && ! cmp -s -- "$ARTIFACT" "$CANDIDATE"; then
  echo "✗ the local build differs from the attested CI candidate" >&2
  exit 1
fi
chmod 0755 "$CANDIDATE"
build_info="$(go version -m "$CANDIDATE")"
if ! printf '%s\n' "$build_info" | awk -v rev="$REVISION" '
  $1 == "build" && $2 == "vcs.revision=" rev { revision = 1 }
  $1 == "build" && $2 == "vcs.modified=false" { clean = 1 }
  END { exit !(revision && clean) }
'; then
  echo "✗ candidate does not identify the clean checkout at HEAD"
  exit 1
fi

echo "▸ validating production environment…"
if [ -e /etc/deaddrop.env ]; then
  if [ -r /etc/deaddrop.env ]; then
    (
      set -a
      # /etc/deaddrop.env is root-owned deployment input, not user input.
      . /etc/deaddrop.env
      set +a
      PORT="${PORT:-8100}" HOST="${HOST:-127.0.0.1}" "$CANDIDATE" check-config
    )
  else
    sudo /bin/bash -c '
      set -euo pipefail
      set -a
      . /etc/deaddrop.env
      set +a
      PORT="${PORT:-8100}" HOST="${HOST:-127.0.0.1}" "$1" check-config
    ' _ "$CANDIDATE"
  fi
else
  PORT="${PORT:-8100}" HOST="${HOST:-127.0.0.1}" "$CANDIDATE" check-config
fi

sudo install -d -o root -g root -m 0755 "$DEPLOY_DIR"
STAGED="$(sudo mktemp "$DEPLOY_DIR/.deaddrop-build.XXXXXX")"
sudo install -o root -g root -m 0555 "$CANDIDATE" "$STAGED"
rm -f "$CANDIDATE"
CANDIDATE=""

if sudo test -e "$DEPLOYED"; then
  ROLLBACK="$(sudo mktemp "$DEPLOY_DIR/.deaddrop-rollback.XXXXXX")"
  sudo cp -p "$DEPLOYED" "$ROLLBACK"
  HAD_OLD=1
fi
sudo mv -f "$STAGED" "$DEPLOYED"
STAGED=""

# What the public pages were before, as the running service serves them, so
# search engines are told only about the ones this deploy changes.
SERVED_BEFORE="$(curl -s --max-time 5 http://127.0.0.1:8100/SHA256SUMS || true)"
echo "▸ restarting deaddrop.service…"
if ! sudo systemctl restart deaddrop; then
  healthy=0
else
  healthy=0
  for _ in $(seq 1 20); do
    if systemctl is-active --quiet deaddrop \
        && [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8100/api/config || true)" = "200" ]; then
      healthy=1
      break
    fi
    sleep 0.25
  done
fi

if [ "$healthy" = "1" ]; then
  # The health check says the process came back. Doctor says whether the thing
  # it came back as is the thing we meant to deploy, and whether what browsers
  # receive still matches it.
  echo "▸ post-deploy preflight…"
  # PORT and HOST live in the systemd unit, not the env file, so pass them the
  # same way check-config does. Without them doctor cannot tell which service to
  # look at, and it refuses to guess.
  doctor=0
  if [ -r /etc/deaddrop.env ]; then
    ( set -a; . /etc/deaddrop.env; set +a
      PORT="${PORT:-8100}" HOST="${HOST:-127.0.0.1}" "$DEPLOYED" doctor
    ) || doctor=$?
  else
    sudo /bin/bash -c 'set -a; . /etc/deaddrop.env; set +a
      PORT="${PORT:-8100}" HOST="${HOST:-127.0.0.1}" "$1" doctor' \
      _ "$DEPLOYED" || doctor=$?
  fi
  # 2 means only the relay failed. The previous binary would not mend it, so
  # the new one stays and the relay is left for a human.
  case "$doctor" in
    0) ;;
    2) echo "  ⚠ the relay failed its checks; this deploy did not cause that and stays in place" ;;
    *) healthy=0 ;;
  esac
fi

if [ "$healthy" = "1" ]; then
  if ! sudo install -d -o root -g root -m 0755 "$DEPLOY_DIR/web" ||
     ! sudo install -o root -g root -m 0644 web/SHA256SUMS "$DEPLOY_DIR/web/.manifest-next" ||
     ! sudo mv -f "$DEPLOY_DIR/web/.manifest-next" "$DEPLOY_DIR/web/SHA256SUMS"; then
    healthy=0
  fi
fi

if [ "$healthy" != "1" ]; then
  echo "  ✗ deployment health check failed; restoring previous binary"
  if [ "$HAD_OLD" = "1" ]; then
    sudo mv -f "$ROLLBACK" "$DEPLOYED"
    ROLLBACK=""
    sudo systemctl restart deaddrop || true
  else
    sudo rm -f "$DEPLOYED"
    sudo systemctl stop deaddrop || true
  fi
  sudo journalctl -u deaddrop -n 20 --no-pager
  exit 1
fi


changed=()
for file in index.html ro.html about.html about.ro.html guide.html guide.ro.html remove-metadata.html remove-metadata.ro.html; do
  before="$(printf '%s\n' "$SERVED_BEFORE" | awk -v f="$file" '$2 == f { print $1 }')"
  after="$(awk -v f="$file" '$2 == f { print $1 }' web/SHA256SUMS)"
  if [ "$before" != "$after" ]; then
    if [ "$file" = index.html ]; then changed+=(/); else changed+=("/$file"); fi
  fi
done
if [ "${#changed[@]}" -gt 0 ]; then
  # Being found is not worth failing a healthy deploy over.
  echo "▸ telling search engines what changed…"
  if ! sudo /bin/bash -c 'set -a; . /etc/deaddrop.env; set +a; "$@"' \
      _ "$DEPLOYED" indexnow "${changed[@]}"; then
    echo "  ? IndexNow was not told; run: $DEPLOYED indexnow"
  fi
fi

echo "✓ embedded client/server binary deployed and healthy; git was not pushed."
