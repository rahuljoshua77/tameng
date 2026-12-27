#!/bin/sh
# Installs a released Tameng binary on Linux or macOS after checking its sum.
#
#   curl -fsSL https://raw.githubusercontent.com/rahuljoshua77/tameng/main/scripts/install.sh | sh
#
# TAMENG_VERSION   a release such as v0.1.0, default: the latest
# TAMENG_DIR       where to put it, default: /usr/local/bin, or ~/.local/bin
#                  when that is not writable
set -eu

# Everything is in a function, so that a download that breaks off runs nothing.
main() {
  repo=https://github.com/rahuljoshua77/tameng
  die() { echo "tameng: $*" >&2; exit 1; }
  get() {
    if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
    else die "curl or wget is needed"; fi
  }

  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) die "there is no installer for $(uname -s), see $repo/releases" ;; esac
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) die "there is no binary for $(uname -m), build it with: make build" ;; esac

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  base=${TAMENG_BASE_URL:-$repo/releases}
  if [ -n "${TAMENG_VERSION:-}" ]; then from=$base/download/$TAMENG_VERSION; else from=$base/latest/download; fi
  get "$from/SHA256SUMS" "$tmp/SHA256SUMS" || die "no release found at $from"
  line=$(grep -E "^[0-9a-f]{64} [ *]tameng_[A-Za-z0-9.+-]+_${os}_${arch}\$" "$tmp/SHA256SUMS") || die "this release has no binary for $os/$arch"
  want=${line%% *}
  file=${line##*[ *]}
  get "$from/$file" "$tmp/tameng" || die "cannot download $file"
  if command -v sha256sum >/dev/null 2>&1; then have=$(sha256sum "$tmp/tameng"); else have=$(shasum -a 256 "$tmp/tameng"); fi
  [ "${have%% *}" = "$want" ] || die "the checksum of $file is wrong, nothing was installed"

  dir=${TAMENG_DIR:-/usr/local/bin}
  if [ -z "${TAMENG_DIR:-}" ] && [ ! -w "$dir" ]; then dir=$HOME/.local/bin; fi
  mkdir -p "$dir"
  chmod 0755 "$tmp/tameng"
  mv "$tmp/tameng" "$dir/tameng"
  echo "Installed $("$dir/tameng" version) in $dir"
  case ":$PATH:" in *":$dir:"*) ;; *) echo "Add $dir to your PATH." ;; esac
  cat <<'NEXT'

  tameng server run -demo                 the platform with the logs of an invented company
  tameng server run                       the platform, on https://127.0.0.1:8443
  tameng agent join                       let this machine report to a server
  tameng protect http://127.0.0.1:3000    put the gateway in front of your application
  tameng watch                            only read the logs of this machine
NEXT
}
main
