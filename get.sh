#!/bin/sh
# One-line installer for the Iran server:
#   curl -fsSL https://raw.githubusercontent.com/Zellias/xtunnel-panel/main/get.sh | sudo sh
# Running it again updates the panel and keeps customers, keys and password.
set -eu

die() { echo "Error: $*" >&2; exit 1; }

# Everything is in a function so a cut-off download runs nothing.
main() {
  [ "$(id -u)" = 0 ] || die "run as root (use sudo)"
  ref="${XTUNNEL_REF:-main}"
  case "$ref" in *[!A-Za-z0-9._/-]*) die "bad XTUNNEL_REF" ;; esac
  command -v curl >/dev/null || die "curl is missing"

  missing=
  command -v python3 >/dev/null || missing="$missing python3"
  command -v tar >/dev/null || missing="$missing tar"
  ssh_missing=
  command -v ssh >/dev/null && command -v ssh-keyscan >/dev/null || ssh_missing=1
  if [ -n "$missing$ssh_missing" ]; then
    echo "Installing missing packages..."
    if command -v apt-get >/dev/null; then
      [ -z "$ssh_missing" ] || missing="$missing openssh-client"
      apt-get update -q
      # shellcheck disable=SC2086
      DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends $missing
    elif command -v dnf >/dev/null; then
      [ -z "$ssh_missing" ] || missing="$missing openssh-clients"
      # shellcheck disable=SC2086
      dnf install -yq $missing
    else
      die "install these first: python3, tar and the OpenSSH client"
    fi
  fi

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  echo "Downloading xtunnel-panel ($ref)..."
  curl -fsSL --retry 3 --connect-timeout 20 -o "$work/panel.tar.gz" \
    "https://github.com/Zellias/xtunnel-panel/archive/$ref.tar.gz" \
    || die "GitHub is not reachable from this server. See the README for the other way."
  mkdir "$work/src"
  tar -xzf "$work/panel.tar.gz" -C "$work/src" --strip-components=1
  sh "$work/src/install.sh"
}

main
