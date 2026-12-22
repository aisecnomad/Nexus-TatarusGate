#!/usr/bin/env bash
# Isolated source selection for disposable Ubuntu 24.04 runners. A failed
# optional feed preinstalled on an Actions image must not block test setup.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux && $# == 1 ]] || exit 2
case "$1" in
  softhsm) packages=(softhsm2) ;;
  network) packages=(iproute2 iptables) ;;
  distribution) packages=(binutils build-essential cmake dpkg-dev pkg-config) ;;
  phase5) packages=(postgresql-17 postgresql-client-17 ffmpeg fonts-dejavu-core tesseract-ocr tesseract-ocr-eng) ;;
  *) echo "Unknown Ubuntu package set" >&2; exit 2 ;;
esac

# apt's _apt user needs to traverse this directory to read the public key.
# Use a fresh index for both invocations. Leave runner sources, keys and
# cached indexes untouched, including when a required feed fails to update.
root=$(mktemp -d /tmp/tatarus-apt.XXXXXXXX)
readonly root
umask 022
trap 'sudo rm -rf -- "$root"' EXIT
chmod 0755 "$root"
mkdir "$root/lists"
cat > "$root/required.sources" <<'SOURCES'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu/
Suites: noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES

if [[ "$1" == phase5 ]]; then
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --fail --silent --show-error \
    --location --max-time 180 --max-filesize 1048576 https://www.postgresql.org/media/keys/ACCC4CF8.asc \
    --output "$root/pgdg.asc"
  printf '%s  %s\n' 0144068502a1eddd2a0280ede10ef607d1ec592ce819940991203941564e8e76 \
    "$root/pgdg.asc" | sha256sum --check --strict -
  chmod 0644 "$root/pgdg.asc"
  cat >> "$root/required.sources" <<SOURCES

Types: deb
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: noble-pgdg
Components: main
Signed-By: $root/pgdg.asc
SOURCES
fi

# Inherit /etc/apt/apt.conf.d for runner proxy/retry defaults, but clear ambient
# trusted keyrings because every configured stanza specifies Signed-By:.
options=(
  -o "Dir::Etc::sourcelist=$root/required.sources"
  -o "Dir::Etc::sourceparts=-"
  -o "Dir::Etc::trusted=/dev/null"
  -o "Dir::Etc::trustedparts=/dev/null"
  -o "Dir::State::lists=$root/lists"
  -o "Dir::Cache::pkgcache="
  -o "Dir::Cache::srcpkgcache="
  -o "Acquire::Retries=3"
  -o "APT::Update::Error-Mode=any"
)
sudo apt-get "${options[@]}" update -qq
sudo env DEBIAN_FRONTEND=noninteractive apt-get "${options[@]}" install \
  --yes --no-install-recommends "${packages[@]}"
