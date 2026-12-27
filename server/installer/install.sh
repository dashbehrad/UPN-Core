#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: UPN server installer must be run as root." >&2
  exit 1
fi

if [[ ! -r /etc/os-release ]]; then
  echo "Error: /etc/os-release not found." >&2
  exit 1
fi

# shellcheck disable=SC1091
source /etc/os-release
DISTRO_ID="${ID,,}"

if [[ "${DISTRO_ID}" != "ubuntu" && "${DISTRO_ID}" != "debian" ]]; then
  echo "Error: Unsupported OS '${DISTRO_ID}'. UPN server supports ONLY Ubuntu and Debian." >&2
  exit 1
fi

if [[ ! -d /run/systemd/system ]]; then
  echo "Error: systemd is not active on this host." >&2
  exit 1
fi

if [[ ! -c /dev/net/tun ]]; then
  echo "Error: /dev/net/tun device is missing." >&2
  exit 1
fi

id -u upn >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin upn
mkdir -p /etc/upn/certs
chown -R upn:upn /etc/upn
chmod 0750 /etc/upn

echo "Pre-flight checks passed for ${DISTRO_ID} ${VERSION_ID:-unknown}."
echo "Run 'upn server install' to complete the interactive 10-step configuration."
