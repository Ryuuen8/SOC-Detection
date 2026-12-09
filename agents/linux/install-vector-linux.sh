#!/usr/bin/env bash
set -Eeuo pipefail

SIEM_HOST=127.0.0.1
SIEM_PORT=8000
API_KEY=
while (($#)); do
  case "$1" in
    --siem-host) SIEM_HOST="${2:?missing value for --siem-host}"; shift 2 ;;
    --siem-port) SIEM_PORT="${2:?missing value for --siem-port}"; shift 2 ;;
    --api-key) API_KEY="${2:?missing value for --api-key}"; shift 2 ;;
    -h|--help) echo "Usage: $0 [--siem-host HOST] [--siem-port PORT] --api-key KEY"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
if [[ $EUID -ne 0 ]]; then echo "Run with sudo: $0 ..." >&2; exit 1; fi
if [[ -z $API_KEY ]]; then echo "--api-key is required" >&2; exit 2; fi
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

export DEBIAN_FRONTEND=noninteractive
apt-get update
if ! apt-get install -y vector; then
  tmp_deb="$(mktemp --suffix=.deb)"
  trap 'rm -f "$tmp_deb"' EXIT
  deb_arch="$(dpkg --print-architecture)"
  case "$deb_arch" in
    amd64|arm64) ;;
    *) echo "Vector fallback package is unavailable for architecture: $deb_arch" >&2; exit 1 ;;
  esac
  curl -fsSL "https://packages.timber.io/vector/0.40.1/vector_0.40.1-1_${deb_arch}.deb" -o "$tmp_deb"
  apt-get install -y "$tmp_deb"
fi
apt-get install -y auditd
install -D -m 0640 "$SCRIPT_DIR/siem-execve.rules" /etc/audit/rules.d/siem-execve.rules
augenrules --load
systemctl enable --now auditd
install -d -m 0755 /etc/vector
install -m 0640 "$SCRIPT_DIR/vector.yaml" /etc/vector/vector.yaml
umask 077
cat > /etc/default/vector <<EOF
SIEM_HOST=$SIEM_HOST
SIEM_PORT=$SIEM_PORT
SIEM_API_KEY=$API_KEY
EOF
export SIEM_HOST SIEM_PORT SIEM_API_KEY
vector validate /etc/vector/vector.yaml
systemctl enable vector
systemctl restart vector
systemctl is-active --quiet vector && systemctl is-active --quiet auditd
echo "Vector and auditd are active."
