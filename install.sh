#!/data/data/com.termux/files/usr/bin/sh
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
BIN_DIR="${HOME}/.local/bin"
CFG_DIR="${HOME}/.config/openclaw-termux-tls-proxy"
SV_NAME="openclaw-termux-tls-proxy"
SV_DIR="${PREFIX}/var/service/${SV_NAME}"

SAN=""
PORT="18797"
BIND="0.0.0.0"
UPSTREAM_PORT="18789"
UNINSTALL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --san) SAN="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --bind) BIND="$2"; shift 2 ;;
    --upstream-port) UPSTREAM_PORT="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help)
      echo "Usage: ./install.sh [--san host,ip] [--port 18797] [--bind 0.0.0.0] [--upstream-port 18789] [--uninstall]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [ "$UNINSTALL" -eq 1 ]; then
  if [ -d "$SV_DIR" ]; then
    sv down "$SV_DIR" >/dev/null 2>&1 || true
    rm -rf "$SV_DIR"
  fi
  rm -f "${BIN_DIR}/${SV_NAME}"
  echo "[install] removed ${SV_NAME} service and symlink"
  exit 0
fi

mkdir -p "$BIN_DIR" "$CFG_DIR" "$SV_DIR/log"
chmod 700 "$CFG_DIR"
chmod +x "$REPO_DIR/bin/openclaw-termux-tls-proxy" "$REPO_DIR/runit/run" "$REPO_DIR/runit/log/run"
ln -sf "$REPO_DIR/bin/openclaw-termux-tls-proxy" "${BIN_DIR}/${SV_NAME}"

ENV_FILE="${CFG_DIR}/env"
{
  printf 'TLS_PROXY_BIND=%s\n' "$BIND"
  printf 'TLS_PROXY_PORT=%s\n' "$PORT"
  printf 'TLS_PROXY_UPSTREAM_HOST=127.0.0.1\n'
  printf 'TLS_PROXY_UPSTREAM_PORT=%s\n' "$UPSTREAM_PORT"
  if [ -n "$SAN" ]; then
    printf 'TLS_PROXY_SAN=%s\n' "$SAN"
  fi
} > "$ENV_FILE"
chmod 600 "$ENV_FILE"

cp "$REPO_DIR/runit/run" "$SV_DIR/run"
cp "$REPO_DIR/runit/log/run" "$SV_DIR/log/run"
chmod 700 "$SV_DIR/run" "$SV_DIR/log/run"

if [ -n "$SAN" ]; then
  "${BIN_DIR}/${SV_NAME}" --gen-cert --san "$SAN"
else
  "${BIN_DIR}/${SV_NAME}" --gen-cert
fi

echo "[install] installed runit service at ${SV_DIR}"
