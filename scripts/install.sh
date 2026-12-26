#!/usr/bin/env sh
set -eu

BASE_URL="${MEX_GATEWAY:-${MEX_BASE_URL:-https://7mex.ai}}"
BASE_URL="${BASE_URL%/}"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  darwin) OS="darwin" ;;
  linux)  OS="linux" ;;
  *)
    echo "Unsupported OS: $OS (supported: macOS, Linux)" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *)
    echo "Unsupported arch: $ARCH (supported: arm64, x86_64)" >&2
    exit 1
    ;;
esac

BIN_NAME="7mex-${OS}-${ARCH}"
URL="${BASE_URL}/download/${BIN_NAME}"

# Pick a directory already on PATH whenever writable (avoids "command not found" on fresh macOS!)
if [ -n "${MEX_INSTALL_DIR:-}" ]; then
  DEST_DIR="$MEX_INSTALL_DIR"
elif [ -d "/opt/homebrew/bin" ] && [ -w "/opt/homebrew/bin" ]; then
  DEST_DIR="/opt/homebrew/bin"
elif [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
  DEST_DIR="/usr/local/bin"
else
  DEST_DIR="$HOME/.local/bin"
fi

mkdir -p "$DEST_DIR"
DEST="${DEST_DIR}/7mex"

echo "Downloading ${BIN_NAME} from ${URL} ..."
curl -fsSL "$URL" -o "${DEST}.tmp"
chmod +x "${DEST}.tmp"
mv "${DEST}.tmp" "$DEST"

echo "Installed 7mex Agent CLI -> ${DEST}"
"$DEST" --version || true
case ":${PATH}:" in
  *":${DEST_DIR}:"*) ;;
  *)
    echo "Run: export PATH=\"${DEST_DIR}:\$PATH\""
    ;;
esac
