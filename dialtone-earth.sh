#!/usr/bin/env sh
# Self-bootstrapping dialtone.earth CLI (100% Go + TypeScript; zero Node, npm, pnpm, or Wrangler).
# Needs only POSIX sh + curl + tar on a brand-new machine. Installs toolchains inside <repo>/.tools/.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
TOOLS_DIR="$ROOT/.tools"
LOCAL_GO="$TOOLS_DIR/go/bin/go"
BIN="$ROOT/bin/dialtone-earth"
GO_VERSION="${DIALTONE_GO_VERSION:-1.24.2}"

bootstrap_go() {
  if [ -x "$LOCAL_GO" ]; then
    return 0
  fi
  if command -v go >/dev/null 2>&1; then
    return 0
  fi
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *)
      echo "dialtone-earth.sh: unsupported CPU architecture: $ARCH" >&2
      exit 1
      ;;
  esac
  case "$OS" in
    linux|darwin) ;;
    *)
      echo "dialtone-earth.sh: unsupported OS: $OS" >&2
      exit 1
      ;;
  esac
  TARBALL="go${GO_VERSION}.${OS}-${ARCH}.tar.gz"
  URL="https://go.dev/dl/${TARBALL}"
  echo "dialtone-earth: bootstrapping Go ${GO_VERSION} (${OS}/${ARCH}) into .tools/go/ ..." >&2
  mkdir -p "$TOOLS_DIR"
  TMP_TGZ="$TOOLS_DIR/${TARBALL}.tmp"
  curl -fsSL "$URL" -o "$TMP_TGZ"
  rm -rf "$TOOLS_DIR/go"
  tar -C "$TOOLS_DIR" -xzf "$TMP_TGZ"
  rm -f "$TMP_TGZ"
}

bootstrap_go

export PATH="$TOOLS_DIR/bin:$TOOLS_DIR/tsgo/lib:$TOOLS_DIR/go/bin:$PATH"
if [ -x "$LOCAL_GO" ]; then
  export GOROOT="$TOOLS_DIR/go"
  GO_BIN="$LOCAL_GO"
else
  GO_BIN="$(command -v go)"
fi

needs_build() {
  if [ ! -x "$BIN" ]; then
    return 0
  fi
  for f in "$ROOT"/*.go "$ROOT/go.mod"; do
    if [ -f "$f" ] && [ "$f" -nt "$BIN" ]; then
      return 0
    fi
  done
  return 1
}

if needs_build; then
  mkdir -p "$ROOT/bin"
  (cd "$ROOT" && "$GO_BIN" build -o "$BIN" .)
fi

exec "$BIN" "$@"
