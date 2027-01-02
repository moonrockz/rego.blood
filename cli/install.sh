#!/bin/sh
set -eu

REPO="moonrockz/rego.blood"
VERSION="${REGO_BLOOD_VERSION:-}"
INSTALL_DIR="${REGO_BLOOD_INSTALL_DIR:-$HOME/.local/bin}"
ALIAS_NAME="${REGO_BLOOD_ALIAS:-}"
FROM_ARCHIVE=""

usage() {
    cat <<'EOF'
Install rego-blood and its Wasm runtime engine from GitHub Releases.

Usage:
  install.sh [options]

Options:
  --version <tag>       Version to install (e.g. v0.1.0; default: latest release)
  --dir <path>          Install directory for rego-blood (default: ~/.local/bin)
  --alias <name>        Also create an alias (e.g. --alias rego)
  --from-archive <path> Install from a local release .tar.gz archive (offline/test)
  -h, --help            Show this help

Environment variables:
  REGO_BLOOD_VERSION, REGO_BLOOD_INSTALL_DIR, REGO_BLOOD_ALIAS
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || { echo "error: missing value for --version" >&2; exit 2; }
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
            shift
            ;;
        --dir)
            [ "$#" -ge 2 ] || { echo "error: missing value for --dir" >&2; exit 2; }
            INSTALL_DIR="$2"
            shift 2
            ;;
        --dir=*)
            INSTALL_DIR="${1#*=}"
            shift
            ;;
        --alias)
            [ "$#" -ge 2 ] || { echo "error: missing value for --alias" >&2; exit 2; }
            ALIAS_NAME="$2"
            shift 2
            ;;
        --alias=*)
            ALIAS_NAME="${1#*=}"
            shift
            ;;
        --from-archive)
            [ "$#" -ge 2 ] || { echo "error: missing value for --from-archive" >&2; exit 2; }
            FROM_ARCHIVE="$2"
            shift 2
            ;;
        --from-archive=*)
            FROM_ARCHIVE="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$os" in
        Linux) os="linux" ;;
        Darwin) os="macos" ;;
        *) echo "error: unsupported OS '$os' (use install.ps1 on Windows)" >&2; exit 1 ;;
    esac
    case "$arch" in
        x86_64|amd64) arch="x86_64" ;;
        arm64|aarch64) arch="arm64" ;;
        *) echo "error: unsupported architecture '$arch'" >&2; exit 1 ;;
    esac
    if [ "$os" = "macos" ] && [ "$arch" != "arm64" ]; then
        echo "error: prebuilt macOS releases target arm64 (Apple Silicon); build from source on Intel Macs" >&2
        exit 1
    fi
    printf '%s-%s' "$os" "$arch"
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "error: sha256sum or shasum is required to verify the download" >&2
        exit 1
    fi
}

fetch_latest_version() {
    url="https://api.github.com/repos/${REPO}/releases/latest"
    json="$(curl -fsSL "$url")" || {
        echo "error: failed to fetch latest release from $url (pass --version vX.Y.Z if no release is published yet)" >&2
        exit 1
    }
    tag="$(printf '%s\n' "$json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -z "$tag" ]; then
        echo "error: could not determine latest release tag from GitHub" >&2
        exit 1
    fi
    printf '%s' "$tag"
}

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT INT TERM

if [ -n "$FROM_ARCHIVE" ]; then
    [ -f "$FROM_ARCHIVE" ] || { echo "error: archive not found: $FROM_ARCHIVE" >&2; exit 1; }
    ARCHIVE_PATH="$FROM_ARCHIVE"
else
    command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 1; }
    command -v tar >/dev/null 2>&1 || { echo "error: tar is required" >&2; exit 1; }
    TARGET="$(detect_target)"
    if [ -z "$VERSION" ]; then
        VERSION="$(fetch_latest_version)"
    fi
    case "$VERSION" in
        v*) ;;
        *) VERSION="v$VERSION" ;;
    esac
    ASSET="rego-blood-${VERSION}-${TARGET}.tar.gz"
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    ARCHIVE_PATH="$TMP_DIR/$ASSET"
    SUMS_PATH="$TMP_DIR/SHA256SUMS.txt"

    echo "Downloading ${ASSET}..."
    curl -fsSL --retry 3 "${BASE_URL}/${ASSET}" -o "$ARCHIVE_PATH"
    curl -fsSL --retry 3 "${BASE_URL}/SHA256SUMS.txt" -o "$SUMS_PATH"

    EXPECTED="$(awk -v file="$ASSET" '$2 == file || $2 == "*"file { print $1; exit }' "$SUMS_PATH")"
    if [ -z "$EXPECTED" ]; then
        echo "error: checksum entry for ${ASSET} not found in SHA256SUMS.txt" >&2
        exit 1
    fi
    ACTUAL="$(sha256_file "$ARCHIVE_PATH")"
    if [ "$ACTUAL" != "$EXPECTED" ]; then
        echo "error: SHA-256 mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL})" >&2
        exit 1
    fi
fi

EXTRACT_DIR="$TMP_DIR/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

BIN_SRC="$(find "$EXTRACT_DIR" -maxdepth 3 -name rego-blood -type f | head -n 1)"
ENGINE_SRC="$(find "$EXTRACT_DIR" -maxdepth 3 -name engine.wasm -type f | head -n 1)"
[ -n "$BIN_SRC" ] || { echo "error: rego-blood binary not found in archive" >&2; exit 1; }
[ -n "$ENGINE_SRC" ] || { echo "error: engine.wasm not found in archive" >&2; exit 1; }

mkdir -p "$INSTALL_DIR"
cp "$BIN_SRC" "$INSTALL_DIR/rego-blood"
chmod 755 "$INSTALL_DIR/rego-blood"

# Keep bin/ directories tidy by placing engine.wasm in ../share/rego-blood/
# when installing into a bin directory; otherwise place it beside rego-blood.
case "$INSTALL_DIR" in
    */bin)
        ENGINE_DIR="${INSTALL_DIR%/bin}/share/rego-blood"
        ;;
    *)
        ENGINE_DIR="$INSTALL_DIR"
        ;;
esac
mkdir -p "$ENGINE_DIR"
cp "$ENGINE_SRC" "$ENGINE_DIR/engine.wasm"
chmod 644 "$ENGINE_DIR/engine.wasm"

echo "Installed rego-blood to $INSTALL_DIR/rego-blood"
echo "Installed Wasm runtime engine to $ENGINE_DIR/engine.wasm"

if [ -n "$ALIAS_NAME" ]; then
    "$INSTALL_DIR/rego-blood" alias "$ALIAS_NAME" --dir "$INSTALL_DIR"
fi

"$INSTALL_DIR/rego-blood" --version

case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo ""
        echo "Add $INSTALL_DIR to your PATH to run rego-blood directly:"
        echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
        ;;
esac
