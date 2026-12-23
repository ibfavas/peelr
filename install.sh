#!/usr/bin/env sh
# Peelr installer: downloads a release archive and verifies its SHA-256 checksum.
set -eu

REPO="ibfavas/peelr"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${VERSION:-}"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT INT TERM

detect_os() {
	case "$(uname -s)" in
		Linux) echo linux ;;
		Darwin) echo darwin ;;
		*) echo "unsupported OS: $(uname -s)" >&2; exit 1 ;;
	esac
}

detect_arch() {
	case "$(uname -m)" in
		x86_64|amd64) echo amd64 ;;
		aarch64|arm64) echo arm64 ;;
		*) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
	esac
}

if [ -z "$VERSION" ]; then
	VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
		| sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v\{0,1\}\([^"]*\)".*/\1/p' | head -n 1)"
fi
if [ -z "$VERSION" ]; then
	echo "error: could not determine the latest release version; set VERSION=x.y.z" >&2
	exit 1
fi
VERSION="${VERSION#v}"

OS="$(detect_os)"
ARCH="$(detect_arch)"
NAME="peelr_${VERSION}_${OS}_${ARCH}"

ARCHIVE="${NAME}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"

echo "downloading peelr ${VERSION} (${OS}/${ARCH})"
curl -fsSL -o "$tmpdir/$ARCHIVE" "$BASE_URL/$ARCHIVE"
curl -fsSL -o "$tmpdir/sha256sums.txt" "$BASE_URL/sha256sums.txt"

expected="$(awk -v file="$ARCHIVE" '$2 == file || $2 == "*"file {print $1}' "$tmpdir/sha256sums.txt" | head -n 1)"
if [ -z "$expected" ]; then
	echo "error: checksum for $ARCHIVE not found in sha256sums.txt" >&2
	exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
	actual="$(sha256sum "$tmpdir/$ARCHIVE" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
	actual="$(shasum -a 256 "$tmpdir/$ARCHIVE" | awk '{print $1}')"
else
	echo "error: need sha256sum or shasum to verify the download" >&2
	exit 1
fi
if [ "$actual" != "$expected" ]; then
	echo "error: checksum mismatch for $ARCHIVE" >&2
	echo "  expected $expected" >&2
	echo "  got      $actual" >&2
	exit 1
fi
echo "checksum verified: sha256 $actual"

tar -xzf "$tmpdir/$ARCHIVE" -C "$tmpdir"
mkdir -p "$INSTALL_DIR"
install -m 0755 "$tmpdir/$NAME/peelr" "$INSTALL_DIR/peelr"
chmod +x "$INSTALL_DIR/peelr"
echo "installed peelr ${VERSION} to ${INSTALL_DIR}/peelr"
case ":${PATH}:" in
	*":${INSTALL_DIR}:"*) ;;
	*)
		echo "note: ${INSTALL_DIR} is not on your PATH. Add it with:"
		if [ "${INSTALL_DIR}" = "${HOME}/.local/bin" ]; then
			echo '  export PATH="$HOME/.local/bin:$PATH"'
		else
			echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
		fi
		;;
esac
