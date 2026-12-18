#!/bin/bash
set -e

DEFAULT_VERSION="1.10.7"

usage() {
    echo "Usage: $0 [VERSION]"
    echo "  VERSION  release tag to install (default: ${DEFAULT_VERSION}), e.g. $0 1.10.6"
}

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
esac

VERSION="${1:-$DEFAULT_VERSION}"

# The version ends up in a URL and in file paths (rm, cd): accept release tags only
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$ ]]; then
    echo "Error: invalid version '$VERSION' (expected e.g. 1.10.6)" >&2
    usage >&2
    exit 1
fi

URL="https://github.com/hobiri/rocky-hardening/archive/refs/tags/${VERSION}.zip"
FILENAME="rocky-hardening-${VERSION}.zip"

echo "Downloading..."
# -f: fail on HTTP errors (unknown tag) instead of saving the 404 page as a zip
curl -fL -o "$FILENAME" "$URL"

echo "Installing unzip if necessary..."
if ! command -v unzip &> /dev/null; then
    sudo dnf install -y unzip
fi

echo "Extracting..."
unzip -q "$FILENAME"
rm -f "$FILENAME"

echo "Setting permissions..."
cd "rocky-hardening-${VERSION}"
chmod +x rocky-hardening.sh
find extras scripts steps -name '*.sh' -exec chmod +x {} + 2>/dev/null || true

echo "Complete! Next:"
echo "  cd rocky-hardening-${VERSION} && vi config.sh && sudo ./rocky-hardening.sh"
