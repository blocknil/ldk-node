#!/usr/bin/env bash
# The eclair the interop tests run: the 0.14.8 release, pinned the way Blocknil's wallet pins it
# (bitcoin-wallet versions.toml [eclair]), so that both harnesses test against the same node.
#
# ACINQ publishes no image of 0.14.8. What runs is the release archive from ACINQ's GitHub release,
# proven here by SHA-256 (the value is the archive's line in that release's SHA256SUMS.asc, whose
# signature was verified against ACINQ's release key 55092314AD0547C59BDB7AE8E04E48E72C205463),
# unpacked and mounted over /app/eclair-node of ACINQ's own v0.14.4 image, pinned by digest, which
# only supplies the Java runtime (docker-compose-eclair.yml).
#
#   eclair-release.sh unpack <archive> <dir>   checks <archive> against the pin and unpacks it into
#                                              <dir>, leaving <dir>/eclair-node (ECLAIR_RELEASE_DIR)
#   eclair-release.sh url                      prints where the archive comes from
set -euo pipefail

ECLAIR_VERSION="0.14.8"
ECLAIR_COMMIT="a07c4c8"
ECLAIR_RELEASE_FILE="eclair-node-${ECLAIR_VERSION}-${ECLAIR_COMMIT}-bin.zip"
ECLAIR_RELEASE_URL="https://github.com/ACINQ/eclair/releases/download/v${ECLAIR_VERSION}/${ECLAIR_RELEASE_FILE}"
ECLAIR_RELEASE_SHA256="e762f0e1f21379639531cd9e319598e8e8ebd62beb879fa7877ecf2cfff40184"

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

case "${1:-}" in
	url)
		echo "$ECLAIR_RELEASE_URL"
		;;
	unpack)
		archive="${2:?archive}"
		dir="${3:?dir}"
		digest="$(sha256 "$archive")"
		if [ "$digest" != "$ECLAIR_RELEASE_SHA256" ]; then
			echo "$archive is $digest, not the pinned eclair $ECLAIR_VERSION ($ECLAIR_RELEASE_SHA256)" >&2
			exit 1
		fi
		mkdir -p "$dir"
		# A fresh unpack: no file left from an earlier or interrupted one.
		rm -rf "$dir/eclair-node-${ECLAIR_VERSION}-${ECLAIR_COMMIT}"
		unzip -q -o "$archive" -d "$dir"
		rm -rf "$dir/eclair-node"
		mv "$dir/eclair-node-${ECLAIR_VERSION}-${ECLAIR_COMMIT}" "$dir/eclair-node"
		echo "$dir/eclair-node"
		;;
	*)
		echo "usage: $0 unpack <archive> <dir> | url" >&2
		exit 2
		;;
esac
