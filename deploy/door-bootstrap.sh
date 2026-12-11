#!/bin/sh
# First install of door on a fresh machine: download the latest release with curl, verify it
# against SHA256SUMS, and point /opt/door/current at it. Later updates are done by the binary.
#
# Usage: door-bootstrap.sh OWNER/REPO ASSET [INSTALL_DIR]
set -eu

repo=${1:?usage: door-bootstrap.sh OWNER/REPO ASSET [INSTALL_DIR]}
asset=${2:?usage: door-bootstrap.sh OWNER/REPO ASSET [INSTALL_DIR]}
install_dir=${3:-/opt/door}
attempts=60

if [ -x "$install_dir/current/door" ]; then
    echo "door-bootstrap: $install_dir/current/door already present"
    exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

try_once() {
    # /releases/latest redirects to /releases/tag/<tag>; the final URL names the tag.
    final=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' \
        "https://github.com/$repo/releases/latest") || return 1
    tag=${final##*/}
    case "$tag" in
        ''|.*|*[!A-Za-z0-9._-]*) echo "door-bootstrap: no usable release tag in $final"; return 1 ;;
    esac
    base="https://github.com/$repo/releases/download/$tag"
    rm -f "$work/$asset" "$work/SHA256SUMS"
    curl -fsSL --retry 3 -o "$work/$asset" "$base/$asset" || return 1
    curl -fsSL --retry 3 -o "$work/SHA256SUMS" "$base/SHA256SUMS" || return 1
    grep -q " [* ]\?$asset\$" "$work/SHA256SUMS" || {
        echo "door-bootstrap: SHA256SUMS of $tag does not list $asset"; return 1; }
    (cd "$work" && sha256sum --check --ignore-missing --strict SHA256SUMS) || {
        echo "door-bootstrap: checksum mismatch for $asset in $tag"; return 1; }
    chmod 0755 "$work/$asset" || return 1
    "$work/$asset" --version | grep -qF "$tag" || {
        echo "door-bootstrap: $asset --version does not report $tag"; return 1; }

    # set -e does not apply inside a function called from `if`, hence the explicit chain.
    mkdir -p "$install_dir/releases/$tag" &&
        install -m 0755 "$work/$asset" "$install_dir/releases/$tag/door" &&
        ln -sfn "releases/$tag" "$install_dir/.current-bootstrap" &&
        mv -T "$install_dir/.current-bootstrap" "$install_dir/current" || return 1
    echo "door-bootstrap: installed $tag"
}

i=1
while [ "$i" -le "$attempts" ]; do
    if try_once; then
        exit 0
    fi
    echo "door-bootstrap: attempt $i of $attempts failed; retrying in 30s"
    i=$((i + 1))
    sleep 30
done
echo "door-bootstrap: giving up"
exit 1
