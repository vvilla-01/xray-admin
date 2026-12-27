#!/usr/bin/bash -p
# Xray Admin 1.6.0. Authenticate this file before running it as root.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin LC_ALL=C OPENSSL_CONF=/dev/null
unset OPENSSL_MODULES OPENSSL_ENGINES TAR_OPTIONS GZIP CDPATH
fail() { printf 'Xray Admin installer: %s\n' "$*" >&2; exit 1; }
(( EUID == 0 )) || fail 'Run the verified installer as root.'
for tool in curl python3 tar sha256sum openssl mktemp rm; do
  command -v "$tool" >/dev/null || fail "Install $tool and try again."
done
/usr/bin/python3 -I -B -c 'import sys, curses, ssl; sys.exit(sys.version_info < (3, 9))' ||
  fail 'Install Python 3.9+ with curses and SSL support.'
algorithms=$(openssl list -signature-algorithms)
[[ $algorithms == *ML-DSA-87* ]] || fail 'OpenSSL 3.5+ with ML-DSA-87 is required.'

version=1.6.0
base="https://github.com/vvilla-01/xray-admin/releases/download/v$version"
key="Xray-Admin-$version-ML-DSA-87.pem"
archive="xray-admin-$version-signed.tar.gz"
tmp=$(mktemp -d /tmp/xray-admin.XXXXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
cd -- "$tmp"
printf 'Downloading Xray Admin %s from GitHub...\n' "$version"
for file in "$key" "$archive.mldsa87" "$archive"; do
  curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 20 \
    --retry 2 --max-time 180 --max-filesize 8388608 -o "$file" "$base/$file"
done
echo "a2d19de525ce4cf695c7a8eb94737e56b6a3bcea140b2ada40bd0fb861e489ca  $key" | sha256sum --check --strict -
openssl pkeyutl -verify -rawin -pubin -inkey "$key" -in "$archive" -sigfile "$archive.mldsa87"
tar -xOzf "$archive" "xray-admin-$version/xray-admin.py" > xray-admin.py
echo '1bd396f7a8294d873369fe82018cfbd03609e0603a48a6410e7177c3fd1dd056  xray-admin.py' | sha256sum --check --strict -
/usr/bin/python3 -I -B "$tmp/xray-admin.py" --install </dev/null
echo 'Ready. Run xray-admin as root or sudo /usr/local/sbin/xray-admin.'
