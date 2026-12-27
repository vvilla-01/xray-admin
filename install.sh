#!/usr/bin/bash -p
# Stable bootstrap for signed Xray Admin releases. Check its hash before use.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin LC_ALL=C OPENSSL_CONF=/dev/null
unset OPENSSL_MODULES OPENSSL_ENGINES CDPATH
fail() { printf 'Xray Admin: %s\n' "$*" >&2; exit 1; }
for tool in curl sha256sum grep openssl tar python3 mktemp; do
  command -v "$tool" >/dev/null || fail "Install $tool and try again."
done
as_root=()
if (( EUID )); then
  command -v sudo >/dev/null || fail 'Run this command as root or install sudo.'
  as_root=(sudo)
fi
/usr/bin/python3 -I -B -c 'import sys, curses, ssl; sys.exit(sys.version_info < (3, 9))' ||
  fail 'Install Python 3.9+ with curses and SSL support.'
algorithms=$(openssl list -signature-algorithms)
[[ $algorithms == *ML-DSA-87* ]] || fail 'OpenSSL 3.5+ with ML-DSA-87 is required.'

tmp=$(mktemp -d /tmp/xray-admin.XXXXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
cd -- "$tmp"
fetch() {
  curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 20 \
    --retry 2 --max-time 180 --max-filesize "$3" -o "$2" "$1"
}
repo=vvilla-01/xray-admin
releases="https://github.com/$repo/releases"
# Resolve latest once. All remaining downloads are for this exact version.
fetch "$releases/latest/download/SHA256SUMS" SHA256SUMS 16384
pattern='^[a-f0-9]{64}  xray-admin-([1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})-signed\.tar\.gz$'
version=
while IFS= read -r line || [[ -n $line ]]; do
  if [[ $line =~ $pattern ]]; then
    [[ -z $version ]] || fail 'Ambiguous release manifest.'
    (( BASH_REMATCH[1] > 1 || BASH_REMATCH[2] >= 6 )) || fail 'Unsupported release.'
    version="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}"
  fi
done < SHA256SUMS
[[ -n $version ]] || fail 'No stable release found. Check the GitHub release page.'
printf 'Verifying Xray Admin %s...\n' "$version"
# The first release has a fixed pin. Later releases rotate keys, so require
# their checksums (including the key) to match the maintainer's main branch.
if [[ $version == 1.6.0 ]]; then
  pin=7feffc2086a01097eb63e39c4236ae4c6e3e8c85f60f817dfd053296a125620a
else
  fetch "https://raw.githubusercontent.com/$repo/main/releases/v$version/SHA256SUMS" repo.sums 16384
  pin=$(sha256sum repo.sums)
fi
echo "${pin%% *}  SHA256SUMS" | sha256sum --check --strict -

key="Xray-Admin-$version-ML-DSA-87.pem"
archive="xray-admin-$version-signed.tar.gz"
for file in "$key" "$archive.mldsa87" "$archive"; do
  fetch "$releases/download/v$version/$file" "$file" 8388608
  digest=$(sha256sum "$file")
  grep -Fxq -- "$digest" SHA256SUMS || fail "Checksum failed for $file."
  if [[ $file == "$archive" ]]; then archive_sha=${digest%% *}; fi
done
openssl pkeyutl -verify -rawin -pubin -inkey "$key" -in "$archive" -sigfile "$archive.mldsa87"

# Pass only the verified archive to the privileged step. Recheck the copy
# in a root-owned directory before extracting the one regular script.
"${as_root[@]}" /usr/bin/bash -p -c '
  set -euo pipefail
  umask 077
  export PATH=/usr/bin:/bin LC_ALL=C
  unset TAR_OPTIONS GZIP CDPATH
  work=$(mktemp -d /tmp/xray-admin.XXXXXXXXXX)
  trap '\''rm -rf -- "$work"'\'' EXIT
  cd -- "$work"
  cat > bundle.tar.gz
  echo "$1  bundle.tar.gz" | sha256sum --check --strict -
  tar -xOzf bundle.tar.gz "xray-admin-$2/xray-admin.py" > xray-admin.py
  /usr/bin/python3 -I -B "$work/xray-admin.py" --install </dev/null
' xray-admin "$archive_sha" "$version" < "$archive"
echo 'Ready. Run xray-admin as root or sudo /usr/local/sbin/xray-admin.'
