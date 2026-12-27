<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset=".github/preview-mobile-dark.webp">
    <source media="(max-width: 600px)" srcset=".github/preview-mobile-light.webp">
    <source media="(prefers-color-scheme: dark)" srcset=".github/preview-dark.webp">
    <img alt="Xray Admin for Linux. A terminal preview in light and dark colors shows four fictional VLESS devices and their individual onion routes." src=".github/preview-light.webp" width="780">
  </picture>
  <br><br>
  <a href="https://github.com/vvilla-01/xray-admin/releases/download/v1.6.0/xray-admin-1.6.0-signed.tar.gz"><img alt="Download signed Xray Admin 1.6.0 for Linux" src=".github/download.png" width="146"></a>
  <a href="https://github.com/vvilla-01/xray-admin/releases/tag/v1.6.0"><picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/verify-dark.png">
    <img alt="Verify the ML-DSA-87 signature" src=".github/verify-light.png" width="102">
  </picture></a>
</p>

<p align="center">
  <a href="GUIDE.md">Setup guide</a> &nbsp; · &nbsp; <a href="GUIDE.md#large-profiles">Large QR profiles</a> &nbsp; · &nbsp; <a href="GUIDE.md#change-the-reality-fingerprint">Fingerprints</a> &nbsp; · &nbsp; <a href="GUIDE.md#keyboard-reference">Shortcuts</a> &nbsp; · &nbsp; <a href="THIRD_PARTY.md">Licenses</a>
</p>

## Quick install

Close Xray Admin and paste this block into **Bash** on your [existing Xray gateway](GUIDE.md#check-compatibility-before-installing). Run as root or with sudo. Requires curl, GNU coreutils, tar, Python 3.9+ with curses and OpenSSL 3.5+ with ML-DSA-87.

```bash
(
  setup=$(curl -qfsSL --proto '=https' --max-filesize 32768 https://github.com/vvilla-01/xray-admin/releases/download/v1.6.0/install.sh) || exit 1
  hash=$(sha256sum <<<"$setup") || exit 1
  [[ ${hash%% *} == a7557f30b8a91716a8b9f99ea06cb985f06201b87f8f554ffdc616ad812cc902 ]] || { echo 'Installer verification failed' >&2; exit 1; }
  if (( EUID )); then sudo /usr/bin/bash -p -s <<<"$setup"; else /usr/bin/bash -p -s <<<"$setup"; fi
)
```

Run **`sudo /usr/local/sbin/xray-admin`** to open the device list. Already root? Run **`xray-admin`**.

The block checks the [installer](releases/v1.6.0/install.sh) before running it. The installer verifies the signed bundle, checks your gateway and backs up an older manager before upgrading. It leaves Xray running. [Verify manually](VERIFY.md) · [Recovery](GUIDE.md#manual-manager-updates)
