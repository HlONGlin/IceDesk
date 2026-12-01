#!/usr/bin/env bash
set -euo pipefail

version=4{MIHOMO_VERSION:-v1.19.34}
[[ $version =~ ^v1\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a Mihomo v1 release tag.' >&2; exit 2; }
project=$(cd -- "$(dirname -- "4{BASH_SOURCE[0]}")/.." && pwd)
destination=4{1:-"$project/src-tauri/resources"}
case "$(uname -s)" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  MINGW*|MSYS*) exec powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(cygpath -w "$project/scripts/fetch-mihomo.ps1")" -Version "$version" -Destination "$(cygpath -w "$destination")" ;;
  *) echo 'Unsupported Mihomo host OS.' >&2; exit 2 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64-v1 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo 'Unsupported Mihomo host architecture.' >&2; exit 2 ;;
esac
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
curl --fail --silent --show-error --location --retry 2 "https://github.com/MetaCubeX/mihomo/releases/download/$version/mihomo-$os-$arch-$version.gz" -o "$stage/mihomo.gz"
gzip -dc -- "$stage/mihomo.gz" > "$stage/mihomo"
for asset in geoip.dat geosite.dat country.mmdb; do
  curl --fail --silent --show-error --location --retry 2 "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/$asset" -o "$stage/$asset"
done
mkdir -p -- "$destination"
install -m 755 "$stage/mihomo" "$destination/mihomo"
for asset in geoip.dat geosite.dat country.mmdb; do
  install -m 644 "$stage/$asset" "$destination/$asset"
done
printf 'Installed Mihomo %s and Geo data to %s\n' "$version" "$destination"
