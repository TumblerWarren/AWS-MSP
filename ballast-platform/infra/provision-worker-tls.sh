#!/usr/bin/env bash
set -euo pipefail
umask 077

ip=$1
server_secret=$2
client_secret=$3
prefix=$(python3 -c 'import ipaddress, sys; print(ipaddress.IPv4Address(sys.argv[1]).packed.hex())' "$ip")

current_version() {
  aws secretsmanager describe-secret --secret-id "$1" --output json |
    jq -r '.VersionIdsToStages // {} | to_entries[] | select(.value | index("AWSCURRENT")) | .key'
}
server_version=$(current_version "$server_secret")
client_version=$(current_version "$client_secret")
if [[ "$server_version" == "${prefix}"-* && "$server_version" == "$client_version" ]]; then
  issued=${server_version#*-}
  issued=${issued%%-*}
  if [[ "$issued" =~ ^[0-9]{10}$ ]] && (( $(date +%s) - issued < 60 * 60 * 24 * 60 )); then
    printf '%s\n' "$server_version"
    exit 0
  fi
fi

work=$(mktemp -d)
trap 'rm -f -- "$work"/*; rmdir -- "$work"' EXIT
cd "$work"
version="$prefix-$(date +%s)-$(openssl rand -hex 12)"

openssl req -x509 -newkey rsa:3072 -nodes -days 120 -subj '/CN=Ballast Worker CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout ca.key -out ca.pem 2>/dev/null
for kind in server client; do
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=%sAuth\n' "$kind" > "$kind.ext"
  if [[ "$kind" == server ]]; then printf 'subjectAltName=IP:%s\n' "$ip" >> "$kind.ext"; fi
  openssl req -new -newkey rsa:3072 -nodes -subj "/CN=Ballast Docker $kind" -keyout "$kind.key" -out "$kind.csr" 2>/dev/null
  openssl x509 -req -days 90 -in "$kind.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
    -extfile "$kind.ext" -out "$kind.pem" 2>/dev/null
  jq -n --rawfile ca ca.pem --rawfile cert "$kind.pem" --rawfile key "$kind.key" \
    '{"ca.pem":$ca,"cert.pem":$cert,"key.pem":$key}' > "$kind.json"
done

aws secretsmanager put-secret-value --secret-id "$server_secret" --client-request-token "$version" \
  --secret-string file://server.json >/dev/null
aws secretsmanager put-secret-value --secret-id "$client_secret" --client-request-token "$version" \
  --secret-string file://client.json >/dev/null
printf '%s\n' "$version"
