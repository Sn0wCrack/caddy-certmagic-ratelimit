#!/usr/bin/env bash
#
# Issues certificates from a Pebble ACME server through Caddy built with this
# module, all running in containers, and checks which names each certificate
# covers.
#
# Usage: test/pebble/test.sh
#
# Requires Docker with Compose, curl and openssl, and ports 5001, 5080, 8055
# and 14000 to be free.
set -euo pipefail

compose=(docker compose --file "$(dirname "$0")/compose.yaml")

cleanup() {
	status=$?
	if [[ $status -ne 0 ]]; then
		"${compose[@]}" logs || true
	fi
	"${compose[@]}" down --volumes || true
}
trap cleanup EXIT

wait_for() {
	curl --silent --show-error --fail --noproxy '*' --output /dev/null --retry 30 --retry-delay 1 --retry-all-errors "$@"
}

"${compose[@]}" up --detach --build

# these names fail to resolve
for host in www.apex-only.com www-only.com; do
	wait_for --data "{\"host\": \"$host.\"}" http://127.0.0.1:8055/set-servfail
done
# Pebble's API certificate is signed by a test CA which the host does not trust
wait_for --insecure https://127.0.0.1:14000/dir
wait_for http://127.0.0.1:5080/

# certificate <server name> prints the certificate served for the name
certificate() {
	openssl s_client -connect 127.0.0.1:5001 -servername "$1" </dev/null 2>/dev/null | openssl x509
}

names() {
	openssl x509 -noout -ext subjectAltName <<<"$1" | grep -o 'DNS:[^, ]*' | cut -d: -f2 | sort | xargs
}

serial() {
	openssl x509 -noout -serial <<<"$1"
}

# assert_names <server name> <expected certificate names>
assert_names() {
	local cert got
	cert=$(certificate "$1")
	got=$(names "$cert")
	if [[ $got != "$2" ]]; then
		echo "FAIL: $1 was served a certificate for '$got', want '$2'"
		exit 1
	fi
	echo "ok: $1 was served a certificate for '$got'"
}

assert_names www.paired.com "paired.com www.paired.com"
assert_names paired.com "paired.com www.paired.com"
if [[ $(serial "$(certificate paired.com)") != $(serial "$(certificate www.paired.com)") ]]; then
	echo "FAIL: paired.com and www.paired.com were served different certificates"
	exit 1
fi
echo "ok: paired.com and www.paired.com share a certificate"

assert_names apex-only.com "apex-only.com"
assert_names www.www-only.com "www.www-only.com"
