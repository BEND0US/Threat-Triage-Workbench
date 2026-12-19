#!/bin/sh
# Build the image and analyse the samples without network, privileges or a writable root.
set -eu
cd "$(dirname "$0")/.."
image=ttw-check
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

docker build -q -t "$image" . >/dev/null

run() {
    docker run --rm --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges -v "$PWD:/data:ro" "$image" "$@"
}
# expect TEXT COMMAND...: the command must succeed and print TEXT
expect() {
    text=$1
    shift
    run "$@" >"$out/stdout"
    grep -q "$text" "$out/stdout" || { echo "FAILED: $* (no '$text')" >&2; exit 1; }
    echo "ok: $*"
}

test "$(docker run --rm --entrypoint id "$image" -u)" = 10001
echo "ok: runs as an unprivileged user"
expect "ttw " --version
expect EML-ATT-002 email analyze examples/emails/suspicious_invoice.eml -f json
expect FIL-YAR-001 file analyze examples/files/report.pdf --yara rules/examples -f json
expect "Synthetic sample data" ioc lookup 198.51.100.23 --sample-data -f html
expect T1566.001 attack search T1566.001

# Writing reports into a mounted folder, as the calling user
mkdir "$out/reports"
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
    -v "$PWD:/data:ro" -v "$out/reports:/out" "$image" \
    email analyze examples/emails/suspicious_invoice.eml -f json -o /out/mail.json
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
    -v "$out/reports:/out" "$image" case create /out/case.json /out/mail.json --title Check
test -s "$out/reports/case.json"
echo "ok: writes reports and cases to a mounted folder"

# The lookup cache must work in a fresh volume
volume=ttw-check-$$
docker volume create "$volume" >/dev/null
trap 'docker volume rm -f "$volume" >/dev/null; rm -rf "$out"' EXIT
docker run --rm --network none --read-only -v "$volume:/cache" "$image" \
    ioc lookup example.com --offline >"$out/stdout"
grep -q not_cached "$out/stdout"
echo "ok: lookup cache in a volume"
