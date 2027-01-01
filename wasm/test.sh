#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
./build.sh
npm ci --ignore-scripts --no-audit --no-fund
entries=(-e deploy/allow -e deploy/echo -e deploy/missing -e deploy/roles -e deploy/response -e deploy/decision)
files=(tests/policy.rego tests/helpers.rego)
node bundle.mjs "${entries[@]}" -o target/policy.wasm "${files[@]}"
opa build -t wasm "${entries[@]}" -o target/opa.tar.gz "${files[@]}"
tar -xOf target/opa.tar.gz /policy.wasm >target/opa.wasm
node bundle.mjs -e host/calls -e host/fallback -e host/typed -e host/empty -e host/long -e host/redirected \
    --builtin test.redirect=1 --builtin test.zero=0 --builtin test.one=1 --builtin test.two=2 \
    --builtin test.three=3 --builtin test.four=4 --budget 1000 -o target/host.wasm tests/host.rego
node --test tests/abi.test.mjs

mkdir -p target/jars
while read -r hash path; do
    file="target/jars/${path##*/}"
    if [[ ! -f "$file" ]]; then
        curl --fail --silent --show-error --retry 3 "https://repo.maven.apache.org/maven2/$path" -o "$file"
    fi
    echo "$hash  $file" | sha256sum --check --status
done < tests/jars.sha256
java -Xss8m -cp 'target/jars/*' tests/PolicyTest.java target/policy.wasm target/opa.wasm
