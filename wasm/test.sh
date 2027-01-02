#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
./build.sh
npm ci --ignore-scripts --no-audit --no-fund
build_pair() {
    local output=$1 reference=$2
    shift 2
    node bundle.mjs -o "target/$output.wasm" "$@"
    opa build -t wasm -o "target/$reference.tar.gz" "$@"
    tar -xOf "target/$reference.tar.gz" /policy.wasm >"target/$reference.wasm"
}
build_pair policy opa -e deploy/allow -e deploy/echo -e deploy/missing -e deploy/roles \
    -e deploy/response -e deploy/decision tests/policy.rego tests/helpers.rego
build_pair plan plan-opa -e plan/summary -e plan/by_id/dev -e plan/level tests/plan.rego
build_pair direct direct-opa -e shipping/allow -e shipping/class -e shipping/charge \
    -e shipping/same -e shipping/different -e shipping/less -e shipping/ratio \
    -e shipping/selected -e shipping/name -e shipping/size -e shipping/tags \
    -e shipping/conflict -e shipping/range tests/direct.rego
build_pair trees trees-opa -e fleet/teams -e fleet/by_index -e fleet/indexes -e fleet/types \
    -e fleet/catalog -e fleet/lookup -e fleet/report tests/trees.rego
build_pair dispatch dispatch-opa -e dispatch/winner -e dispatch/selected -e dispatch/scoped \
    -e dispatch/nested -e dispatch/virtual -e dispatch/typed -e dispatch/missing \
    -e dispatch/redirect -e dispatch/constant -e dispatch/mock_count tests/dispatch.rego
build_pair collections collections-opa -e collections/approved -e collections/safe \
    -e collections/covered -e collections/even -e collections/unique -e collections/lookup \
    -e collections/by_name -e collections/active -e collections/report -e collections/owners \
    -e collections/built -e collections/typed -e collections/filtered -e collections/single \
    -e collections/indexed tests/collections.rego
node bundle.mjs -e host/calls -e host/fallback -e host/typed -e host/empty -e host/long -e host/redirected \
    --builtin test.redirect=1 --builtin test.zero=0 --builtin test.one=1 --builtin test.two=2 \
    --builtin test.three=3 --builtin test.four=4 --budget 1000 -o target/host.wasm tests/host.rego
node --test tests/*.test.mjs

mkdir -p target/jars
while read -r hash path; do
    file="target/jars/${path##*/}"
    if [[ ! -f "$file" ]]; then
        curl --fail --silent --show-error --retry 3 "https://repo.maven.apache.org/maven2/$path" -o "$file"
    fi
    echo "$hash  $file" | sha256sum --check --status
done < tests/jars.sha256
java -Xss8m -cp 'target/jars/*' tests/PolicyTest.java target/policy.wasm target/opa.wasm target/direct.wasm target/direct-opa.wasm \
    target/collections.wasm target/collections-opa.wasm target/dispatch.wasm target/dispatch-opa.wasm \
    target/trees.wasm target/trees-opa.wasm

# Verify the native Blood CLI produces byte-for-byte identical Wasm bundles
# without Node.js and exercises check, eval and inspect.
(
    cd ..
    blood build rego_cli.main --release -o wasm/target/rego-blood
    ./wasm/target/rego-blood check examples/workload.rego
    ./wasm/target/rego-blood check examples/publish
    test "$(./wasm/target/rego-blood eval -i examples/workload.json data.workload.allow examples/workload.rego)" = "true"
    test "$(printf '{"roles":["analyst"],"command":"compare"}' | ./wasm/target/rego-blood eval -i - -d examples/permissions.json data.host.gate.allow examples/gate.rego)" = "true"
    mkdir -p wasm/target/unit-test/sub
    printf '{"roles":{"alice":["admin"]}}\n' > wasm/target/unit-test/roles.json
    printf '{"max":5}\n' > wasm/target/unit-test/sub/limits.json
    printf 'package u\ndefault allow := false\nallow if { "admin" in data.roles[input.user]; input.n <= data.sub.max }\n' > wasm/target/unit-test/policy.rego
    printf 'package u_test\nimport data.u.allow\ntest_allow if { allow with input as {"user":"alice","n":5} }\ntodo_test_later if { false }\n' > wasm/target/unit-test/sub/policy_test.rego
    ./wasm/target/rego-blood test -v -z wasm/target/unit-test | grep -q "PASS: 1/2"
    ./wasm/target/rego-blood test -f json -r test_allow wasm/target/unit-test | grep -q '"name":"test_allow"'
    rm -rf wasm/target/unit-test
    ./wasm/target/rego-blood build -e deploy/allow -e deploy/echo -e deploy/missing -e deploy/roles \
        -e deploy/response -e deploy/decision -o wasm/target/cli-policy.wasm \
        wasm/tests/policy.rego wasm/tests/helpers.rego
    cmp wasm/target/cli-policy.wasm wasm/target/policy.wasm
    ./wasm/target/rego-blood build -e host/calls -e host/fallback -e host/typed -e host/empty -e host/long -e host/redirected \
        --builtin test.redirect=1 --builtin test.zero=0 --builtin test.one=1 --builtin test.two=2 \
        --builtin test.three=3 --builtin test.four=4 --budget 1000 \
        -o wasm/target/cli-host.wasm wasm/tests/host.rego
    cmp wasm/target/cli-host.wasm wasm/target/host.wasm
    ./wasm/target/rego-blood inspect wasm/target/cli-policy.wasm | grep -q "OPA Wasm ABI: 1.3"

    # Bidirectional OPA bundle interoperability (.tar.gz + .manifest + JSON/YAML data)
    mkdir -p wasm/target/bundle-interop/src/authz/roles wasm/target/bundle-interop/src/authz/cfg
    printf '{"revision":"r1","roots":["authz"],"rego_version":1}\n' > wasm/target/bundle-interop/src/.manifest
    printf 'package authz\ndefault allow := false\nallow if { input.role in data.authz.roles.allowed; input.env == data.authz.cfg.env }\n' > wasm/target/bundle-interop/src/authz/policy.rego
    printf 'package authz\ntest_allow if { allow with input as {"role":"admin","env":"prod"} }\n' > wasm/target/bundle-interop/src/authz/policy_test.rego
    printf '{"allowed":["admin"]}\n' > wasm/target/bundle-interop/src/authz/roles/data.json
    printf 'env: prod\n' > wasm/target/bundle-interop/src/authz/cfg/data.yaml
    opa build -b wasm/target/bundle-interop/src -o wasm/target/bundle-interop/opa.tar.gz
    out="$(./wasm/target/rego-blood inspect wasm/target/bundle-interop/opa.tar.gz)"
    printf '%s\n' "$out" | grep -q "Revision: r1"
    ./wasm/target/rego-blood check -b -S wasm/target/bundle-interop/opa.tar.gz
    test "$(printf '{"role":"admin","env":"prod"}' | ./wasm/target/rego-blood eval -b wasm/target/bundle-interop/opa.tar.gz -i - data.authz.allow)" = "true"
    out="$(./wasm/target/rego-blood test -b wasm/target/bundle-interop/opa.tar.gz)"
    printf '%s\n' "$out" | grep -q "PASS: 1/1"
    ./wasm/target/rego-blood build -b -t rego --revision r2 -o wasm/target/bundle-interop/rb.tar.gz wasm/target/bundle-interop/src
    out="$(opa inspect wasm/target/bundle-interop/rb.tar.gz)"
    printf '%s\n' "$out" | grep -q "r2"
    test "$(printf '{"role":"admin","env":"prod"}' | opa eval -b wasm/target/bundle-interop/rb.tar.gz -I -f raw data.authz.allow)" = "true"
    out="$(opa test -b wasm/target/bundle-interop/rb.tar.gz)"
    printf '%s\n' "$out" | grep -q "PASS: 1/1"
    ./wasm/target/rego-blood build -b -t wasm -e authz/allow --revision r3 -o wasm/target/bundle-interop/rb-wasm.tar.gz wasm/target/bundle-interop/src
    out="$(opa inspect wasm/target/bundle-interop/rb-wasm.tar.gz)"
    printf '%s\n' "$out" | grep -q "/policy.wasm"
    rm -rf wasm/target/bundle-interop

    ./wasm/target/rego-blood alias rego --dir wasm/target/alias-test
    help_out="$(./wasm/target/alias-test/rego --help)"
    printf '%s\n' "$help_out" | grep -q "rego <command>"
    ./wasm/target/rego-blood alias --remove rego --dir wasm/target/alias-test
)
