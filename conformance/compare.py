"""Compare public CLI results with OPA. No runtime dependency for the Blood library."""

import base64
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

from decisions import UNDEFINED, canonical, decode

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def run(*command):
    return subprocess.run(command, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def compare(binary, policy, query, path, data=None, *, partial=False, modules=(), merge=False, redact=None):
    blood = [binary]
    if merge:
        blood.append("--merge-base-data")
    blood.extend([policy, query, path])
    opa = ["opa", "eval", "--format=json", "-d", policy, "-i", path]
    if data:
        blood.append(data)
        opa.extend(["-d", data])
    for module in modules:
        blood.append(module)
        opa.extend(["-d", module])
    result = decode(run(*opa, query)).get("result", [])
    expected = result[0]["expressions"][0]["value"] if result else UNDEFINED
    output = run(*blood)
    actual = UNDEFINED if output == "undefined" else decode(output)

    if canonical(expected, partial) != canonical(actual, partial):
        if redact:
            raise AssertionError(f"{query} differs from OPA for {redact} (values redacted)")
        raise AssertionError(f"{query} for {path.read_text()}: OPA {expected!r}, Blood {actual!r}")


def compare_strict(binary, policy, query, path):
    blood = subprocess.run([binary, "--strict-builtin-errors", policy, query, path],
                           capture_output=True, text=True, timeout=5)
    opa = subprocess.run(["opa", "eval", "--strict-builtin-errors", "-d", policy, "-i", path, query],
                         capture_output=True, text=True, timeout=5)
    error, = json.loads(opa.stdout)["errors"]
    wanted = f"{policy}:{error['location']['row']}: {error['code']}: {error['message']}"
    if blood.returncode != 1 or not opa.returncode or blood.stderr.strip() != wanted:
        raise AssertionError((blood.stderr, wanted))


def disposable_pair(root, algorithm):
    """Only test data. The enclosing temporary directory owns all key files."""
    path = root / (algorithm + ".pem")
    args = ["-pkeyopt", "rsa_keygen_bits:2048"] if algorithm == "RSA" else []
    subprocess.run(["openssl", "genpkey", "-algorithm", algorithm, *args, "-out", path],
                   check=True, stderr=subprocess.PIPE)
    cert = run("openssl", "req", "-new", "-x509", "-key", path, "-days", "1",
               "-subj", "/CN=lander.example.org", "-addext", "subjectAltName=URI:spiffe://test/lander")
    return cert + "\n", path.read_text()


def rsa_signing_cases(binary, policy, path, pem):
    # Derive a disposable JWK independently of Blood. Never put private
    # material in process arguments, assertion messages or test reports.
    path.write_text(json.dumps(pem))
    jwk = json.loads(run("opa", "eval", "-f", "raw", "-i", path,
                         "crypto.x509.parse_rsa_private_key(input)"))
    public = path.parent / "signing.pub"
    subprocess.run(["openssl", "pkey", "-pubout", "-out", public],
                   input=pem, text=True, check=True, stderr=subprocess.PIPE)
    policy.write_text("""package signing
        token := io.jwt.encode_sign(input.header, input.claims, input.key)
        raw := io.jwt.encode_sign_raw(input.raw_header, input.raw_claims, input.raw_key)
    """)
    count = 0
    for alg in ("RS256", "RS384", "RS512"):
        header = {"typ": "JWT", "alg": alg}
        claims = {"sub": "lunar", "aud": ["launch", "crew"], "exp": 2000000000}
        for key in (jwk, {"keys": [jwk]}):
            raw_header = json.dumps(header, indent=1)
            raw_claims = json.dumps(claims, indent=2).replace("\n", "\r\n")
            path.write_text(json.dumps(dict(header=header, claims=claims, key=key,
                                            raw_header=raw_header, raw_claims=raw_claims,
                                            raw_key=json.dumps(key))))
            for name in ("token", "raw"):
                query = "data.signing." + name
                compare(binary, policy, query, path, redact=f"{alg} {name}")
                token = json.loads(run(binary, policy, query, path))
                message, tag = token.rsplit(".", 1)
                if name == "raw":
                    for part, expected in zip(message.split("."), (raw_header, raw_claims), strict=True):
                        assert base64.urlsafe_b64decode(part + "==") == expected.encode()
                signature = path.parent / "signature.bin"
                signature.write_bytes(base64.urlsafe_b64decode(tag + "=="))
                subprocess.run(["openssl", "dgst", "-sha" + alg[2:], "-verify", public,
                                "-signature", signature], input=message.encode(), capture_output=True,
                               check=True)
                count += 1

    # RSA-PSS signing (PS256/PS384/PS512) uses randomized salt; cross-verify
    # Blood-signed tokens with both OPA and OpenSSL, and OPA-signed tokens with Blood.
    pub_pem = public.read_text()
    verify_policy = path.parent / "pss_verify.rego"
    verify_policy.write_text("""package verify
        ok := io.jwt.decode_verify(input.token, {"cert": input.pub, "alg": input.alg, "aud": "launch", "time": 1900000000000000000})[0]
    """)
    for alg in ("PS256", "PS384", "PS512"):
        header = {"typ": "JWT", "alg": alg}
        claims = {"sub": "lunar", "aud": ["launch"], "exp": 2000000000}
        raw_header = json.dumps(header, indent=1)
        raw_claims = json.dumps(claims, indent=2).replace("\n", "\r\n")
        path.write_text(json.dumps(dict(header=header, claims=claims, key=jwk,
                                        raw_header=raw_header, raw_claims=raw_claims,
                                        raw_key=json.dumps(jwk))))
        for name in ("token", "raw"):
            token = json.loads(run(binary, policy, "data.signing." + name, path))
            message, tag = token.rsplit(".", 1)
            signature = path.parent / "signature.bin"
            signature.write_bytes(base64.urlsafe_b64decode(tag + "=="))
            subprocess.run(["openssl", "dgst", "-sha" + alg[2:],
                            "-sigopt", "rsa_padding_mode:pss",
                            "-sigopt", "rsa_pss_saltlen:digest",
                            "-verify", public, "-signature", signature],
                           input=message.encode(), capture_output=True, check=True)
            vpath = path.parent / "verify_in.json"
            vpath.write_text(json.dumps({"token": token, "pub": pub_pem, "alg": alg}))
            assert json.loads(run("opa", "eval", "-f", "raw", "-i", vpath,
                                  'io.jwt.decode_verify(input.token, {"cert": input.pub, "alg": input.alg, "aud": "launch", "time": 1900000000000000000})[0]')) is True
            assert json.loads(run(binary, verify_policy, "data.verify.ok", vpath)) is True
            count += 1

    # These checks exercise our adapter's rejection and redaction contract.
    # No partial or inconsistent CRT key may produce a token.
    for invalid in [dict(jwk, kty="oct"), dict(jwk, alg="RS384"), dict(jwk, oth=[]),
                    dict(jwk, use="enc"), dict(jwk, key_ops=["verify"]),
                    dict(jwk, d="not+base64"), dict(jwk, e="AA"), dict(jwk, n="A" * 680),
                    {k: v for k, v in jwk.items() if k != "p"},
                    *[dict(jwk, **{field: "AQ"}) for field in ("d", "p", "q", "dp", "dq", "qi")]]:
        path.write_text(json.dumps(dict(header={"alg": "RS256"}, claims={}, key=invalid)))
        query = "data.signing.token"
        if run(binary, policy, query, path) != "undefined":
            raise AssertionError("invalid RSA signing key accepted")
        failure = subprocess.run([binary, "--strict-builtin-errors", policy, query, path],
                                 capture_output=True, text=True, timeout=5)
        if (failure.returncode != 1 or failure.stdout or
                failure.stderr.strip() not in {
                    f"{policy}:2: eval_builtin_error: io.jwt.encode_sign: invalid RSA signing key",
                    f"{policy}:2: eval_builtin_error: io.jwt.encode_sign: JWK algorithm mismatch"}):
            raise AssertionError("unexpected RSA signing diagnostic (redacted)")
    return count


def ec_signing_cases(binary, policy, path):
    root = path.parent
    policy.write_text("""package signing
        token := io.jwt.encode_sign(input.header, input.claims, input.key)
        raw := io.jwt.encode_sign_raw(input.raw_header, input.raw_claims, input.raw_key)
    """)
    verify_policy = root / "ec_verify.rego"
    verify_policy.write_text("""package verify
        ok := io.jwt.decode_verify(input.token, {"cert": input.pub, "alg": input.alg, "aud": "launch", "time": 1900000000000000000})[0]
    """)
    count = 0
    for alg, curve in (("ES256", "prime256v1"), ("ES384", "secp384r1"), ("ES512", "secp521r1")):
        sec1_path = root / f"{alg}_sec1.pem"
        pkcs8_path = root / f"{alg}_pkcs8.pem"
        pub_path = root / f"{alg}.pub"
        subprocess.run(["openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", sec1_path],
                       check=True, stderr=subprocess.PIPE)
        subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", sec1_path, "-out", pkcs8_path],
                       check=True, stderr=subprocess.PIPE)
        subprocess.run(["openssl", "pkey", "-in", sec1_path, "-pubout", "-out", pub_path],
                       check=True, stderr=subprocess.PIPE)
        sec1_pem = sec1_path.read_text()
        pkcs8_pem = pkcs8_path.read_text()
        pub_pem = pub_path.read_text()
        cert = run("openssl", "req", "-new", "-x509", "-key", sec1_path, "-days", "1",
                   "-subj", f"/CN={alg}.example.org") + "\n"

        # Compare EC private key parsing (SEC1 + PKCS#8 + parse_keypair) against OPA
        kp_policy = root / "ec_kp.rego"
        kp_policy.write_text("""package eckp
            keys := crypto.parse_private_keys(input)
            jwk := crypto.x509.parse_rsa_private_key(input)
            pair := crypto.x509.parse_keypair(input.cert, input.key)
        """)
        for pem_src in (sec1_pem, pkcs8_pem):
            path.write_text(json.dumps(pem_src))
            for name in ("keys", "jwk"):
                compare(binary, kp_policy, f"data.eckp.{name}", path, redact=f"{alg} {name}")
                count += 1
            path.write_text(json.dumps({"cert": cert, "key": pem_src}))
            compare(binary, kp_policy, "data.eckp.pair", path, redact=f"{alg} pair")
            count += 1

        path.write_text(json.dumps(sec1_pem))
        jwk = json.loads(run(binary, kp_policy, "data.eckp.jwk", path))
        header = {"typ": "JWT", "alg": alg}
        claims = {"sub": "lunar", "aud": ["launch"], "exp": 2000000000}
        raw_header = json.dumps(header, indent=1)
        raw_claims = json.dumps(claims, indent=2)
        path.write_text(json.dumps(dict(header=header, claims=claims, key=jwk,
                                        raw_header=raw_header, raw_claims=raw_claims,
                                        raw_key=json.dumps(jwk))))
        for name in ("token", "raw"):
            token = json.loads(run(binary, policy, "data.signing." + name, path))
            vpath = root / "ec_verify_in.json"
            vpath.write_text(json.dumps({"token": token, "pub": pub_pem, "alg": alg}))
            assert json.loads(run("opa", "eval", "-f", "raw", "-i", vpath,
                                  'io.jwt.decode_verify(input.token, {"cert": input.pub, "alg": input.alg, "aud": "launch", "time": 1900000000000000000})[0]')) is True
            assert json.loads(run(binary, verify_policy, "data.verify.ok", vpath)) is True
            count += 1

        # Negative EC key checks with redacted strict diagnostics
        if alg == "ES256":
            wrong_d = base64.urlsafe_b64encode(b"\x00" * 31 + b"\x01").decode().rstrip("=")
            for invalid in [dict(jwk, kty="RSA"), dict(jwk, crv="P-384"), dict(jwk, alg="ES384"),
                            dict(jwk, use="enc"), dict(jwk, key_ops=["verify"]),
                            dict(jwk, d=wrong_d), dict(jwk, d="AA")]:
                path.write_text(json.dumps(dict(header={"alg": "ES256"}, claims={}, key=invalid)))
                if run(binary, policy, "data.signing.token", path) != "undefined":
                    raise AssertionError("invalid EC signing key accepted")
                failure = subprocess.run([binary, "--strict-builtin-errors", policy, "data.signing.token", path],
                                         capture_output=True, text=True, timeout=5)
                if (failure.returncode != 1 or failure.stdout or
                        failure.stderr.strip() not in {
                            f"{policy}:2: eval_builtin_error: io.jwt.encode_sign: invalid EC signing key",
                            f"{policy}:2: eval_builtin_error: io.jwt.encode_sign: JWK algorithm mismatch"}):
                    raise AssertionError("unexpected EC signing diagnostic (redacted)")

    # RSA-PSS signed X.509 certificate parsing & chain verification against OPA
    pss_key = root / "pss_ca.pem"
    pss_cert = root / "pss_ca.crt"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", pss_key],
                   check=True, stderr=subprocess.PIPE)
    subprocess.run(["openssl", "req", "-new", "-x509", "-key", pss_key, "-sha256",
                    "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest",
                    "-out", pss_cert, "-days", "1", "-subj", "/CN=pss-ca.example.org"],
                   check=True, stderr=subprocess.PIPE)
    pss_policy = root / "pss_cert.rego"
    pss_policy.write_text("""package psscert
        alg := crypto.x509.parse_certificates(input)[0].SignatureAlgorithm
        verified := crypto.x509.parse_and_verify_certificates(input)[0]
    """)
    path.write_text(json.dumps(pss_cert.read_text()))
    compare(binary, pss_policy, "data.psscert.alg", path)
    compare(binary, pss_policy, "data.psscert.verified", path)
    count += 2
    return count


def key_cases(binary, policy, path):
    policy.write_text("""package keyparse
        keys := crypto.parse_private_keys(input)
        jwk := crypto.x509.parse_rsa_private_key(input)
        pair := crypto.x509.parse_keypair(input.cert, input.key)
    """)
    root = path.parent
    cert, key = disposable_pair(root, "RSA")
    traditional = run("openssl", "pkey", "-in", root / "RSA.pem", "-traditional") + "\n"
    ed_cert, ed = disposable_pair(root, "ED25519")
    _, other = disposable_pair(root, "RSA")

    def wrapped(pem):
        return base64.b64encode(pem.encode()).decode()

    def der(pem):
        return "".join(pem.splitlines()[1:-1])

    # Keep the DER envelope intact but make a CRT field inconsistent.
    damaged = bytearray(base64.b64decode(der(traditional)))
    damaged[-1] ^= 1
    invalid = ("-----BEGIN RSA PRIVATE KEY-----\n" + base64.b64encode(damaged).decode()
               + "\n-----END RSA PRIVATE KEY-----\n")
    count = 0
    for i, source in enumerate([
        "", "nope", "invalid", cert, key, ed, traditional, wrapped(key), wrapped(ed),
        wrapped(traditional), wrapped(wrapped(key)), invalid, key + ed, ed + key, cert + ed + traditional,
        wrapped(key + cert + ed), key.replace("\n", "\r\n"), der(key),
        "-----BEGIN PRIVATE KEY-----\n***\n-----END PRIVATE KEY-----",
        key + "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----",
    ]):
        path.write_text(json.dumps(source))
        for name in ("keys", "jwk"):
            compare(binary, policy, f"data.keyparse.{name}", path, redact=f"key bundle {i}")
            count += 1
    for i, (chain, private) in enumerate([
        (cert, key), (ed_cert, ed), (cert, traditional),
        (wrapped(cert), wrapped(key)), (wrapped(ed_cert), wrapped(ed)),
        (der(cert), der(key)), (der(cert), der(traditional)), (der(ed_cert), der(ed)),
        (cert + ed_cert, key), (ed_cert + cert, ed), (cert, key + ed),
        (cert.replace("\n", "\r\n"), key.replace("\n", "\r\n")),
        (cert, invalid), (cert, other), (ed_cert, key), (cert, ed), (key, cert), (cert, cert),
    ]):
        path.write_text(json.dumps(dict(cert=chain, key=private)))
        compare(binary, policy, "data.keyparse.pair", path, redact=f"key pair {i}")
        count += 1
    return count + rsa_signing_cases(binary, policy, path, key) + ec_signing_cases(binary, policy, path)


def host_cases(binary, policy, path):
    # OPA and the Blood CLI use independent entropy. Compare the observable
    # contract, including consistency across comprehensions and overrides.
    policy.write_text("""package hostvalues
        draws := [rand.intn(input.key, input.n) | numbers.range(1, 12)[_]]
        checks := [count(draws), count({x | some x in draws}),
                   min(draws) >= 0, max(draws) < max([1, abs(input.n)]),
                   first == opposite, first == nested] if {
            rand.intn(input.key, input.n, first)
            opposite := rand.intn(input.key, input.n * -1)
            nested := rand.intn(input.key, input.n) with input.flag as true
        }
        ids := [uuid.rfc4122(input.key) | numbers.range(1, 12)[_]]
        identity := [count(ids), count({x | some x in ids}), id == nested,
                     uuid.parse(id), count(id)] if {
            uuid.rfc4122(input.key, id)
            nested := uuid.rfc4122(input.key) with input.flag as true
        }
        fixed := [n, id] if {
            n := rand.intn("slot", 99) with rand.intn as 7
            id := uuid.rfc4122("id") with uuid.rfc4122 as "test"
        }
        unset := rand.intn("slot", input)
        fresh := uuid.rfc4122("request")
    """)
    count = 0
    for key in ("", "slot", "héllo 世界", "a:b-1", "line\nbreak", "k" * 1024):
        for n in (0, 1, -1, 3, -17, 128, 65537, 2**53 + 1, 2**63 - 1):
            path.write_text(json.dumps(dict(key=key, n=n)))
            compare(binary, policy, "data.hostvalues.checks", path)
            count += 1
    for key in ("", "worker", "⚙", "a:b", None, True, 0, {"a": [2, 1]}, ["test", 1]):
        path.write_text(json.dumps(dict(key=key)))
        compare(binary, policy, "data.hostvalues.identity", path)
        count += 1
    compare(binary, policy, "data.hostvalues.fixed", path)
    count += 1
    for n in ("0.00", "1.0", "1e3", "1.5", "9223372036854775808"):
        path.write_text(n)
        compare(binary, policy, "data.hostvalues.unset", path)
        count += 1

    # Host checks are separate from the decision count. test.sleep exists
    # in the pinned Go test runner only, not in the OPA command line.
    fresh = [run(binary, policy, "data.hostvalues.fresh", path) for _ in range(3)]
    if len(set(fresh)) != len(fresh):
        raise AssertionError("Separate CLI queries reused a UUID")
    policy.write_text("""package clocked
        elapsed if {
            time.now_ns(before)
            test.sleep("10ms")
            test.sleep("5ms")
            time.now_ns(after)
            before == after
        }
        excessive := test.sleep("2s")
        repeated := [test.sleep("1ms") | numbers.range(1, 17)[_]]
    """)
    start = time.monotonic()
    answer = run(binary, "--test-sleep", policy, "data.clocked.elapsed", path)
    if answer != "true" or time.monotonic() - start < 0.015:
        raise AssertionError("Expected a stable clock across both real delays")
    for flags, rule, error in [([], "elapsed", "Error.UnmockedBuiltin"),
                               (["--test-sleep"], "excessive", "Error.Limit"),
                               (["--test-sleep"], "repeated", "Error.Limit")]:
        result = subprocess.run([binary, *flags, policy, f"data.clocked.{rule}", path],
                                timeout=2, text=True, capture_output=True)
        if result.returncode != 1 or not result.stderr.startswith(error):
            raise AssertionError((rule, result.returncode, result.stderr))
    return count



def glob_pattern(rng):
    atoms = ["a", "b", ".", r"\.", "[a-z]", "[a-c]", "[é-ê]", "é", "[ab]", "a", "b"]
    return "".join(rng.choice(atoms) + rng.choice(["*", "+", "", "", ""])
                   for _ in range(rng.randrange(8)))


def chain_cases(binary, policy, path):
    """Compare complete paths, including the variant that omits URIStrings."""
    certs = json.loads(Path(__file__).with_name("chains.json").read_text())
    policy.write_text("""package chains
        standard := crypto.x509.parse_and_verify_certificates(input)
        options := crypto.x509.parse_and_verify_certificates_with_options(input.bundle, input.options)
    """)

    def bundle(*names):
        return "".join(certs[name] for name in names)

    def der(pem):
        return base64.b64decode("".join(pem.splitlines()[1:-1]))

    def encoded(raw):
        return base64.b64encode(raw).decode()

    chain = bundle("root", "ca", "leaf")
    raw = b"".join(der(certs[name]) for name in ("root", "ca", "leaf"))
    damaged = raw[:-1] + bytes([raw[-1] ^ 1])
    cases = [
        chain, encoded(raw), encoded(chain.encode()), encoded(damaged),
        chain.replace("\n", "\r\n"), "", "bad PEM", "YQ==", certs["leaf"],
        bundle("root", "direct"), bundle("rsa", "rsa_leaf"),
        bundle("ca", "leaf"), bundle("fake", "ca", "leaf"),
        bundle("leaf", "ca", "root"), bundle("root", "leaf"),
        bundle("root", "unknown", "leaf"), bundle("root", "non_ca", "leaf"),
        bundle("root", "ca", "client"), bundle("short", "ca", "leaf"),
        bundle("root", "client_ca", "leaf"), bundle("root", "non_ca", "ca", "leaf"),
        bundle("root", "ca", "fake", "leaf"), bundle("root", "client_ca", "ca", "leaf"),
        bundle("root", "root"), bundle("root", "ca", "ca", "leaf"),
    ]
    for pem in cases:
        path.write_text(json.dumps(pem))
        compare(binary, policy, "data.chains.standard", path)

    options = [
        (chain, {"CurrentTime": ns}) for ns in (
            1577836800000000000 - 1, 1577836800000000000, 1800000000000000000,
            4102444800000000000, 4102444800000000001, 0, -1)
    ] + [
        (chain, {"DNSName": host}) for host in (
            "SERVICE.EXAMPLE.ORG.", "www.example.org", "example.org", "two.sub.example.org",
            "192.0.2.1", "192.0.2.2", "[2001:db8::2]", "2001:db8::3", "bad.example.com")
    ] + [
        (chain, {"KeyUsages": usages}) for usages in (
            [], ["KeyUsageAny"], ["KeyUsageClientAuth"], ["KeyUsageServerAuth"],
            ["KeyUsageClientAuth", "KeyUsageServerAuth"], ["KeyUsageCodeSigning"])
    ] + [
        (bundle("root", "ca", "client"), {"KeyUsages": ["KeyUsageClientAuth"]}),
        (bundle("root", "client_ca", "leaf"), {"KeyUsages": ["KeyUsageClientAuth", "KeyUsageServerAuth"]}),
        (chain, {"MaxConstraintComparisons": 10}), (encoded(damaged), {}), ("invalid", {}),
    ]
    for pem, opts in options:
        path.write_text(json.dumps(dict(bundle=pem, options=opts)))
        compare(binary, policy, "data.chains.options", path)
    return len(cases) + len(options)


def main(binary, root):
    path = root / "input.json"
    count = key_cases(binary, root / "keys.rego", path)
    count += chain_cases(binary, root / "chains.rego", path)
    count += host_cases(binary, root / "host.rego", path)
    for command in ("show", "compare", "delete", None):
        for roles in ([], ["reader"], ["unknown", "analyst"]):
            for disabled in (True, False):
                path.write_text(json.dumps(dict(command=command, roles=roles, disabled=disabled)))
                compare(binary, EXAMPLES / "gate.rego", "data.host.gate.allow", path,
                        EXAMPLES / "permissions.json")
                count += 1

    documents = json.loads((EXAMPLES / "documents.json").read_text())["documents"]
    missing = dict(type="Decision", path="missing.md", fields={})
    for docs in ([], documents, [missing, *documents, missing], [documents[1]], [dict(type="Guide")]):
        path.write_text(json.dumps(dict(documents=docs)))
        for rule in ("deny", "valid"):
            compare(binary, EXAMPLES / "reviews.rego", f"data.kb.review.{rule}", path,
                    partial=rule == "deny")
            count += 1

    policy = root / "values.rego"
    policy.write_text("package values\nresult := input.value\n")
    for value in ({}, {"value": None}, {"value": False}, {"value": 9007199254740993}):
        path.write_text(json.dumps(value))
        compare(binary, policy, "data.values.result", path)
        count += 1

    policy.write_text("""package checks
        selected contains i if { input.reviews[i] = n; n * 2 + 1 >= 5 }
        approved if { input.reviews[_] = 2 }
        first := object.get(input, ["reviews", 0], "missing")
        total := n if { sum(input.reviews, n) }
        sorted := sort(array.concat(input.reviews, [-1]))
    """)
    for reviews in ([], [1, 2, 3], [0, 0], [2, 2], [-3, 10, 1]):
        path.write_text(json.dumps(dict(reviews=reviews)))
        for rule in ("selected", "approved", "first", "total", "sorted"):
            compare(binary, policy, f"data.checks.{rule}", path, partial=rule == "selected")
            count += 1

    for sizes, flags, pair in (
        ([], {}, []),
        (["1KiB", "1.1KB", "2MiB"], {"ready": True}, [5, {"id": 5}]),
        (["2MiB", "200"], {"admin": True, "blocked": True}, [1, {"id": 2}]),
        (["3MiB"], {"admin": True}, [1, {"id": 1, "extra": 2}]),
        (["100", "100", "2e2KB"], {"ready": True, "blocked": True}, [None, {"id": None}]),
        (["invalid"], {"ready": True}, [False, {"id": False}]),
    ):
        resources = {f"service-{i}": size for i, size in enumerate(sizes)}
        path.write_text(json.dumps(dict(sizes=sizes, resources=resources, pair=pair, **flags)))
        for rule in ("allow", "labels", "distinct", "by_name", "values", "matched"):
            compare(binary, EXAMPLES / "release.rego", f"data.release.{rule}", path,
                    partial=rule == "distinct")
            count += 1

    publish = EXAMPLES / "publish"
    for name in ("docs/guides/start.md", "docs/reference/cli/usage.md", "docs/private/plan.md"):
        for version in ("1.4.0-rc.1", "1.4.0", "v2.0.0+build.12", "invalid"):
            path.write_text(json.dumps(dict(path=name, version=version)))
            for rule in ("allow", "preview", "message"):
                compare(binary, publish / "gate.rego", f"data.publish.{rule}", path,
                        publish / "data.json", modules=[publish / "checks.rego"])
                count += 1
    access = json.loads((EXAMPLES / "access.json").read_text())
    for changes in (
        {},
        {"ip": "2001:db8:1::9"},
        {"ip": "198.51.100.1"},
        {"ip": "invalid"},
        {"role": "reader"},
        {"now": "2026-12-31T13:30:00Z"},
        {"now": "2026-12-31T13:29:59.999999999Z"},
        {"now": "2026-12-31T10:59:59-01:00"},
        {"ttl": "invalid"},
        {"roles": {"reviewer": ["reviewer", "ops"], "ops": ["deploy"], "deploy": []}},
    ):
        path.write_text(json.dumps(access | changes))
        for query in ("data.access.allow", "data.access.preview", "data.access"):
            compare(binary, EXAMPLES / "access.rego", query, path)
            count += 1

    policy.write_text("""package networks
        valid := [net.cidr_is_valid(block) | some block in input]
        merged := net.cidr_merge(input)
    """)
    for blocks in (
        ["192.0.2.1/024", "192.0.3.0/24"],
        ["::/0", "192.0.2.1/32"],
        ["::ffff:10.0.0.0/104", "11.1.1.1/8"],
        ["::1/012", "1:2:3:4:5:6:7:8/128"],
        ["01.2.3.4/32", "1::2::3/48", "::/129", "bad"],
    ):
        path.write_text(json.dumps(blocks))
        for rule in ("valid", "merged"):
            compare(binary, policy, f"data.networks.{rule}", path, partial=rule == "merged")
            count += 1

    workload = json.loads((EXAMPLES / "workload.json").read_text())
    for changes in (
        {},
        {"containers": [{"cpu": "500m"}, {"cpu": "1001m"}]},
        {"containers": [{"cpu": "bad"}]},
        {"containers": [{"cpu": "0.1"}, {"cpu": "0.2"}]},
        {"containers": []},
        {"labels": {"team": "ops", "service": ""}},
        {"artifact": "https://releases.example.org/builds/lander%2Fv12.tar"},
        {"artifact": "https://releases.example.org/builds/lander/v2.tar?source=ci"},
        {"artifact": "https://releases.example.org/builds/lander/v2.tar.bak"},
        {"artifact": "https://other.example.org/builds/lander/v2.tar"},
    ):
        path.write_text(json.dumps(workload | changes))
        for rule in ("allow", "missing", "cpu"):
            compare(binary, EXAMPLES / "workload.rego", f"data.workload.{rule}", path,
                    partial=rule == "missing")
            count += 1

    # Exercise each pattern against every text in a single query, including
    # zero-width matches at boundaries and repeated optional captures.
    policy.write_text("""package patterns
        results := [[regex.find_all_string_submatch_n(input.pattern, s, -1),
                     regex.split(input.pattern, s),
                     regex.replace(s, input.pattern, "$1:$0")] | some s in input.texts]
    """)
    texts = ["", "aaa", "aaabccc", "abcabc", "abcd-42", "fée", "a\nabc", "ABC", "日abc日", "abc123", " x "]
    for pattern in (
        "a|aa", "(aa|a)+", "^$", "^", "$", "(a+)?(b*)", "ab.*?c", r"(\w+)(\s+)?",
        r"\b\w+\b", "[é日]+", "(?i)abc", "a{0,3}", "a{2,4}?", "a{2,}", "[^a]+",
        ".*?", "", "x*", "(?m)^.", "(?:ab|bc)*", "([a-z]+)-([0-9]+)", r"\d+",
        "(a*)*", "(a|b)*", "[a-zA-Z]+", "(ab)?c*", "(a)?a+", "[0-9]+|abc",
    ):
        path.write_text(json.dumps(dict(pattern=pattern, texts=texts)))
        compare(binary, policy, "data.patterns.results", path)
        count += 1
    policy.write_text("""package lookup
        by_id[n] := item if { some n, item in input }
        first := by_id[0]
        missing := by_id[99]
        indices := sort(object.keys(by_id))
        labels := {item: n | some n, item in input}
    """)
    for doc in ([], ["red"], ["blue", "green", "orange"]):
        path.write_text(json.dumps(doc))
        for rule in ("by_id", "first", "missing", "indices", "labels"):
            compare(binary, policy, f"data.lookup.{rule}", path)
            count += 1

    policy.write_text("""package metadata
        id := uuid.parse(input)
        escaped := glob.quote_meta(input)
    """)
    for text in ("00000000-0000-1000-8000-000000000000", "00112233-4455-1677-8899-aabbccddeeff",
                 "urn:uuid:000003e8-48b9-21ee-b200-325096b39f47", "6bea8ef2d3d33cd184e09bab06a52ece",
                 "01955e02-e236-7000-8000-000000000000", "bad", "a?[b]{c,d}*\\\\é"):
        path.write_text(json.dumps(text))
        for rule in ("id", "escaped"):
            compare(binary, policy, f"data.metadata.{rule}", path)
            count += 1

    # Compare both the decision and the complete syntax trees. Invalid requests
    # must produce the same empty documents as OPA.
    gateway = EXAMPLES / "graphql.rego"
    empty = root / "empty.json"
    empty.write_text("{}")
    policy.write_text("""package inspect
        import data.gateway.schema
        parsed := graphql.parse_and_verify(input.query, schema)
        valid := graphql.is_valid(graphql.parse_query(input.query), graphql.parse_schema(schema))
    """)
    for request in (
        json.loads((EXAMPLES / "graphql.json").read_text())["query"],
        'mutation Publish { publish(name: "lander") { version } }',
        'query Read { __typename } mutation Write { publish(name: "n") { name } }',
        'query Read($f: Filter!) { releases(filter: $f) { ...Fields } } fragment Fields on Release { name }',
        'query Read($flag: Boolean!) { releases(filter: {stage: STABLE}) { version @include(if: $flag) } }',
        '{ r: releases(filter: {stage: STABLE, owners: ["a", "b"]}) { name } }',
        '{ releases(filter: {stage: MISSING}) { name } }',
        '{ releases(filter: {stage: CANARY, owners: [null]}) { version } }',
        '{ releases(filter: {}) { name } }',
        '{ releases(filter: {stage: CANARY}) { unknown } }',
        '{ releases(filter: {stage: CANARY}) }',
        '{ releases { name } }',
        'query Read($unused: String) { __typename }',
        'query Read { ...Loop } fragment Loop on Query { ...Loop }',
        '{ first: releases(filter: {stage: CANARY}) { name } first: releases(filter: {stage: STABLE}) { name } }',
        '{ __typename @missing }',
        '',
        '{',
    ):
        path.write_text(json.dumps(dict(query=request)))
        compare(binary, gateway, "data.gateway.allow", path)
        for rule in ("parsed", "valid"):
            compare(binary, policy, f"data.inspect.{rule}", path, empty, modules=[gateway])
        count += 3

    policy.write_text("""package schema
        valid := graphql.schema_is_valid(input)
        ast := graphql.parse_schema(input)
    """)
    for schema in (
        'input A { b: B! } input B { a: A! }',
        'input Tree { children: [Tree!]! }',
        'type Query { a: Int @missing }',
        'directive @audit on FIELD_DEFINITION type Query { a: Int @audit }',
        'interface Named { name: String } type User implements Named { name: Int }',
        'interface Named { name: String } type User implements Named { name: String! }',
        'type Query { a: ID a: String }',
        'schema { query: Root } type Root { id: ID! }',
        'type Query { a: [Int }',
    ):
        path.write_text(json.dumps(schema))
        for rule in ("ast", "valid"):
            compare(binary, policy, f"data.schema.{rule}", path)
            count += 1

    # The fixture is signed independently with an ephemeral Ed25519 key.
    # Only its public key and a fixed evaluation instant ship with the tests.
    example = EXAMPLES / "token"
    request = json.loads((example / "request.json").read_text())
    trust = json.loads((example / "data.json").read_text())["trust"]
    public = trust["public_key"]
    jwk = dict(kty="OKP", crv="Ed25519", x=base64.urlsafe_b64encode(
        base64.b64decode(public.splitlines()[1])[-32:]).decode().rstrip("="))
    data_path = root / "trust.json"
    for certificate in (public, json.dumps(jwk), json.dumps({"keys": [jwk]})):
        for instant in (1749999999, 1750000000, 1750000059, 1750000060):
            data_path.write_text(json.dumps({"trust": dict(public_key=certificate, now_ns=instant * 10**9)}))
            path.write_text(json.dumps(request))
            compare(binary, example / "gate.rego", "data.launch.allow", path, data_path)
            count += 1
    unsigned, signature = request["jwt"].rsplit(".", 1)
    altered = ("A" if signature[0] != "A" else "B") + signature[1:]
    for changes in ({"release": "other"}, {"jwt": f"{unsigned}.{altered}"}, {"jwt": "invalid"}):
        path.write_text(json.dumps(request | changes))
        compare(binary, example / "gate.rego", "data.launch.allow", path, example / "data.json")
        count += 1

    policy.write_text("""package tokens
        signed := io.jwt.encode_sign({"typ": "JWT", "alg": input.alg}, input.claims,
            {"kty": "oct", "k": base64url.encode_no_pad(input.secret)})
        decoded := io.jwt.decode(signed)
        verified := io.jwt.decode_verify(signed, input.constraints)
    """)
    for alg in ("HS256", "HS384", "HS512"):
        secret = "example-" * 8
        constraints = dict(alg=alg, iss="issuer", aud="client", secret=secret, time=1500000000)
        claims = dict(sub="航天", exp=2, nbf=1.5, aud=["other", "client"], iss="issuer")
        for changes in ({}, {"secret": "different"}, {"alg": "EdDSA"}, {"aud": "unknown"},
                        {"iss": "other"}, {"time": 1499999999}, {"time": 2000000000}):
            path.write_text(json.dumps(dict(alg=alg, claims=claims, secret=secret,
                                            constraints=constraints | changes)))
            for rule in (("signed", "decoded", "verified") if not changes else ("verified",)):
                compare(binary, policy, f"data.tokens.{rule}", path)
                count += 1

    # OpenSSL signatures from a disposable key. Both engines see only
    # public material, and claim times are independent of the host clock.
    rsa = json.loads(Path(__file__).with_name("rsa.json").read_text())
    key = rsa["jwk"]
    other = dict(key, kid="other")
    wrong = dict(key, e="Aw")
    for alg, token in rsa["tokens"].items():
        alternate = ("ps" if alg.startswith("RS") else "rs") + alg[2:]
        policy.write_text(f"""package signed
            result := [io.jwt.verify_{alg.lower()}(input.jwt, input.options.cert),
                       io.jwt.verify_{alternate}(input.jwt, input.options.cert),
                       io.jwt.decode_verify(input.jwt, input.options)]
        """)
        head, payload, signature = token.split(".")
        cert = json.dumps(key)
        trials = [
            (token, {}), (token, dict(cert=rsa["pem"])), (token, dict(cert=rsa["certificate"])),
            (token, dict(time=10**10)), (token, dict(alg=alternate.upper())),
            (token, dict(cert=json.dumps({"keys": [wrong, other]}))),
            (token, dict(cert=json.dumps({"keys": [key, {"kty": "RSA"}]}))),
            (token, dict(cert=json.dumps(dict(key, kid=3)))),
            (token, dict(cert=json.dumps(dict(key, alg=alternate.upper())))),
            (token, dict(cert=json.dumps({"keys": [other, key]}))),
            (token, dict(cert=json.dumps({"keys": [other]}))),
            (token, dict(cert=json.dumps(dict(other, alg=alternate.upper())))),
            (f"{head}.e30.{signature}", {}), (f"{head}.{payload}.AA", {}),
            (f"{head}.{payload}.{key['n']}", {}),
        ]
        if alg == "PS256":
            trials.append((rsa["ps256_max_salt"], {}))
        for jwt, changes in trials:
            options = dict(alg=alg, cert=cert, time=10**9, iss="sample", aud="lander")
            path.write_text(json.dumps(dict(jwt=jwt, options=options | changes)))
            compare(binary, policy, "data.signed.result", path)
            count += 1

    # Independently signed OpenSSL fixtures. Check both verification paths
    # with fixed claim time, key selection, invalid points and altered tokens.
    curves = json.loads(Path(__file__).with_name("ecdsa.json").read_text())
    for alg, fixture in curves.items():
        policy.write_text(f"""package elliptic
            signature := io.jwt.verify_{alg.lower()}(input.token, input.options.cert)
            validated := io.jwt.decode_verify(input.token, input.options)
        """)
        key = fixture["jwk"]
        wrong = fixture["wrong"]
        other = dict(key, kid="other")
        invalid = dict(other, y=key["x"])
        token = fixture["jwt"]
        head, payload, signature = token.split(".")
        raw = base64.urlsafe_b64decode(signature + "==")
        width = len(raw) // 2
        alternate = "ES256" if alg != "ES256" else "ES384"
        trials = [
            (token, {}), (token, dict(cert=fixture["pem"])),
            (token, dict(cert=fixture["certificate"])), (token, dict(time=10**10)),
            (token, dict(alg=alternate)), (token, dict(aud="other")),
            (token, dict(cert=json.dumps(wrong))), (token, dict(cert=rsa["pem"])),
            (token, dict(cert=json.dumps(curves[alternate]["jwk"]))),
            (token, dict(cert=json.dumps({"keys": [key, invalid]}))),
            (token, dict(cert=json.dumps({"keys": [wrong, key]}))),
            (token, dict(cert=json.dumps({"keys": [rsa["jwk"], other, key]}))),
            (token, dict(cert=json.dumps({"keys": [other]}))),
            (token, dict(cert=json.dumps(dict(other, alg=alternate)))),
            (token, dict(cert=json.dumps(invalid))),
            (token, dict(cert=json.dumps(dict(key, x="AQ")))),
            (fixture["no_kid"], dict(cert=json.dumps({"keys": [wrong, key]}))),
            (f"{head}.e30.{signature}", {}),
        ]
        for part in (bytes(width), b"\xff" * width):
            for broken in (part + raw[width:], raw[:width] + part):
                encoded = base64.urlsafe_b64encode(broken).decode().rstrip("=")
                trials.append((f"{head}.{payload}.{encoded}", {}))
        for broken in (raw[:-1], raw + b"\0", bytes([raw[0] ^ 1]) + raw[1:]):
            encoded = base64.urlsafe_b64encode(broken).decode().rstrip("=")
            trials.append((f"{head}.{payload}.{encoded}", {}))
        for jwt, changes in trials:
            options = dict(alg=alg, cert=json.dumps(key), time=10**9, iss="sample", aud="lander")
            path.write_text(json.dumps(dict(token=jwt, options=options | changes)))
            for name in ("signature", "validated"):
                compare(binary, policy, f"data.elliptic.{name}", path)
                count += 1


    policy.write_text("""package digest
        result := [crypto.md5(input.text), crypto.sha1(input.text), crypto.sha256(input.text),
            crypto.hmac.md5(input.text, input.key), crypto.hmac.sha1(input.text, input.key),
            crypto.hmac.sha256(input.text, input.key), crypto.hmac.sha512(input.text, input.key),
            crypto.hmac.equal(input.text, input.key)]
    """)
    for text, key in (("", ""), ("abc", "ABC"), ("å月", "🌙"), ("a" * 127, "z" * 200)):
        path.write_text(json.dumps(dict(text=text, key=key)))
        compare(binary, policy, "data.digest.result", path)
        count += 1

    policy.write_text("""package teams
        roles[team].members contains name if {
            some team, names in input
            some name in names
        }
        roles.ops.members contains "Ada"
        grants[team][i] := name if {
            some team, names in input
            some i
            name := names[i]
        }
        flags := [is_set(roles.ops.members), is_array(roles.ops.members), type_name(roles.ops.members)]
        first := grants.ops[0]
    """)
    for teams in ({}, {"ops": ["Sue", "Ada", "Ada"]}, {"ops": ["Bob"], "qa": ["Eva"]}):
        path.write_text(json.dumps(teams))
        for rule in ("roles", "roles.ops.members.Ada", "grants", "flags", "first"):
            compare(binary, policy, f"data.teams.{rule}", path)
            count += 1

    policy.write_text("""package inventory
        names := sort([key | data.catalog[key].metadata])
    """)
    catalog = root / "catalog.rego"
    catalog.write_text("package catalog.api\nactive := true\n")
    data = root / "catalog.json"
    data.write_text('{"catalog":{"api":{"metadata":1},"cli":{"metadata":2}}}')
    for query in ("data.inventory.names", "data.catalog", "data"):
        compare(binary, policy, query, path, data, modules=(catalog,), merge=True)
        count += 1

    # Sign locally with fixed example values. Compare the whole request,
    # including the signature, ignored headers and unmodified payload.
    policy.write_text("""package signing
        result := providers.aws.sign_req(input.request, input.config, input.ns)
    """)
    config = dict(aws_access_key="EXAMPLE", aws_secret_access_key="example-key",
                  aws_region="us-east-1", aws_service="s3")
    for service in ("s3", "glacier", "execute-api"):
        for ns, url, extra in (
            (0, "https://example.org", {}),
            (-1, "https://example.org:8443/a%2Fb?q=b&a=2", {"raw_body": "bytes"}),
            (1700000000123456789, "https://example.org/space here", {"body": {"x": [1, None], "a": "Å<&>"}}),
            (1451311705000000000, "https://[2001:db8::1]/moon", {"body": 42, "raw_body": ""}),
            (123456789, "https://example.org/☾", {"body": False}),
        ):
            for unsigned in (False, True):
                headers = {"Content-Type": "application/json", "User-Agent": "example", "X-Amzn-Trace-Id": "abc"}
                request = dict(method="POST", url=url, headers=headers, **extra)
                settings = dict(config, aws_service=service, disable_payload_signing=unsigned,
                                aws_session_token="example" if unsigned else "")
                path.write_text(json.dumps(dict(request=request, config=settings, ns=ns)))
                compare(binary, policy, "data.signing.result", path)
                count += 1

    policy.write_text("""package collections
        items := {[1,2], [1,3], {1,2}, {"id":4}}
        copy contains k if items[k]
        pairs := sort([n | copy[[1,n]]])
        ids := [id | copy[{"id":id}]]
        absent := copy[{1,3}]
        order := sort([{}, [1], {1}, false])
        shapes := [count(copy), is_set(copy[{1,2}]), is_array(copy[[1,2]])]
        subset if object.subset({"k":{1,2,3}}, {"k":{1,3}})
    """)
    path.write_text("{}")
    for rule in ("pairs", "ids", "absent", "order", "shapes", "subset"):
        compare(binary, policy, f"data.collections.{rule}", path)
        count += 1

    policy.write_text("""package typed
        ids := {n | some n in input}
        boxed := {"items": [ids, sort(ids)]}
        wrapped(x) := {"group": x}
        shapes := [is_set(boxed.items[0]), is_array(boxed.items[1]),
                   type_name(wrapped(ids).group), count({ids, sort(ids)})]
        subset := [n | boxed.items[0][n]]
        paths := [path | walk({"members": ids}, [path, value]); is_number(value)]
        keyed := {n: {"id": n} | some n in input}
        selected := [object.get(keyed, [2, "id"], false), object.get(keyed, ["2", "id"], false)]
        filtered := object.filter(keyed, {2})
        removed := object.remove(keyed, [2])
        scoped := [before, during, after] if {
            before := is_set(ids)
            during := is_set(ids) with data.typed.ids as [1, 2]
            after := is_set(ids)
        }
        substituted := s if {
            s := [type_name(input.names), input.names["qa"]] with input.names as {"ops", "qa"}
        }
    """)
    for numbers in ([], [1, 2, 1], [3, 2, 1]):
        path.write_text(json.dumps(numbers))
        for rule in ("shapes", "subset", "paths", "selected", "filtered", "removed", "scoped"):
            compare(binary, policy, f"data.typed.{rule}", path)
            count += 1
    path.write_text("{}")
    compare(binary, policy, "data.typed.substituted", path)
    count += 1

    policy.write_text("""package changes
        result := json.patch(input.doc, input.ops)
        members := json.patch({"roles": {"qa", "ops"}}, input.ops)
        types := [is_set(members.roles), members.roles]
    """)
    doc = {"items": ["a", "b", "c"], "a/b~c": True}
    for ops in [
        [], [dict(op="test", path="/a~1b~0c", value=True)],
        [dict(op="add", path="/items/-", value=None)],
        [dict(op="replace", path=["items", 1], value=False)],
        [dict(op="remove", path="items/0"), dict(op="add", path="/items/1", value=0)],
        [{"op": "copy", "from": "/items/0", "path": "/copy"}],
        [{"op": "move", "from": "/items/0", "path": "/items/2"}],
        [dict(op="replace", path="", value=42)], [dict(op="add", path="/", value="empty")],
        [dict(op="add", path="/missing/sub", value=0)],
        [dict(op="remove", path="/items/0"), dict(op="test", path="/items/0", value="missing")],
        [dict(op="add", path="/items/15", value=False)],
        [{"op": "move", "from": "/items", "path": "/items/0"}],
    ]:
        path.write_text(json.dumps(dict(doc=doc, ops=ops)))
        compare(binary, policy, "data.changes.result", path)
        count += 1
    for ops in ([], [dict(op="remove", path="roles/qa")], [dict(op="add", path="roles/dev", value="dev")],
                [dict(op="add", path="roles/dev", value="admin")]):
        path.write_text(json.dumps(dict(ops=ops)))
        compare(binary, policy, "data.changes.types", path)
        count += 1

    policy.write_text("""package calendar
        when := input.when
        fields := [time.format([when[0], when[1], input.layout]), time.date(when), time.clock(when), time.weekday(when)]
        shift := time.add_date(when, 0, 0, 1)
        delta := time.diff(when, [shift, "Asia/Tokyo"])
        parsed := time.parse_ns(input.layout, input.text)
    """)
    layouts = ["2006.\u0301\u0301\u0301\u0301\u0301", "ANSIC", "UnixDate", "RubyDate", "RFC822", "RFC822Z", "RFC850",
               "RFC1123", "RFC1123Z", "RFC3339", "RFC3339Nano",
               "Monday, January 2 (002) 2006 3:04:05.000 pm MST -07:00:00"]
    for layout in layouts:
        path.write_text(json.dumps(dict(when=[1709212020123400000, "Asia/Kathmandu"], layout=layout)))
        compare(binary, policy, "data.calendar.fields", path)
        count += 1
    for ns, zone in [
        (-1, "America/St_Johns"), (0, "Pacific/Auckland"),
        (1615705199999999999, "America/New_York"), (1615705200000000000, "America/New_York"),
        (1636264799999999999, "America/New_York"), (1636264800000000000, "America/New_York"),
        (1615620600000000000, "America/New_York"), (1636176600000000000, "America/New_York"),
        (1325152800000000000, "Pacific/Apia"), (2222222222222222222, "Australia/Lord_Howe"),
    ]:
        path.write_text(json.dumps(dict(when=[ns, zone], layout="")))
        for rule in ("fields", "shift", "delta"):
            compare(binary, policy, f"data.calendar.{rule}", path)
            count += 1
    for layout, text in [
        ("2006-01-02", "2024-02-29"), ("2006-01-02", "2024-00-01"),
        ("2006-01-02", "2023-02-29"), ("2006-002", "2024-060"),
        ("ANSIC", "Thu Jan  1 00:00:00 1970"), ("RFC822Z", "01 Jan 70 05:30 +0530"),
        ("RFC1123", "Thu, 01 Jan 1970 00:00:00 UTC"), ("2006 Jan 2 3:04pm", "1970 jan 1 12:00am"),
        ("RFC3339", "1969-12-31T23:59:59.999999999Z"), ("RFC3339Nano", "1970-01-01T00:00:00,0123Z"),
        ("2006-01-02 15:04:05.000", "1970-01-01 00:00:00.10"),
        ("2006-01-02 15:04:05.000", "1970-01-01 00:00:00.123"),
        ("RFC3339Nano", "1677-09-21T00:12:43.145224192Z"),
        ("RFC3339Nano", "2262-04-11T23:47:16.854775807Z"),
    ]:
        path.write_text(json.dumps(dict(layout=layout, text=text)))
        compare(binary, policy, "data.calendar.parsed", path)
        count += 1

    policy.write_text("""package patterns
        overlap := regex.globs_match(input[0], input[1])
    """)
    for pair in [
        ("a*", "b*"), ("a+", "a*"), ("", ""), ("", "a*"), ("a?", "a"), ("a?", "a?"),
        (r"\.", "."), (r"\d", "1"), ("[é-ê]", "ê"), (r"[a-z]+\[[0-9]+\]", r"foo\[42\]"),
        ("a.*z", "a[0-9]+z"), ("[a-z]+", "[0-9]*"), ("[ab]+b*c", "a.*c"),
        ("b+[é-ê]ba*", "b+[é-ê]a*b[é-ê]*.a"), ("a*a+", "a"), ("[ba]+[a-b]+", "a"),
    ]:
        path.write_text(json.dumps(pair))
        compare(binary, policy, "data.patterns.overlap", path)
        count += 1

    # Compare the entire vector so false entries and their order matter.
    # Keep batches small enough for the normal evaluation budget.
    policy.write_text("""package patterns
        results := [v | some pair in input; v := regex.globs_match(pair[0], pair[1])]
    """)
    rng = random.Random(1532)
    for _ in range(100):
        pairs = [[glob_pattern(rng), glob_pattern(rng)] for _ in range(50)]
        path.write_text(json.dumps(pairs))
        compare(binary, policy, "data.patterns.results", path)
        count += 1

    policy.write_text("""package schemas
        valid := json.verify_schema(input.schema)
        checked := json.match_schema(input.doc, input.schema)
    """)
    for schema in [
        {}, '{"type":"boolean"}', "false", "invalid", {"type": "unknown"},
        {"type": ["integer", "null"]}, {"type": ["string", "string"]},
        {"properties": {"x": {"type": "invalid"}}}, {"required": ["x", "x"]},
        {"items": {"minLength": -1}}, {"minLength": 1.5}, {"pattern": "["},
        {"properties": []}, {"uniqueItems": 1}, {"enum": [1, 1]}, {"enum": "x"},
    ]:
        path.write_text(json.dumps(dict(schema=schema)))
        compare(binary, policy, "data.schemas.valid", path)
        count += 1
    for document, schema in [
        ({}, {"required": ["id"]}), ({"id": None}, {"required": ["id"]}),
        ('{"team":"ops"}', '{"properties":{"team":{"enum":["ops","qa"]}}}'),
        ({"a": 2}, {"properties": {"a": {"enum": [1, 3], "const": 4}}}),
        ({"a": [{}]}, {"properties": {"a": {"items": {"required": ["name"]}}}}),
        ({"a": 1}, {"additionalProperties": False}),
        ({"a": False}, {"additionalProperties": {"type": "number"}}),
        ({"a": "x"}, {"properties": {"a": False}}),
        ({"a": None}, {"properties": {"a": {"type": ["string", "null"]}}}),
        ({"a": []}, {"properties": {"a": {"type": ["string", "null"]}}}),
        ({"a": 1}, {"minProperties": 2}), ({"a": 1}, {"maxProperties": 0}),
        ("null", "false"), ("null", "true"), ("true", {"type": "null"}),
        ("[1,1,1]", {"uniqueItems": True, "minItems": 4}),
        ([1, "x"], {"items": {"type": "integer"}, "maxItems": 1}),
        ('"éä"', {"minLength": 3, "pattern": "^a"}), ('"éä"', {"maxLength": 2}),
        ("4.5", {"minimum": 5}), ("4", {"type": "number", "exclusiveMaximum": 4}),
        ("4.0", {"type": "integer"}), ("4.5", {"type": "integer"}),
        ("4", {"exclusiveMinimum": 4}), ("5", {"maximum": 3}),
    ]:
        path.write_text(json.dumps(dict(doc=document, schema=schema)))
        compare(binary, policy, "data.schemas.checked", path)
        count += 1

    # Parse complete public records, not just names projected by the corpus.
    fixtures = json.loads(Path(__file__).with_name("x509.json").read_text())
    policy.write_text("""package records
        certs := crypto.x509.parse_certificates(input)
        csr := crypto.x509.parse_certificate_request(input)
    """)
    certs = [rsa["certificate"], fixtures["certificate"], fixtures["ed-certificate"]]
    for rule, blocks in [("certs", certs), ("certs", [certs[0] + certs[1] + certs[2]]),
                         ("csr", [fixtures["request"], fixtures["ed-request"]])]:
        for pem in blocks:
            der = b"".join(base64.b64decode("".join(part.splitlines()[1:-1]))
                           for part in pem.split("-----BEGIN ") if part)
            for source in (pem, pem.replace("\n", "\r\n"), base64.b64encode(pem.encode()).decode(),
                           base64.b64encode(der).decode()):
                path.write_text(json.dumps(source))
                compare(binary, policy, f"data.records.{rule}", path)
                count += 1

    policy.write_text("""package addresses
        result := [is_set(ips), sort(ips)] if { ips := net.lookup_ip_addr(input) }
        mocked := ips if { ips := net.lookup_ip_addr(input) with net.lookup_ip_addr as {"192.0.2.4"} }
    """)
    for host in ["192.0.2.1", "127.0.0.1", "2001:0DB8::000a", "::", "::ffff:198.51.100.7", "::1"]:
        path.write_text(json.dumps(host))
        compare(binary, policy, "data.addresses.result", path)
        count += 1
    path.write_text(json.dumps("mock.invalid"))
    compare(binary, policy, "data.addresses.mocked", path, partial=True)
    count += 1

    policy.write_text("""package messages
        result := strings.render_template(input.pattern, input.vars)
    """)
    variables = dict(team="équipe", n=0, missing_value=None, empty=[], data={"z": 2, "a": True},
                     names=["Ada", "Lin"], numbers=[0, 1], groups=[{"hosts": ["a", "b"]}, {"hosts": []}])
    for pattern in [
        "plain", "{{.team}} {{.n}}", "{{.missing}} / {{.missing_value}}", "{{.unknown.child}}",
        "{{.data}} {{.names}}", "{{len .names}}/{{len .team}}", "{{.}}",
        "{{if .n}}yes{{else}}no{{end}}", "{{if len .empty}}yes{{else}}no{{end}}",
        "{{range $i, $n := .numbers}}{{if $i}};{{end}}{{if $n}}y{{end}}{{$n}}{{end}}",
        "{{range $k, $v := .data}}{{$k}}={{$v}} {{end}}", "{{range .empty}}x{{else}}empty{{end}}",
        "{{with .data}}{{.z}}/{{$.team}}{{end}}", "{{with .missing}}x{{else}}{{.team}}{{end}}",
        "{{range $i, $v := .empty}}x{{else}}[{{$i}}] [{{$v}}]{{end}}",
        "{{range $group := .groups}}{{range $group.hosts}}[{{.}}]{{else}}-{{end}}{{end}}",
        "a \n {{- .team -}}\n b", "a{{/* hidden */}}b", "<no value>",
    ]:
        path.write_text(json.dumps(dict(pattern=pattern, vars=variables)))
        compare(binary, policy, "data.messages.result", path)
        count += 1

    # Compare bare quotients without passing the input through Python floats.
    # Results include small repeating fractions and large integer-valued floats.
    policy.write_text("""package fractions
        values := [z | some x in input; z := x[0] / x[1]]
        rounded := [round(x) | some x in values]
    """)
    rng = random.Random(42)
    for batch in range(45):
        pairs = []
        for _ in range(40):
            a = rng.randrange(-10**16, 10**16)
            b = rng.choice([3, 7, 9, 11, 13, 19, 127, 129, 513, 331, 211]) if batch < 15 else rng.randrange(3, 10**12)
            if a % b == 0:
                a += 1
            left = rng.randint(-90, 30) if batch >= 30 else 0
            right = rng.randint(-10, 80) if batch >= 30 else 0
            pairs.append(f"[{a}e{left},{b}e{right}]")
        path.write_text("[" + ",".join(pairs) + "]")
        compare(binary, policy, "data.fractions.values", path)
        count += 1
    path.write_text("[[1,3],[-2,3],[2,7],[-5,7],[1,2],[0,1],[10,17],[5,2]]")
    compare(binary, policy, "data.fractions.rounded", path)
    count += 1

    policy.write_text("""package documents
        valid := yaml.is_valid(input)
        value := yaml.unmarshal(input)
        text := yaml.marshal(input)
        back := yaml.unmarshal(text)
    """)
    for source in [
        "", "---", "# comment\n", "null", "true", "nulls: [~, null, NULL]",
        "id: 1\nid: 2", "x: 1\n---\ny: 2\n", "a: 1\n---\n\tb: 2\n", "  test:\ntest1: hello\n",
        "one: 1\r\ntwo: 2\r\n", "a:\n- one\n- two\nb: true",
        "zones:\n  - name: east\n    hosts: [a, b]\n  - name: west\n    hosts: []",
        "a: [1, -2, 0.125, .5, 1e3, -010, 0xFF, 0o10, 0b101, 019, 12_345]",
        "a: [yes, NO, On, off, y, N, Null, 2026-01-01]", "yes: true\n01: ok",
        "url: https://example.org/x#anchor # ignored", "a: 'it''s # literal' # ignored",
        'label: "a: b\\nline"', '{"app":{"labels":["east", "west"]}}',
        "node: {name: ship, ports: [80, 443]}", "msg: |\n  first\n  # second\n",
        "msg: >-\n  first\n  second\n\n  third\n", "a: [one,\n    two,\n    three]\n",
        r'msg: "\x41\u0062\U0001F680"', r'msg: "\e\0\a\v\ \_\N\L\P"', r'"\uD800"',
        "|\nword\n", "x\n... no", "--- # note\none\n... # end", '{"<<": {a: b}}',
        "x: {\n", "[1,2,3", "bad: : value", "x: ok\n  bad: nope", 123,
    ]:
        path.write_text(json.dumps(source))
        for rule in ("valid", "value"):
            compare(binary, policy, f"data.documents.{rule}", path)
            count += 1
    for value in [
        None, True, 3, -2.25, "007", "on", "2026-01-02", "a: b", "test # ok",
        ["", "y", "Null", "foo", "- x", "a'b", "first\nsecond\n"], {}, [],
        [{"foo": [1, 2, 3]}], {"app": {"name": "部署", "ready": True, "ips": ["::1", "127.0.0.1"]}},
        {"node10": 10, "node2": 2, "node1": 1}, {"message": "a\n  b\n\n", "x": None},
        [[{"n": 1}, {"n": 2}], []],
    ]:
        path.write_text(json.dumps(value))
        for rule in ("text", "back"):
            compare(binary, policy, f"data.documents.{rule}", path)
            count += 1

    path.write_text("{}")
    for annotation in [
        "", "title: Rule", "scope: document\ntitle: Decision", "entrypoint: true",
        "authors: [A, B <b@example.org>]\norganizations: [ACME, Space]",
        "authors:\n- name: Flight\n  email: team@example.org\n- Ops",
        "custom:\n  labels: [red, blue]\n  retry: 3\n  safe: true",
        "description: |\n  first\n  second", "related_resources:\n- https://example.org",
        "schemas:\n- input: schema.ship", "schemas:\n- input: {type: object}",
        "scope: document\ntitle: Doc\nMETADATA\ntitle: Clause",
        "title: first\nMETADATA\ntitle: second",
    ]:
        block = "# METADATA\n# " + annotation.replace("\n", "\n# ") + "\n" if annotation else ""
        policy.write_text("package notes\n" + block +
                          "result := [rego.metadata.rule(), rego.metadata.chain()]\n")
        compare(binary, policy, "data.notes.result", path)
        count += 1

    parent = root / "parent.rego"
    parent.write_text("# METADATA\n# scope: subpackages\n# title: All services\npackage services\n")
    peer = root / "peer.rego"
    peer.write_text("""# METADATA
# title: Launch
package services.launch

# METADATA
# scope: document
# title: Check
result := false if false
""")
    policy.write_text("""package services.launch

# METADATA
# title: Current branch
result := rego.metadata.chain()

# METADATA
# title: Function
f(x) := [x, rego.metadata.rule()]
answer := f(1)

# METADATA
# title: Nested
nested.item := [rego.metadata.rule() | some x in [1, 2]; x == 2]
""")
    for name in ("result", "answer", "nested"):
        compare(binary, policy, f"data.services.launch.{name}", path, path, modules=(parent, peer))
        count += 1

    # Check the entire parse tree, including ordering, generated terms,
    # comment locations and unresolved names. Parsing must never run a rule.
    policy.write_text('package inspector\nresult := rego.parse_module("nested.rego", input)\n')
    for source in (
        'package shipping["checks"]',
        'package p\nimport future.keywords.in\nimport input as ctx\nallow if ctx.admin',
        'package p\np := true\nimport data.x\nq if x',
        'package p\nr := [x | some i,x in input; i > 0]\ns := [2 | 1,2 in input]',
        'package p\nr := {a | b, c}\ns := [x | some y; some i,x in input]',
        'package p\nf(x) := 1 if true else := 3 if false else := 42',
        'package team.demo\nimport rego.v1\nimport data.users as users\nallow if { users = true }',
        '# METADATA\n# title: Gate\npackage p\nallow if input.role == "é" # note',
        'package p\ndefault allow := false\nallow if { not input.denied; data.roles[input.id] }',
        'package p\nf(x) = x + 2 * 3 if x > 0 else := 3',
        'package p\ns contains y if some y in input\na[k] := v if some k, v in data.t',
        'package p\nr := [input, data, null, set(), {2,1,2}, {"b":1,"a":2}, -1.25]',
        'package p\nr := [v | some v; v in xs]\ns := {x | x := y[_]}\nt := {x:y | x = y}',
        'package p\nok if { every x in xs { x }; every k,v in xs { k != v }; some x,y }',
        'package p\nr if { y := count(input.foo); not b[_] with input as {}; a[_] = _ }',
        'package p\nr if { x,y in data.p; a == b; contains(a, b); a <= b; 4 % 3 >= 1 }',
        'package p\nr := [a | b, a & b, unknown(x), data.other.f(1).field]',
        'package p\nr := $"Hello {input.name}!"\nx := `# not a comment`',
        'package p\nr := http.send({})\ns := count(1,2,3)\nt := 1 / 0',
        'package p\nr.x := 1\ns.a.b[k] := v if { input[k] = v }\nt.y if true',
    ):
        path.write_text(json.dumps(source))
        compare(binary, policy, "data.inspector.result", path)
        count += 1

    # Go fmt.Sprintf parity across verbs, flags, quoting, floats, indexing and error markers.
    for expr in (
        'sprintf("%q|%q|%+q|%#q|%#q", ["hello", "日本", "a\\u00e9\\u2603\\ud83d\\ude00", "a\\tb", "a`b"])',
        'sprintf("%q|%q|%q|%q|%q|%+q", [65, 10, 39, 92, -1, 128512])',
        'sprintf("%q|%q|%q|%5.2q|%-10q", [true, null, 3.5, "hello", "hi"])',
        'sprintf("%b|%#b|%o|%#o|%O|%#x|%#X", [10, 10, 10, 10, 10, 10, 10])',
        'sprintf("%#b|%#o|%O|%#x|%#X|%#08x", [-10, -10, -10, -10, -10, -10])',
        'sprintf("%+d|% d|%-5d|%05d|%.4d|%05.3d", [7, 7, 7, 7, 7, 7])',
        'sprintf("%x|%#x|% X|%# X", ["ab", "ab", "ab", "ab"])',
        'sprintf("%c|%U|%#U|%c|%U", [65, 65, 9731, -1, -1])',
        'sprintf("%e|%E|%.2e|%.0e|%#.0e", [1234.5, 1234.5, 0.0012345, 1.5, 1.5])',
        'sprintf("%g|%G|%#g|%.3g|%.2g|%#.4g|%#.0f", [1234567.5, 1234567.0, 1.0, 0.00012345, 0.0000123, 1.2, 3.0])',
        'sprintf("%T|%T|%T|%T|%#v|%t", ["hi", 42, 3.5, true, "hi", true])',
        'sprintf("%[2]d %[1]d %d", [10, 20, 30])',
        'sprintf("%*s|%*s|%.*s|%.*s|%*.*f", [5, "hi", -5, "hi", 2, "hello", -2, "hello", 8, 2, 3.5])',
        'sprintf("%d|%s", [1, "a", "extra"])',
        'sprintf("%d|%s", [1])',
        'sprintf("%[0]s|%[5]s|%z", ["a"])',
        'sprintf("%d|%b|%o|%O|%x|%X|%q|%T|%s|%v", [100000000000000000000, 100000000000000000000, 100000000000000000000, 100000000000000000000, 100000000000000000000, 100000000000000000000, 100000000000000000000, 100000000000000000000, 100000000000000000000, 100000000000000000000])',
        'sprintf("%v|%s|%T|%q|%f", [2e308, 2e308, 2e308, 2e308, 2e308])',
    ):
        policy.write_text(f"package sprintfdemo\nresult := {expr}\n")
        path.write_text("{}")
        compare(binary, policy, "data.sprintfdemo.result", path)
        count += 1

    # Each of these is undefined in default mode. Strict mode must identify
    # the same failure at the same source line in both evaluators.
    sign = "providers.aws.sign_req(input.request, input.config, 0)"
    root_cert = json.loads(Path(__file__).with_name("chains.json").read_text())["root"]
    verify = "crypto.x509.parse_and_verify_certificates_with_options(input.bundle, input.options)"
    errors = tuple((verify, dict(bundle=root_cert, options=opts)) for opts in (
        1, {"Invalid": True}, {"DNSName": 123}, {"CurrentTime": False}, {"CurrentTime": 1.5},
        {"MaxConstraintComparisons": "bad"}, {"KeyUsages": True}, {"KeyUsages": ["bad"]},
    )) + tuple(('regex.globs_match(input, "a")', value)
                   for value in (1, "é]", "[a", "a**", "[z-a]", "[a-]", "a\\")) + (
              ('rego.parse_module(input, "package p")', 4),
              ('rego.parse_module("nested.rego", input)', False),
              ('rego.parse_module("nested.rego", input)', ''),
              ('rego.parse_module("nested.rego", input)', 'package foo.'),
              ('rego.parse_module("nested.rego", input)', 'package'),
              ('rego.parse_module("nested.rego", input)', 'missing'),
              ('rego.parse_module("nested.rego", input)', 'package p\npackage q'),
              ('rego.parse_module("nested.rego", input)', 'package p\nallow if {'),
              ('rego.parse_module("nested.rego", input)', 'package p\nallow { true }'),
              ('rego.parse_module("nested.rego", input)', 'package p\nallow if { true'),
              ("yaml.unmarshal(input)", "[1,2,3"),
              ("yaml.unmarshal(input)", "a: 1\n---\n\tb: 2\n"),
              ("yaml.unmarshal(input)", 12),
              ('rand.intn(input, 4)', False),
              ('rand.intn("k", input)', "two"),
              ('rand.intn("k", input)', 1.25),
              ('rand.intn("k", input)', 2**63),
              ("yaml.unmarshal(input)", r'"\uD800"'),
              ("yaml.unmarshal(input)", r'"\xzz"'),
              ('json.match_schema({}, input)', {"type": "unknown"}),
              ('json.match_schema({}, input)', "not JSON"),
              ('json.match_schema(input, {})', "not JSON"),
              ("crypto.parse_private_keys(input)", 1),
              ("crypto.parse_private_keys(input)", "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----"),
              ("crypto.x509.parse_rsa_private_key(input)", ""),
              ("crypto.x509.parse_rsa_private_key(input)", "invalid"),
              ("crypto.x509.parse_rsa_private_key(input)", False),
              ('crypto.x509.parse_keypair(input, "")', "invalid"),
              ('crypto.x509.parse_keypair("", input)', 2),
              ('crypto.x509.parse_keypair(input, input)', ""),
              ("crypto.x509.parse_and_verify_certificates(input)", 42),
              ("crypto.x509.parse_certificates(input)", "YmFkc3RyaW5n"),
              ("crypto.x509.parse_certificates(input)", "foobar"),
              ("crypto.x509.parse_certificates(input)", rsa["pem"]),
              ("crypto.x509.parse_certificate_request(input)", "foobar"),
              ("crypto.x509.parse_certificate_request(input)", 0),
              ("net.lookup_ip_addr(input)", False),
              ("strings.render_template(input, {})", "{{if .ok}}unfinished"),
              ("strings.render_template(input, {})", "{{.value"),
              ("strings.render_template(input, {})", "{{end}}"),
              ("strings.render_template(input, {})", "{{if .no}}{{$other}}{{end}}"),
              ("strings.render_template(input, {})", "{{range $v := .a}}{{end}}{{$v}}"),
              ('strings.render_template("hello", input)', []),
              (sign, dict(request={}, config=config)),
              (sign, dict(request={"method": "GET", "url": "https://example.org"}, config={})),
              ("io.jwt.decode(input)", "bad"), ("io.jwt.decode(input)", "e30.e30"),
              ("io.jwt.decode_verify(input, {})", "e30.e30."),
              ('io.jwt.verify_es256(input, "demo")', "one.two"),
              ('io.jwt.verify_es384(input, "demo")', 12),
              ('io.jwt.verify_es512("one.two", input)', 42),
              ('io.jwt.verify_es512("eyJhbGciOiJFUzUxMiJ9.e30.AA", input)', 42),
              ('io.jwt.verify_hs256(input, "demo")', "one.two"),
              ("json.patch({}, input)", [{"op": "add", "path": "/x"}]),
              ("json.patch({}, input)", [{"op": "remove", "path": "/missing"}]),
              ("json.patch({}, input)", [{"op": "unknown", "path": ""}]),
              ("json.patch([], input)", [{"op": "remove", "path": "/1"}]),
              ("json.patch([1], input)", [{"op": "test", "path": "/00", "value": 1}]),
              ("json.patch([1], input)", [{"op": "test", "path": "/0", "value": 2}]),
              ("crypto.sha256(input)", 0), ("count(input)", 12), ("array.reverse(input)", {}),
              ("object.keys(input)", "bad"), ("1 / input", 0),
              ("substring(input, -1, 1)", "é"), ("numbers.range(input, 5)", 1.2),
              ("graphql.parse_query(input)", '{ f(x: "é") alias: { } }'),
              ("graphql.parse_schema(input)", "type Child { x: [Int }"),
              ('graphql.parse(input, "type Query { x(arg: Int!): String }")', '{ x }'))
    for expression, value in errors:
        path.write_text(json.dumps(value))
        policy.write_text(f"package strictdemo\nanswer := {expression}\n")
        query = "data.strictdemo.answer"
        compare(binary, policy, query, path)
        compare_strict(binary, policy, query, path)
    print(f"{count + len(errors)} decisions matched OPA")
    print(f"{len(errors)} strict diagnostics matched OPA")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(sys.argv[1]).resolve(), Path(directory))
