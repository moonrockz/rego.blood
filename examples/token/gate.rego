package launch

# Offline fixture. The host supplies the verification key and time.
default allow := false

allow if {
    [valid, _, claims] := io.jwt.decode_verify(input.token, {
        "alg": "EdDSA",
        "cert": data.trust.public_key,
        "iss": "mission-control",
        "aud": "moon-lander",
        "time": data.trust.now_ns,
    })
    valid
    is_number(claims.exp)
    claims.sub == input.release
    "publish" in claims.actions
}
