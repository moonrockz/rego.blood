package access

# The caller supplies the current instant. A test can override now without
# requiring a wall clock or changing the request.
now := time.parse_rfc3339_ns(input.now)
expires := time.parse_rfc3339_ns(input.issued) + time.parse_duration_ns(input.ttl)

trusted(ip) if {
    some block in input.networks
    net.cidr_contains(block, ip)
}

default allow := false

allow if {
    trusted(input.ip)
    now >= time.parse_rfc3339_ns(input.issued)
    now < expires
    "deploy" in graph.reachable(input.roles, [input.role])
}

preview := result if {
    result := allow with trusted as true
}

audit := json.marshal(json.filter(input, {"ip", "role", "issued"}))
