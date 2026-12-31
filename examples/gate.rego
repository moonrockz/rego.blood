package host.gate

import rego.v1

default allow := false

allow if {
    input.command in {"compare", "show"}
    some role in input.roles
    input.command in data.permissions[role]
    not input.disabled
}
