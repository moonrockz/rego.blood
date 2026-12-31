package release
import future.keywords.and
import future.keywords.or

default allow := false
allow if {
    input.admin or input.ready and not input.blocked
    every n in input.sizes { units.parse_bytes(n) <= units.parse_bytes("2MiB") }
}

size(n) := "small" if units.parse_bytes(n) < 1024 else := "large"
labels := [size(n) | some n in input.sizes]
distinct := {size(n) | some n in input.sizes}
by_name[name] := size(n) if { some name, n in input.resources }
values := {k: units.parse_bytes(v) | some k, v in input.resources}
matched if { [x, {"id": x}] = input.pair }
