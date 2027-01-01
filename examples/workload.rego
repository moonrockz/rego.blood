package workload

# Check a release artifact, requested CPU and required labels.
artifact := uri.parse(input.artifact)
required := {"team", "service"}
present := {name | some name, value in input.labels; is_string(value); value != ""}
missing := required - present
cpu := sum([units.parse(container.cpu) | some container in input.containers])

default allow := false

allow if {
    artifact.scheme == "https"
    artifact.hostname == "releases.example.org"
    regex.match("^/builds/[a-z0-9-]+/v[0-9]+[.]tar$", artifact.raw_path)
    count(missing) == 0
    count(input.containers) > 0
    every container in input.containers { units.parse(container.cpu) > 0 }
    cpu <= 1.5
}
