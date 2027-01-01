package fleet

teams[team].roles[role] := true if {
    some team, roles in input.teams
    some role in roles
}
teams.ops.roles.read := true
teams[team].members contains name if {
    some team, names in input.members
    some name in names
}

by_index[team][n] := value if {
    some team, roles in input.teams
    some n, value in roles
}
indexes := [by_index.ops[0], object.get(by_index.ops, "0", "absent")]
types := [is_set(teams.ops.members), is_array(teams.ops.members), sort(object.keys(by_index.ops))]
catalog.release.version := input.version
catalog.release.authors contains author if some author in input.authors
catalog.ship := "lander"

lookup := object.get(teams, ["ops", "roles"], {})
report := [upper(trim_space(input.name)), numbers.range(1, 3), array.slice(input.items, 1, 3)]
