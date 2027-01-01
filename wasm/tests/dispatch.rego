package dispatch

default winner := "default"
winner := input.first if input.active else := input.backup if input.recover
winner := input.second if input.other

choose(x) := x if input.active
choose(x) := input.second if input.other
selected := choose(input.first)

settings := [input.name, input.profile["team.id"], data.config.region]
scoped := [before, changed, settings] if {
    before := settings
    changed := settings with input.name as "minor" with input.profile["team.id"] as input.name with data.config.region as "south"
}

inner := [input.name, local] if local := input.name with input.name as "inner"
nested := [inner, changed, input.name] if changed := inner with input as {"name": "outer"}
virtual := [winner, changed, winner] if changed := winner with data.dispatch.winner as false
typed := [is_set(items), items] if items := input.items with input.items as {2, 1}
missing := input.name if input.name with input.name as input.absent

inc(x) := x + 1
twice(x) := inc(inc(x))
redirect := [inc(3), changed, inc(3)] if changed := inc(3) with inc as twice
constant := x if x := inc(input.first) with inc as 7
mock_count := x if x := count(input.name) with count as 12
