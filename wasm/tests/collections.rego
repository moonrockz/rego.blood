package collections

default approved := false
approved if {
    some row in input.rows
    row.active
    some role in row.roles
    role in data.allowed
}

default safe := false
safe if every k, v in input.limits {
    is_string(k)
    v >= 0
}

default covered := false
covered if every row in input.rows {
    some role in row.roles
    role in data.allowed
}

even := [double | some n in input.items; n % 2 == 0; double := n * 2]
unique := {n | some n in input.items}
lookup := {k: v | some k, v in input.limits}
by_name[row.name] := row.active if some row in input.rows
by_name[name] := true if some name in input.extra
active contains name if some name in input.extra
active contains row.name if {
    some row in input.rows
    row.active
}

report := {
    "pairs": [[row.name, role] | some row in input.rows; some role in row.roles],
    "roles": [{r | some r in row.roles} | some row in input.rows],
    "counts": {row.name: count(row.roles) | some row in input.rows},
    "seen": count(active),
}

role_for(row) := row.name if row.active
owners := [role_for(row) | some row in input.rows]
built := [input.value, {"sub": input.value}, {input.value, 42}, {input.key: input.value}]
typed := [is_set(unique), is_array(unique), unique == input.items, unique == {1, 2}]
filtered := [x | some x in unique; x != null]
single := n if some n in input.items
indexed := [input.items[i] | some i; input.items[i] != null]
