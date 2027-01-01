package shipping

default allow := false

allow if {
    limit := data.limits[input.region]
    fits(input.units, limit)
    input.role in data.roles
    not input.blocked
}

fits(n, bound) if {
    n > 0
    n <= bound
}

default class := "unrated"
class := "priority" if input.units > 100 else := "regular" if input.units >= 1

charge := input.units * input.rate + input.fee - input.discount
same := input.units == input.rate
different := input.units != input.rate
less := input.units < input.rate
ratio := input.units / input.rate
selected := input.items[input.pos]
name := input.name if startswith(input.name, "é")
size := count(input.items)
tags contains tag if some tag in input.items
conflict := input.a
conflict := input.b
range := numbers.range(1, 3)
