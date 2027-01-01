package deploy

import data.helpers

default allow := false
allow if helpers.allowed(input.user, data.roles)

echo := input
missing := data.unknown
roles := {role | some role in data.roles[input.user]}
response := http.send({"method": "GET", "url": input.url})
decision := 1
decision := input.other
