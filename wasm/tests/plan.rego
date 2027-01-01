package plan

# SOURCE_MARKER should disappear during policy compilation.
# METADATA
# title: Release gate
title := rego.metadata.rule().title

default level := "low"
level := "high" if input.score > 80 else := "mid" if input.score >= 40

double(n) := n * 2
positive if every n in input.items { n > 0 }
by_id[k] := v if some k, v in input.labels
tags contains t if some t in input.tags

summary := result if {
    some owner
    [owner, owner] = input.pair
    not input.blocked
    preview := level with input.score as 99
    result := {
        "title": title,
        "owner": owner,
        "doubled": [double(n) | some n in input.items],
        "index": {k: v | some k, v in by_id},
        "distinct": count(tags),
        "level": level,
        "preview": preview,
        "positive": positive,
        "large": 9007199254740993 == 9007199254740992,
    }
}
