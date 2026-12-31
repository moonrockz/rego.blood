package publish

import data.shared.checks as checks
import data.settings as config

default allow := false

allow if {
    checks.publishable(input.path)
    checks.supported(input.version, config.minimum)
}

# Model a different minimum without changing the real decision.
preview := [before, proposed, after] if {
    before := allow
    proposed := allow with data.settings.minimum as "2.0.0"
    after := allow
}

message := $"Publish {input.path} at {input.version}: {allow}"
