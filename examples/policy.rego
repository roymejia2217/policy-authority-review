package example

import rego.v1

default allow := false

allow if {
    input.proposal.steps == ["plan", "build", "verify"]
}
