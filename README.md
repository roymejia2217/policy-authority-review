# Policy Authority Review

Read-only verification of Git candidates against independently retained Open Policy Agent (OPA) rules. A candidate cannot change the rules used to evaluate itself.

## Requirements

- Git with a local SHA-1 repository containing both commits.
- Python 3.12 or later (standard library only).
- OPA v1.23.0, official Windows AMD64 or Linux AMD64 static binary. The CLI checks its platform-specific SHA-256 digest.

Download OPA from https://github.com/open-policy-agent/opa/releases/tag/v1.23.0. No installation or network access is performed by the verifier itself.

## Trust model

Use an independently controlled machine or account and an owner-retained full baseline commit SHA. The executable verifier, Git installation, local Git metadata, operating system and OPA binary must be trusted. Fetch the candidate as Git objects into a trusted repository; do not run its scripts, workflows or checkout hooks. Never use a baseline chosen by the candidate. This tool is an acceptance gate, not remote branch protection, a signature system, a sandbox or proof of the truth of unstructured claims.

## Configuration

Place an authority.json file in the baseline (another path can be passed with --config).

- schema_version: 1
- editable_paths: existing regular files that may change.
- new_file_prefixes: directories under which new regular files may be added. Existing files there remain immutable unless explicitly editable.
- policy_paths: trusted Rego and JSON blobs. These and the configuration cannot be changed by the candidate.
- inputs: mapping from input keys to revision (baseline or candidate), path and format (json or text). Baseline input files are protected.
- query: a data rule reference that must return Boolean true. Undefined, false or execution errors deny acceptance.

The examples directory contains an entirely fictional proposal and policy. Copy its contents into a separate disposable Git repository to try the following command, substituting full commit identifiers and trusted paths:

```text
python -I /trusted/authority_review.py --repository /trusted/object-store --baseline BASELINE_SHA --candidate CANDIDATE_SHA --opa /trusted/opa
```

The CLI returns exit code 0 and a small JSON report on acceptance, or exit code 1 on denial or verification failure (2 for CLI usage errors). It does not publish the input or policy result contents. Retain acceptance reports and the trusted baseline outside candidate authority. A new approved baseline is required for policy changes.

## Tests

Set OPA_EXECUTABLE to the verified binary path and run:

```text
python -m unittest discover -s tests -v
```

The test suite uses real temporary Git repositories and OPA. The repository contains no production policy bundles or customer inputs.

## Scope

Initial implementation supports regular UTF-8 text and JSON Git blobs, SHA-1 commit IDs and explicit input paths. Dynamic source resolution, remote enforcement and signed release attestations are outside this initial interface. Repository content is publicly viewable; no license grant is implied by publication.
