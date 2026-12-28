#!/bin/sh
# Run from any directory. Limit discovery to source trees so local packages
# and experiments in dist/ do not affect the result.
set -eu
cd "$(dirname "$0")/.."

check_module() {
    go vet -mod=readonly "$@"
    go test -mod=readonly -count=1 "$@"
    go test -mod=readonly -race -count=1 "$@"
}

python3 -B -m unittest discover -s tools
node --check website/download.js
node --check website/flow.js
node --check website/demos.js
node --test tools/flow.test.cjs

check_module ./cmd/... ./internal/...
(cd desktop && check_module ./...)
