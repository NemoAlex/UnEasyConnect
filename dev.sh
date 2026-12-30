#!/bin/sh
set -eu

cd "$(dirname "$0")/desktop"
module=github.com/nsgo-dev/nsgo
go mod download "$module"
src=$(go list -m -f '{{.Dir}}' "$module")

# Build with NSGo's own dependencies, including when desktop/go.mod selects a fork.
cli="$PWD/../bin/nsgo"
mkdir -p ../bin
go build -C "$src" -mod=readonly -o "$cli" ./cmd/nsgo
exec "$cli" dev -hot-reload "$@"
