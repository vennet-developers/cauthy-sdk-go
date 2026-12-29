#!/bin/sh
# Every check of this repository, on this machine: what is pushed was checked
# here. The same ones are in .github/workflows/ci.yml, which is off unless the
# repository's variable CI_CHECKS is `on`.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# cauthy-sdk-spec at the commit this repository pins, in a folder of its own:
# from the checkout beside this one, or from GitHub.
ref=$(cat internal/spec/testdata/SPEC_COMMIT)
beside=${SPEC_DIR:-$root/../cauthy-sdk-spec}
git -C "$beside" cat-file -e "$ref^{commit}" 2>/dev/null ||
  beside=https://github.com/vennet-developers/cauthy-sdk-spec.git
git clone -q --no-checkout "$beside" "$tmp/spec"
git -C "$tmp/spec" checkout -q "$ref"
export SPEC_DIR="$tmp/spec"

# The newest Go runs everything; the older ones it supports, vet and the tests.
export GOTOOLCHAIN=go1.27.5
make fmt vet lint vulncheck test
for module in . ./examples/acme-crm ./gin ./echo ./fiber; do
  # The adapters need more than 1.24: their fixed dependencies ask for it.
  case $module in
    ./gin | ./echo | ./fiber) versions=1.26.12 ;;
    *) versions="1.24.0 1.26.12" ;;
  esac
  for go in $versions; do
    echo "$module with Go $go"
    (cd "$module" && export GOTOOLCHAIN="go$go" && go vet ./... && go test -race -count=1 ./...)
  done
done

if [ -f go.sum ] || grep -q '^require' go.mod; then
  echo "the core module has a dependency" >&2
  exit 1
fi
if grep -n '^replace' gin/go.mod echo/go.mod fiber/go.mod; then
  echo "an adapter is released against a released core, without replace" >&2
  exit 1
fi
make spec key-reference vectors
REPORT="$tmp/conformance.json" make conformance
