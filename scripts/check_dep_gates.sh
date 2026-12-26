#!/usr/bin/env bash
# Enforce that transport dependencies only appear behind their features.
#
#   crypt_guard (default)           must not pull hyper, http, tower or tokio
#   crypt_guard --features service  must not pull hyper or http
#   crypt_guard (any lane)          must not pull the TLS stack of
#                                   crypt_guard_tls (rustls, aws-lc-rs, ...)
#   crypt_guard_tls (default)       must not pull tokio, and must not switch
#                                   on TLS 1.2 support in rustls
#   whole workspace                 must contain neither ring nor openssl
#
# Every check fails closed: if cargo itself fails, or prints a tree that
# does not contain the package that was asked for, the check fails. "No
# forbidden line found" is only accepted for output that was really produced.
set -euo pipefail
# Without this a failure inside $(...) would not stop a function that runs
# in a command substitution itself (bash 4.4 or newer).
shopt -s inherit_errexit

# CARGO_TREE can name another program for the self-test of this script.
CARGO_TREE=${CARGO_TREE:-cargo}

fail() {
    echo "FAIL [$1]: $2" >&2
    exit 1
}

# raw_tree <label> <package> [cargo tree options]: the normal-edge tree of
# one package, one "name vX.Y.Z ..." line per node. Aborts if cargo fails or
# if the package itself is not in the output.
raw_tree() {
    local label=$1 package=$2 out
    shift 2
    if ! out=$("$CARGO_TREE" tree -p "$package" -e normal --prefix none "$@"); then
        fail "$label" "cargo tree failed"
    fi
    if ! grep -q "^${package} v" <<<"$out"; then
        fail "$label" "cargo tree printed no line for ${package}"
    fi
    printf '%s\n' "$out"
}

# names <label> <package> [options]: the sorted package names of that tree.
names() {
    local out
    out=$(raw_tree "$@") || exit 1
    awk '{print $1}' <<<"$out" | sort -u
}

check() {
    local label=$1 pattern=$2
    shift 2
    local all hits
    all=$(names "$label" crypt_guard "$@") || exit 1
    hits=$(grep -E "^(${pattern})$" <<<"$all" || true)
    if [[ -n "$hits" ]]; then
        echo "FAIL [$label]: forbidden dependencies:" >&2
        echo "$hits" | sed 's/^/  - /' >&2
        return 1
    fi
    echo "ok   [$label]"
}

transport='hyper|hyper-util|http|http-body|http-body-util|bytes|tower|tower-service|tower-layer|tokio'
check "default" "$transport"
check "no-default + legacy-pqclean" "$transport" --no-default-features --features legacy-pqclean
check "service" 'hyper|hyper-util|http|http-body|http-body-util|bytes' --features service

# The hyper feature must actually bring in the bridge.
all=$(names "hyper" crypt_guard --features hyper)
if ! grep -qx 'hyper-util' <<<"$all"; then
    fail "hyper" "hyper-util missing"
fi
echo "ok   [hyper]"

# crypt_guard_tls is the one crate with a C dependency (aws-lc-rs, see
# docs/decisions/DEC-102). It is not a facade feature, so no facade build may
# contain its TLS stack.
tls_stack='rustls|rustls-webpki|rustls-pki-types|aws-lc-rs|aws-lc-sys|tokio-rustls'
check "default: no TLS stack" "$tls_stack"
check "all features: no TLS stack" "$tls_stack" --all-features

all=$(names "tls default: no tokio" crypt_guard_tls)
hits=$(grep -E '^(tokio|tokio-rustls|tokio-util|mio)$' <<<"$all" || true)
if [[ -n "$hits" ]]; then
    echo "FAIL [tls default: no tokio]: forbidden dependencies:" >&2
    echo "$hits" | sed 's/^/  - /' >&2
    exit 1
fi
echo "ok   [tls default: no tokio]"

all=$(names "tls tokio" crypt_guard_tls --features tokio)
if ! grep -qx 'tokio-rustls' <<<"$all"; then
    fail "tls tokio" "tokio-rustls missing"
fi
echo "ok   [tls tokio]"

# The library itself never enables TLS 1.2 in rustls (the test build does,
# on purpose, to have a TLS 1.2-only peer; dev-dependencies are not part of
# the normal-edge tree checked here). The check needs exactly one rustls
# line with a feature list: no line, or two rustls versions, is a failure,
# not a pass.
label="tls: rustls without tls12"
all=$(raw_tree "$label" crypt_guard_tls --all-features -f '{p} [{f}]')
rustls_lines=$(grep -E '^rustls v' <<<"$all" | sed 's/ (\*)$//' | sort -u || true)
if [[ $(grep -c . <<<"$rustls_lines" || true) -ne 1 ]]; then
    fail "$label" "expected exactly one rustls line, got: ${rustls_lines:-none}"
fi
if ! grep -Eq '\[[^]]*\]$' <<<"$rustls_lines"; then
    fail "$label" "the rustls line has no feature list: $rustls_lines"
fi
if ! grep -Eq '[[,]std[],]' <<<"$rustls_lines"; then
    fail "$label" "the feature list of rustls is not readable: $rustls_lines"
fi
if grep -Eq '[[,]tls12[],]' <<<"$rustls_lines"; then
    fail "$label" "rustls is built with tls12"
fi
echo "ok   [$label]"

# ring and openssl may appear in Cargo.lock as optional dependencies of other
# crates, but never in a build graph, on any target, with any feature.
#
# `cargo tree -i <package>` has exactly two outcomes that mean "not in the
# build graph": it succeeds and prints nothing (the package is only locked),
# or it fails with "did not match any packages" (not even locked). Anything
# else (the package is printed, an ambiguous specification because two
# versions are locked, any other cargo error) fails the check.
errors=$(mktemp)
trap 'rm -f "$errors"' EXIT
for banned in ring openssl openssl-sys; do
    label="workspace: no $banned"
    rc=0
    hits=$("$CARGO_TREE" tree --workspace --all-features --target all -i "$banned" 2>"$errors") || rc=$?
    if [[ $rc -eq 0 ]]; then
        if [[ -n "$hits" ]]; then
            echo "$hits" | head -20 >&2
            fail "$label" "$banned is in the build graph"
        fi
    elif ! grep -q "package ID specification \`$banned\` did not match any packages" "$errors"; then
        cat "$errors" >&2
        fail "$label" "cargo tree failed (exit $rc) for another reason than an unknown package"
    fi
    echo "ok   [$label]"
done
