#!/usr/bin/env bash
# Self-test of check_dep_gates.sh: the gate must pass on the real workspace
# and must FAIL whenever cargo fails or prints something the gate cannot
# read. Each case runs the gate with a stand-in for `cargo` that misbehaves
# in one way and otherwise forwards to the real cargo.
set -euo pipefail
shopt -s inherit_errexit

here=$(cd "$(dirname "$0")" && pwd)
gate="$here/check_dep_gates.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat >"$work/cargo" <<'FAKE'
#!/usr/bin/env bash
# Stand-in for cargo, steered by FAKE_MODE.
inverse=""
package=""
previous=""
for argument in "$@"; do
    [[ $previous == "-i" ]] && inverse=$argument
    [[ $previous == "-p" ]] && package=$argument
    previous=$argument
done
case "${FAKE_MODE:-}" in
    always-fails)
        echo "error: could not read the lock file" >&2
        exit 101 ;;
    prints-nothing)
        exit 0 ;;
    ambiguous-ring)
        if [[ $inverse == ring ]]; then
            echo "error: There are multiple \`ring\` packages in your project, and the specification \`ring\` is ambiguous." >&2
            exit 101
        fi ;;
    ring-in-graph)
        if [[ $inverse == ring ]]; then
            echo "ring v0.17.14"
            echo "└── rustls v0.23.49"
            exit 0
        fi ;;
    tls-tree-fails)
        if [[ $package == crypt_guard_tls ]]; then
            echo "error: failed to select a version" >&2
            exit 101
        fi ;;
    rustls-with-tls12)
        if [[ $package == crypt_guard_tls && " $* " == *" -f "* ]]; then
            cargo "$@" | sed 's/^\(rustls v[^ ]*\) \[/\1 [tls12,/'
            exit "${PIPESTATUS[0]}"
        fi ;;
    rustls-line-missing)
        if [[ $package == crypt_guard_tls && " $* " == *" -f "* ]]; then
            cargo "$@" | grep -v '^rustls v'
            exit "${PIPESTATUS[0]}"
        fi ;;
    two-rustls-versions)
        if [[ $package == crypt_guard_tls && " $* " == *" -f "* ]]; then
            cargo "$@"
            echo "rustls v0.22.0 [std]"
            exit 0
        fi ;;
    facade-pulls-rustls)
        if [[ $package == crypt_guard ]]; then
            cargo "$@"
            echo "rustls v0.23.49"
            exit 0
        fi ;;
    "") ;;
    *)
        echo "unknown FAKE_MODE ${FAKE_MODE}" >&2
        exit 2 ;;
esac
exec cargo "$@"
FAKE
chmod +x "$work/cargo"

failures=0

expect() {
    local wanted=$1 mode=$2 rc=0
    FAKE_MODE=$mode CARGO_TREE="$work/cargo" "$gate" >"$work/out" 2>"$work/err" || rc=$?
    if [[ $wanted == pass && $rc -eq 0 ]] || [[ $wanted == fail && $rc -ne 0 ]]; then
        echo "ok   [${mode:-real cargo}: gate ${wanted}ed]"
    else
        echo "FAIL [${mode:-real cargo}]: expected the gate to ${wanted}, exit code was $rc" >&2
        sed 's/^/    /' "$work/out" "$work/err" >&2
        failures=$((failures + 1))
    fi
}

expect pass ""
expect fail always-fails
expect fail prints-nothing
expect fail ambiguous-ring
expect fail ring-in-graph
expect fail tls-tree-fails
expect fail rustls-with-tls12
expect fail rustls-line-missing
expect fail two-rustls-versions
expect fail facade-pulls-rustls

if [[ $failures -ne 0 ]]; then
    echo "$failures case(s) failed" >&2
    exit 1
fi
echo "all cases behaved as expected"
