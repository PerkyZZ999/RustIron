#!/bin/bash
# Item 177: ShellCheck over every tracked shell script outside docs/validation.
# Current scripts (packaging, scripts, lab/dev, lab/host) must pass every check,
# notes included. One-off lab campaign scripts (lab/sNN, lab/pNN) and the
# deferred escrow tools (lab/operator, D-026) must pass at error severity; their
# warnings and notes were reviewed in W1001 and kept as run.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

sc=${SHELLCHECK:-target/tools/shellcheck}
want="version: 0.11.0"
"$sc" --version | grep -qx "$want" || { echo "need ShellCheck 0.11.0 at $sc" >&2; exit 2; }

current=() campaign=()
while IFS= read -r -d '' f; do
    case $f in
        docs/validation/*) continue ;;
        *.sh) ;;
        *) head -n1 -- "$f" | grep -qE '^#!.*[/ ](ba|da|k)?sh( |$)' || continue ;;
    esac
    case $f in
        lab/s[0-9]*/* | lab/p[0-9]*/* | lab/operator/*) campaign+=("$f") ;;
        *) current+=("$f") ;;
    esac
done < <(git ls-files -z)

echo "current=${#current[@]} campaign=${#campaign[@]}"
rc=0
"$sc" -f gcc -- "${current[@]}" || rc=1
# Campaign scripts were piped to guests with bash -s and some have no shebang.
# The public export has no lab folder, so this list can be empty there.
if (( ${#campaign[@]} )); then
    "$sc" -f gcc -S error -s bash -- "${campaign[@]}" || rc=1
fi
exit "$rc"
