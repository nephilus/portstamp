#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
source "$here/env.sh"
exec python3 -B "$here/verify.py" --root "$root" teardown "$@"
