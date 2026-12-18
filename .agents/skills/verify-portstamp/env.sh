# Compatibility shim; the real environment exports live in scripts/env.sh.
# shellcheck source=scripts/env.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/scripts/env.sh"
