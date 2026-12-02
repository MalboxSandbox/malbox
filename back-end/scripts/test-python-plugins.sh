#!/usr/bin/env bash
# Run the example Python plugins' tests in uv environments like the ones
# `malbox daemon plugin install` creates for [runtime.python]: the SDK wheel
# plus the plugin's requirements.txt, on a uv-managed Python that satisfies
# its requires_python.
#
#   scripts/test-python-plugins.sh WHEEL_DIR [PLUGIN...]
#
# WHEEL_DIR holds malbox_plugin_sdk-*-abi3-*.whl (from `maturin build`).
# PLUGIN defaults to every example plugin declaring [runtime.python].
set -euo pipefail

wheel_dir=${1:?usage: $0 WHEEL_DIR [PLUGIN...]}
shift
backend=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

unset PYTHONPATH PYTHONHOME VIRTUAL_ENV
export UV_PYTHON_PREFERENCE=${UV_PYTHON_PREFERENCE:-only-managed}
export PYTHONDONTWRITEBYTECODE=1

shopt -s nullglob
wheels=("$wheel_dir"/malbox_plugin_sdk-*-abi3-*.whl)
((${#wheels[@]})) || { echo "no malbox_plugin_sdk abi3 wheel in $wheel_dir" >&2; exit 1; }

plugins=("$@")
if ((${#plugins[@]} == 0)); then
    for manifest in "$backend"/examples/plugins/*/plugin.toml; do
        grep -q '^\[runtime\.python\]' "$manifest" && plugins+=("$(basename "$(dirname "$manifest")")")
    done
fi

for plugin in "${plugins[@]}"; do
    dir=$backend/examples/plugins/$plugin
    requires=$(sed -n 's/^requires_python = "\(.*\)"/\1/p' "$dir/plugin.toml")
    env=$(mktemp -d)
    trap 'rm -rf "$env"' EXIT
    echo "== $plugin (Python ${requires:->=3.10})"
    uv venv -q --python "${requires:->=3.10}" "$env"
    reqs=()
    [[ -f $dir/requirements.txt ]] && reqs=(-r "$dir/requirements.txt")
    uv pip install -q --python "$env/bin/python" "${wheels[-1]}" pytest "${reqs[@]}"
    (cd "$dir" && "$env/bin/python" -m pytest -q -p no:cacheprovider tests)
    rm -rf "$env"
    trap - EXIT
done
