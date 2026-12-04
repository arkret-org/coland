set -euo pipefail
stage=$1
cd "$JOINT/inkson"
out="$RUNNER_TEMP/0927-receipt"
mapfile -t args < <(jq -er --arg k "$stage" '.[$k].cargo[]' "$out/commands.json")
runner=()
if [[ "$stage" == 119-4 || "$stage" == 119-4a ]]; then runner=(python3 "$JOINT/cotest/scripts/run-native-rust-tests.py"); fi
echo "${runner[*]} ${args[*]}" > "$out/$stage.command"
set +e
"${runner[@]}" "${args[@]}" > "$out/$stage.log" 2>&1
code=$?
set -e
echo "$code" > "$out/$stage.exit-code"
tail -80 "$out/$stage.log"
if (( code )); then exit "$code"; fi
if [[ "$stage" == 119-4 ]]; then grep -E '^test result: ok[.] [1-9][0-9]* passed; 0 failed;' "$out/$stage.log"; fi
if [[ "$stage" == 119-4a ]]; then
  grep -F 'test result: ok. 1 passed; 0 failed;' "$out/$stage.log"
  test "$(sed -nE 's/.*current_index_capacity realms=([0-9]+) .*/\1/p' "$out/$stage.log" | xargs)" = '1 100 1000'
fi
sha256sum -c "$out/manifests.sha256"
