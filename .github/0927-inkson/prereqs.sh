set -euo pipefail
out="$RUNNER_TEMP/0927-receipt"
tools="$GITHUB_WORKSPACE/.github/0927-inkson"
exec > >(tee "$out/prereqs.log") 2>&1
media="$RUNNER_TEMP/inkson-media-env"
touch "$media"
/usr/bin/python3.12 "$JOINT/cotest/scripts/prepare-native-media-runtime.py" --runner-temp "$RUNNER_TEMP" --github-env "$media"
set -a
source "$media"
set +a
"$COLAND_TEST_SFU_PYTHON" -m pip install --only-binary=:all: -c "$tools/rtc-constraints.txt" livekit-api==2.0.1
"$COLAND_TEST_SFU_PYTHON" "$tools/check-probe.py" > "$out/rtc-runtime.json"
diff <(jq -S . "$tools/tools-verified.json") <(jq -S . "$out/rtc-runtime.json")
cat "$media" >> "$GITHUB_ENV"
pg=$(docker run -d -e POSTGRES_PASSWORD=inkson-ci -p 127.0.0.1::5432 postgres:18-alpine -c max_connections=256 -c max_locks_per_transaction=1024)
port=$(docker inspect -f '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}' "$pg")
base="postgresql://postgres:inkson-ci@127.0.0.1:$port"
export SUITE_ADMIN="$base/postgres" SUITE_ATTEMPT="$out" SUITE_COTEST="$JOINT/cotest" SUITE_PG_TOOLS="$(dirname "$(command -v psql)")"
for i in {1..60}; do if psql "$SUITE_ADMIN" -Atc 'select 1' >/dev/null 2>&1; then break; fi; sleep 1; done
export SUITE_PG_DATA=$(psql "$SUITE_ADMIN" -Atc 'show data_directory')
psql "$SUITE_ADMIN" -Atc 'select version()' > "$out/postgres-version.txt"
docker inspect -f '{{.Image}}' "$pg" > "$out/postgres-image.txt"
pwsh -NoProfile -File "$tools/databases.ps1"
for key in DATABASE_URL COLAND_TEST_DATABASE_URL COAUTH_TEST_DATABASE_URL COTEST_COLAND_DATABASE_URL COTEST_COAUTH_DATABASE_URL COTEST_FLORIA_DATABASE_URL COTEST_FLAGON_DATABASE_URL; do echo "$key=$base/$(jq -r .base "$out/database-names.json")" >> "$GITHUB_ENV"; done
echo "COTEST_COAUTH_ROUTE_DATABASE_URL=$base/$(jq -r .coauth "$out/database-names.json")" >> "$GITHUB_ENV"
echo "FLAGON_DATABASE_URL=$base/$(jq -r .directory "$out/database-names.json")" >> "$GITHUB_ENV"
echo "COTEST_SUT_MODE=process" >> "$GITHUB_ENV"
echo "COTEST_SUT_MANIFEST=$JOINT/coland/Cargo.toml" >> "$GITHUB_ENV"
mkdir -p "$RUNNER_TEMP/inkson-services" "$RUNNER_TEMP/inkson-artifacts"
echo "COTEST_SERVICE_LOG_DIR=$RUNNER_TEMP/inkson-services" >> "$GITHUB_ENV"
echo "COTEST_ARTIFACT_DIR=$RUNNER_TEMP/inkson-artifacts" >> "$GITHUB_ENV"
cd "$JOINT/coland"
cargo build --locked -j2 -p coland --features conformance-harness --bin coland --bin coland-keystore-snapshot
cd "$JOINT/coauth"
cargo build --locked -j2 --bin coauth --features cedar
cd "$JOINT/floria"
cargo build --locked -j2 --bin floria
cd "$JOINT/flagon"
cargo build --locked -j2 --bin server
while read -r key name; do
  path="$CARGO_TARGET_DIR/debug/$name"
  test -x "$path"
  sha256sum "$path" >> "$out/products.sha256"
  echo "$key=$path" >> "$GITHUB_ENV"
done <<'PRODUCTS'
COLAND_BIN coland
COLAND_KEYSTORE_SNAPSHOT_BIN coland-keystore-snapshot
COAUTH_BIN coauth
FLORIA_BIN floria
FLAGON_BIN server
PRODUCTS
