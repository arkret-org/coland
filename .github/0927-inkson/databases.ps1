$ErrorActionPreference = 'Stop'
. (Join-Path $env:SUITE_COTEST 'scripts/lib/conformance-prerequisites.ps1')
$options = @{ AdminUrl = $env:SUITE_ADMIN; OutputDirectory = $env:SUITE_ATTEMPT; PostgresToolsDirectory = $env:SUITE_PG_TOOLS }
Assert-ConformanceDatabaseCapacity -AdminUrl $env:SUITE_ADMIN -PostgresToolsDirectory $env:SUITE_PG_TOOLS
$base = New-NativeConformanceDatabase @options -ExpectedDataDirectory $env:SUITE_PG_DATA
$directory = New-ConformanceServiceDatabase @options -Service directory
$migration = Join-Path $env:SUITE_COTEST '../coauth/crates/storage-postgres/migrations/00000000000000_initial/up.sql'
$route = New-ConformanceServiceDatabase @options -Service coauth -Migration $migration
$schema = & $route.Psql -XAt --dbname $route.Url -v ON_ERROR_STOP=1 -c "select count(*) from information_schema.tables where table_schema = 'public' and table_name = 'account_claims'"
if ($LASTEXITCODE -ne 0 -or "$schema" -ne '1') { throw 'Coauth route schema missing after migration' }
[ordered]@{base=$base.Name; directory=$directory.Name; coauth=$route.Name} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $env:SUITE_ATTEMPT 'database-names.json')
