"""Collect public suite results from the libraries already linked into the exact Rust tests."""
import json
import os
from pathlib import Path
import subprocess
import sys

out = Path(sys.argv[1])
events = [json.loads(line) for line in (out / 'build.jsonl').read_text().splitlines()]
runners = ['realm_join_candidate_runner', 'mls_governance_binding_runner', 'relation_structural_realm_runner']
support = Path(__file__).with_suffix('.rs')
argv = ['rustc', '+1.99.0', '--crate-name', 'kat_execution_receipt', '--edition=2024', str(support),
        '-L', 'dependency=target/debug/deps', '-C', 'debuginfo=0', '-o', str(out / 'runner-receipt')]
for runner in runners:
    name = 'cotest_' + runner
    libs = {f for e in events if e.get('reason') == 'compiler-artifact' and e['target']['name'] == name
            for f in e['filenames'] if f.endswith('.rlib')}
    assert len(libs) == 1, (name, libs)
    argv.extend(['--extern', name + '=' + libs.pop()])
for native_dir in sorted({p for e in events if e.get('reason') == 'build-script-executed'
                          for p in e.get('linked_paths', [])}):
    argv.extend(['-L', native_dir])
with (out / 'receipt-build.log').open('w') as log:
    subprocess.run(argv, check=True, stdout=log, stderr=subprocess.STDOUT)
with (out / 'runner-cases.tsv').open('w') as dest, (out / 'runner-errors.log').open('w') as err:
    subprocess.run([str(out / 'runner-receipt')], check=True, stdout=dest, stderr=err)
(out / 'runner-receipt').unlink()
root = Path(os.environ['COTEST_SPEC_ARTIFACTS_ROOT']) / 'fixtures'
suites = {'realm_join': ('realm-join-candidate-locator', [('rejected_additional_members', None),
                       ('rejected_locator_arrays','name'), ('authority_assertion_cases','name'), ('authority_chain_cases','name')], 35),
          'mls_governance': ('mls-governance-binding-closure', [('cases','name')], 5),
          'relation_structural': ('relation-structural-realm', [('cases','case'), ('schema_cases','name')], 7)}
rows = [line.split('\t') for line in (out / 'runner-cases.tsv').read_text().splitlines()]
counts = {}
for suite, (name, fields, count) in suites.items():
    fx = json.loads((root / (name + '-fixture.json')).read_text())
    expected = [item[key] if key else item for field, key in fields for item in fx[field]]
    actual = [(case, int(checks)) for group, case, checks in rows if group==suite]
    assert [case for case, _ in actual]==expected and len(expected)==count, suite
    assert all(checks>0 for _, checks in actual), suite
    counts[suite] = {'cases':len(actual),'assertions':sum(num for _,num in actual)}
(out / 'registered-counts.json').write_text(json.dumps(counts,indent=2)+'\n')
