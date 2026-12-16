#!/usr/bin/env python3
"""Portable, standard-library-only reanalysis of preserved primary CRW records.

No simulator, compiler, network connection, or cryptographic signing is invoked.
Historical calculation scripts are copied to output/work before path adaptation.
"""
import argparse
import csv
from decimal import Decimal, InvalidOperation
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import time

CODE = Path(__file__).resolve().parent
REPRESENTATIVE = ('AND-OFF-copy', 'OR-T3-copy', 'AND-T3-copy')
SOURCES = ('artery/application/DenService.cc', 'artery/application/DeploymentObserver.cc',
           'artery/application/den/Memory.cc', 'artery/application/den/Memory.h')
TOLERANCE = Decimal('1e-8')


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str) + '\n', encoding='utf-8')


def csv_rows(path):
    with path.open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))


def manifest_path(relative):
    p = PurePosixPath(relative)
    if p.is_absolute() or '..' in p.parts or '\\' in relative or not p.parts or ':' in relative:
        raise ValueError('Unsafe manifest path: ' + relative)
    return p


@lru_cache(maxsize=None)
def resolved_parent(root, relative_parent):
    result = root.joinpath(*PurePosixPath(relative_parent).parts).resolve()
    if result != root and root not in result.parents:
        raise ValueError('Manifest parent escapes input root: ' + relative_parent)
    return result


def safe_path(root, relative):
    p = manifest_path(relative)
    result = resolved_parent(root, p.parent.as_posix()) / p.name


    if result.is_symlink():
        result = result.resolve()
    if root not in result.parents:
        raise ValueError('Manifest path escapes input root: ' + relative)
    return result


def preflight(root, mode, output):

    resolved_parent.cache_clear()
    metadata = ('plan.json', 'frozen-manifest.json', 'primary-results.json',
                'primary-run-metrics.csv', 'package/main-raw-index.json')
    missing = [name for name in metadata if not (root / name).is_file()]
    if missing:
        raise ValueError('Missing required metadata: ' + ', '.join(missing))
    plan = read_json(root / 'plan.json')
    frozen = read_json(root / 'frozen-manifest.json')
    index = read_json(root / 'package/main-raw-index.json')
    reference = read_json(root / 'primary-results.json')
    plan_hash = sha(root / 'plan.json')
    if any(value != plan_hash for value in (frozen['plan_sha256'], index['plan_sha256'], reference['plan_sha256'])):
        raise ValueError('Plan/frozen/index/reference identity chain does not agree')
    records = {}
    by_run = {}
    for archive in index['condition_archives']:
        for row in archive['record_inventory']:
            relative = row['relative_path']
            manifest_path(relative)
            if relative in records:
                raise ValueError('Duplicate raw index record: ' + relative)
            records[relative] = row
            parts = PurePosixPath(relative).parts
            if len(parts) >= 3 and parts[0] == 'main':
                by_run.setdefault(parts[1], []).append(relative)
    cases = [r for r in plan['runs'] if mode == 'full' or r['name'] in REPRESENTATIVE]
    wanted = 320 if mode == 'full' else 30
    identities = {(r['name'], int(r['seed'])) for r in cases}
    if len(cases) != wanted or len(identities) != wanted:
        raise ValueError('Expected exactly %d distinct planned runs' % wanted)
    names = {r['name'] for r in cases}
    if any({s for n, s in identities if n == name} != set(range(1, 11)) for name in names):
        raise ValueError('Every selected condition must contain seeds1--10')
    required = set()
    for case in cases:
        run = '%s-s%s' % (case['name'], case['seed'])
        candidates = by_run.get(run, [])
        basic = {'main/' + run + '/execution.json', 'main/' + run + '/routes.csv'}
        if not basic <= records.keys():
            raise ValueError('Index is missing mandatory run records: ' + run)
        required.update(basic)
        receivers = [p for p in candidates if PurePosixPath(p).name.startswith('receiver-') and p.endswith('.csv')]
        if not receivers:
            raise ValueError('Index has no receiver logs for ' + run)
        required.update(receivers)
        if mode == 'full':
            profiles = [p for p in candidates if PurePosixPath(p).name.startswith('profile-') and p.endswith('.csv')]
            if not profiles or 'main/' + run + '/probe.csv' not in records:
                raise ValueError('Index lacks profile/probe records for legacy summary: ' + run)
            required.update(profiles)
            required.add('main/' + run + '/probe.csv')
            required.update(p for p in candidates if PurePosixPath(p).name.startswith('airtx-') and p.endswith('.csv'))
    if mode == 'full':
        for row in csv_rows(CODE / 'causality/t3-copy-selected-raw-hash-checks.csv'):
            relative = row['relative_path'].replace('\\', '/')
            if relative not in records or records[relative]['sha256'] != row['sha256']:
                raise ValueError('Causal selection manifest does not agree with raw index: ' + relative)
            required.add(relative)
    required_paths = {p: safe_path(root, p) for p in sorted(required)}
    missing = [p for p, path in required_paths.items() if not path.is_file()]
    missing.extend('src/' + name for name in SOURCES if not (root / 'src' / name).is_file())
    missing.extend('inputs/' + name for name in frozen['inputs_sha256'] if not (root / 'inputs' / name).is_file())
    if missing:
        save(output / 'missing-inputs.json', {'status': 'MISSING_REQUIRED_INPUTS', 'files': missing})
        raise ValueError('Missing %d required inputs; see missing-inputs.json. First: %s' % (len(missing), missing[0]))
    verified = []
    for i, relative in enumerate(sorted(required), 1):
        path = required_paths[relative]
        row = records[relative]
        if path.stat().st_size != row['bytes'] or sha(path) != row['sha256']:
            raise ValueError('Raw input size/hash mismatch: ' + relative)
        verified.append({'relative_path': relative, 'bytes': row['bytes'], 'sha256': row['sha256']})
        if i % 1000 == 0:
            print('Verified %d/%d raw files' % (i, len(required)), flush=True)
    source_hashes = {}
    for name in SOURCES:
        actual = sha(root / 'src' / name)
        if actual != frozen['source_sha256'].get(name):
            raise ValueError('Frozen source hash mismatch: ' + name)
        source_hashes[name] = actual
    for name, expected_hash in frozen['inputs_sha256'].items():
        if sha(root / 'inputs' / name) != expected_hash:
            raise ValueError('Frozen configuration hash mismatch: ' + name)
    report = {'status': 'PASS', 'mode': mode, 'runs': len(cases), 'conditions': sorted(names),
              'plan_sha256': plan_hash, 'metadata_sha256': {p: sha(root / p) for p in metadata},
              'raw_files': len(verified), 'raw_bytes': sum(r['bytes'] for r in verified),
              'source_hashes': source_hashes, 'required_raw_inventory': verified,
              'scope': 'All indexed receiver logs for every selected run are required, not merely discovered glob results. Full mode also requires profiles/probes and causal selected security records. No omitted security packet cryptography is re-executed.'}
    save(output / 'preflight.json', report)
    return sorted(names)


def replace_once(path, old, new, changes):
    text = path.read_text(encoding='utf-8')
    if text.count(old) != 1:
        raise ValueError('Unexpected historical source; cannot apply path-only adaptation: ' + str(path))
    path.write_text(text.replace(old, new), encoding='utf-8')
    changes.append({'file': str(path), 'old': old, 'new': new})


def stage(work, root):
    changes = []
    shutil.copytree(CODE / 'measurement', work / 'measurement')
    shutil.copytree(CODE / 'causality', work / 'causality')
    shutil.copy2(CODE / 'portable_legacy_summary.py', work / 'portable_legacy_summary.py')
    replace_once(work / 'measurement/normal-cost-count-check/check_counts.py',
                 "ROOT=Path(os.environ['DENM_EVAL_ROOT'])", 'ROOT=Path(%r)' % str(root), changes)
    replace_once(work / 'causality/trace_t3_copy.py',
                 "ROOT = Path(os.environ['DENM_EVAL_ROOT'])", 'ROOT = Path(%r)' % str(root), changes)
    replace_once(work / 'causality/trace_t3_copy.py',
                 'rel=str(path.relative_to(ROOT))', 'rel=path.relative_to(ROOT).as_posix()', changes)
    return changes


def run_step(output, work, name, script, *arguments):
    command = [sys.executable, '-B', str(script), *map(str, arguments)]
    env = dict(os.environ)
    env['PYTHONUTF8'] = '1'
    log = output / 'logs' / (name + '.log')
    print('Running ' + name, flush=True)
    started = time.monotonic()
    with log.open('w', encoding='utf-8') as stream:
        completed = subprocess.run(command, cwd=work, env=env, stdout=stream, stderr=subprocess.STDOUT, shell=False)
    if completed.returncode:
        tail = '\n'.join(log.read_text(encoding='utf-8', errors='replace').splitlines()[-12:])
        raise RuntimeError('%s failed (%s); see %s\n%s' % (name, completed.returncode, log, tail))
    return {'step': name, 'command': command, 'returncode': 0, 'elapsed_s': time.monotonic() - started,
            'log': log.relative_to(output).as_posix()}


def normalized(value):
    if isinstance(value, str):
        text = value.replace('\\', '/')
        for marker in ('/main/', '/src/'):
            if marker in text:
                return marker[1:] + text.split(marker, 1)[1]
    return value


def compare_value(actual, expected, label):
    if isinstance(actual, bool) or isinstance(expected, bool):
        if actual is not expected:
            raise ValueError('Expected comparison differs: ' + label)
        return
    if isinstance(actual, dict) and isinstance(expected, dict):
        if set(actual) != set(expected):
            raise ValueError('Expected comparison key set differs: ' + label)
        for key in actual:
            if key == 'source_root':
                continue
            compare_value(actual[key], expected[key], label + '/' + str(key))
        return
    if isinstance(actual, list) and isinstance(expected, list):
        if len(actual) != len(expected):
            raise ValueError('Expected comparison length differs: ' + label)
        for i, (a, b) in enumerate(zip(actual, expected)):
            compare_value(a, b, label + '/' + str(i))
        return
    if actual is None or expected is None:
        if actual is not expected:
            raise ValueError('Expected NA differs: ' + label)
        return
    try:
        a, b = Decimal(str(actual)), Decimal(str(expected))
    except (InvalidOperation, ValueError):
        if normalized(actual) != normalized(expected):
            raise ValueError('Expected text differs: ' + label)
    else:
        if not a.is_finite() or not b.is_finite() or abs(a - b) > TOLERANCE:
            raise ValueError('Expected numeric difference exceeds1e-8: ' + label + ': ' + str(actual) + ' vs ' + str(expected))


def compare_csv(actual_path, expected_path, keys, selected_names=None):
    actual, expected = csv_rows(actual_path), csv_rows(expected_path)
    if selected_names is not None:
        expected = [r for r in expected if r.get('name') in selected_names]
    def keyed(rows):
        result = {tuple(r[k] for k in keys): r for r in rows}
        if len(result) != len(rows):
            raise ValueError('Duplicate comparison key: ' + str(actual_path))
        return result
    aa, bb = keyed(actual), keyed(expected)
    compare_value(aa, bb, actual_path.name)
    return {'file': actual_path.name, 'rows': len(actual), 'status': 'PASS'}


def find_expected(expected):
    measurement = expected / 'measurement' if (expected / 'measurement/full320/seed-metrics.csv').is_file() else expected
    if not (measurement / 'full320/seed-metrics.csv').is_file():
        raise ValueError('--expected must contain measurement/full320 or full320 preserved results')
    causality = expected / 'causality'
    if not causality.is_dir() and (expected.parent / 'causality').is_dir():
        causality = expected.parent / 'causality'
    return measurement, causality


def check_expected(work, expected, mode, names):
    em, ec = find_expected(expected)
    wm, wc = work / 'measurement', work / 'causality'
    checks = []
    checks.append(compare_csv(wm / 'full320/seed-metrics.csv', em / 'full320/seed-metrics.csv', ('name', 'seed'), names))
    checks.append(compare_csv(wm / 'full320/vehicle-metrics.csv', em / 'full320/vehicle-metrics.csv', ('name', 'seed', 'traciId'), names))
    actual = read_json(wm / 'full320/condition-summary.json')
    reference = read_json(em / 'full320/condition-summary.json')
    compare_value(actual, {name: reference[name] for name in names}, 'condition-summary')
    checks.append({'file': 'condition-summary.json', 'conditions': len(names), 'status': 'PASS'})
    compare_value(read_json(wm / 'requested-contrasts.json'), read_json(em / 'requested-contrasts.json'), 'requested-contrasts')
    checks.append({'file': 'requested-contrasts.json', 'status': 'PASS'})
    if mode == 'full':
        for relative, keys in (
            ('preinject-cohorts-v2/seed-cohort-counts.csv', ('name', 'seed')),
            ('preinject-cohorts-v2/vehicle-cohorts.csv', ('name', 'seed', 'traciId')),
            ('cohort-impact-v1/seed-cohort-impact.csv', ('name', 'seed', 'cohort')),
            ('normal-cost-count-check/seed-counts.csv', ('name', 'seed')),
        ):
            checks.append(compare_csv(wm / relative, em / relative, keys))
        compare_value(read_json(wm / 'cohort-impact-v1/report.json')['summaries'],
                      read_json(em / 'cohort-impact-v1/report.json')['summaries'], 'cohort-impact summaries')
        compare_value(read_json(wm / 'normal-cost-count-check/report.json')['totals'],
                      read_json(em / 'normal-cost-count-check/report.json')['totals'], 'normal counts')
        for filename, keys in (
            ('t3-copy-run-recomputation.csv', ('seed', 'model')),
            ('t3-copy-affected-vehicles.csv', ('seed', 'vehicle')),
            ('t3-copy-affected-event-integrals.csv', ('seed', 'vehicle')),
            ('t3-copy-first-causal-chains.csv', ('seed', 'vehicle', 'model')),
            ('t3-copy-original-security-gaps.csv', ('seed', 'vehicle', 'model')),
        ):
            checks.append(compare_csv(wc / filename, ec / filename, keys))
        compare_value(read_json(wc / 't3-copy-causal-summary.json'), read_json(ec / 't3-copy-causal-summary.json'), 'causal summary')
        checks.append({'file': 't3-copy-causal-summary.json', 'status': 'PASS'})
        legacy = read_json(work / 'legacy-summary/expected-comparison.json')
        if not legacy.get('match', legacy.get('passed', legacy.get('status') == 'PASS')):
            raise ValueError('Legacy complete-summary expected comparison did not pass')
        checks.append({'file': 'legacy-summary/expected-comparison.json', 'status': 'PASS'})
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path, help='Extracted original-layout input root')
    parser.add_argument('--output', required=True, type=Path, help='A new, nonexistent output directory')
    parser.add_argument('--expected', required=True, type=Path, help='Preserved measurement/causality results root')
    parser.add_argument('--mode', choices=('representative', 'full'), default='representative')
    args = parser.parse_args()
    root, output, expected = args.root.resolve(), args.output.resolve(), args.expected.resolve()
    if not root.is_dir() or not expected.is_dir():
        parser.error('Input and expected roots must exist')
    expected_measurement, expected_causality = find_expected(expected)
    if any(p == output or p in output.parents for p in (root, expected_measurement, expected_causality)):
        parser.error('--output must be outside preserved raw, measurement-reference and causality-reference trees')
    output.mkdir(parents=True, exist_ok=False)
    (output / 'logs').mkdir()
    report = {'status': 'RUNNING', 'mode': args.mode, 'python': sys.version, 'input_root': str(root),
              'expected_root': str(expected), 'output_root': str(output), 'steps': [],
              'scope': 'Preserved primary CRW records only. Erlangen and separate signed boundary tests are outside direct recomputation. No wireless execution is started.'}
    try:
        names = preflight(root, args.mode, output)
        work = output / 'work'
        work.mkdir()
        report['path_only_work_copy_adaptations'] = stage(work, root)
        wm = work / 'measurement'
        def step(name, script, *arguments):
            report['steps'].append(run_step(output, work, name, script, *arguments))
        step('measurement-selftest', wm / 'selftest_measurement.py')
        arguments = ['--root', root, '--output', wm / 'full320']
        if args.mode == 'representative':
            arguments.extend(['--only', *REPRESENTATIVE])
        step('primary-event-and-sampled', wm / 'audit_primary.py', *arguments)
        primary_rows = csv_rows(wm / 'full320/seed-metrics.csv')
        if any(int(r['sample_vs_final_event_state_mismatched_windows']) != 0 for r in primary_rows):
            raise ValueError('Event trace does not reconstruct every recorded approach sample state')
        step('requested-contrasts', wm / 'requested_contrasts.py')
        if args.mode == 'full':
            step('trajectory-equivalence', wm / 'verify_trajectories.py', root, wm / 'full320/trajectory-equivalence.json')
            step('preinject-cohorts', wm / 'audit_preinject_cohort.py', root, wm / 'preinject-cohorts-v2')
            step('cohort-impact', wm / 'cohort_impact.py')
            step('normal-clear-repeat-counts', wm / 'normal-cost-count-check/check_counts.py')
            step('T3-copy-causal-trace', work / 'causality/trace_t3_copy.py')
            step('legacy-original-summary', work / 'portable_legacy_summary.py', '--root', root,
                 '--output', work / 'legacy-summary', '--expected', root / 'primary-results.json')
            step('export-summaries', wm / 'export_summaries.py')
        report['expected_checks'] = check_expected(work, expected, args.mode, names)
        report['status'] = 'PASS'
        report['selected_runs'] = len(primary_rows)
        report['selected_conditions'] = names
        report['all_approach_sample_states_reconstructed'] = True
        (output / 'README.txt').write_text(
            'Reanalysis PASS\nMode: %s; %s preserved runs.\nNo simulator or new signature verification was invoked.\n'
            'Results: work/measurement/full320 contains selected primary event/sample outputs.\n'
            'In representative mode that historical folder name contains30 selected runs, not320.\n'
            'Full mode additionally has cohort, normal cost, causal and original-summary results under work/.\n'
            'preflight.json records complete selected input inventory verification.\n'
            'run-report.json records commands and expected-result checks; logs/ preserves worker output.\n'
            'The symmetric t intervals are individual intervals for seed means, with the manuscript limitations.\n' % (args.mode, len(primary_rows)), encoding='utf-8')
    except Exception as error:
        report['status'] = 'FAIL'
        report['error'] = str(error)
        save(output / 'run-report.json', report)
        print('Reanalysis failed: ' + str(error), file=sys.stderr)
        return 1
    save(output / 'run-report.json', report)
    print(json.dumps({'status': report['status'], 'mode': args.mode, 'runs': report['selected_runs'],
                      'report': str(output / 'run-report.json')}, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
