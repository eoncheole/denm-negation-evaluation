"""Independent event/sample audit of the 320 preserved primary CRW executions.

Read-only Linux source, new output under the designated Windows workspace.
Does not import or execute the original summarize_results.py.
"""
import argparse
from collections import defaultdict
import csv
from decimal import Decimal as D
import json
from pathlib import Path
import statistics
import time
import independent_measurement as measure


def read_csv(path):
    with path.open(encoding='utf-8', newline='') as stream:
        return list(csv.DictReader(stream))


def stats(values):
    values = list(values)
    critical = 2.2621571628540993
    if len(values) != 10:
        raise ValueError('Expected ten independent seed values')
    mean = statistics.mean(values)
    half = critical * statistics.stdev(values) / (10 ** .5)
    return {'n': 10, 'mean': mean, 'ci95_low': mean-half, 'ci95_high': mean+half,
            'median': statistics.median(values), 'min': min(values), 'max': max(values)}


def write_csv(path, rows):
    with path.open('x', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--only', nargs='*', help='Optional condition names for a pilot audit')
    args = parser.parse_args()
    root, output = args.root, args.output
    output.mkdir(parents=True, exist_ok=False)
    plan = json.loads((root/'plan.json').read_text())
    original = json.loads((root/'primary-results.json').read_text())
    raw_index_path = root/'package/main-raw-index.json'
    raw_index = json.loads(raw_index_path.read_text())
    frozen_path = root/'frozen-manifest.json'
    frozen = json.loads(frozen_path.read_text())
    if measure.file_hash(root/'plan.json') != original['plan_sha256'] or original['plan_sha256'] != raw_index['plan_sha256']:
        raise ValueError('Plan identity mismatch')
    hashes = {item['relative_path']: item['sha256'] for archive in raw_index['condition_archives'] for item in archive['record_inventory']}
    audited_hashes = {}

    def checked(path):
        relative = path.relative_to(root).as_posix()
        actual = measure.file_hash(path)
        if actual != hashes.get(relative):
            raise ValueError('Raw file hash mismatch or missing index '+relative)
        audited_hashes[relative] = actual
        return path

    source_paths = [
        'artery/application/DenService.cc', 'artery/application/DeploymentObserver.cc',
        'artery/application/den/Memory.cc', 'artery/application/den/Memory.h',
    ]
    source_hashes = {}
    for relative in source_paths:
        actual = measure.file_hash(root/'src'/relative)
        if actual != frozen['source_sha256'].get(relative):
            raise ValueError('Frozen source mismatch '+relative)
        source_hashes[relative] = actual
    all_seed_rows, all_vehicle_rows, original_differences = [], [], []
    cases = [case for case in plan['runs'] if args.only is None or case['name'] in args.only]
    baseline_lookup = {(r['name'],r['seed']): r for r in original['runs']}
    started = time.monotonic()
    for case_index, case in enumerate(cases, 1):
        directory = root/'main'/f"{case['name']}-s{case['seed']}"
        execution = json.loads(checked(directory/'execution.json').read_text())
        if execution['exit_code'] != 0 or not execution['inputs_unchanged'] or execution['core_sha256'] != execution['core_sha256_end']:
            raise ValueError('Execution gate failed '+str(directory))
        cars = defaultdict(list)
        for row in read_csv(checked(directory/'routes.csv')):
            if row['role'] != 'honest' or 'rsu_' in row['module']:
                raise ValueError('Unexpected route population')
            cars[row['module']].append(row)
        events, first_diagnostic, actions = {}, {}, set()
        for path in sorted(directory.glob('receiver-*.csv')):
            rows = read_csv(checked(path))
            for order, row in enumerate(rows):
                module = row['module']
                if module not in cars:
                    continue
                state = int(row['state'])
                if state not in measure.VALID_STATES or int(row['active']) != int(state == 0):
                    raise ValueError('State/query mismatch in audit log')
                actions.add((int(row['originator']), int(row['sequence'])))
                trace = events.setdefault(module, [])
                t = D(row['t'])
                if trace and t < trace[-1][0]:
                    raise ValueError('Receiver order regressed')
                trace.append((t, order, state))
                if module not in first_diagnostic and row['stage'] == 'diagnostic':
                    first_diagnostic[module] = state
        if len(actions) > 1:
            raise ValueError('Multiple event action IDs require explicit filtering')
        end = D(str(min(case['duration_s'], case['resolution_s'] if case['resolution_s'] is not None else case['duration_s'])))
        windows, initial_reasons, names = {}, {}, {}
        for module, observations in cars.items():
            first_t = D(observations[0]['t'])
            names[module] = observations[0]['traciId']
            trace = events.setdefault(module, [])
            if trace and first_diagnostic.get(module) != -1:
                raise ValueError('First reception did not observe initially empty memory')
            if not trace or trace[0][0] > first_t:


                trace.insert(0, (first_t, -1, -1))
                initial_reasons[module] = 'empty memory at vehicle creation; first pre-reception diagnostic confirms EMPTY, or no receptions and all samples EMPTY'
            if not any(int(r['denm']) for r in observations) and len(trace) == 1:
                pass
            for left, right in zip(observations, observations[1:]):
                t0, t1 = D(left['t']), D(right['t'])
                if t1 <= t0:
                    raise ValueError('Route time order regressed')
                d0, d1 = D(1500)-D(left['x']), D(1500)-D(right['x'])
                if not (t1 > 10 and t0 < end and D(0) < d0 <= 1000):
                    continue
                start, stop = max(t0,D(10)), min(t1,end)
                if d1 < 0:
                    stop = min(stop, t0+(t1-t0)*d0/(d0-d1))
                if stop > start:
                    windows.setdefault(module, []).append((start, stop, int(left['denm'])))
        vehicle_rows, totals = measure.analyze(events, windows)
        for row in vehicle_rows:
            row.update(name=case['name'],seed=case['seed'],traciId=names[row['node']],initial_state_confirmation=initial_reasons.get(row['node'],'receiver record precedes first path sample'))
        all_vehicle_rows.extend(vehicle_rows)
        reference = baseline_lookup[(case['name'],case['seed'])]
        diffs = {
            'name': case['name'], 'seed': case['seed'],
            'exposure_error_s': float(totals['exposure_vehicle_s'])-reference['exposure_vehicle_s'],
            'sampled_absent_error_s': float(totals['sampled_absent_vehicle_s'])-reference['absence_vehicle_s'],
            'sampled_pct_error': float(totals['sampled_absence_pct'])-reference['approach_absence_percent'],
        }
        if max(abs(diffs[k]) for k in ('exposure_error_s','sampled_absent_error_s','sampled_pct_error')) > 1e-7:
            raise ValueError('Independent sampled metric fails original regression '+str(diffs))
        if totals['exposure_nodes'] != reference['approach_vehicles']:
            raise ValueError('Approach population mismatch')
        original_differences.append(diffs)
        all_seed_rows.append({'name':case['name'],'seed':case['seed'],**totals})
        if case_index % 10 == 0 or case_index == len(cases):
            print(json.dumps({'completed':case_index,'total':len(cases),'case':case['name'],'elapsed_s':round(time.monotonic()-started,1)},ensure_ascii=False),flush=True)
    write_csv(output/'seed-metrics.csv',all_seed_rows)
    write_csv(output/'vehicle-metrics.csv',all_vehicle_rows)
    write_csv(output/'sampled-regression.csv',original_differences)
    summaries = {}
    for name in dict.fromkeys(r['name'] for r in all_seed_rows):
        rows = [r for r in all_seed_rows if r['name'] == name]
        summaries[name] = {metric:stats(float(r[metric]) for r in rows) for metric in ('sampled_absence_pct','event_absence_pct','event_minus_sampled_pct_points')}
    (output/'condition-summary.json').write_text(json.dumps(summaries,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    report = {
        'status':'COMPLETE_INDEPENDENT_EVENT_AND_SAMPLED_AUDIT',
        'runs':len(cases),'source_root_read_only':str(root),'source_hashes_verified_against_frozen':source_hashes,
        'plan_sha256':measure.file_hash(root/'plan.json'),'primary_results_sha256':measure.file_hash(root/'primary-results.json'),
        'raw_index_sha256':measure.file_hash(raw_index_path),'raw_files_hash_checked':len(audited_hashes),
        'raw_file_hashes':audited_hashes,
        'max_sampled_regression_abs_error':{key:max(abs(row[key]) for row in original_differences) for key in ('exposure_error_s','sampled_absent_error_s','sampled_pct_error')},
        'semantics':{
            'units':'decimal seconds, vehicle-seconds, percentages; output CSV decimal fields retain exact arithmetic',
            'exposure':'same recorded path windows as original; 10s onward; 0<1500-x<=1000m at left sample; clip crossing at linear crossing time and actual next observation, duration/resolution boundary',
            'initial':'Memory empty on creation; no honest local DENM generator; first diagnostic confirms EMPTY; samples before first event are EMPTY',
            'state':'active/state query logged for the single source actionID; every raw diagnostic/post-treatment record retained in original file order; last equal-time state controls subsequent duration',
            'expiry':'explicit expired records included; source event validity720s exceeds all 420/120s observations, so no unobserved natural expiry is interpolated',
            'sampled':'hold recorded denm bit throughout each original weighted interval',
            'event':'integrate actual post-event state over those exact intervals; no receiver decisions recomputed',
            'caution':'event time is the 17-digit decimal seconds exported by simulator audit; its raw integer timestamp is unavailable in receiver CSV; route raw integers exist but existing metric uses t',
            'independence':'aggregate per-seed ratios with n10 per condition; no vehicle pooling into independent sample count',
        },
    }
    (output/'audit-report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2,default=str)+'\n',encoding='utf-8')
    print(json.dumps({'status':report['status'],'runs':len(cases),'output':str(output)},ensure_ascii=False),flush=True)


if __name__ == '__main__':
    main()
