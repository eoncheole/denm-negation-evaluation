"""Execute an unchanged C++ receiver on independently generated reception traces.

The generator's scenario labels and physical-clearance times are never passed to
the receiver. This is a controlled receiver-level experiment, not a radio run.
"""
from __future__ import annotations
import argparse, collections, csv, datetime, hashlib, json, math, random
import subprocess, time
from pathlib import Path


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()


def save(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2,
                                    allow_nan=False), encoding='utf-8')


def receptions(cfg, interval, loss, seed):
    rng = random.Random(seed)
    times = [cfg['initial_event_s']]
    nominal = cfg['initial_event_s'] + interval
    while nominal < cfg['horizon_s']:

        arrival = round(nominal + rng.uniform(-cfg['bounded_arrival_jitter_s'],
                                             cfg['bounded_arrival_jitter_s']), 9)
        if rng.random() >= loss and arrival < cfg['horizon_s']:
            times.append(arrival)
        nominal += interval
    assert all(a < b for a, b in zip(times, times[1:]))
    return times


def make_trace(cfg, arrivals, scenario, path):

    epoch = datetime.datetime(2004, 1, 1)
    timebase = datetime.datetime(2013, 6, 1, 12, 35, 0)
    base_ms = int((timebase - epoch).total_seconds() * 1000)
    origin, seq, other = 17001, 1, 17002
    original_time = base_ms + round(cfg['initial_event_s'] * 1000)
    records, delivered = [], []
    for t in arrivals:
        if scenario == 'HonestStop' and t >= cfg['honest_clearance_s']:
            continue
        if scenario == 'BurstGap' and cfg['burst_gap_s'][0] <= t < cfg['burst_gap_s'][1]:
            continue
        delivered.append(t)
        records.append((t, 0, f'R {t:.9f} {original_time} {original_time} -1 {origin} '
                        f'{cfg["validity_duration_s"]} 97 1 2 1'))
    if scenario in ('Persistent', 'BurstGap'):
        t = cfg['false_negation_start_s']
        while t <= cfg['false_negation_end_s']:
            detection = base_ms + round(t * 1000)
            records.append((t, 1, f'R {t:.9f} {original_time} {detection} 1 {other} '
                            f'{cfg["validity_duration_s"]} -1 1 2 1'))
            t += cfg['false_negation_period_s']
    elif scenario in ('HonestStop', 'HonestStale'):
        t = cfg['honest_clearance_s'] + cfg['termination_after_clearance_s']
        records.append((t, 1, f'R {t:.9f} {original_time} {base_ms + round(t * 1000)} '
                        f'1 {other} {cfg["validity_duration_s"]} -1 1 2 1'))
    count = round(cfg['horizon_s'] / cfg['processing_period_s'])
    for k in range(count + 1):
        t = round(k * cfg['processing_period_s'], 9)
        records.append((t, 2, f'K {t:.9f}'))
        records.append((t, 3, f'S {t:.9f}'))
    records.sort(key=lambda x: (x[0], x[1]))
    path.write_text(f'N synthetic.receiver {origin} {seq}\n' +
                    '\n'.join(r[2] for r in records) + '\n', encoding='utf-8')
    return delivered


def metrics(cfg, path, scenario):
    rows = collections.defaultdict(list)
    with path.open(newline='') as f:
        for row in csv.DictReader(f):
            rows[int(row['T'])].append(row)
    results = {}
    for threshold, events in rows.items():
        samples = [(float(r['t']), int(r['state']) == 0) for r in events if r['kind'] == 'S']
        clearance = cfg['honest_clearance_s'] if scenario in ('HonestStop', 'HonestStale') else None
        hazard_end = clearance if clearance is not None else cfg['hazard_measurement_end_s']
        exposure = absent = residual = 0.0
        for (a, active), (b, _) in zip(samples, samples[1:]):
            duration = max(0.0, min(b, hazard_end) - max(a, cfg['hazard_measurement_start_s']))
            exposure += duration
            absent += duration * (not active)
            if clearance is not None:
                residual += max(0.0, b - max(a, clearance)) * active
        first_rx = accepted = None
        if clearance is not None:
            for r in events:
                t, kind, term = float(r['t']), r['kind'], int(r['termination'])
                if t >= clearance and kind == 'R' and term >= 0 and first_rx is None:
                    first_rx = t
                admitted = (kind == 'R' and int(r['result']) in (1, 2, 4, 5)) or kind == 'M'
                if t >= clearance and term >= 0 and admitted and accepted is None:
                    accepted = t
        pending_clear_events = 0
        previous_pending = 0
        for row in events:
            pending = int(row['pending'])
            if previous_pending and not pending and row['kind'] == 'R' and int(row['termination']) < 0:
                pending_clear_events += 1
            previous_pending = pending
        results[str(threshold)] = {
            'hazard_exposure_s': exposure,
            'hazard_warning_absent_fraction': absent / exposure,
            'termination_first_received_s': first_rx,
            'termination_accepted_s': accepted,
            'accepted_delay_s': accepted - first_rx if accepted is not None and first_rx is not None else None,
            'nonacceptance_fraction': float(accepted is None) if first_rx is not None else None,
            'residual_active_s': residual if clearance is not None else None,
            'pending_clear_events': pending_clear_events,
            'warning_samples': len(samples),
        }
    assert set(results) == {'0', '1', '2', '3', '5'}
    assert len({v['warning_samples'] for v in results.values()}) == 1
    return results


def observed_activity(path):
    """Read actual nontermination refreshes from the production OFF receiver.

    Equal-time repeated packets may return Ignored while refreshing liveness;
    result==Updated alone is therefore not an activity criterion.
    """
    observed = []
    with path.open(newline='') as stream:
        for row in csv.DictReader(stream):
            if (row['T'] == '0' and row['kind'] == 'R' and int(row['termination']) < 0
                    and int(row['state']) == 0
                    and abs(float(row['last_original']) - float(row['t'])) < 1e-7):
                observed.append(float(row['t']))
    if not observed or any(a >= b for a, b in zip(observed, observed[1:])):
        raise ValueError('missing or unordered measured nontermination activity')
    return observed


def summarize(values):
    values = [v for v in values if v is not None]
    if not values:
        return {'n': 0, 'mean': None, 'lo': None, 'hi': None}
    n, mean = len(values), sum(values) / len(values)


    if n == 10:
        sd = math.sqrt(sum((v - mean) ** 2 for v in values) / (n - 1))
        radius = 2.2621571627409915 * sd / math.sqrt(n)
        return {'n': n, 'mean': mean, 'lo': mean - radius, 'hi': mean + radius}
    return {'n': n, 'mean': mean, 'lo': None, 'hi': None}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--executable', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    cfg = json.loads((here / 'protocol.json').read_text(encoding='utf-8'))
    if set(cfg['calibration_seeds']) & set(cfg['validation_seeds']):
        raise ValueError('calibration and validation seed overlap')
    args.out.mkdir(parents=True, exist_ok=False)
    source_hashes = {p.name: sha(p) for p in [here / 'protocol.json', Path(__file__).resolve()]}
    executable_hash = sha(args.executable)
    save(args.out / 'protocol-frozen.json', {'protocol': cfg, 'sources_sha256': source_hashes,
         'executable': str(args.executable.resolve()), 'executable_sha256': executable_hash,
         'started_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()})
    selections, calibration_cases = [], 0
    started = time.monotonic()
    for interval in cfg['nominal_intervals_s']:
        for loss in cfg['independent_input_loss_probabilities']:
            gaps = []
            for seed in cfg['calibration_seeds']:
                times = receptions(cfg, interval, loss, seed)
                cal = args.out / f'cal-p{interval}-loss{loss}-s{seed}'
                cal.mkdir()
                make_trace(cfg, times, 'Base', cal / 'input.txt')
                subprocess.run([str(args.executable), str(cal / 'input.txt'), str(cal / 'output.csv')], check=True)
                data = metrics(cfg, cal / 'output.csv', 'Base')
                measured_times = observed_activity(cal / 'output.csv')
                if len(measured_times) != len(times) or any(abs(a - b) > 1e-7 for a, b in zip(measured_times, times)):
                    raise ValueError('generated and actual receiver-recognized calibration activity differ')
                gaps.extend(b - a for a, b in zip(measured_times, measured_times[1:]))


                if any(r['hazard_warning_absent_fraction'] != 0 for r in data.values()):
                    raise ValueError('calibration event was not continuously ACTIVE')
                save(cal / 'analysis.json', data)
                calibration_cases += 1
            gaps.sort()
            q95 = gaps[max(0, math.ceil(.95 * len(gaps)) - 1)]
            requirement = q95 + cfg['processing_period_s']
            selected = next((t for t in cfg['threshold_candidates_s'] if t >= requirement), None)
            selections.append({'interval_s': interval, 'loss': loss, 'calibration_gaps': len(gaps),
                               'calibration_gap_p95_s': q95, 'required_s': requirement, 'selected_T_s': selected})

    save(args.out / 'selected-thresholds-before-validation.json', selections)
    all_rows, case_hashes = [], {}
    for selection in selections:
        interval, loss = selection['interval_s'], selection['loss']
        for seed in cfg['validation_seeds']:
            times = receptions(cfg, interval, loss, seed)
            for scenario in cfg['validation_scenarios']:
                case = args.out / f'{scenario}-p{interval}-loss{loss}-s{seed}'
                case.mkdir()
                delivered = make_trace(cfg, times, scenario, case / 'input.txt')
                command = [str(args.executable), str(case / 'input.txt'), str(case / 'output.csv')]
                subprocess.run(command, check=True)
                data = metrics(cfg, case / 'output.csv', scenario)
                save(case / 'analysis.json', {'scenario': scenario, 'seed': seed, 'interval_s': interval,
                     'loss': loss, 'delivered_nontermination_receptions': len(delivered), 'thresholds': data})
                save(case / 'execution.json', {'command': command, 'returncode': 0,
                     'input_sha256': sha(case / 'input.txt'), 'output_sha256': sha(case / 'output.csv')})
                case_hashes[case.name] = {'input': sha(case / 'input.txt'), 'output': sha(case / 'output.csv')}
                for threshold, measured in data.items():
                    all_rows.append({'scenario': scenario, 'seed': seed, 'interval_s': interval, 'loss': loss,
                         'T': int(threshold), 'selected': int(threshold) == selection['selected_T_s'], **measured})
        print(f'held-out complete interval={interval} loss={loss}', flush=True)
    with (args.out / 'seed-metrics.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(all_rows[0]))
        writer.writeheader(); writer.writerows(all_rows)
    groups = collections.defaultdict(list)
    for row in all_rows:
        groups[(row['scenario'], row['interval_s'], row['loss'], row['T'])].append(row)
    summaries = []
    for (scenario, interval, loss, threshold), rows in groups.items():
        assert len(rows) == len(cfg['validation_seeds'])
        for metric in ['hazard_warning_absent_fraction', 'accepted_delay_s', 'nonacceptance_fraction', 'residual_active_s']:
            summaries.append({'scenario': scenario, 'interval_s': interval, 'loss': loss, 'T': threshold,
                              'metric': metric, **summarize([r[metric] for r in rows])})
    with (args.out / 'mean-ci.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(summaries[0])); writer.writeheader(); writer.writerows(summaries)
    unchanged = executable_hash == sha(args.executable) and all(sha(here / name) == value for name, value in source_hashes.items())
    save(args.out / 'completion.json', {'status': 'COMPLETE' if unchanged else 'FAIL',
         'calibration_cases': calibration_cases, 'validation_cases': len(case_hashes),
         'threshold_metric_rows': len(all_rows), 'wall_s': time.monotonic() - started,
         'sources_and_executable_unchanged': unchanged, 'new_wireless_runs': 0,
         'scope': cfg['study_kind'], 'case_hashes': case_hashes})
    if not unchanged:
        raise ValueError('sources or executable changed during experiment')
    print(json.dumps({'calibration_cases': calibration_cases, 'validation_cases': len(case_hashes),
                      'metric_rows': len(all_rows), 'status': 'COMPLETE'}), flush=True)


if __name__ == '__main__':
    main()
