"""Compare event-time and sampled availability over supplied exposure windows.

This does not simulate receiver decisions or infer missing receiver events.
All times are parsed as decimal seconds, without binary float rounding.
Run per seed/model/policy; conditions must not be pooled into one input.
"""
import argparse
import bisect
import csv
from decimal import Decimal
import hashlib
import json
from pathlib import Path

D = Decimal
VALID_STATES = {-1, 0, 1, 2}


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def load_events(path):
    grouped = {}
    with Path(path).open(encoding='utf-8-sig', newline='') as handle:
        for row_number, row in enumerate(csv.DictReader(handle), 2):
            node, t, order, state = row['node'], D(row['t']), int(row['order']), int(row['state'])
            if not t.is_finite() or state not in VALID_STATES:
                raise ValueError(f'Invalid event at row {row_number}')
            events = grouped.setdefault(node, [])
            if events and (t < events[-1][0] or (t == events[-1][0] and order <= events[-1][1])):
                raise ValueError(f'Unordered events for {node}, row {row_number}')
            events.append((t, order, state))
    return grouped


def load_windows(path):
    grouped = {}
    with Path(path).open(encoding='utf-8-sig', newline='') as handle:
        for row_number, row in enumerate(csv.DictReader(handle), 2):
            node, start, end, active = row['node'], D(row['start']), D(row['end']), int(row['sampled_active'])
            if not start.is_finite() or not end.is_finite() or end <= start or active not in (0, 1):
                raise ValueError(f'Invalid exposure window at row {row_number}')
            windows = grouped.setdefault(node, [])
            if windows and start < windows[-1][1]:
                raise ValueError(f'Overlapping or unordered exposure windows for {node}, row {row_number}')
            windows.append((start, end, active))
    return grouped


def integrate(events, windows):
    """Exact rectangular-state integration, final ordered event at equal time wins.

    Every window is [start, end). The recorded sampled_active applies over its
    entire supplied window for the original sampled numerator. Event integration
    changes state at every event time. Missing/CANCELLED/NEGATED count as absent.
    A known receiver state must precede or coincide with the first window.
    """
    times = [e[0] for e in events]
    exposure = sampled_absent = event_absent = D(0)
    sample_vs_final_same_time_mismatches = 0
    for start, end, sampled_active in windows:
        i = bisect.bisect_right(times, start) - 1
        if i < 0:
            raise ValueError('No explicit receiver state at or before exposure start')
        state = events[i][2]
        if int(state == 0) != sampled_active:
            sample_vs_final_same_time_mismatches += 1
        exposure += end - start
        sampled_absent += (end - start) * (1 - sampled_active)
        cursor = start
        i += 1
        while i < len(events) and events[i][0] < end:
            t, _, next_state = events[i]
            if state != 0:
                event_absent += t - cursor
            cursor, state = t, next_state
            i += 1
        if state != 0:
            event_absent += end - cursor
    if not D(0) <= event_absent <= exposure or not D(0) <= sampled_absent <= exposure:
        raise AssertionError('Invalid duration balance')
    return {
        'exposure_vehicle_s': exposure,
        'sampled_absent_vehicle_s': sampled_absent,
        'event_absent_vehicle_s': event_absent,
        'event_minus_sampled_vehicle_s': event_absent - sampled_absent,
        'sample_vs_final_event_state_mismatched_windows': sample_vs_final_same_time_mismatches,
    }


def analyze(events, windows):
    rows = []
    for node, node_windows in windows.items():
        if node not in events:
            raise ValueError(f'Missing receiver trace for exposure node {node}')
        row = integrate(events[node], node_windows)
        rows.append({'node': node, **row, 'window_count': len(node_windows)})
    if not rows:
        raise ValueError('No exposure windows')
    keys = ('exposure_vehicle_s', 'sampled_absent_vehicle_s', 'event_absent_vehicle_s', 'event_minus_sampled_vehicle_s')
    totals = {key: sum((r[key] for r in rows), D(0)) for key in keys}
    totals['sampled_absence_pct'] = 100 * totals['sampled_absent_vehicle_s'] / totals['exposure_vehicle_s']
    totals['event_absence_pct'] = 100 * totals['event_absent_vehicle_s'] / totals['exposure_vehicle_s']
    totals['event_minus_sampled_pct_points'] = totals['event_absence_pct'] - totals['sampled_absence_pct']
    totals['exposure_nodes'] = len(rows)
    totals['sample_vs_final_event_state_mismatched_windows'] = sum(r['sample_vs_final_event_state_mismatched_windows'] for r in rows)
    return rows, totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--events', required=True, type=Path)
    parser.add_argument('--windows', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path, help='A new output directory')
    args = parser.parse_args()
    rows, totals = analyze(load_events(args.events), load_windows(args.windows))
    args.output.mkdir(parents=True, exist_ok=False)
    with (args.output / 'per-node.csv').open('x', encoding='utf-8', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    report = {
        'status': 'normalized_input_integrated_not_simulated',
        'inputs': {str(path.resolve()): file_hash(path) for path in (args.events, args.windows)},
        'units': 'seconds, vehicle-seconds, percentages; same exposure for both metrics',
        'preconditions': [
            'Input is one seed/model/policy/case.',
            'Events preserve receiver record order and include initial state, expiry/ticks and every state change.',
            'Windows exactly reproduce the existing observed approach denominator and endpoint clipping.',
            'Fixed receiver RSU, source and attacker are excluded by the window exporter.',
            'No state or path is inferred across missing event records; event completeness is an upstream audit responsibility.',
            'Point samples can precede later same-time events; mismatches are reported, not silently changed.',
        ],
        'totals': totals,
    }
    (args.output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
