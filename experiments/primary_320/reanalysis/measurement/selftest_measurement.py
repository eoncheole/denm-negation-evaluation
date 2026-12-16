"""Hand-derived verification fixtures; these are not Dutch CRW experiments."""
from decimal import Decimal as D
import json
from pathlib import Path
import independent_measurement as m


def rejects(call):
    try:
        call()
    except ValueError:
        return True
    raise AssertionError('Expected refusal')


def main():
    checks = []
    events = [(D('0'), 0, 0), (D('1.031'), 1, 2), (D('1.036'), 2, 0)]
    result = m.integrate(events, [(D('1'), D('1.1'), 1)])
    assert result['sampled_absent_vehicle_s'] == D('0')
    assert result['event_absent_vehicle_s'] == D('0.005')
    checks.append('5 ms loss missed by 0.1 s sample detected exactly')
    result = m.integrate([(D('0'), 0, 0), (D('1'), 1, 2), (D('1'), 2, 0)], [(D('1'), D('2'), 1)])
    assert result['event_absent_vehicle_s'] == D('0')
    checks.append('same-time ordered transitions have zero artificial duration')
    result = m.integrate([(D('0'), 0, 0), (D('1.05'), 1, -1)], [(D('1'), D('1.1'), 1)])
    assert result['event_absent_vehicle_s'] == D('0.05')
    checks.append('explicit expiry becomes absence at expiry time')
    assert rejects(lambda: m.integrate([(D('2'), 0, 0)], [(D('1'), D('3'), 1)]))
    checks.append('missing initial receiver state refused')
    result = m.integrate([(D('0'), 0, 0), (D('1'), 1, 2)], [(D('0.9'), D('1'), 1)])
    assert result['event_absent_vehicle_s'] == D('0')
    checks.append('right-open endpoint does not count state after observation')
    result = m.integrate([(D('0'), 0, -1), (D('1'), 1, 0)], [(D('0.9'), D('1.1'), 0)])
    assert result['event_absent_vehicle_s'] == D('0.1')
    checks.append('initial missing state and later acquisition separated')
    output = Path(__file__).with_name('selftest-results.json')
    output.write_text(json.dumps({'status': 'passed', 'scope': 'six hand-derived fixtures only; no primary raw input', 'checks': checks}, indent=2) + '\n', encoding='utf-8')
    print(f'{len(checks)} hand-derived fixture checks passed')


if __name__ == '__main__':
    main()
