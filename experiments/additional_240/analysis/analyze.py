"""Read-only analysis of isolated timing/adaptive CRW experiments.

No simulator is imported or started. Raw input is never changed. Every output
directory must be new. Ratios are computed per seed before any aggregation.
"""
import argparse
import bisect
import csv
from collections import Counter, defaultdict
from decimal import Decimal as D, ROUND_FLOOR
import hashlib
import itertools
import json
from pathlib import Path
import statistics
import time


WINDOWS = {
    'full': (D(10), D(420)),
    'common': (D(42), D(420)),
    'pre': (D(42), D(365)),
    'timing_primary': (D(45), D(360)),
    'post': (D(365), D(420)),
    'settled_post': (D(370), D(420)),
}
STATES = {-1, 0, 1, 2}
ACCEPTED = {'accepted_immediate', 'accepted_matured'}
T975 = {2:12.7062047364,3:4.30265272975,4:3.18244630528,
        5:2.77644510520,6:2.57058183564,7:2.44691184879,
        8:2.36462425101,9:2.30600413520,10:2.2621571628540993}
METRICS = ('sampled_absence_pct', 'event_absence_pct',
           'event_minus_sampled_pct_points')
TRAJECTORY = ('t_raw','traciId','role','edge','lane','routeIndex',
              'lanePos','odometer','speed','x','y','route')
CASE_KEYS = ('family','model','hold','mode','peer_start','interval','timing','adaptive')


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024), b''):
            digest.update(block)
    return digest.hexdigest()


def read_csv(path):
    with Path(path).open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))


def write_csv(path, rows):
    rows = list(rows)
    if not rows:
        return
    keys = list(dict.fromkeys(k for row in rows for k in row))
    with path.open('x', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def stats(values):
    values = [float(v) for v in values if v is not None]
    if not values:
        return dict(n=0,mean=None,median=None,min=None,max=None,
                    sd=None,ci95_low=None,ci95_high=None)
    n = len(values)
    if n > 10:
        raise ValueError('More than ten independent seeds: check hierarchy')
    mean = statistics.mean(values)
    sd = statistics.stdev(values) if n > 1 else None
    half = T975[n]*sd/(n**.5) if n > 1 else None
    return dict(n=n,mean=mean,median=statistics.median(values),
                min=min(values),max=max(values),sd=sd,
                ci95_low=mean-half if half is not None else None,
                ci95_high=mean+half if half is not None else None)


def sim_ms(row):
    """Prefer exact raw simulation ticks; never infer time from ITS fields."""
    if row.get('t_raw') and row.get('scale_exp'):
        seconds = D(row['t_raw'])*(D(10)**int(row['scale_exp']))
    elif row.get('t_us'):
        seconds = D(row['t_us'])/D(1000000)
    else:
        seconds = D(row['t'])
    return int((seconds*1000).to_integral_value(rounding=ROUND_FLOOR))


def validate_source_clock(source_originals, policy_rows):
    """Cross-check actual source creation against an independent Timer audit.

    Middleware has a per-node initial phase in [0,0.1s); nominal sourceStart=5s
    therefore does not imply an actual first request of exactly5000ms.
    Repeated source packets retain old timestamps. Only each source version's
    first creation is compared to its current simulation time.
    """
    if not source_originals or not policy_rows:
        raise ValueError('Source and independent Timer policy audit are required')
    first=source_originals[0]
    first_seconds=D(first['t_raw'])*(D(10)**int(first['scale_exp']))
    if not D(5)<=first_seconds<D('5.1'):
        raise ValueError('First actual source request is outside nominal5s plus middleware phase[0,0.1s)')
    offsets={int(row['current_ms'])-sim_ms(row) for row in policy_rows}
    if len(offsets)!=1:
        raise ValueError('Independent Timer audit has inconsistent ITS/simulation clock offsets')
    offset=next(iter(offsets))
    version_first={}
    for row in source_originals:
        version_first.setdefault((row['reference'],row['detection']),row)
    checked_versions=[]
    for (reference,detection),row in version_first.items():
        expected=offset+sim_ms(row)
        if int(reference)!=expected or int(detection)!=expected:
            raise ValueError('Source version creation timestamps disagree with independent Timer clock')
        checked_versions.append(dict(first_request_s=row['t'],first_request_raw=row['t_raw'],
            simulation_ms=sim_ms(row),reference_ms=reference,detection_ms=detection,
            offset_ms=offset))
    return offset,dict(first_actual_source_s=first_seconds,
        allowed_first_source_window_s=['5','5.1'],independent_policy_clock_rows=len(policy_rows),
        independent_policy_clock_offset_ms=offset,source_version_creation_checks=checked_versions)


def state_at(trace, t, strict=False):
    ts = [r[0] for r in trace]
    at = (bisect.bisect_left(ts,t) if strict else bisect.bisect_right(ts,t))-1
    return trace[at][2] if at >= 0 else -1


def exposure_windows(observations, begin, end):
    """Preserve original left-sample eligibility and crossing clipping."""
    result = []
    for left,right in zip(observations, observations[1:]):
        a,b = D(left['t']),D(right['t'])
        if not b > a:
            raise ValueError('Unordered/duplicate route sample time')
        d0,d1 = D(1500)-D(left['x']),D(1500)-D(right['x'])
        if not (b > begin and a < end and 0 < d0 <= 1000):
            continue
        start,stop = max(a,begin),min(b,end)
        if d1 < 0:
            stop = min(stop,a+(b-a)*d0/(d0-d1))
        if stop > start:
            active = int(left['denm'])
            if active not in (0,1):
                raise ValueError('Invalid warning bit')
            result.append((start,stop,active))
    return result


def integrate(trace, windows):
    """Decimal rectangular-state integration; last same-time record wins."""
    ts = [r[0] for r in trace]
    exposure = sampled = event = D(0)
    clipped_start_mismatches = 0
    for start,end,active in windows:
        pos = bisect.bisect_right(ts,start)-1
        if pos < 0:
            raise ValueError('No explicit state before exposure')
        state,cursor = trace[pos][2],start
        clipped_start_mismatches += int(int(state==0) != active)
        exposure += end-start
        sampled += (end-start)*(1-active)
        pos += 1
        while pos < len(trace) and trace[pos][0] < end:
            t,_,after = trace[pos]
            if state != 0:
                event += t-cursor
            cursor,state = t,after
            pos += 1
        if state != 0:
            event += end-cursor
    if not (0 <= sampled <= exposure and 0 <= event <= exposure):
        raise AssertionError('Invalid integration balance')
    return dict(exposure_vehicle_s=exposure,sampled_absent_vehicle_s=sampled,
                event_absent_vehicle_s=event,
                clipped_start_sample_vs_event_mismatches=clipped_start_mismatches)


def total_metrics(rows):
    result = {k:sum((r[k] for r in rows),D(0)) for k in
              ('exposure_vehicle_s','sampled_absent_vehicle_s','event_absent_vehicle_s')}
    den = result['exposure_vehicle_s']
    result.update(
        sampled_absence_pct=100*result['sampled_absent_vehicle_s']/den if den else None,
        event_absence_pct=100*result['event_absent_vehicle_s']/den if den else None,
        event_minus_sampled_pct_points=100*(result['event_absent_vehicle_s']-result['sampled_absent_vehicle_s'])/den if den else None,
        exposure_nodes=len(rows),
        clipped_start_sample_vs_event_mismatches=sum(r['clipped_start_sample_vs_event_mismatches'] for r in rows))
    return result


def signature(row, receiver=False):
    return tuple(row[k] for k in (('sender' if receiver else 'stationId'),
                                  'originator','sequence','reference','detection'))


def state_episodes(trace, node, end):
    """All NEGATED intervals; expiry/observation end is not ACTIVE recovery."""
    result,start = [],None
    previous = -1
    for t,order,state in trace:
        if t > end:
            break
        if state == 2 and previous != 2:
            start = t
        elif state != 2 and previous == 2 and start is not None:
            result.append(dict(node=node,start_s=start,end_s=t,duration_s=t-start,
                               end_state=state,active_recovery=state==0,right_censored=False))
            start = None
        previous = state
    if start is not None:
        result.append(dict(node=node,start_s=start,end_s=end,duration_s=end-start,
                           end_state=2,active_recovery=False,right_censored=True))
    return result


def run_case(root, case, allow_incomplete=False, phase='main',expected_plan_sha256=None):
    name,seed = case['name'],int(case['seed'])
    directory = root/'raw'/phase/f'{name}-s{seed}'
    raw = directory/'results'
    execution_path = directory/'execution.json'
    execution = json.loads(execution_path.read_text(encoding='utf-8-sig'))
    code = execution.get('exit_code',execution.get('returncode'))
    if code != 0:
        raise ValueError(f'{name}-s{seed}: execution did not exit successfully')
    if not allow_incomplete and execution.get('complete_420') is not True:
        raise ValueError(f'{name}-s{seed}: 420-second completion was not confirmed')
    if expected_plan_sha256 is not None and execution.get('plan_sha256')!=expected_plan_sha256:
        raise ValueError(f'{name}-s{seed}: execution/analysis plan identity mismatch')
    if execution.get('inputs_unchanged') is not True:
        raise ValueError(f'{name}-s{seed}: input immutability was not confirmed')
    for key in ('inputs_unchanged','original_unchanged'):
        if key in execution and execution[key] is not True:
            raise ValueError(f'{name}-s{seed}: failed {key}')
    if 'core_sha256_end' in execution and execution.get('core_sha256') != execution['core_sha256_end']:
        raise ValueError('Execution binary changed')
    consumed = {}
    def checked(path):
        consumed[path.relative_to(root).as_posix()] = sha(path)
        return path
    checked(execution_path)
    observations = read_csv(checked(raw/'routes.csv'))
    cars = defaultdict(list)
    trajectory = hashlib.sha256()
    for row in observations:
        if row['role'] != 'honest' or 'rsu_' in row['module']:
            raise ValueError('Non-honest route observation included')
        cars[row['module']].append(row)
        trajectory.update(('\t'.join(row[k] for k in TRAJECTORY)+'\n').encode())
    if not allow_incomplete and len(cars) != 34:
        raise ValueError(f'Expected 34 honest vehicles, found {len(cars)}')
    if len({r[0]['traciId'] for r in cars.values()}) != len(cars):
        raise ValueError('Duplicate stable vehicle identifier')
    if not observations:
        raise ValueError('No route observations')
    last_route = max(D(r['t']) for r in observations)
    if not allow_incomplete and last_route < D('419.8'):
        raise ValueError('Missing final trajectory horizon')

    source,peer = [],[]
    for path in sorted(raw.glob('profile-*.csv')):
        with path.open(encoding='utf-8-sig',newline='') as stream:
            first = next(csv.DictReader(stream),None)
        if not first or not any(f'.{n}.' in first['module'] for n in ('rsu_source','rsu_peer')):
            continue
        for row in read_csv(checked(path)):
            if row['stage'] != 'send_request':
                continue
            (source if '.rsu_source.' in row['module'] else peer).append(row)
    source.sort(key=lambda r:D(r['t']));peer.sort(key=lambda r:D(r['t']))
    if not source:
        raise ValueError('No source send_request records')
    original = [r for r in source if int(r['termination']) == -1]
    if not original:
        raise ValueError('No nontermination source requests')
    clock_policy=[]
    for path in sorted(raw.glob('attack-policy-*.csv')):
        clock_policy.extend(r for r in read_csv(checked(path)) if r['role']=='peer')
    its_offset,clock_checks=validate_source_clock(original,clock_policy)
    versions = list(dict.fromkeys((r['reference'],r['detection']) for r in original))
    if not allow_incomplete and (len(versions)!=2 or
            int(versions[1][0])-int(versions[0][0]) != 360000 or
            int(versions[1][1])-int(versions[0][1]) != 360000):
        raise ValueError('Expected one same-event update advancing both timestamps by 360000 ms')
    p_requests = [r for r in peer if int(r['termination']) == -1]
    future = [r for r in peer if max(int(r['reference']),int(r['detection'])) > its_offset+sim_ms(r)]
    if future:
        raise ValueError('Peer generated a future timestamp; analyze invalid input separately')
    for r in source+peer:
        if int(r['protocolVersion']) != 2 or int(r['messageID']) != 1:
            raise ValueError('Unexpected PDU/header version')
        if int(r['validityDuration']) != 720:
            raise ValueError('Unexpected validityDuration')

    events,records,first_diag,owners = defaultdict(list),defaultdict(list),{},{}
    actions = set()
    for path in sorted(raw.glob('receiver-*.csv')):
        for order,row in enumerate(read_csv(checked(path))):
            module = row['module']
            if module in owners and owners[module] != path.name:
                raise ValueError('Multiple receiver files for one module: cannot invent record order')
            owners[module] = path.name
            state,active = int(row['state']),int(row['active'])
            if state not in STATES or active != int(state==0):
                raise ValueError('Receiver state/query disagreement')
            t = D(row['t'])
            if events[module] and t < events[module][-1][0]:
                raise ValueError('Receiver records out of order')
            events[module].append((t,order,state));records[module].append(row)
            actions.add((row['originator'],row['sequence']))
            if row['stage']=='diagnostic' and module not in first_diag:
                first_diag[module] = state
    if len(actions) > 1:
        raise ValueError('Multiple action IDs: explicit event filtering required')
    sample_checks = 0
    for module,rows in cars.items():
        trace = events[module]
        first = D(rows[0]['t'])
        if trace and first_diag.get(module) != -1:
            raise ValueError('First pre-reception diagnostic did not confirm empty memory')
        if not trace or trace[0][0] > first:
            trace.insert(0,(first,-1,-1))

        ts = [r[0] for r in trace]
        for row in rows:
            i = bisect.bisect_right(ts,D(row['t']))-1
            if i < 0:
                raise ValueError('Missing initial receiver state')
            sample_checks += int(int(trace[i][2]==0) != int(row['denm']))

    vehicle_rows,seed_rows = [],[]
    for window,(begin,end) in WINDOWS.items():
        per_vehicle = []
        for module,rows in cars.items():
            windows = exposure_windows(rows,begin,end)
            if not windows:
                continue
            item = dict(name=name,seed=seed,window=window,node=module,
                        traciId=rows[0]['traciId'],window_count=len(windows),
                        **integrate(events[module],windows))
            per_vehicle.append(item)
        totals = total_metrics(per_vehicle)
        seed_rows.append(dict(name=name,seed=seed,window=window,**totals))
        vehicle_rows.extend(per_vehicle)

    eligibility,acceptances = [],[]
    for module,rows in cars.items():
        first,last = D(rows[0]['t']),D(rows[-1]['t'])
        eligible = dict(name=name,seed=seed,node=module,traciId=rows[0]['traciId'],
                        first_observed_s=first,last_observed_s=last,
                        observed_before41=first<D(41),observed_before365=first<D(365),
                        on_road_at365=first<=D(365)<last)
        before = [r for r in rows if D(r['t'])<365]
        eligible['approach_before365'] = bool(before and 0<D(1500)-D(before[-1]['x'])<=1000 and first<=365<last)
        eligible['active_before365'] = state_at(events[module],D(365),strict=True)==0
        eligibility.append(eligible)
        for number,p in enumerate(p_requests,1):
            matching = [r for r in records[module] if int(r['termination'])==-1 and signature(r,True)==signature(p)]
            received = [r for r in matching if r['stage']=='diagnostic']
            accepted = [r for r in matching if r['stage'] in ACCEPTED]
            accepts_after = [r for r in records[module] if int(r['termination'])==1 and r['stage'] in ACCEPTED and D(r['t'])>=D(p['t'])]
            acceptances.append(dict(name=name,seed=seed,node=module,traciId=rows[0]['traciId'],
                injection_number=number,injection_generation_s=p['t'],reference=p['reference'],detection=p['detection'],
                received=bool(received),accepted=bool(accepted),
                first_accept_s=accepted[0]['t'] if accepted else None,
                any_later_negation_accepted=bool(accepts_after),
                descriptive_only=True))

    episode_rows=[]
    for module,trace in events.items():
        if module not in cars and '.rsu_probe.' not in module:
            continue
        last = min(D(420),D(cars[module][-1]['t'])) if module in cars else D(420)
        for row in state_episodes(trace,module,last):
            episode_rows.append(dict(name=name,seed=seed,**row,
                                     population='honest_vehicle' if module in cars else 'fixed_RSU'))


    probe_path=raw/'probe.csv'
    probe_last=None
    if probe_path.exists():
        probes=read_csv(checked(probe_path))
        probe_last=max((D(r['t']) for r in probes),default=None)
    requests=[]
    for role,rows in (('source',source),('peer',peer)):
        previous=None
        for index,row in enumerate(rows):
            t=D(row['t'])
            requests.append(dict(name=name,seed=seed,role=role,request_index=index,
                t=row['t'],t_raw=row.get('t_raw'),interval_s=t-previous if previous is not None else None,
                reference=row['reference'],detection=row['detection'],termination=int(row['termination']),
                uper_sha256=hashlib.sha256(bytes.fromhex(row['uper_hex'])).hexdigest()))
            previous=t
    stage_counts=Counter((r['stage'] for rs in records.values() for r in rs))
    mechanism=[]
    for module,rows in records.items():
        if module not in cars and '.rsu_probe.' not in module and '.rsu_peer.' not in module:
            continue
        for row in rows:
            t=D(row['t'])
            if D(40)<=t<D(48):
                focus='initial40_48'
            elif D(364)<=t<D(375):
                focus='update364_375'
            else:
                continue
            mechanism.append(dict(name=name,seed=seed,focus=focus,**row))
    audit=dict(name=name,seed=seed,vehicles=len(cars),trajectory_sha256=trajectory.hexdigest(),
               last_route_s=last_route,probe_last_s=probe_last,
               raw_sample_vs_event_mismatches=sample_checks,
               source_requests=len(source),peer_requests=len(peer),peer_nontermination_requests=len(p_requests),
               peer_negation_requests=sum(int(r['termination'])==1 for r in peer),
               source_versions=versions,inferred_ITS_offset_ms=its_offset,
               clock_origin_checks=clock_checks,
               receiver_stage_counts=dict(stage_counts),files_hashed=consumed)
    return dict(seed_rows=seed_rows,vehicle_rows=vehicle_rows,eligibility=eligibility,
                acceptances=acceptances,episodes=episode_rows,requests=requests,
                mechanism=mechanism,audit=audit)


def summarize(seed_rows,cases):
    by_name={c['name']:c for c in cases}
    grouped=defaultdict(list)
    for row in seed_rows:
        grouped[(row['name'],row['window'])].append(row)
    summary=[]
    for (name,window),rows in grouped.items():
        if len({r['seed'] for r in rows})!=len(rows):
            raise ValueError('Duplicate seed metric')
        for metric in METRICS:
            summary.append(dict(name=name,window=window,metric=metric,
                **{k:by_name[name].get(k) for k in CASE_KEYS},**stats(r[metric] for r in rows)))
    paired=[]
    for left,right in itertools.combinations(sorted(by_name),2):
        a,b=by_name[left],by_name[right]
        same_within_family=a.get('family')==b.get('family') and a.get('model')==b.get('model')
        same_across_model=a.get('model')!=b.get('model') and all(a.get(k)==b.get(k) for k in CASE_KEYS if k!='model')
        if not (same_within_family or same_across_model):
            continue
        for window in WINDOWS:
            la={r['seed']:r for r in grouped.get((left,window),[])}
            rb={r['seed']:r for r in grouped.get((right,window),[])}
            common=sorted(la.keys()&rb.keys())
            for metric in METRICS:
                differences=[rb[q][metric]-la[q][metric] for q in common if la[q][metric] is not None and rb[q][metric] is not None]
                paired.append(dict(left=left,right=right,direction='right-minus-left',
                    family=a.get('family'),window=window,metric=metric,
                    interpretation='individual exploratory paired interval; not simultaneous or equivalence',
                    **stats(differences)))
    return summary,paired


def phase_summaries(seed_rows,cases):
    specs={c['name']:c for c in cases}
    groups=defaultdict(dict)
    for row in seed_rows:
        c=specs[row['name']]
        if c.get('family')!='phase':
            continue
        key=tuple((k,str(c.get(k))) for k in CASE_KEYS if k not in ('peer_start','family'))
        groups[(key,row['seed'],row['window'])][str(c['peer_start'])]=row
    per_seed=[]
    for (key,seed,window),values in groups.items():
        if len(values)!=4:
            continue
        for metric in METRICS:
            v=[r[metric] for r in values.values() if r[metric] is not None]
            if len(v)!=4:
                continue
            per_seed.append(dict(group=json.dumps(dict(key),sort_keys=True),seed=seed,
                window=window,metric=metric,phase_count=4,minimum=min(v),maximum=max(v),
                range=max(v)-min(v),fixed_grid_average=sum(v)/4))
    grouped=defaultdict(list)
    for row in per_seed:
        grouped[(row['group'],row['window'],row['metric'])].append(row)
    summaries=[]
    for (group,window,metric),rows in grouped.items():
        for quantity in ('range','fixed_grid_average'):
            summaries.append(dict(group=group,window=window,metric=metric,quantity=quantity,
                interpretation='four fixed phases aggregated within each seed before n10 summary',
                **stats(r[quantity] for r in rows)))
    return per_seed,summaries


def primary_contrasts(seed_rows):
    """Directions and windows fixed in plan.json, before outcomes are known."""
    lookup={(r['name'],r['seed'],r['window']):r for r in seed_rows}
    specifications=[]
    for model in ('OR','AND'):
        specifications.append((f'timing-{model}-balanced',f'timing-{model}-fixed09',
                               'timing_primary','timing'))
        for hold in ('OFF','T3'):
            specifications.append((f'adapt-{model}-{hold}-adaptive',f'adapt-{model}-{hold}-once',
                                   'post','adaptive'))
    points,summaries=[],[]
    for treatment,control,window,family in specifications:
        differences=[]
        for seed in range(1,11):
            a=lookup.get((treatment,seed,window));b=lookup.get((control,seed,window))
            if a is None or b is None or a['event_absence_pct'] is None or b['event_absence_pct'] is None:
                continue
            difference=a['event_absence_pct']-b['event_absence_pct']
            differences.append(difference)
            points.append(dict(treatment=treatment,control=control,family=family,
                window=window,seed=seed,metric='event_absence_pct',
                direction='treatment-minus-control',difference_pct_points=difference,
                treatment_event_absence_pct=a['event_absence_pct'],control_event_absence_pct=b['event_absence_pct']))
        summaries.append(dict(treatment=treatment,control=control,family=family,
            window=window,metric='event_absence_pct',direction='treatment-minus-control',
            interpretation='prespecified pointwise descriptive interval; not multiplicity-adjusted hypothesis test',
            **stats(differences)))
    return points,summaries


def cohort_summaries(vehicle_rows,eligibility,cases):
    """Fixed-time partition; actual P reception is deliberately not a covariate."""
    specs={c['name']:c for c in cases}
    flags={(r['name'],r['seed'],r['node']):r for r in eligibility}
    groups=defaultdict(list)
    for name,seed in {(r['name'],r['seed']) for r in eligibility}:
        for window in WINDOWS:
            for split in ('fixed41','fixed365'):
                for label in ('existing','later_arrival'):
                    groups[(name,seed,window,split,label)]
    for row in vehicle_rows:
        c=specs[row['name']]
        f=flags[(row['name'],row['seed'],row['node'])]
        for split,key in (('fixed41','observed_before41'),('fixed365','observed_before365')):
            label='existing' if f[key] else 'later_arrival'
            groups[(row['name'],row['seed'],row['window'],split,label)].append(row)
    per_seed=[]
    for (name,seed,window,split,label),rows in sorted(groups.items()):
        per_seed.append(dict(name=name,seed=seed,window=window,split=split,cohort=label,
                            membership='fixed first-observed time, not actual P acceptance',
                            **total_metrics(rows)))
    return per_seed


def self_test():
    trace=[(D(0),0,0),(D('.02'),1,2),(D('.025'),2,0)]
    got=integrate(trace,[(D(0),D('.1'),1)])
    assert got['event_absent_vehicle_s']==D('.005') and got['sampled_absent_vehicle_s']==0
    same=[(D(0),0,0),(D('.02'),1,2),(D('.02'),2,0)]
    assert integrate(same,[(D(0),D('.1'),1)])['event_absent_vehicle_s']==0
    assert state_episodes(trace,'car',D('.1'))[0]['duration_s']==D('.005')
    assert integrate(trace,[(D('.021'),D('.024'),1)])['event_absent_vehicle_s']==D('.003')
    assert stats([1]*10)['n']==10 and stats([1])['ci95_low'] is None
    try:
        stats([1]*40)
    except ValueError:
        pass
    else:
        raise AssertionError('Pseudoreplication guard missing')
    observations=[dict(t='0',x='1499',denm='1'),dict(t='.1',x='1501',denm='0')]
    assert exposure_windows(observations,D(0),D(420))==[(D(0),D('.05'),1)]
    print(json.dumps(dict(status='SELF_TEST_PASS',checks=7)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--phase',choices=('main','pilot'),default='main')
    parser.add_argument('--only',nargs='*')
    parser.add_argument('--allow-incomplete',action='store_true',help='Development/pilot only; never label final complete')
    parser.add_argument('--self-test',action='store_true')
    args=parser.parse_args()
    if args.self_test:
        self_test();return
    if args.root is None or args.output is None:
        parser.error('--root and --output required')
    if args.phase=='pilot' and not args.allow_incomplete:
        parser.error('pilot analysis requires --allow-incomplete; pilots are excluded from main statistics')
    root=args.root.resolve()
    plan_path=(args.plan or root/'plan.json').resolve()
    plan=json.loads(plan_path.read_text(encoding='utf-8-sig'))
    if 'analysis_windows' in plan:
        planned={k:tuple(D(str(v)) for v in limits) for k,limits in plan['analysis_windows'].items()}
        if planned!=WINDOWS:
            raise ValueError('Analysis windows differ from prespecified plan')
    cases=plan['runs']
    if args.only is not None:
        cases=[c for c in cases if c['name'] in args.only]
    if not cases:
        raise ValueError('No selected runs')
    if len({(c['name'],int(c['seed'])) for c in cases})!=len(cases):
        raise ValueError('Duplicate planned name/seed')
    if any(int(c.get('duration_s',420))!=420 for c in cases) and not args.allow_incomplete:
        raise ValueError('Final analysis requires420-second main runs')
    counts=defaultdict(set)
    specifications={}
    for c in cases:
        counts[c['name']].add(int(c['seed']))
        signature=tuple(str(c.get(k)) for k in CASE_KEYS)
        if c['name'] in specifications and specifications[c['name']]!=signature:
            raise ValueError('One condition name contains different planned settings')
        specifications[c['name']]=signature
    if not args.allow_incomplete and any(s!=set(range(1,11)) for s in counts.values()):
        raise ValueError('Every selected final condition requires seeds1..10')
    output=args.output.resolve()
    if output==root or output in root.parents or root/'raw'==output or root/'raw' in output.parents:
        raise ValueError('Output must not replace raw input or root')
    output.mkdir(parents=True,exist_ok=False)
    data=defaultdict(list);audits=[];missing=[]
    started=time.monotonic()
    for index,case in enumerate(cases,1):
        path=root/'raw'/args.phase/f"{case['name']}-s{case['seed']}"/'execution.json'
        if not path.exists() and args.allow_incomplete:
            missing.append(dict(name=case['name'],seed=case['seed']));continue
        local=run_case(root,case,args.allow_incomplete,phase=args.phase,
                       expected_plan_sha256=sha(plan_path))
        audits.append(local.pop('audit'))
        for key,rows in local.items():
            data[key].extend(rows)
        print(json.dumps(dict(completed=index,total=len(cases),name=case['name'],
              seed=case['seed'],elapsed_s=round(time.monotonic()-started,1))),flush=True)
    if not audits:
        raise ValueError('No completed runs to analyze')

    trajectory_groups=defaultdict(set)
    for row in audits:
        trajectory_groups[row['seed']].add(row['trajectory_sha256'])
    if any(len(hashes)!=1 for hashes in trajectory_groups.values()):
        raise ValueError('Same-seed trajectory differs between selected conditions')
    denominator_groups=defaultdict(set)
    for row in data['seed_rows']:
        denominator_groups[(row['seed'],row['window'])].add(row['exposure_vehicle_s'])
    if any(len(v)!=1 for v in denominator_groups.values()):
        raise ValueError('Common observation denominator differs between conditions')
    summaries,paired=summarize(data['seed_rows'],cases)
    phase_rows,phase_summary=phase_summaries(data['seed_rows'],cases)
    primary_points,primary_summary=primary_contrasts(data['seed_rows'])
    cohorts=cohort_summaries(data['vehicle_rows'],data['eligibility'],cases)
    seed_lookup={(r['name'],r['seed'],r['window']):r for r in data['seed_rows']}
    partition_errors=[]
    sum_keys=('exposure_vehicle_s','sampled_absent_vehicle_s','event_absent_vehicle_s')
    for name,seed in {(r['name'],r['seed']) for r in data['seed_rows']}:
        for metric in sum_keys:
            error=(seed_lookup[(name,seed,'common')][metric]
                   -seed_lookup[(name,seed,'pre')][metric]
                   -seed_lookup[(name,seed,'post')][metric])
            partition_errors.append(abs(error))
    cohort_groups=defaultdict(list)
    for row in cohorts:
        cohort_groups[(row['name'],row['seed'],row['window'],row['split'])].append(row)
    for (name,seed,window,split),rows in cohort_groups.items():
        for metric in sum_keys:
            error=sum((r[metric] for r in rows),D(0))-seed_lookup[(name,seed,window)][metric]
            partition_errors.append(abs(error))
    if any(v>D('1e-18') for v in partition_errors):
        raise ValueError('Window/cohort partitions do not reconstruct same numerator and denominator')
    for filename,key in (('seed-metrics.csv','seed_rows'),('vehicle-metrics.csv','vehicle_rows'),
                         ('fixed-time-eligibility.csv','eligibility'),('actual-P-reception-descriptive.csv','acceptances'),
                         ('negated-episodes.csv','episodes'),('send-requests.csv','requests'),
                         ('mechanism-events.csv','mechanism')):
        write_csv(output/filename,data[key])
    write_csv(output/'condition-summary.csv',summaries)
    write_csv(output/'paired-contrasts.csv',paired)
    write_csv(output/'primary-paired-seeds.csv',primary_points)
    write_csv(output/'primary-estimands.csv',primary_summary)
    write_csv(output/'phase-within-seed.csv',phase_rows)
    write_csv(output/'phase-hierarchy-summary.csv',phase_summary)
    write_csv(output/'fixed-time-cohort-metrics.csv',cohorts)
    report=dict(status='PILOT_OR_INCOMPLETE_ANALYSIS' if args.allow_incomplete else 'COMPLETE_PLANNED_ANALYSIS',
        root=str(root),phase=args.phase,plan_sha256=sha(plan_path),analyzer_sha256=sha(Path(__file__)),
        runs=len(audits),missing=missing,windows={k:[str(a),str(b)] for k,(a,b) in WINDOWS.items()},
        same_seed_trajectory_identical=True,same_seed_window_denominators_identical=True,
        max_window_or_cohort_partition_error_vehicle_s=max(partition_errors,default=D(0)),
        raw_sample_vs_event_mismatches=sum(a['raw_sample_vs_event_mismatches'] for a in audits),
        run_audits=audits,
        semantics=dict(independent_unit='seed, n10 per condition; four phases remain repeated fixed conditions',
            event='actual receiver post-record state, including ticks and expiry; last equal-time record wins',
            sample='recorded left warning bit held over exactly original approach intervals; no new path interpolation',
            clipped_start_disagreement='may reflect a real transition after the left sample but before a fixed-window boundary, not a raw sample inconsistency',
            inference='individual symmetric t95 intervals; exploratory contrast family is not simultaneously covered; no equivalence claim',
            cohort='fixed41/fixed365 membership by first route observation; actual P acceptance descriptive only',
            event_completion='raw state completeness is an upstream logging audit; receives are never presumed accepted',
            timing='legacy decimal seconds retained for endpoint comparability; integer raw ticks used for generation-time checks',
            controls='fixed-time existing/new arrival partitions do not use attack acceptance; ACTIVE-at365 flags are descriptive unless common preintervention state is independently verified'))
    (output/'audit-report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2,default=str)+'\n',encoding='utf-8')
    print(json.dumps(dict(status=report['status'],runs=len(audits),output=str(output))),flush=True)


if __name__=='__main__':
    main()
