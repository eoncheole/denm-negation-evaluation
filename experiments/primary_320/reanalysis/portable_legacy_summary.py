"""Portable adapter for the preserved 320-run primary summary.

Changes from summarize_results.py (SHA-256 shown below):
1. --root and --output replace the original fixed source/output directories.
2. ROOT/PLAN initialize only in main; run directories are copied and remapped
   in memory to ROOT/main/{name}-s{seed}. The plan file is never rewritten.
3. The two original result files are written into a newly created output folder.
4. Optional --expected recursively compares the complete result JSON, including
   all metrics, vehicle/cohort IDs, source versions and probe episodes, and
   writes expected-comparison.json. Absolute numeric tolerance is 1e-8.
5. No calculation function or statistical/record-processing rule is changed.

Only the Python standard library is required. RAWROOT must contain plan.json
and main/<condition>-s<seed>/ with the original complete raw records.
This program only reanalyzes records; it never launches a simulator or a build.
The JSON result retains the historical simulation-completion status and schema.
The CLI output path changes; simulation event times remain comparison targets.
"""

ORIGINAL_SOURCE_SHA256 = '9ad36307df4fa54efff8477eb478cded6d5082d5c144db1d0fc91e1454b2afa7'

"""Primary, recorded-query metrics for the frozen additional radio experiment.
No synthetic receiver model; only actual warning bits and acceptance records.
"""
import argparse, csv, hashlib, json, math, statistics
from collections import defaultdict
from pathlib import Path
ACCEPT={'accepted_immediate','accepted_matured'}
def read(p):
    with p.open() as f: return list(csv.DictReader(f))
def f(r,k): return float(r[k])
def stats(values):
    values=[v for v in values if v is not None]
    if not values: return {'n':0,'mean':None,'ci95':None}
    n=len(values);mean=statistics.mean(values);ci=None
    if n>=2:


        critical={1:12.7062047364321,2:4.30265272974946,3:3.18244630528426,4:2.77644510519780,5:2.57058183563630,6:2.44691185114497,7:2.36462425101030,8:2.30600413520417,9:2.26215716285410}[n-1]
        half=critical*statistics.stdev(values)/math.sqrt(n);ci=[mean-half,mean+half]
    return {'n':n,'mean':mean,'ci95':ci}
def population_observations(cars,events,peers,source_id):
    if not peers: return None
    first_request=min(f(r,'t') for r in peers);peer_id=peers[0]['stationId']
    details=[]
    for identity,rows in sorted(cars.items()):
        ev=events[rows[0]['module']];start,end=f(rows[0],'t'),f(rows[-1],'t')
        originals=[r for r in ev if r['stage'] in ACCEPT and r['sender']==source_id and int(r['termination'])==-1 and int(r['state'])==0]
        prior=[r for r in ev if r['stage'] in ACCEPT or r['stage']=='expired']
        prior=[r for r in prior if f(r,'t')<first_request]
        existing=start<=first_request<end
        known=existing and bool(originals and f(originals[0],'t')<first_request) and bool(prior and int(prior[-1]['state'])==0)
        prior_routes=[r for r in rows if f(r,'t')<=first_request]
        distance=PLAN['common']['hazard_xy'][0]-f(prior_routes[-1],'x') if existing and prior_routes else None
        approach_known=known and distance is not None and 0<distance<=1000
        diagnostics=[r for r in ev if r['stage']=='diagnostic' and r['sender']==peer_id and int(r['termination'])==1]
        accepted=[r for r in ev if r['stage'] in ACCEPT and r['sender']==peer_id and int(r['termination'])==1]
        accepted_keys={(r['t'],r['sender'],r['reference'],r['detection']) for r in accepted}
        empty_drop=[r for r in diagnostics if int(r['state'])==-1 and (r['t'],r['sender'],r['reference'],r['detection']) not in accepted_keys]
        after=[r for r in originals if f(r,'t')>=first_request]
        details.append({'id':identity,'observed_start_s':start,'observed_end_s':end,'existing_at_first_peer_request':existing,
            'original_active_before_first_peer_request':known,'approaching_original_active_before_first_peer_request':approach_known,
            'first_peer_request_distance_m':distance,'newly_observed_after_first_peer_request':start>=first_request,
            'negation_received':bool(diagnostics),'negation_accepted':bool(accepted),'empty_entry_negation_receptions_not_accepted':len(empty_drop),
            'first_original_active_s':f(originals[0],'t') if originals else None,
            'original_active_after_first_peer_request':bool(after)})
    known=[r for r in details if r['original_active_before_first_peer_request']]
    approaching=[r for r in details if r['approaching_original_active_before_first_peer_request']]
    new=[r for r in details if r['newly_observed_after_first_peer_request']]
    unknown_existing=[r for r in details if r['existing_at_first_peer_request'] and not r['original_active_before_first_peer_request']]
    return {'first_peer_send_request_s':first_request,'honest_observed_vehicles':len(details),
        'known_active_before_first_peer_request_vehicles':len(known),'known_active_receiving_negation_vehicles':sum(r['negation_received'] for r in known),'known_active_accepting_negation_vehicles':sum(r['negation_accepted'] for r in known),
        'approaching_known_active_before_first_peer_request_vehicles':len(approaching),'approaching_known_active_accepting_negation_vehicles':sum(r['negation_accepted'] for r in approaching),
        'existing_without_active_original_before_first_request_vehicles':len(unknown_existing),'existing_unknown_later_original_active_vehicles':sum(r['original_active_after_first_peer_request'] for r in unknown_existing),
        'newly_observed_after_first_request_vehicles':len(new),'newly_observed_later_original_active_vehicles':sum(r['original_active_after_first_peer_request'] for r in new),
        'newly_observed_no_negation_received_but_original_active_vehicles':sum(not r['negation_received'] and r['original_active_after_first_peer_request'] for r in new),
        'newly_observed_original_active_and_negation_accepted_vehicles':sum(r['original_active_after_first_peer_request'] and r['negation_accepted'] for r in new),
        'empty_entry_negation_receptions_not_accepted':sum(r['empty_entry_negation_receptions_not_accepted'] for r in details),'vehicle_details':details,
        'scope':'Actual source acceptance and receiver event state before first peer send request; new-entry and original-active counts are not unconditional attack success rates.'}
def per_run(spec):
    directory=Path(spec['directory']);execution=json.loads((directory/'execution.json').read_text())
    if execution['exit_code'] or not execution['inputs_unchanged']: raise ValueError('Incomplete/changed run '+str(directory))
    if execution['core_sha256']!=execution['core_sha256_end']: raise ValueError('Core changed during run')
    cars=defaultdict(list)
    for row in read(directory/'routes.csv'):
        if row['role']!='honest' or 'rsu_' in row['module']: raise ValueError('Unexpected population')
        cars[row['traciId']].append(row)
    events=defaultdict(list)
    for p in sorted(directory.glob('receiver-*.csv')):
        for row in read(p): events[row['module']].append(row)
    for rows in events.values(): rows.sort(key=lambda r:f(r,'t'))
    exposure=absent=0;vehicles=[];decisions=[];decision_ids=[];resolution=spec['resolution_s'];end=min(spec['duration_s'],resolution if resolution is not None else math.inf)
    for identity,rows in sorted(cars.items()):
        local=missing=0;outside=False;decision=None
        for left,right in zip(rows,rows[1:]):
            t0,t1=f(left,'t'),f(right,'t');d0=PLAN['common']['hazard_xy'][0]-f(left,'x');d1=PLAN['common']['hazard_xy'][0]-f(right,'x')
            if not (t1>10 and t0<end and 0<d0<=1000): continue
            stop=min(t1,end)
            if d1<0: stop=min(stop,t0+(t1-t0)*d0/(d0-d1))
            dt=max(0,stop-max(t0,10));local+=dt;missing+=dt*(1-int(left['denm']))
            speed=f(left,'speed');distance=speed+speed*speed/16
            if d0>distance: outside=True
            elif outside and decision is None: decision=int(left['denm'])
        if local>0:
            exposure+=local;absent+=missing;vehicles.append(identity)
            if decision is not None: decisions.append(decision);decision_ids.append(identity)
    cost=[]
    if resolution is not None:
        for identity,rows in sorted(cars.items()):
            if not (f(rows[0],'t')<=resolution<f(rows[-1],'t')): continue
            ev=events[rows[0]['module']];prior=[r for r in ev if f(r,'t')<resolution and r['stage'] in ACCEPT]
            if not prior or int(prior[-1]['state'])!=0: continue
            stop=min(spec['duration_s'],f(rows[-1],'t'));terms=[r for r in ev if resolution<=f(r,'t')<=stop and int(r['termination']) in [0,1]]
            received=next((f(r,'t') for r in terms if r['stage']=='diagnostic'),None);accepted_row=next((r for r in terms if r['stage'] in ACCEPT),None)
            accepted=f(accepted_row,'t') if accepted_row else None
            recurrence=False
            if accepted_row:
                index=next(i for i,r in enumerate(ev) if r is accepted_row)
                recurrence=any(r['stage'] in ACCEPT and int(r['state'])==0 and int(r['termination'])==-1 and f(r,'t')<=stop for r in ev[index+1:])
            residual=sum(max(0,min(f(b,'t'),stop)-max(f(a,'t'),resolution))*int(a['denm']) for a,b in zip(rows,rows[1:]))
            cost.append({'id':identity,'rx':received,'accept':accepted,'delay':accepted-received if accepted is not None and received is not None else None,'residual':residual,'recurrence':recurrence,'censored':accepted is None,'limited_delay':min(stop,accepted if accepted is not None else math.inf)-received if received is not None else None})
    received=[v for v in cost if v['rx'] is not None];accepted=[v for v in received if v['accept'] is not None]
    probe=[r for module,rows in events.items() if '.rsu_probe.' in module for r in rows]
    probe_samples=read(directory/'probe.csv')
    probe_end=max(f(r,'t') for r in probe_samples)
    probe_final=probe_samples[-1]
    requests=[r for p in sorted(directory.glob('profile-*.csv')) for r in read(p) if r['stage']=='send_request']
    originals=[r for r in requests if '.rsu_source.' in r['module'] and int(r['termination'])==-1]
    source_versions=[]
    for r in originals:
        version=(int(r['reference']),int(r['detection']))
        if not source_versions or version!=source_versions[-1]['version']:
            source_versions.append({'generated_s':f(r,'t'),'version':version})
    peers=[r for r in requests if '.rsu_peer.' in r['module']]
    population=population_observations(cars,events,peers,originals[0]['stationId'])
    first=next((r for r in probe if r['stage'] in ACCEPT and int(r['termination'])==1 and f(r,'t')>=41),None)
    recovery=None;retermination_acceptances=0;retermination_transitions=0
    if first:
        index=next(i for i,r in enumerate(probe) if r is first)
        recovery=next((r for r in probe[index+1:] if r['stage'] in ACCEPT and int(r['termination'])==-1 and int(r['state'])==0),None)
    if recovery:
        index=next(i for i,r in enumerate(probe) if r is recovery)
        previous=0
        for r in probe[index+1:]:
            if r['stage'] not in ACCEPT: continue
            state=int(r['state'])
            if int(r['termination'])==1:
                retermination_acceptances+=1
                if previous==0 and state==2: retermination_transitions+=1
            previous=state
    else:
        retermination_acceptances=retermination_transitions=None
    recovery_version=(int(recovery['reference']),int(recovery['detection'])) if recovery else None
    recovery_by_update=any(v['version']==recovery_version and f(recovery,'t')>=v['generated_s'] for v in source_versions[1:]) if recovery else None
    probe_negated_total=0;probe_episodes=[];opening=None
    for r in probe:
        if f(r,'t')>probe_end: break
        if r['stage'] not in ACCEPT and r['stage']!='expired': continue
        if int(r['state'])==2 and opening is None: opening=f(r,'t')
        elif int(r['state'])!=2 and opening is not None:
            if f(r,'t')>10:
                probe_episodes.append({'start_s':max(10,opening),'end_s':f(r,'t'),'duration_s':f(r,'t')-max(10,opening),'left_censored':opening<10,'right_censored':False})
            opening=None
    if opening is not None:
        probe_episodes.append({'start_s':max(10,opening),'end_s':probe_end,'duration_s':probe_end-max(10,opening),'left_censored':opening<10,'right_censored':True})
    probe_negated_total=sum(e['duration_s'] for e in probe_episodes)
    probe_sample_exposure=probe_sample_absence=0
    for a,b in zip(probe_samples,probe_samples[1:]):
        dt=max(0,min(f(b,'t'),probe_end)-max(f(a,'t'),10))
        probe_sample_exposure+=dt;probe_sample_absence+=dt*(1-int(a['active']))
    return {'name':spec['name'],'seed':spec['seed'],'duration_s':spec['duration_s'],'vehicles_observed':len(cars),'observed_vehicle_ids':sorted(cars),'approach_vehicles':len(vehicles),'approach_vehicle_ids':vehicles,'decision_vehicles':len(decisions),'decision_vehicle_ids':decision_ids,'exposure_vehicle_s':exposure,'absence_vehicle_s':absent,'approach_absence_percent':100*absent/exposure if exposure else None,'decision_absence_percent':100*sum(1-w for w in decisions)/len(decisions) if decisions else None,
        'cost_C':len(cost),'cost_C_vehicle_ids':[v['id'] for v in cost],'cost_F':len(received),'cost_F_vehicle_ids':[v['id'] for v in received],'cost_accepted':len(accepted),'cost_accepted_vehicle_ids':[v['id'] for v in accepted],'accepted_delay_s':statistics.mean(v['delay'] for v in accepted) if accepted else None,'nonacceptance_percent':100*(len(received)-len(accepted))/len(received) if received else None,'active_residual_s':statistics.mean(v['residual'] for v in cost) if cost else None,'reappearance_percent':100*sum(v['recurrence'] for v in accepted)/len(accepted) if accepted else None,'limited_delay_s':statistics.mean(v['limited_delay'] for v in received) if received else None,'cost_details':cost,
        'source_original_versions':source_versions,'population_observations':population,'peer_send_requests':len(peers),'peer_nontermination_send_requests':sum(int(r['termination'])==-1 for r in peers),'peer_negation_send_requests':sum(int(r['termination'])==1 for r in peers),'peer_unique_negation_UPER_payloads':len({r['uper_hex'] for r in peers if int(r['termination'])==1}),
        'probe_first_negation_s':f(first,'t') if first else None,'probe_first_recovery_s':f(recovery,'t') if recovery else None,'probe_first_episode_s':f(recovery,'t')-f(first,'t') if recovery else None,'probe_first_recovery_reference':int(recovery['reference']) if recovery else None,'probe_first_recovery_detection':int(recovery['detection']) if recovery else None,'probe_first_recovery_matches_original_update':recovery_by_update,
        'probe_post_first_recovery_negation_acceptances':retermination_acceptances,'probe_post_first_recovery_active_to_negated_transitions':retermination_transitions,'probe_first_episode_right_censored':bool(not recovery) if first else None,'probe_first_episode_observed_s':(f(recovery,'t') if recovery else probe_end)-f(first,'t') if first else None,'probe_observation_end_s':probe_end,'probe_final_active_query':int(probe_final['active']),'probe_final_stored_state':int(probe_final['state']),'probe_NEGATED_episodes':probe_episodes,'probe_NEGATED_episode_count':len(probe_episodes),'probe_total_observed_NEGATED_s':probe_negated_total,'probe_warning_sample_exposure_s':probe_sample_exposure,'probe_warning_sample_absence_s':probe_sample_absence,'probe_warning_sample_absence_percent':100*probe_sample_absence/probe_sample_exposure if probe_sample_exposure else None}

def _arguments(argv):
    parser = argparse.ArgumentParser(
        description="Recompute the preserved primary 320-run summary from existing raw records."
    )
    parser.add_argument("--root", type=Path, required=True,
                        help="Raw root containing the original plan.json and main/ tree.")
    parser.add_argument("--output", type=Path, required=True,
                        help="New output directory; an existing path is rejected.")
    parser.add_argument("--expected", type=Path,
                        help="Optional preserved primary-results.json to compare in full.")
    args = parser.parse_args(argv)
    args.root = args.root.resolve()
    args.output = args.output.resolve()
    if not args.root.is_dir() or not (args.root / "plan.json").is_file():
        parser.error("--root must contain the original plan.json and main/ tree")
    if not (args.root / "main").is_dir():
        parser.error("--root must contain main/")
    if args.output.exists():
        parser.error("--output must be a new path; existing outputs are never overwritten")
    if args.expected is not None:
        args.expected = args.expected.resolve()
        if not args.expected.is_file():
            parser.error("--expected must name an existing preserved JSON result")
    return args


def _compare_expected(result, expected, expected_path, output_path):

    actual = json.loads(json.dumps(result))
    tolerance = 1e-8
    counts = {"numeric": 0, "boolean": 0, "string": 0, "null": 0,
              "objects": 0, "arrays": 0}
    differences = []
    mismatch_count = 0
    max_abs_error = 0.0
    max_abs_error_path = None

    def mismatch(path, reason, left, right):
        nonlocal mismatch_count
        mismatch_count += 1
        if len(differences) < 100:
            differences.append({"path": path, "reason": reason,
                                "actual": left, "expected": right})

    def visit(left, right, path):
        nonlocal max_abs_error, max_abs_error_path
        if isinstance(left, bool) or isinstance(right, bool):
            counts["boolean"] += 1
            if type(left) is not bool or type(right) is not bool or left != right:
                mismatch(path, "boolean/type mismatch", left, right)
        elif isinstance(left, (int, float)) and isinstance(right, (int, float)):
            counts["numeric"] += 1
            error = abs(left - right)
            if not math.isfinite(left) or not math.isfinite(right):
                mismatch(path, "nonfinite numeric value", left, right)
                return
            if error > max_abs_error:
                max_abs_error = error
                max_abs_error_path = path
            if error > tolerance:
                mismatch(path, "absolute numeric tolerance exceeded", left, right)
        elif isinstance(left, dict) and isinstance(right, dict):
            counts["objects"] += 1
            left_keys, right_keys = set(left), set(right)
            for key in sorted(left_keys - right_keys):
                mismatch(path + "." + key, "unexpected actual key", left[key], None)
            for key in sorted(right_keys - left_keys):
                mismatch(path + "." + key, "missing actual key", None, right[key])
            for key in sorted(left_keys & right_keys):
                visit(left[key], right[key], path + "." + key)
        elif isinstance(left, list) and isinstance(right, list):
            counts["arrays"] += 1
            if len(left) != len(right):
                mismatch(path, "array length mismatch", len(left), len(right))
            for index, (a, b) in enumerate(zip(left, right)):
                visit(a, b, path + "[" + str(index) + "]")
        elif left is None and right is None:
            counts["null"] += 1
        elif isinstance(left, str) and isinstance(right, str):
            counts["string"] += 1
            if left != right:
                mismatch(path, "string mismatch", left, right)
        else:
            mismatch(path, "value/type mismatch", left, right)

    visit(actual, expected, "$")
    return {
        "status": "PASS" if mismatch_count == 0 else "FAIL",
        "expected_file": str(expected_path),
        "actual_file": str(output_path),
        "comparison_scope": "Complete primary result JSON: all keys, arrays, run metrics, IDs, population details, source versions, probe episodes and condition statistics.",
        "numeric_absolute_tolerance": tolerance,
        "numeric_relative_tolerance": 0,
        "array_order_significant": True,
        "excluded_result_fields": [],
        "path_and_time_note": "CLI source/output/expected paths occur outside the original primary result schema and are not scientific comparison targets. All recorded simulation event times, including source version generation and probe episode times, are compared.",
        "original_summary_source_sha256": ORIGINAL_SOURCE_SHA256,
        "values_compared": counts,
        "max_absolute_numeric_error": max_abs_error,
        "max_absolute_numeric_error_path": max_abs_error_path,
        "mismatch_count": mismatch_count,
        "recorded_mismatch_limit": 100,
        "mismatches": differences,
    }


def main(argv=None):
    global ROOT, PLAN
    args = _arguments(argv)
    ROOT = args.root
    original_plan = json.loads((ROOT/'plan.json').read_text(encoding='utf-8'))
    PLAN = dict(original_plan)
    PLAN['runs'] = [
        dict(spec, directory=str(ROOT/'main'/f"{spec['name']}-s{spec['seed']}"))
        for spec in original_plan['runs']
    ]
    expected = (
        json.loads(args.expected.read_text(encoding='utf-8'))
        if args.expected is not None else None
    )
    args.output.mkdir(parents=True, exist_ok=False)
    rows=[per_run(spec) for spec in PLAN['runs']]
    if len(rows)!=320 or len({(r['name'],r['seed']) for r in rows})!=320:
        raise ValueError('Final analysis requires all 320 distinct planned executions')
    metrics=['approach_absence_percent','decision_absence_percent','accepted_delay_s','nonacceptance_percent','active_residual_s','reappearance_percent','limited_delay_s','probe_first_negation_s','probe_first_recovery_s','probe_first_episode_s','probe_post_first_recovery_negation_acceptances','probe_post_first_recovery_active_to_negated_transitions','probe_NEGATED_episode_count','probe_total_observed_NEGATED_s','probe_warning_sample_absence_percent']
    grouped={name:{m:stats([r[m] for r in rows if r['name']==name]) for m in metrics} for name in [c['name'] for c in PLAN['conditions']]}
    result={'status':'FINAL_COMPLETED_320_ACTUAL_RADIO_EXECUTIONS','plan_sha256':hashlib.sha256((ROOT/'plan.json').read_bytes()).hexdigest(),'state_labels':{'-1':'EMPTY','0':'ACTIVE','1':'CANCELLED','2':'NEGATED'},'independent_unit':'seed;10 actual radio executions per condition','main_runs':len(rows),'runs':rows,'condition_statistics':grouped}
    (args.output/'primary-results.json').write_text(json.dumps(result,indent=2))
    with (args.output/'primary-run-metrics.csv').open('w',newline='') as out:
        keys=[k for k in rows[0] if k not in ('cost_details','source_original_versions','probe_NEGATED_episodes','population_observations')];w=csv.DictWriter(out,fieldnames=keys);w.writeheader();w.writerows({k:r[k] for k in keys} for r in rows)
    comparison = None
    if expected is not None:
        comparison = _compare_expected(
            result, expected, args.expected, args.output/'primary-results.json'
        )
        (args.output/'expected-comparison.json').write_text(
            json.dumps(comparison, indent=2), encoding='utf-8'
        )
    print(json.dumps({
        'main_runs':len(rows), 'conditions':len(grouped),
        'output':str(args.output/'primary-results.json'),
        'expected_comparison':comparison['status'] if comparison is not None else None
    }))
    return 2 if comparison is not None and comparison['status'] != 'PASS' else 0
if __name__=='__main__': raise SystemExit(main())
