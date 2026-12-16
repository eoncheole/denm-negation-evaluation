#!/usr/bin/env python3
"""Read-only independent locator/recomputation for primary T3-copy divergences."""
import os
import csv
import json
import hashlib
from pathlib import Path
from collections import defaultdict, Counter
from statistics import mean
from bisect import bisect_right

ROOT = Path(os.environ['DENM_EVAL_ROOT'])
OUT = Path(__file__).resolve().parent

def read(path):
    with path.open(newline='') as f:
        return list(csv.DictReader(f))

def write(name, rows):
    if not rows:
        return
    fields = list(dict.fromkeys(k for r in rows for k in r))
    with (OUT / name).open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

def routes(run):
    cars = defaultdict(list)
    for r in read(run / 'routes.csv'):
        assert r['role'] == 'honest' and 'rsu_' not in r['module']
        cars[r['traciId']].append(r)
    return cars

def intervals(rows):
    result = []
    for a,b in zip(rows, rows[1:]):
        t0,t1 = float(a['t']),float(b['t'])
        d0,d1 = 1500-float(a['x']),1500-float(b['x'])
        if not (t1>10 and t0<420 and 0<d0<=1000):
            continue
        end=min(t1,420)
        if d1<0:
            end=min(end,t0+(t1-t0)*d0/(d0-d1))
        start=max(t0,10)
        if end>start:
            result.append((start,end,int(a['denm']),a))
    return result

def events(run, module):
    result=[]
    for path in run.glob('receiver-*.csv'):
        with path.open(newline='') as f:
            reader=csv.DictReader(f)
            for line,r in enumerate(reader,2):
                if r['module']==module:
                    r['file']=str(path)
                    r['line']=line
                    result.append(r)
    return sorted(result,key=lambda r:float(r['t']))

def event_integral(segs, ev):
    changes=[(float(r['t']),int(r['warning'])) for r in ev if r['warningChanged']=='1']
    times=[t for t,_ in changes]
    missing=0.0
    for start,end,_,_ in segs:
        i=bisect_right(times,start)
        active=changes[i-1][1] if i else 0
        cursor=start
        while i<len(changes) and changes[i][0]<end:
            t,new=changes[i]
            missing+=(t-cursor)*(1-active)
            cursor,active=t,new
            i+=1
        missing+=(end-cursor)*(1-active)
    return missing

original={(r['name'],int(r['seed'])):r for r in read(ROOT/'primary-run-metrics.csv')}
run_stats=[]
vehicle_stats=[]
divergences=[]
event_rows=[]
stage_counts=[]
causal_chains=[]
security_gaps=[]
affected_event_integrals=[]
selected_raw_paths=set()
paired_diagnostic_checks=[]
for seed in range(1,11):
    runs={model:ROOT/'main'/f'{model}-T3-copy-s{seed}' for model in ['OR','AND']}
    cars={model:routes(run) for model,run in runs.items()}
    selected_raw_paths.update(run/'routes.csv' for run in runs.values())
    assert set(cars['OR'])==set(cars['AND'])
    stats={}
    exposure={}
    for model in runs:
        total=missing=0.0
        for car,rows in cars[model].items():
            segs=intervals(rows)
            exp=sum(b-a for a,b,_,_ in segs)
            mis=sum((b-a)*(1-active) for a,b,active,_ in segs)
            total+=exp
            missing+=mis
            stats[(model,car)]=(exp,mis)
            exposure[(model,car)]=segs
        pct=100*missing/total
        old=original[(f'{model}-T3-copy',seed)]
        assert abs(pct-float(old['approach_absence_percent']))<1e-9
        assert abs(total-float(old['exposure_vehicle_s']))<1e-8
        run_stats.append(dict(seed=seed,model=model,exposure_s=total,absence_s=missing,absence_percent=pct,original_percent=old['approach_absence_percent']))
    for car in cars['OR']:
        a,b=cars['OR'][car],cars['AND'][car]
        assert len(a)==len(b)
        for ra,rb in zip(a,b):
            assert all(ra[k]==rb[k] for k in ra if k!='denm'), (seed,car,ra,rb)
        ex,ma=stats[('OR',car)]
        _,mb=stats[('AND',car)]
        if abs(ma-mb)<1e-8:
            continue
        module=a[0]['module']
        v=dict(seed=seed,vehicle=car,module=module,exposure_s=ex,OR_absence_s=ma,AND_absence_s=mb,OR_minus_AND_s=ma-mb)
        vehicle_stats.append(v)
        aa,bb=exposure[('OR',car)],exposure[('AND',car)]
        current=None
        segments=[]
        for x,y in zip(aa,bb):
            assert x[0:2]==y[0:2]
            t0,t1,oa,ra=x
            _,_,an,_=y
            if oa!=an:
                if current is not None and abs(current['end_s']-t0)<1e-8 and current['OR_active']==oa and current['AND_active']==an:
                    current['end_s']=t1
                    current['duration_s']+=t1-t0
                else:
                    current=dict(seed=seed,vehicle=car,module=module,start_s=t0,end_s=t1,duration_s=t1-t0,OR_active=oa,AND_active=an,start_x=ra['x'])
                    segments.append(current)
            else:
                current=None
        divergences.extend(segments)
        affected_model_integrals={}
        affected_events={}
        for model,run in runs.items():
            ev=events(run,module)
            affected_events[model]=ev
            selected_raw_paths.add(Path(ev[0]['file']))
            affected_model_integrals[model]=event_integral(exposure[(model,car)],ev)
            changed=[r for r in ev if r['warningChanged']=='1']
            first_off=next(r for r in changed if r['warning']=='0')
            first_off_t=float(first_off['t'])
            last_orig=next(r for r in reversed(ev) if float(r['t'])<first_off_t and r['termination']=='-1' and r['stage']=='diagnostic')
            first_return=next((r for r in changed if float(r['t'])>first_off_t and r['warning']=='1'),None)
            end_time=float(first_return['t'])+2 if first_return else first_off_t+30
            chain=[r for r in ev if float(last_orig['t'])-0.001<=float(r['t'])<=end_time]
            write(f't3-copy-s{seed}-{car}-{model}-first-causal-chain.csv',chain)
            causal_chains.append(dict(seed=seed,vehicle=car,model=model,last_original_before_first_loss_s=last_orig['t'],first_loss_s=first_off['t'],first_loss_stage=first_off['stage'],silence_at_first_loss_s=first_off_t-float(last_orig['t']),first_restoration_s=first_return['t'] if first_return else None,first_loss_reference=first_off['reference'],first_loss_detection=first_off['detection'],original_reference=last_orig['reference'],original_detection=last_orig['detection'],first_loss_file=first_off['file'],first_loss_line=first_off['line'],first_restoration_file=first_return['file'] if first_return else None,first_restoration_line=first_return['line'] if first_return else None))
            receiver_id=int(Path(first_off['file']).stem.split('-')[-1])
            sec=read(run/f'security-{receiver_id-3}.csv')
            source_sec=read(run/'security-84.csv')
            selected_raw_paths.add(run/f'security-{receiver_id-3}.csv')
            selected_raw_paths.add(run/'security-84.csv')
            source_cert=next(r['certificate'] for r in source_sec if r['direction']=='tx' and r['aid']=='37')
            next_original=next((r for r in ev if float(r['t'])>float(last_orig['t']) and r['termination']=='-1' and r['stage']=='diagnostic'),None)
            if next_original:
                lo,hi=float(last_orig['t']),float(next_original['t'])
                middle=[r for r in sec if lo+0.001<float(r['t'])<hi-0.001 and r['direction']=='rx' and r['aid']=='37']
                source_rx=[r for r in middle if r['certificate']==source_cert]
                source_tx=[r for r in source_sec if lo+0.001<float(r['t'])<hi-0.001 and r['direction']=='tx' and r['aid']=='37']
                security_gaps.append(dict(seed=seed,vehicle=car,model=model,source_certificate=source_cert,last_original_s=lo,next_original_s=hi,original_gap_s=hi-lo,source_security_signs_in_gap=len(source_tx),source_cert_rx_in_gap=len(source_rx),source_cert_success_rx_in_gap=sum(r['success']=='1' for r in source_rx),all_aid37_rx_in_gap=len(middle),all_aid37_failed_rx_in_gap=sum(r['success']=='0' for r in middle),receiver_security_file=str(run/f'security-{receiver_id-3}.csv')))
            first=min(s['start_s'] for s in segments)
            last=max(s['end_s'] for s in segments)
            stages=Counter(r['stage'] for r in ev if first-5<=float(r['t'])<=last+2)
            stage_counts.append(dict(seed=seed,vehicle=car,model=model,first_diff_s=first,last_diff_s=last,stage_counts=json.dumps(stages,sort_keys=True)))
            for r in ev:
                if first-5<=float(r['t'])<=last+2:
                    event_rows.append(dict(seed=seed,vehicle=car,comparison_model=model,**r))
        affected_event_integrals.append(dict(seed=seed,vehicle=car,exposure_s=ex,OR_sample_absence_s=ma,AND_sample_absence_s=mb,OR_event_absence_s=affected_model_integrals['OR'],AND_event_absence_s=affected_model_integrals['AND'],sample_OR_minus_AND_s=ma-mb,event_OR_minus_AND_s=affected_model_integrals['OR']-affected_model_integrals['AND']))
        fields=['t','originator','sequence','sender','reference','detection','termination','protocolVersion','messageID','causeCode','validityDuration']
        diag={m:[tuple(r[k] for k in fields) for r in ev if r['stage']=='diagnostic'] for m,ev in affected_events.items()}
        assert diag['OR']==diag['AND'],(seed,car,'diagnostic input differs')
        paired_diagnostic_checks.append(dict(seed=seed,vehicle=car,diagnostic_rows=len(diag['OR']),input_fields=fields,exact_equal=True))
write('t3-copy-run-recomputation.csv',run_stats)
write('t3-copy-affected-vehicles.csv',vehicle_stats)
write('t3-copy-sampled-divergence-intervals.csv',divergences)
write('t3-copy-affected-event-windows.csv',event_rows)
write('t3-copy-stage-counts.csv',stage_counts)
write('t3-copy-first-causal-chains.csv',causal_chains)
write('t3-copy-original-security-gaps.csv',security_gaps)
write('t3-copy-affected-event-integrals.csv',affected_event_integrals)
summary=dict(
    source_root=str(ROOT),
    original_metric_agreement=True,
    paired_trajectories_and_rows_exact=True,
    model_means={m:mean(r['absence_percent'] for r in run_stats if r['model']==m) for m in ['OR','AND']},
    affected_seed_vehicle_count=len(vehicle_stats),
    affected_seeds=sorted({v['seed'] for v in vehicle_stats}),
    affected_vehicles=vehicle_stats,
    sampled_differential_vehicle_seconds=sum(v['OR_minus_AND_s'] for v in vehicle_stats),
    event_window_rows=len(event_rows),
    paired_affected_vehicle_diagnostic_input_checks=paired_diagnostic_checks,
    first_causal_chains=causal_chains,
    original_security_gap_checks=security_gaps,
    receive_gap_interpretation='No original DEN diagnostic or original-certificate AID37 security rx row occurs within each approximately 18 s gap; this is not merely a time-order-discard liveness gap. Specific PHY/MAC loss cause was not identified.',
)
def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):
            h.update(block)
    return h.hexdigest()
index=json.loads((ROOT/'package/main-raw-index.json').read_text())
expected={r['relative_path']:r['sha256'] for c in index['condition_archives'] if c['condition'] in ['OR-T3-copy','AND-T3-copy'] for r in c['record_inventory']}
hash_checks=[]
for path in sorted(selected_raw_paths):
    rel=str(path.relative_to(ROOT))
    actual=sha(path)
    assert actual==expected[rel],('raw digest mismatch',rel)
    hash_checks.append(dict(relative_path=rel,sha256=actual,expected_sha256=expected[rel],match=True))
write('t3-copy-selected-raw-hash-checks.csv',hash_checks)
frozen=json.loads((ROOT/'frozen-manifest.json').read_text())
memory=ROOT/'src/artery/application/den/Memory.cc'
memory_sha=sha(memory)
frozen_memory={k:v for k,v in frozen['source_sha256'].items() if k.replace('\\','/').endswith('artery/application/den/Memory.cc')}
assert memory_sha in frozen_memory.values()
executions=[]
for seed in range(1,11):
    for model in ['OR','AND']:
        p=ROOT/'main'/f'{model}-T3-copy-s{seed}'/'execution.json'
        ex=json.loads(p.read_text())
        assert ex['exit_code']==0 and ex['inputs_unchanged'] and ex['core_sha256']==ex['core_sha256_end']==frozen['core_sha256']
        executions.append(dict(run=p.parent.name,exit_code=0,inputs_unchanged=True,core_unchanged_and_matches_frozen=True))
summary['provenance']=dict(selected_raw_file_count=len(hash_checks),selected_raw_all_match_recorded_index=True,selected_raw_hashes_file='t3-copy-selected-raw-hash-checks.csv',source_memory_file=str(memory),source_memory_sha256=memory_sha,source_memory_matches_frozen=True,frozen_core_sha256=frozen['core_sha256'],execution_checks=executions)
(OUT/'t3-copy-causal-summary.json').write_text(json.dumps(summary,indent=2))
print(json.dumps(summary,indent=2))
