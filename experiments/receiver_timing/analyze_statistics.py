"""Post-completion arithmetic with paired technical blocks nested in input seeds."""
import csv,hashlib,json,math,statistics
from collections import defaultdict
from pathlib import Path
ROOT=Path(__file__).resolve().parent
load=lambda p:json.loads(p.read_text(encoding='utf-8-sig'))
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
T9=2.2621571628540993;T11=2.200985160082949
def desc(values,t=T9):
    n=len(values);mean=math.fsum(values)/n;sd=statistics.stdev(values);h=t*sd/math.sqrt(n)
    return dict(n=n,mean=mean,sd=sd,ci95_low=mean-h,ci95_high=mean+h,halfwidth=h,min=min(values),max=max(values))
def writecsv(path,rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
plan=load(ROOT/'plan.json');phase=ROOT/'measurements/main'
assert load(phase/'completion.json')['status']=='COMPLETE'
clock=load(phase/'clock-audit.json');assert clock['status']=='PASS_RAW_QPC_WITH_SECONDARY_CLOCKS_REPORTED' and clock['final_ping_contained']
assert load(phase/'frozen-before.json')['status']==load(phase/'frozen-after.json')['status']=='PASS_ACTUAL_LINUX_FROZEN_FILES'
assert sha(ROOT/'run_benchmark.py')==plan['controller_sha256']
assert sha(ROOT/'receiver_benchmark.cc')==plan['source_sha256']
assert sha(ROOT/'receiver_benchmark')==plan['binary_sha256']
functional=load(ROOT/'functional-audit-main-v2.json');assert functional['status']=='PASS'
commands=[json.loads(x) for x in (phase/'commands.jsonl').read_text().splitlines()]
assert [x['seq'] for x in commands]==list(range(len(commands)))
command_map={x['seq']:x for x in commands}
inputs=load(ROOT/'inputs/input-manifest.json');inp={x['directory']:x for x in inputs['datasets']}
pairs=load(phase/'main-pairs.json');assert len(pairs)==plan['planned_primary_pairs']+plan['planned_auxiliary_pairs']
local=[json.loads(x) for x in (phase/'local-clock-detectors.jsonl').read_text().splitlines()]
assert len(local)==plan['planned_primary_pairs'] and all(x['status']=='PASS_LOCAL_GROSS_CHANGE_DETECTOR' for x in local)
seen=set();sample_rows=[];pair_metrics=[];buckets=defaultdict(list)
for row in pairs:
    c=row['case'];q=c['seed'];model=row['model'];detail=row['detail'];rep=row['rep'];name=c['name'];B=plan['trace_loops'][f'{c["index"]}-{model}']
    key=(c['index'],model,detail,rep);assert key not in seen;seen.add(key)
    assert c==plan['cases'][c['index']] and row['loops']==B
    assert row['order']==[(rep+c['index']+model)%2,1-(rep+c['index']+model)%2]
    assert 0<=rep<plan['paired_repetitions'] and detail in (0,1)
    values={}
    for hold in (0,1):
        record=row['measurements'][str(hold)];r=record['response']
        assert record==command_map[record['seq']]
        assert record['command']==f'RUN {c["index"]} {model} {hold} {B} {detail}'
        assert (r['model'],r['hold'],r['loops'],r['detail'])==(model,hold,B,detail)
        M=r['receives_per_loop'];K=r['ticks_per_loop'];assert M==inp[name]['receptions'] and K==inp[name]['timer_ticks']
        assert r['raw_ns']>0 and r['thread_cpu_ns']>0
        assert sum(r['outcome_counts_per_loop'])==M
        if detail==0:assert r['rx_instrumented_ns']==r['timer_instrumented_ns']==0
        else:assert 0<r['rx_instrumented_ns']+r['timer_instrumented_ns']<=r['raw_ns']
        qpc_s=(record['win_recv_qpc']-record['win_send_qpc'])/record['qpc_frequency']
        assert r['raw_ns']/1e9<=qpc_s*1.001+.002
        vals=dict(amortized_total=r['raw_ns']/B/M/1000,cpu_amortized=r['thread_cpu_ns']/B/M/1000)
        if detail:vals.update(rx_instrumented=r['rx_instrumented_ns']/B/M/1000,timer_instrumented=r['timer_instrumented_ns']/B/K/1000)
        values[hold]=vals
        sample_rows.append(dict(family=c['family'],seed=q,model=model,rep=rep,detail=detail,hold=hold,loops=B,receives_per_loop=M,ticks_per_loop=K,raw_ns=r['raw_ns'],thread_cpu_ns=r['thread_cpu_ns'],amortized_us_per_receive=vals['amortized_total'],rx_instrumented_us_per_receive=vals.get('rx_instrumented'),timer_instrumented_us_per_tick=vals.get('timer_instrumented')))
    metrics=('amortized_total','cpu_amortized') if detail==0 else ('rx_instrumented','timer_instrumented','instrumented_amortized_total')
    for metric in metrics:
        source='amortized_total' if metric=='instrumented_amortized_total' else metric
        off=values[0][source];on=values[1][source]
        d=dict(family=c['family'],seed=q,model=model,rep=rep,metric=metric,off=off,on=on,difference=on-off)
        pair_metrics.append(d);buckets[(c['family'],model,metric,q)].append(d)
assert len(seen)==30*2*2*plan['paired_repetitions']
seed_rows=[];summary_groups=defaultdict(list)
for (family,model,metric,q),rows in sorted(buckets.items()):
    assert len(rows)==plan['paired_repetitions'] and len(set(x['rep'] for x in rows))==len(rows)
    diffs=desc([x['difference'] for x in rows],T11)
    d=dict(family=family,model=model,metric=metric,seed=q,technical_pairs=len(rows),off_mean=statistics.mean(x['off'] for x in rows),on_mean=statistics.mean(x['on'] for x in rows),difference_mean=diffs['mean'],difference_technical_sd=diffs['sd'],technical_ci95_halfwidth=diffs['halfwidth'],precision_target_met=diffs['halfwidth']<=plan['technical_precision_design']['target_halfwidth_us'])
    assert math.isclose(d['on_mean']-d['off_mean'],d['difference_mean'],rel_tol=1e-12,abs_tol=1e-12)
    seed_rows.append(d);summary_groups[(family,model,metric)].append(d)
summaries=[]
for (family,model,metric),rows in sorted(summary_groups.items()):
    assert sorted(x['seed'] for x in rows)==list(range(1,11))
    off=desc([x['off_mean'] for x in rows]);on=desc([x['on_mean'] for x in rows]);difference=desc([x['difference_mean'] for x in rows])
    summaries.append(dict(family=family,model=model,metric=metric,unit='microseconds_per_tick' if metric=='timer_instrumented' else 'microseconds_per_receive',independent_n=10,technical_pairs_per_seed=plan['paired_repetitions'],off=off,on=on,difference=difference,difference_over_off_mean_pct=100*difference['mean']/off['mean']))
primary=[x for x in summaries if x['metric']=='amortized_total']
assert len(primary)==6
precision=[x for x in seed_rows if x['metric']=='amortized_total']
cal=[x['response'] for x in commands if x['response']['kind']=='calibration']
result=dict(status='PASS_ALL_MAIN_DATA_AND_NESTED_PAIRED_ARITHMETIC',main_pairs=len(pairs),primary_pairs=plan['planned_primary_pairs'],auxiliary_pairs=plan['planned_auxiliary_pairs'],policy_measurements=len(sample_rows),independent_n_per_family_model=10,
 clock_status=clock['status'],cpu_auxiliary_guard=clock['cpu_auxiliary_guard'],
 precision=dict(target_halfwidth_us=plan['technical_precision_design']['target_halfwidth_us'],seed_cells=len(precision),met=sum(x['precision_target_met'] for x in precision),max_observed_halfwidth_us=max(x['technical_ci95_halfwidth'] for x in precision)),
 empty_bracket_ns=[x['empty_bracket_ns_sum']/x['n'] for x in cal],summaries=summaries,
 provenance=dict(plan_sha256=sha(ROOT/'plan.json'),main_pairs_sha256=sha(phase/'main-pairs.json'),commands_sha256=sha(phase/'commands.jsonl'),functional_sha256=sha(ROOT/'functional-audit-main-v2.json'),analyzer_sha256=sha(Path(__file__))))
out=ROOT/'analysis';out.mkdir(exist_ok=False)
writecsv(out/'policy-blocks.csv',sample_rows);writecsv(out/'paired-block-metrics.csv',pair_metrics);writecsv(out/'seed-metrics.csv',seed_rows)
flat=[]
for x in summaries:
    row={k:v for k,v in x.items() if k not in ('off','on','difference')}
    for p in ('off','on','difference'):
        for k,v in x[p].items():row[p+'_'+k]=v
    flat.append(row)
writecsv(out/'summary.csv',flat);(out/'analysis.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
print(json.dumps(dict(status=result['status'],precision=result['precision'],primary=[dict(family=x['family'],model=x['model'],off=x['off']['mean'],on=x['on']['mean'],delta=x['difference']) for x in primary])))
