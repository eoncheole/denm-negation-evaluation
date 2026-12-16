"""Fix scientific scope and technical repetition counts before the main benchmark."""
import hashlib,importlib.util,json,math,statistics,shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
load=lambda p:json.loads(p.read_text(encoding='utf-8-sig'))
amendment=None
if (ROOT/'plan.json').exists():
    assert not (ROOT/'measurements/main').exists(),'Do not amend after main start.'
    previous=sha(ROOT/'plan.json');saved=ROOT/'development'/('pre-main-plan-'+previous[:12]+'.json');saved.parent.mkdir(exist_ok=True);shutil.copy2(ROOT/'plan.json',saved)
    amendment=dict(previous_plan_sha256=previous,preserved_path=str(saved),reason='Pre-main controller verification reads the plan from a file to avoid Windows command-line length limits. Scientific scope, inputs, B/R/W and all exclusion/clock rules unchanged. No main measurement has begun.')
spec=importlib.util.spec_from_file_location('driver',ROOT/'run_benchmark.py');driver=importlib.util.module_from_spec(spec);spec.loader.exec_module(driver)
pilot=ROOT/'measurements/pilot';points=[json.loads(x) for x in (pilot/'commands.jsonl').read_text().splitlines()]
quality=driver.clock_audit(points);assert quality['status'].startswith('PASS')
(ROOT/'clock/pilot-clock-strict-recheck.json').write_text(json.dumps(quality,indent=2))
functional=load(ROOT/'functional-audit-pilot-v1.json')
assert 'PASS' in functional['status']
cal=load(pilot/'duration-calibration.json');pairs=load(pilot/'pilot-pairs.json');groups={}
for p in pairs:
    d=driver.normalized(p['measurements']['1'])-driver.normalized(p['measurements']['0'])
    groups.setdefault((p['case']['name'],p['model']),[]).append(d)
max_sd=max(statistics.stdev(v) for v in groups.values())
target=.05;required=math.ceil((2.262*max_sd/target)**2);repetitions=max(12,min(20,required+(required%2)))
loops={}
for c in driver.CASES:
    for model in (0,1):
        r=[x['record']['response'] for x in cal if x['case']['index']==c['index'] and x['model']==model]
        assert len(r)==2
        loops[f'{c["index"]}-{model}']=max(1,math.ceil(.2e9/min(x['raw_ns']/x['loops'] for x in r)))
files={n:d['sha256'] for n,d in load(ROOT/'setup.json')['files'].items()}
files['receiver_benchmark']=sha(ROOT/'receiver_benchmark')
for p in (ROOT/'inputs').rglob('*'):
    if p.is_file():files['inputs/'+str(p.relative_to(ROOT/'inputs')).replace('\\','/')]=sha(p)
list_bytes=''.join(driver.WORK+'/inputs/'+x['name']+'/trace.txt\n' for x in driver.CASES).encode()
files['inputs.list']=hashlib.sha256(list_bytes).hexdigest()
plan=dict(status='FROZEN_BEFORE_MAIN',scope='Production receiveAndNotify and pending/expiry timer OFF versus T3 ON; decoded authenticated metadata, no ECDSA or UPER decoding in timed region.',
 families=list(driver.FAMILIES),models=['TextV231_OR','FigureV231_AND'],input_seeds=list(range(1,11)),cases=driver.CASES,
 receivers='34 vehicles and the fixed probe RSU; sender/attacker RSUs excluded',
 primary='RAW elapsed total receive+timer+driver region divided by all receive calls; paired ON-OFF per block then mean technical repeats within seed then equal-weight10-seed mean and paired t95CI.',
 auxiliary='detail1 instrumented per-receive and per-timer RAW calls, empty clock bracket reported without automatic subtraction; thread CPU retained separately.',
 primary_clock='CLOCK_MONOTONIC_RAW',external_crosscheck='Windows QPC with IPC brackets, long-span rate interval fully contained within±500ppm; local discontinuity budget1ms+1000ppm; same persistent process/boot.',
 memory_reset='Fresh production Memory per receiver for every complete trace; parsing/decoding/Memory construction/destruction/digest/serialization outside timing.',
 callback='Minimal in-memory notify/expired counters; actual use-case/logging/UI not included.',
 warmup_loops=2,paired_repetitions=repetitions,trace_loops=loops,target_each_policy_block_s=.2,
 technical_precision_design=dict(target_halfwidth_us=target,pilot_max_paired_sd_us=max_sd,approx_required_R=required,minimum_R=12,maximum_R=20,selected_R=repetitions,note='Pilot precision is a design estimate; final achieved precision is reported, not guaranteed.'),
 order_seed=2026102103,order='Deterministic shuffled cells per round; balanced AB/BA per cell; detail0 and detail1 each balanced.',
 planned_primary_pairs=60*repetitions,planned_auxiliary_pairs=60*repetitions,independent_n_per_family_model=10,
 exclusions='Smoke/pilot/warmups/calibration are excluded. No outcome-direction gate, accepted-only denominator, pooling correlated repeats as independent seeds, or performance-based optional stopping.',
 failure_policy='Preserve failed records. RAW/boot/local discontinuity failure blocks main completion; CPU guard failure suppresses CPU interpretation only. No automatic clock/system changes.',
 binary_sha256=sha(ROOT/'receiver_benchmark'),source_sha256=sha(ROOT/'receiver_benchmark.cc'),controller_sha256=sha(ROOT/'run_benchmark.py'),
 input_manifest_sha256=sha(ROOT/'inputs/input-manifest.json'),functional_pilot_sha256=sha(ROOT/'functional-audit-pilot-v1.json'),pre_main_amendment=amendment,linux_files=files)
(ROOT/'plan.json').write_text(json.dumps(plan,indent=2),encoding='utf-8')
print(json.dumps(dict(status=plan['status'],R=repetitions,primary_pairs=plan['planned_primary_pairs'],aux_pairs=plan['planned_auxiliary_pairs'],frozen_files=len(files),loops_min=min(loops.values()),loops_max=max(loops.values()),pilot_sd=max_sd)))
