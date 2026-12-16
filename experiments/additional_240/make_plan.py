import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def jitter_seed(seed):
    digest=hashlib.sha256(('DENM-TIMING-v2:'+str(seed)).encode('ascii')).digest()
    return 0x40000000 | (int.from_bytes(digest[:4],'big') & 0x3fffffff)
rows=[]
def add(name,family,model,hold,mode,peer_start=41.,interval=1.,timing='fixed',adaptive=False):
    rows.append(dict(name=name,family=family,model=model,hold=hold,liveness=int(hold),mode=mode,peer_start=peer_start,interval=interval,timing=timing,adaptive=adaptive,duration_s=420,source_mode='ongoing',resolution_s=None))
for model in ['OR','AND']:
    for label,start in [('p00',41),('p02',41.2),('p05',41.5),('p07',41.7)]:add(f'phase-{model}-{label}','phase',model,False,'copy',peer_start=start)
    for label,timing in [('fixed09','fixed'),('balanced','balanced-pairs')]:add(f'timing-{model}-{label}','timing',model,False,'copy',interval=.9,timing=timing)
    for hold in [False,True]:
        h='T3' if hold else 'OFF'
        for label,mode,adaptive in [('base','base',False),('once','preinject',False),('adaptive','preinject',True)]:add(f'adapt-{model}-{h}-{label}','adaptive',model,hold,mode,adaptive=adaptive)
plan=dict(status='V2_PRESPECIFIED_AFTER_RNG_INITIALIZATION_AUDIT_BEFORE_V2_MAIN',seeds=list(range(1,11)),conditions=rows,runs=[dict(r,seed=s,jitter_seed=jitter_seed(s)) for r in rows for s in range(1,11)],
          fixed_environment=dict(seconds=420,cumulative_vehicles=34,lanes=2,length_m=3000,source_start_s=5,original_update_interval_s=360,nominal_update_s=365,source_repetition_s=1,dcc='FsmDccEntity',sumo='1.18.0',omnet='5.6.3'),
          analysis_windows={'full':[10,420],'common':[42,420],'pre':[42,365],'timing_primary':[45,360],'post':[365,420],'settled_post':[370,420]},
          primary_estimands=['phase: event absence at timing_primary, seed-wise four-phase range','timing: balanced minus fixed09 paired seed event absence at timing_primary','adaptive: adaptive minus once paired seed event absence at post, separate OR/AND and OFF/T3'],
          interpretation=['independent unit = seed, n10 per fixed condition; phase levels not extra independent seeds','each mean is arithmetic mean of per-seed ratios','t intervals are descriptive pointwise approximate; report all seeds/median/range','no formal multiplicity-adjusted hypothesis tests or equivalence claims','actual preinjection acceptance cohorts are descriptive post-treatment groups','policy failures and missed updates remain in assigned group, not excluded','original320 remain frozen; pilots excluded; new240 separately identified'],
          timing_definition={'phase':'nominal peerStart41/41.2/41.5/41.7; 0.1s middleware tick, actual request/air/rx times audited','balanced':'two intervals .8s and1.0s per pair, sum1.8s; order separate mt19937(domain-separated jitter_seed); compare fixed.9s, not original1Hz','jitter_seed':'0x40000000 | (first4bytes_bigendian(SHA256(ASCII DENM-TIMING-v2: followed by seed)) & 0x3fffffff), explicit in runs; same across model at same seed, distinct from original RNG seed1..10','source_timing':'unchanged1Hz, original DCC retained; requested and radio output rates separate'},
          adaptive_definition='At first eligible existing1Hz slot after actual acceptance of a not-yet-injected source version, replace negation with one nontermination copied from that version with r,d+1ms, if both <= current clock. No victim state or oracle. Existing once logic untouched.')
(ROOT/'plan.json').write_text(json.dumps(plan,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'conditions':len(rows),'runs':len(plan['runs']),'sha256':hashlib.sha256((ROOT/'plan.json').read_bytes()).hexdigest()}))
