"""Run only the isolated, frozen scientific extension, using headless SUMO/CMdenv."""
import argparse,concurrent.futures,fcntl,hashlib,json,os,re,shutil,subprocess,time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
WORK=Path(os.environ['DENM_WORK_ROOT'])
OMNET=Path(os.environ['OMNETPP_ROOT'])
SUMO=Path(os.environ['SUMO_ROOT'])
ENTRY=['libartery_envmod.so','libartery_core.so','libtraci.so','libveins.so','libINET.so']
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()

def environment(out):
    env=os.environ.copy()
    for key in list(env):
        if key.startswith(('DENM_','A4MD_')) or key in ['LD_PRELOAD','LD_AUDIT','LD_LIBRARY_PATH','NEDPATH','QT_PLUGIN_PATH','QT_QPA_PLATFORM_PLUGIN_PATH']:env.pop(key,None)
    env['PATH']=f'{SUMO}/bin:{OMNET}/bin:/usr/local/bin:/usr/bin:/bin'
    env['SUMO_HOME']=str(SUMO);env['LD_LIBRARY_PATH']=str(WORK/'runtime/lib')+':'+str(OMNET/'lib')
    env['DENM_DEPLOYMENT_AUDIT_DIR']=str(out/'results')
    for key,name in [('XDG_CONFIG_HOME','config'),('XDG_CACHE_HOME','cache'),('XDG_DATA_HOME','data'),('TMPDIR','tmp')]:
        dst=out/'state'/name;dst.mkdir(parents=True,exist_ok=True);env[key]=str(dst)
    return env

def freeze():
    if (WORK/'frozen.json').exists():raise RuntimeError('Already frozen; refusing to overwrite')
    shutil.copytree(ROOT/'runtime',WORK/'runtime')
    shutil.copytree(ROOT/'inputs',WORK/'inputs')
    shutil.copytree(ROOT/'src',WORK/'src')
    shutil.copy2(ROOT/'plan.json',WORK/'plan.json')
    paths=[p for section in ['runtime','inputs','src'] for p in (WORK/section).rglob('*') if p.is_file()]
    hashes={str(p.relative_to(WORK)):sha(p) for p in paths}
    hashes['plan.json']=sha(WORK/'plan.json')
    dummy=WORK/'logs/dependency-state';dummy.mkdir()
    env=environment(dummy)
    resolved={}
    for name in ENTRY:
        p=subprocess.run(['ldd',str(WORK/'runtime/lib'/name)],env=env,capture_output=True,text=True,check=True)
        if 'not found' in p.stdout:raise RuntimeError(p.stdout)
        locations=re.findall(r'=>\s+(/\S+)',p.stdout)
        for loc in locations:
            if not any(loc.startswith(prefix) for prefix in [str(WORK/'runtime/lib')+'/',str(OMNET/'lib')+'/','/usr/lib/','/lib/','/lib64/']):raise RuntimeError('Original research dependency: '+loc)
        resolved[name]=locations
    record=dict(status='FROZEN_BEFORE_PILOT',files=hashes,dependencies=resolved,toolchain={'sumo':str(SUMO/'bin/sumo'),'opp':str(OMNET/'bin/opp_run_release')})
    (WORK/'frozen.json').write_text(json.dumps(record,indent=2))
    shutil.copy2(WORK/'frozen.json',ROOT/'frozen.json')
    print(json.dumps({'status':record['status'],'files':len(hashes),'core':hashes['runtime/lib/libartery_core.so']}),flush=True)

def run_one(row,phase,old_core=False):
    out=WORK/'raw'/phase/(row['name']+'-s'+str(row['seed']));out.mkdir(parents=True,exist_ok=False)
    shutil.copytree(WORK/'inputs',out/'inputs');(out/'results').mkdir()
    env=environment(out);runtime=WORK/'runtime'
    libs=[str(runtime/'lib'/n) for n in ENTRY]
    if old_core:libs[1]=os.environ['DENM_ORIGINAL_CORE']
    config='V231_Deployment_'+row['model']+'_'+('T3' if row['hold'] else 'OFF')+'_'+row['mode']
    cmd=[str(OMNET/'bin/opp_run_release'),'-n',':'.join(str(runtime/'ned'/f'{i:02}') for i in range(8))]
    for lib in libs:cmd+=['-l',lib]
    cmd+=['-u','Cmdenv','-f','deployment.ini','-c',config,'-r',str(row['seed']-1),'--sim-time-limit=420s','--result-dir='+str(out/'results'),
          '--*.traci.launcher.sumo='+json.dumps(str(SUMO/'bin/sumo')),'--*.traci.launcher.port=0',
          '--*.rsu_peer.middleware.DenService.deployment.peerStart='+str(row['peer_start'])+'s',
          '--*.rsu_peer.middleware.DenService.deployment.repetitionInterval='+str(row['interval'])+'s',
          '--*.deploymentObserver.routeLogFile='+json.dumps(str(out/'results/routes.csv')),
          '--*.deploymentObserver.probeLogFile='+json.dumps(str(out/'results/probe.csv')),
          '--**.DenService.receptionAuditDirectory='+json.dumps(str(out/'results')),
          '--**.security.decapAuditDirectory='+json.dumps(str(out/'results')),
          '--output-scalar-file='+str(out/'results/result.sca'),'--output-vector-file='+str(out/'results/result.vec')]
    if not old_core:cmd+=['--*.rsu_peer.middleware.DenService.deployment.adaptivePerVersion='+str(row['adaptive']).lower(),
          '--*.rsu_peer.middleware.DenService.deployment.peerTiming='+json.dumps(row['timing']),
          '--*.rsu_peer.middleware.DenService.deployment.jitterSeed='+str(row['jitter_seed'])]
    inputs={p.name:sha(p) for p in (out/'inputs').iterdir() if p.is_file()}
    record=dict(row,phase=phase,cwd=str(out/'inputs'),command=cmd,old_core=old_core,start_epoch=time.time(),core_sha256=sha(Path(libs[1])),inputs_sha256_start=inputs,plan_sha256=sha(WORK/'plan.json'))
    (out/'execution-start.json').write_text(json.dumps(record,indent=2));start=time.monotonic()
    with (out/'run.log').open('w') as log:
        p=subprocess.run(cmd,cwd=out/'inputs',env=env,stdout=log,stderr=subprocess.STDOUT)
    text=(out/'run.log').read_text(errors='replace')
    current={n:sha(out/'inputs'/n) for n in inputs}
    record.update(exit_code=p.returncode,wall_s=time.monotonic()-start,end_epoch=time.time(),inputs_sha256_end=current,inputs_unchanged=current==inputs,core_sha256_end=sha(Path(libs[1])),complete_420=bool(re.search(r'Simulation time limit reached -- at t=420s',text)))
    (out/'execution.json').write_text(json.dumps(record,indent=2))
    return dict(name=row['name'],seed=row['seed'],exit_code=p.returncode,complete_420=record['complete_420'],wall_s=record['wall_s'],path=str(out),error_tail=text[-2500:] if p.returncode or not record['complete_420'] else None)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['freeze','pilot','main']);parser.add_argument('--workers',type=int,default=8);args=parser.parse_args()
    if args.action=='freeze':freeze();return
    if not 1<=args.workers<=12:raise ValueError('workers1..12')
    target=WORK/'raw'/args.action
    if target.exists() and any(target.iterdir()):
        raise RuntimeError('Preserved execution directory exists; refusing to overwrite records or progress: '+str(target))
    lock=(WORK/'logs/controller.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    frozen=json.loads((WORK/'frozen.json').read_text())
    for name,digest in frozen['files'].items():
        if sha(WORK/name)!=digest:raise RuntimeError('Frozen input modified: '+name)
    plan=json.loads((WORK/'plan.json').read_text())
    if args.action=='pilot':
        names=['phase-AND-p00','phase-AND-p05','timing-AND-fixed09','timing-AND-balanced','adapt-OR-T3-once','adapt-OR-T3-adaptive']
        rows=[r for r in plan['runs'] if r['seed']==1 and r['name'] in names]
    else:
        gate=json.loads((WORK/'pilot-gate.json').read_text())
        if gate['status']!='PASS':raise RuntimeError('Independent pilot gate missing')
        rows=plan['runs']
    started=time.monotonic();done=[];failed=[]
    def progress():
        state=dict(phase=args.action,planned=len(rows),completed=len(done),failed=len(failed),workers=args.workers,elapsed_s=time.monotonic()-started,results=done,errors=failed,pid=os.getpid())
        tmp=WORK/(args.action+'-progress.tmp');tmp.write_text(json.dumps(state,indent=2));tmp.replace(WORK/(args.action+'-progress.json'))
    progress()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures=[pool.submit(run_one,row,args.action) for row in rows]
        for future in concurrent.futures.as_completed(futures):
            try:result=future.result()
            except Exception as e:
                failed.append(dict(error=repr(e)));progress();raise
            (done if result['exit_code']==0 and result['complete_420'] else failed).append(result)
            with (WORK/(args.action+'-progress.jsonl')).open('a') as log:log.write(json.dumps(result)+'\n')
            progress();print(json.dumps(dict(phase=args.action,completed=len(done),failed=len(failed),planned=len(rows),last=result['name'],seed=result['seed'],wall_s=round(time.monotonic()-started,1))),flush=True)
    if failed:raise SystemExit(1)

if __name__=='__main__':main()
