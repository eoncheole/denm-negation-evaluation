import hashlib,json,os,shutil,subprocess,sys,time
from pathlib import Path
ROOT=Path(os.environ['DENM_EVAL_ROOT']);BASE=Path(os.environ['A4MD_ROOT']);BASE_BUILD=Path(os.environ.get('A4MD_BUILD_ROOT',str(BASE/'build563')));OMNET=Path(os.environ['OMNETPP_ROOT']);SUMO=Path(os.environ['SUMO_ROOT']);PLAN=json.loads((ROOT/'plan.json').read_text())
name=sys.argv[1];seed=int(sys.argv[2]);phase=sys.argv[3] if len(sys.argv)>3 else 'pilot';override=int(sys.argv[4]) if len(sys.argv)>4 else None
c=next(c for c in PLAN['conditions'] if c['name']==name);duration=override or c['duration_s']
out=ROOT/phase/f'{name}-s{seed}';out.mkdir(parents=True,exist_ok=False);shutil.copytree(ROOT/'inputs',out/'inputs')
env=os.environ.copy();env['DENM_DEPLOYMENT_AUDIT_DIR']=str(out);env['PATH']=str(SUMO/'bin')+':'+str(OMNET/'bin')+':'+env['PATH'];env['SUMO_HOME']=str(SUMO);env['LD_LIBRARY_PATH']=str(ROOT/'build')+':'+str(OMNET/'lib')+':'+env.get('LD_LIBRARY_PATH','')
ned=':'.join(str(p) for p in [ROOT/'src/artery',ROOT/'src/traci',BASE/'extern/veins/examples/veins',BASE/'extern/veins/src/veins',BASE/'extern/inet/src',BASE/'extern/inet/examples',BASE/'extern/inet/tutorials',BASE/'extern/inet/showcases'])
libs=[BASE_BUILD/'src/artery/envmod/libartery_envmod.so',ROOT/'build/libartery_core.so',BASE_BUILD/'src/traci/libtraci.so',BASE_BUILD/'extern/libveins.so',BASE_BUILD/'extern/libINET.so']
cmd=[str(OMNET/'bin/opp_run_release'),'-n',ned,*sum((['-l',str(p)] for p in libs),[]),'-u','Cmdenv','-f','deployment.ini','-c','V231_Deployment_'+name.replace('-','_'),'-r',str(seed-1),'--sim-time-limit='+str(duration)+'s','--result-dir='+str(out)]
hashfile=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
inputs_start={str(p.relative_to(out/'inputs')):hashfile(p) for p in sorted((out/'inputs').rglob('*')) if p.is_file()}
start=time.time();monotonic_start=time.perf_counter();record={**c,'seed':seed,'phase':phase,'duration_s':duration,'command':cmd,'cwd':str(out/'inputs'),'start_epoch':start,'wall_clock_basis':'time.perf_counter monotonic','plan_sha256':hashfile(ROOT/'plan.json'),'core_sha256':hashfile(ROOT/'build/libartery_core.so'),'inputs_sha256_start':inputs_start};(out/'execution-start.json').write_text(json.dumps(record,indent=2))
with (out/'run.log').open('w') as log:r=subprocess.run(cmd,cwd=out/'inputs',env=env,stdout=log,stderr=subprocess.STDOUT)
inputs_end={name:hashfile(out/'inputs'/name) if (out/'inputs'/name).is_file() else None for name in inputs_start}
generated={str(p.relative_to(out/'inputs')):hashfile(p) for p in sorted((out/'inputs').rglob('*')) if p.is_file() and str(p.relative_to(out/'inputs')) not in inputs_start}
record.update(end_epoch=time.time(),wall_s=time.perf_counter()-monotonic_start,exit_code=r.returncode,size_bytes=sum(p.stat().st_size for p in out.rglob('*') if p.is_file()),inputs_sha256_end=inputs_end,generated_files_in_inputs_directory=generated,inputs_unchanged=inputs_start==inputs_end,core_sha256_end=hashfile(ROOT/'build/libartery_core.so'))
(out/'execution.json').write_text(json.dumps(record,indent=2));print(json.dumps(record))
if r.returncode:
 print('\n'.join((out/'run.log').read_text(errors='replace').splitlines()[-30:]));raise SystemExit(r.returncode)
