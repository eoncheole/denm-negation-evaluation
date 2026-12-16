import concurrent.futures, datetime, hashlib, json, os, subprocess, sys, time
from pathlib import Path

ROOT=Path(os.environ['DENM_EVAL_ROOT'])
SCRIPT_DIR=Path(__file__).resolve().parent
phase=sys.argv[1];workers=int(sys.argv[2]);plan=json.loads((ROOT/'plan.json').read_text())
if not 1 <= workers <= 12: raise SystemExit('workers must be 1..12')
if phase=='pilot-v2':
    needed=['OR-OFF-base','AND-OFF-copy','AND-OFF-rise','OR-T3-preinject','OR-T3-clear-stop','AND-OFF-clear-repeat','AND-T3-clear-repeat','OR-T3-cancellation','OR-OFF-one-copy','AND-OFF-one-rise']
    jobs=[r for r in plan['runs'] if r['seed']==1 and r['name'] in needed]
elif phase=='main': jobs=plan['runs']
else: raise SystemExit('unknown phase')
start=time.perf_counter();done=[];errors=[]
summary=ROOT/f'{phase}-progress.json';logfile=ROOT/f'{phase}-progress.jsonl'
def write_progress(active):
    state={'phase':phase,'controller_pid':os.getpid(),'workers':workers,'planned':len(jobs),'completed':len(done),'failed':len(errors),'active':active,'monotonic_wall_s':time.perf_counter()-start,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'success_runs':done,'failed_runs':errors}
    temp=summary.with_suffix('.tmp');temp.write_text(json.dumps(state,indent=2));temp.replace(summary)
def run(r):
    cmd=['python3',str(SCRIPT_DIR/'run_one.py'),r['name'],str(r['seed']),phase]
    p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    result={'name':r['name'],'seed':r['seed'],'directory':str(ROOT/phase/f'{r["name"]}-s{r["seed"]}'),'exit_code':p.returncode}
    if p.returncode: result['error_tail']=p.stdout[-5000:]
    return result
write_progress(0)
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
    futures={pool.submit(run,r):r for r in jobs}
    for f in concurrent.futures.as_completed(futures):
        result=f.result()
        (done if result['exit_code']==0 else errors).append(result)
        with logfile.open('a') as log: log.write(json.dumps(result)+'\n')
        write_progress(min(workers,len(jobs)-len(done)-len(errors)))
        print(json.dumps({'phase':phase,'completed':len(done),'failed':len(errors),'planned':len(jobs),'last':result['name'],'seed':result['seed'],'wall_s':round(time.perf_counter()-start,3)}),flush=True)
write_progress(0)
raise SystemExit(1 if errors else 0)
