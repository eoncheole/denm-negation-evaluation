"""Windows QPC controller; one persistent isolated C++ receiver benchmark at a time."""
import argparse,ctypes,hashlib,json,math,os,queue,random,statistics,subprocess,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
WORK=os.environ['DENM_BENCH_WORK_ROOT']
OMNET=Path(os.environ['OMNETPP_ROOT'])
WSL_DISTRO=os.environ.get('WSL_DISTRO','Ubuntu')
WSL_USER=os.environ.get('WSL_USER','')
CPU_AFFINITY=os.environ.get('CPU_AFFINITY','2')
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
FAMILIES=('benign','copy','adaptive')
CASES=[dict(index=i,family=f,seed=q,name=f'{f}-s{q}') for i,(f,q) in enumerate((f,q) for f in FAMILIES for q in range(1,11))]
KERNEL=ctypes.WinDLL('kernel32',use_last_error=True)
freq=ctypes.c_longlong();assert KERNEL.QueryPerformanceFrequency(ctypes.byref(freq));FREQ=freq.value
def qpc():
    v=ctypes.c_longlong();assert KERNEL.QueryPerformanceCounter(ctypes.byref(v));return v.value
def load(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def wsl(code):
    return subprocess.run(['wsl','-d',WSL_DISTRO]+(['-u',WSL_USER] if WSL_USER else [])+['--exec','python3','-c',code],capture_output=True,text=True,check=True).stdout
class Server:
    def __init__(self,tag):
        self.out=ROOT/'measurements'/tag;self.out.mkdir(parents=True,exist_ok=False)
        self.log=(self.out/'commands.jsonl').open('w',encoding='utf-8');self.seq=0;self.points=[]
        wsl('from pathlib import Path; p=Path('+repr(WORK+'/phases/'+tag)+');p.mkdir(parents=True,exist_ok=False);(p/"validation").mkdir(); names='+repr([x['name'] for x in CASES])+';Path('+repr(WORK+'/inputs.list')+').write_text("".join('+repr(WORK+'/inputs/')+'+n+"/trace.txt\\n" for n in names))')
        args=['wsl','-d',WSL_DISTRO]+(['-u',WSL_USER] if WSL_USER else [])+['--cd',WORK+'/phases/'+tag,'--exec','env','-u','LD_PRELOAD','-u','LD_AUDIT','LD_LIBRARY_PATH='+WORK+'/runtime/lib:'+str(OMNET/'lib'),'taskset','-c',CPU_AFFINITY,WORK+'/receiver_benchmark',WORK+'/inputs.list']
        self.err=(self.out/'stderr.log').open('w',encoding='utf-8')
        self.p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.err,text=True,encoding='utf-8',bufsize=1)
        self.q=queue.Queue()
        def reader():
            for line in self.p.stdout:self.q.put(line)
            self.q.put(None)
        threading.Thread(target=reader,daemon=True).start()
        self.ready=self.response('START',qpc(),120)
        assert self.ready['response']['kind']=='ready',self.ready
        self.boot=self.ready['response']['clock']['boot_id']
    def response(self,cmd,sent,timeout):
        line=self.q.get(timeout=timeout);received=qpc()
        if line is None:raise RuntimeError('Benchmark exited: '+(self.out/'stderr.log').read_text())
        response=json.loads(line)
        row=dict(seq=self.seq,command=cmd,win_send_qpc=sent,win_recv_qpc=received,qpc_frequency=FREQ,response=response)
        self.seq+=1;self.log.write(json.dumps(row)+'\n');self.log.flush()
        c=response.get('clock')
        if c:
            if c['raw_post_ns']<c['raw_pre_ns']:raise RuntimeError('RAW decreased within probe')
            if self.points:
                prior=self.points[-1]['response']['clock']
                if c['boot_id']!=prior['boot_id'] or c['raw_pre_ns']<prior['raw_post_ns']:raise RuntimeError('Boot or RAW discontinuity')
            self.points.append(row)
        return row
    def call(self,cmd,timeout=120):
        sent=qpc();self.p.stdin.write(cmd+'\n');self.p.stdin.flush();return self.response(cmd,sent,timeout)
    def run(self,index,model,hold,loops,detail=0,validation=False):
        return self.call(f'{"VALIDATE" if validation else "RUN"} {index} {model} {hold} {loops} {detail}')
    def ping_burst(self):
        rows=[self.call('PING') for _ in range(5)]
        return min(rows,key=lambda r:r['win_recv_qpc']-r['win_send_qpc'])
    def finish(self):
        self.p.stdin.write('QUIT\n');self.p.stdin.flush();self.p.stdin.close();rc=self.p.wait(timeout=30);self.log.close();self.err.close()
        if rc:raise RuntimeError('Benchmark exit '+str(rc))
        return clock_audit(self.points)
def clock_audit(points):
    reference=next(x for x in points if x['response']['kind']=='ping')
    a=reference['response']['clock'];rows=[];bad=[];rates=[];accepted=[];inconclusive=[]
    for p in points:
        c=p['response']['clock'];lo=(p['win_send_qpc']-reference['win_recv_qpc'])/FREQ;hi=(p['win_recv_qpc']-reference['win_send_qpc'])/FREQ
        if lo<=0:continue
        rate_lo=(c['raw_pre_ns']-a['raw_post_ns'])/1e9/hi;rate_hi=(c['raw_post_ns']-a['raw_pre_ns'])/1e9/lo
        row=dict(seq=p['seq'],qpc_elapsed_min_s=lo,qpc_elapsed_max_s=hi,rate_min=rate_lo,rate_max=rate_hi,mono_minus_raw_ns=c['mono_ns']-(c['raw_pre_ns']+c['raw_post_ns'])/2,real_minus_raw_ns=c['real_ns']-(c['raw_pre_ns']+c['raw_post_ns'])/2)
        rows.append(row)
        if lo>=10:
            rates.append(row)
            if rate_lo>1.0005 or rate_hi<.9995:bad.append(row)
            if rate_lo>=.9995 and rate_hi<=1.0005:accepted.append(row)
            else:inconclusive.append(row)
    last_ping=next(x for x in reversed(points) if x['response']['kind']=='ping')
    last_good=any(x['seq']==last_ping['seq'] for x in accepted)
    busy=[x['response']['thread_cpu_ns']/x['response']['raw_ns'] for x in points if x['response']['kind']=='busy']
    cpu_good=len(busy)>=2 and all(0<r<=1.001 for r in busy)
    return dict(status='PASS_RAW_QPC_WITH_SECONDARY_CLOCKS_REPORTED' if last_good and accepted and not bad else 'FAIL_OR_INCONCLUSIVE',boot_id=a['boot_id'],samples=len(points),eligible_rate_points=len(rates),contained_rate_points=len(accepted),inconclusive_rate_points=len(inconclusive),failed_rate_points=bad,final_ping_contained=last_good,rate_tolerance_ppm=500,cpu_auxiliary_guard=dict(status='PASS_BUSY_RATIO' if cpu_good else 'DO_NOT_USE_CPU_AS_VALIDATED_AUXILIARY',busy_ratios=busy,max_allowed=1.001),rows=rows,notes=['Windows QPC and Linux RAW are cross-checked APIs, not external SI calibration.','Cumulative probe spans compare clocks, not the selectively timed receive/timer region.','Overlap with the permitted rate band alone is inconclusive; a contained final interval is required.','UTC/monotonic anomalies are reported separately and are not substituted for RAW.'])
def local_clock_detector(before,after):
    a=before['response']['clock'];b=after['response']['clock']
    qlo=(after['win_send_qpc']-before['win_recv_qpc'])/FREQ;qhi=(after['win_recv_qpc']-before['win_send_qpc'])/FREQ
    rlo=(b['raw_pre_ns']-a['raw_post_ns'])/1e9;rhi=(b['raw_post_ns']-a['raw_pre_ns'])/1e9
    budget=.001+.001*qhi
    bad=rlo>qhi+budget or rhi<qlo-budget
    return dict(status='FAIL_LOCAL_DISCONTINUITY' if bad else 'PASS_LOCAL_GROSS_CHANGE_DETECTOR',before_seq=before['seq'],after_seq=after['seq'],qpc_interval_s=[qlo,qhi],raw_interval_s=[rlo,rhi],absolute_slack_s=.001,rate_slack_ppm=1000,total_slack_s=budget,notes='Local gross-change detection with IPC uncertainty; not the long-span500ppm precision check.')
def normalized(row):
    r=row['response'];return r['raw_ns']/r['loops']/r['receives_per_loop']/1000
def checkpoint(s,name,value):
    (s.out/name).write_text(json.dumps(value,indent=2),encoding='utf-8')
def verify_frozen(plan):
    assert sha(Path(__file__))==plan['controller_sha256']
    mounted='/mnt/'+ROOT.drive[0].lower()+str(ROOT)[2:].replace('\\','/')+'/plan.json'
    code='import json,hashlib;from pathlib import Path;root=Path('+repr(WORK)+');spec=json.loads(Path('+repr(mounted)+').read_text())["linux_files"];bad=[];[(bad.append(n) if hashlib.sha256((root/n).read_bytes()).hexdigest()!=h else None) for n,h in spec.items()];assert not bad,bad;print(json.dumps(dict(status="PASS_ACTUAL_LINUX_FROZEN_FILES",files=len(spec))))'
    return json.loads(wsl(code))
def main():
    ap=argparse.ArgumentParser();ap.add_argument('action',choices=['smoke','pilot','main']);ap.add_argument('--tag');args=ap.parse_args();tag=args.tag or args.action
    if args.action=='main':
        plan=load(ROOT/'plan.json');assert plan['status']=='FROZEN_BEFORE_MAIN';assert sha(ROOT/'receiver_benchmark')==plan['binary_sha256']
    s=Server(tag);checkpoint(s,'controller.json',dict(command='run_benchmark.py '+args.action,qpc_frequency=FREQ,cases=CASES,ready=s.ready,binary_sha256=sha(ROOT/'receiver_benchmark'),controller_sha256=sha(Path(__file__))))
    try:
        if args.action=='main':checkpoint(s,'frozen-before.json',verify_frozen(plan))
        for j in range(5):s.call('PING')
        busy=s.call('BUSY 1000');calib=s.call('CALIB 200000');checkpoint(s,'preflight.json',dict(busy=busy,calibration=calib))
        if args.action=='smoke':
            for case in (0,10,20):
                for model in (0,1):
                    for hold in (0,1):s.run(case,model,hold,1,validation=True)
            for j in range(22):s.call('PING');time.sleep(.5)
        elif args.action=='pilot':
            outcomes={};calibration=[];pilot=[]
            for case in CASES:
                for model in (0,1):
                    for hold in (0,1):
                        v=s.run(case['index'],model,hold,1,validation=True);outcomes[f'{case["index"]}-{model}-{hold}']=v['response']

                        r=s.run(case['index'],model,hold,2);assert r['response']['digest']==v['response']['digest']
                        calibration.append(dict(case=case,model=model,hold=hold,record=r))
            checkpoint(s,'validation-outcomes.json',outcomes);checkpoint(s,'duration-calibration.json',calibration)
            for case in [c for c in CASES if c['seed'] in (1,2)]:
                for model in (0,1):
                    samples=[x['record']['response'] for x in calibration if x['case']['index']==case['index'] and x['model']==model]
                    loops=max(1,math.ceil(.08e9/min(x['raw_ns']/x['loops'] for x in samples)))
                    for rep in range(4):
                        row=dict(case=case,model=model,rep=rep,loops=loops,order=[rep%2,1-rep%2],measurements={})
                        for hold in row['order']:
                            s.run(case['index'],model,hold,2)
                            r=s.run(case['index'],model,hold,loops);assert r['response']['digest']==outcomes[f'{case["index"]}-{model}-{hold}']['digest'];row['measurements'][str(hold)]=r
                        pilot.append(row)
                    print(json.dumps(dict(phase='pilot',case=case['name'],model=model,pairs=len(pilot))),flush=True)
            checkpoint(s,'pilot-pairs.json',pilot)
        else:
            outcomes=load(ROOT/'measurements/pilot/validation-outcomes.json');rng=random.Random(plan['order_seed']);observations=[];local=[]
            for rep in range(plan['paired_repetitions']):
                cells=[(c,m) for c in CASES for m in (0,1)];rng.shuffle(cells)
                for case,model in cells:
                    before=s.ping_burst()
                    loops=plan['trace_loops'][f'{case["index"]}-{model}'];order=[(rep+case['index']+model)%2,1-(rep+case['index']+model)%2]
                    for detail in (0,1):
                        row=dict(case=case,model=model,rep=rep,detail=detail,loops=loops,order=order,measurements={})
                        for hold in order:
                            s.run(case['index'],model,hold,plan['warmup_loops'])
                            r=s.run(case['index'],model,hold,loops,detail);assert r['response']['digest']==outcomes[f'{case["index"]}-{model}-{hold}']['digest']
                            row['measurements'][str(hold)]=r
                        observations.append(row)
                        with (s.out/'pairs.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(row)+'\n')
                    after=s.ping_burst();d=local_clock_detector(before,after);d.update(case=case,model=model,rep=rep);local.append(d)
                    with (s.out/'local-clock-detectors.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(d)+'\n')
                    if d['status'].startswith('FAIL'):raise RuntimeError('Local RAW/QPC discontinuity')
                print(json.dumps(dict(phase='main',round=rep+1,planned_rounds=plan['paired_repetitions'],paired_records=len(observations))),flush=True)
            checkpoint(s,'main-pairs.json',observations)
        s.call('BUSY 1000');s.call('CALIB 200000');s.call('PING');quality=s.finish();checkpoint(s,'clock-audit.json',quality)
        checkpoint(s,'completion.json',dict(status='COMPLETE' if quality['status'].startswith('PASS') else 'CLOCK_QUALITY_NOT_PASSED',phase=args.action,commands=s.seq,clock_status=quality['status'],binary_sha256=sha(ROOT/'receiver_benchmark')))
        if args.action=='main':checkpoint(s,'frozen-after.json',verify_frozen(plan))
        print(json.dumps(dict(phase=args.action,status='COMPLETE',clock_status=quality['status'],commands=s.seq)),flush=True)
    except BaseException:
        if s.p.poll() is None:s.p.terminate();s.p.wait(timeout=15)
        raise
if __name__=='__main__':main()
