import hashlib,json,os,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parent
WORK=Path(os.environ['DENM_BENCH_WORK_ROOT'])
BASE=Path(os.environ['DENM_ADDITIONAL_SOURCE_ROOT'])
RUNROOT=Path(os.environ['DENM_ADDITIONAL_RUN_ROOT'])
REPO=Path(os.environ['A4MD_ROOT'])
OMNET=Path(os.environ['OMNETPP_ROOT'])
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
WORK.mkdir(exist_ok=True)
for name in ('inputs','logs','validation','results','src'):(WORK/name).mkdir(exist_ok=True)
if not (WORK/'runtime/lib').exists():shutil.copytree(BASE/'runtime/lib',WORK/'runtime/lib')
if not (WORK/'headers').exists():shutil.copytree(BASE/'src',WORK/'headers')
files={str(p.relative_to(WORK)):dict(bytes=p.stat().st_size,sha256=sha(p)) for folder in ('runtime','headers') for p in (WORK/folder).rglob('*') if p.is_file()}
expected_core=os.environ.get('DENM_EXPECTED_CORE_SHA256')
if expected_core and files['runtime/lib/libartery_core.so']['sha256']!=expected_core:raise ValueError('Unexpected core hash')
record=dict(status='ISOLATED_COPIES_READY',work=str(WORK),files=files,original_source_root=str(BASE/'src'),original_raw_root=str(RUNROOT/'raw/main'),originals_modified=False)
(WORK/'setup.json').write_text(json.dumps(record,indent=2));(ROOT/'setup.json').write_text(json.dumps(record,indent=2))
env=os.environ.copy()
for key in ('LD_PRELOAD','LD_AUDIT'):env.pop(key,None)
env['LD_LIBRARY_PATH']=str(WORK/'runtime/lib')+':'+str(OMNET/'lib')
command=['g++','-std=c++14','-O3','-DNDEBUG','-DBOOST_ALL_NO_LIB','-DVANETZA_WITH_CRYPTOPP','-I'+str(WORK/'headers'),'-I'+str(OMNET/'include'),'-I'+str(REPO/'extern/vanetza'),'-I'+str(REPO/'extern/vanetza/vanetza/asn1/support'),str(ROOT/'receiver_benchmark.cc'),'-L'+str(WORK/'runtime/lib'),'-L'+str(OMNET/'lib'),'-Wl,-rpath,'+str(WORK/'runtime/lib'),'-Wl,-rpath,'+str(OMNET/'lib'),'-lartery_core','-lvanetza_asn1','-lvanetza_asn1_its','-lvanetza_asn1_support','-lvanetza_common','-lvanetza_security','-loppenvir','-loppsim','-loppcommon','-lboost_system','-lboost_date_time','-pthread','-o',str(WORK/'receiver_benchmark')]
command.insert(command.index('-lartery_core')+1,'-lvanetza_btp')
command[command.index('-lartery_core'):command.index('-lartery_core')]=['-Wl,--no-as-needed','-lartery_envmod']
p=subprocess.run(command,env=env,capture_output=True,text=True)
if (ROOT/'build.json').exists():
    prev=json.loads((ROOT/'build.json').read_text());attempt=ROOT/('build-attempt-'+prev['source_sha256'][:12]);attempt.mkdir(exist_ok=True)
    shutil.copy2(ROOT/'build.json',attempt/'build.json');shutil.copy2(ROOT/'build.log',attempt/'build.log')
(ROOT/'build.log').write_text(p.stdout+p.stderr)
build=dict(command=command,returncode=p.returncode,source_sha256=sha(ROOT/'receiver_benchmark.cc'),binary_sha256=sha(WORK/'receiver_benchmark') if p.returncode==0 else None,compiler=subprocess.run(['g++','--version'],capture_output=True,text=True).stdout)
if p.returncode==0:
    deps=subprocess.run(['ldd',str(WORK/'receiver_benchmark')],env=env,capture_output=True,text=True,check=True).stdout
    build['dependencies']=deps;assert 'not found' not in deps
    shutil.copy2(ROOT/'receiver_benchmark.cc',WORK/'src/receiver_benchmark.cc')
    shutil.copy2(WORK/'receiver_benchmark',ROOT/'receiver_benchmark')
(ROOT/'build.json').write_text(json.dumps(build,indent=2));(WORK/'build.json').write_text(json.dumps(build,indent=2))
print(json.dumps(dict(status=record['status'],build_returncode=p.returncode,binary_sha256=build['binary_sha256'],copied_files=len(files))))
if p.returncode:print(p.stderr[-6000:]);raise SystemExit(p.returncode)
