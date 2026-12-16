#!/usr/bin/env python3
"""Hand-built preflight integrity fixtures only; no scientific data or simulation."""
import argparse
import importlib.util
import json
from pathlib import Path


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True,help='New fixture/output directory')
    args=parser.parse_args()
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    spec=importlib.util.spec_from_file_location('portable_audit',Path(__file__).with_name('portable_reanalysis.py'))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    root=out/'synthetic-input';root.mkdir()
    content=b'SYNTHETIC_PREFLIGHT_FIXTURE_NOT_EXPERIMENT\n'
    import hashlib
    digest=hashlib.sha256(content).hexdigest()
    def write(path,data):
        path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
    cases=[{'name':name,'seed':seed} for name in mod.REPRESENTATIVE for seed in range(1,11)]
    mod.save(root/'plan.json',{'title':'Synthetic integrity fixture, not experimental evidence','runs':cases})
    ph=mod.sha(root/'plan.json')
    records=[]
    missing='main/AND-OFF-copy-s1/receiver-fixture.csv'
    for case in cases:
        for filename in ('execution.json','routes.csv','receiver-fixture.csv'):
            relative='main/%s-s%s/%s'%(case['name'],case['seed'],filename)
            records.append({'relative_path':relative,'bytes':len(content),'sha256':digest})
            if relative!=missing:
                write(root/relative,content)
    for name in mod.SOURCES:
        write(root/'src'/name,content)
    mod.save(root/'frozen-manifest.json',{'plan_sha256':ph,'source_sha256':dict.fromkeys(mod.SOURCES,digest),'inputs_sha256':{}})
    mod.save(root/'primary-results.json',{'plan_sha256':ph})
    write(root/'primary-run-metrics.csv',content)
    index={'plan_sha256':ph,'condition_archives':[{'record_inventory':records}]}
    (root/'package').mkdir();mod.save(root/'package/main-raw-index.json',index)
    checks=[]
    def attempt(name,expected_error):
        target=out/name;target.mkdir()
        try:
            mod.preflight(root,'representative',target)
        except ValueError as error:
            if expected_error not in str(error):
                raise
            checks.append({'check':name,'status':'PASS','refusal':str(error)})
        else:
            raise AssertionError('Expected refusal for '+name)
    attempt('missing-receiver','Missing 1')
    write(root/missing,content)
    valid=out/'complete-fixture';valid.mkdir()
    mod.preflight(root,'representative',valid)
    checks.append({'check':'complete90-file-fixture','status':'PASS','scope':'integrity checker only; not valid CSV experiments'})
    write(root/missing,b'CORRUPTED_FIXTURE\n')
    attempt('changed-receiver','hash mismatch')
    index['condition_archives'][0]['record_inventory'].append({'relative_path':'../escape.csv','bytes':0,'sha256':'0'*64})
    mod.save(root/'package/main-raw-index.json',index)
    attempt('path-traversal','Unsafe manifest path')
    outside=out/'outside-file.csv';write(outside,content)
    outside_dir=out/'outside-directory';outside_dir.mkdir();write(outside_dir/'raw.csv',content)
    for name,link,target,is_directory,relative in (
        ('final-file-link-escape',root/'outside-file-link.csv',outside,False,'outside-file-link.csv'),
        ('parent-link-escape',root/'outside-parent-link',outside_dir,True,'outside-parent-link/raw.csv'),
    ):
        try:
            link.symlink_to(target,target_is_directory=is_directory)
        except (OSError,NotImplementedError) as error:
            checks.append({'check':name,'status':'SKIP','reason':'Platform did not permit creating this fixture link: '+str(error)})
            continue
        try:
            mod.safe_path(root,relative)
        except ValueError as error:
            if 'escapes input root' not in str(error):
                raise
            checks.append({'check':name,'status':'PASS','refusal':str(error)})
        else:
            raise AssertionError('Expected link escape refusal: '+name)
    result={'status':'PASS_PREFLIGHT_LOGIC_ONLY','scope':__doc__,'checks':checks}
    mod.save(out/'selftest-report.json',result)
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
