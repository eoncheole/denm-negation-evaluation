"""Check trajectory equivalence over all preserved conditions, by seed/horizon.

This only reads the original route files and compares exact recorded trajectory
fields. Availability fields are excluded because they are experimental outcomes.
"""
import csv
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sys

root, out = map(Path, sys.argv[1:])
plan = json.loads((root/'plan.json').read_text())
fields = ('t_raw','traciId','role','edge','lane','routeIndex','lanePos','odometer','speed','x','y','route')
groups = defaultdict(list)
for spec in plan['runs']:
    path = root/'main'/f"{spec['name']}-s{spec['seed']}"/'routes.csv'
    digest, n = hashlib.sha256(), 0
    with path.open(encoding='utf-8',newline='') as handle:
        for row in csv.DictReader(handle):
            digest.update(json.dumps([row[k] for k in fields],ensure_ascii=False,separators=(',',':')).encode())
            digest.update(b'\n')
            n += 1
    groups[(spec['seed'],spec['duration_s'])].append({'name':spec['name'],'rows':n,'trajectory_sha256':digest.hexdigest()})
report_groups = []
for (seed,horizon), records in sorted(groups.items()):
    equal = len({r['trajectory_sha256'] for r in records}) == 1
    report_groups.append({'seed':seed,'duration_s':horizon,'all_trajectory_records_identical':equal,'conditions':records})
report = {'status':'PASS' if all(g['all_trajectory_records_identical'] for g in report_groups) else 'DIFFERENCES_FOUND',
          'scope':'320 runs; compare within equal-seed/equal-duration groups only; 120s and420s are not pooled',
          'fields_compared':fields,'groups':report_groups}
out.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'status':report['status'],'groups':len(report_groups),'runs':len(plan['runs'])}))
if report['status'] != 'PASS':
    raise SystemExit(1)
