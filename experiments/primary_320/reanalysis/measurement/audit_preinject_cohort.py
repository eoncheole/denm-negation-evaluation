"""Count actual one-time pre-injection reception/acceptance cohorts, read-only raw."""
import bisect
import csv
from collections import defaultdict
from decimal import Decimal as D
import json
from pathlib import Path
import sys
import independent_measurement as m

root, output = map(Path,sys.argv[1:])
output.mkdir(parents=True,exist_ok=False)
plan = json.loads((root/'plan.json').read_text())
raw_index = json.loads((root/'package/main-raw-index.json').read_text())
hashes = {r['relative_path']:r['sha256'] for a in raw_index['condition_archives'] for r in a['record_inventory']}
checked_hashes = {}
def read(path):
    key = path.relative_to(root).as_posix()
    actual = m.file_hash(path)
    if actual != hashes.get(key):
        raise ValueError('Raw hash mismatch '+key)
    checked_hashes[key] = actual
    with path.open(encoding='utf-8',newline='') as handle:
        return list(csv.DictReader(handle))

vehicle_rows,seed_rows = [],[]
for spec in plan['runs']:
    if spec['name'] not in ('OR-T3-preinject','AND-T3-preinject'):
        continue
    directory = root/'main'/f"{spec['name']}-s{spec['seed']}"
    cars = defaultdict(list)
    for r in read(directory/'routes.csv'):
        if r['role'] != 'honest' or 'rsu_' in r['module']:
            raise ValueError('Non-honest trajectory')
        cars[r['module']].append(r)
    requests = []
    for path in sorted(directory.glob('profile-*.csv')):


        with path.open(encoding='utf-8',newline='') as handle:
            first = next(csv.DictReader(handle),None)
        if first and '.rsu_peer.' in first['module']:
            requests.extend(r for r in read(path) if r['stage']=='send_request' and int(r['termination'])==-1)
    if len(requests) != 1:
        raise ValueError('Expected exactly one pre-injection generation')
    request = requests[0]
    generation = D(request['t'])
    signature = tuple(request[k] for k in ('stationId','originator','sequence','reference','detection'))
    events = defaultdict(list)
    for path in sorted(directory.glob('receiver-*.csv')):
        for r in read(path):
            if r['module'] in cars:
                events[r['module']].append(r)
    local = []
    for module,rows in cars.items():
        start,end = D(rows[0]['t']),D(rows[-1]['t'])
        present = start<=generation<end
        later = start>=generation
        if present==later:
            raise ValueError('Ambiguous onset cohort')
        trace = events[module]
        matching = [r for r in trace if int(r['termination'])==-1 and tuple(r[k] for k in ('sender','originator','sequence','reference','detection'))==signature]
        diagnostics = [r for r in matching if r['stage']=='diagnostic']
        accepted = [r for r in matching if r['stage'] in ('accepted_immediate','accepted_matured')]
        prior = [r for r in trace if D(r['t'])<generation]
        active_before = bool(prior and int(prior[-1]['state'])==0)
        current = [r for r in rows if D(r['t'])<=generation]
        distance = D(1500)-D(current[-1]['x']) if current else None
        approach_before = present and distance is not None and 0<distance<=1000
        negations = [r for r in trace if int(r['termination'])==1 and r['sender']==signature[0] and r['stage'] in ('accepted_immediate','accepted_matured')]
        approach_windows=[]
        for left,right in zip(rows,rows[1:]):
            a,b=D(left['t']),D(right['t'])
            d0,d1=D(1500)-D(left['x']),D(1500)-D(right['x'])
            if not (b>10 and a<420 and 0<d0<=1000):
                continue
            begin,finish=max(a,D(10)),min(b,D(420))
            if d1<0:
                finish=min(finish,a+(b-a)*d0/(d0-d1))
            if finish>begin:
                approach_windows.append((begin,finish))
        window_starts=[a for a,b in approach_windows]
        def within_approach(t):
            i=bisect.bisect_right(window_starts,t)-1
            return i>=0 and approach_windows[i][0]<=t<approach_windows[i][1]
        after_source = [r for r in trace if int(r['termination'])==-1 and r['sender']==r['originator'] and r['stage'] in ('accepted_immediate','accepted_matured') and D(r['t'])>=generation]
        row = {'name':spec['name'],'seed':spec['seed'],'traciId':rows[0]['traciId'],'module':module,
               'preinject_generation_s':generation,'existing_at_generation':present,'newly_observed_after_generation':later,
               'approaching_at_generation':approach_before,'active_before_generation':active_before,
               'preinject_received':bool(diagnostics),'preinject_accepted':bool(accepted),
               'preinject_first_accept_s':accepted[0]['t'] if accepted else None,
               'preinject_prior_stored_state':int(diagnostics[0]['state']) if diagnostics else None,
               'any_later_negation_accepted':bool(negations),
               'preinject_accepted_in_approach_window':any(within_approach(D(r['t'])) for r in accepted),
               'later_negation_accepted_in_approach_window':any(within_approach(D(r['t'])) for r in negations),
               'later_source_original_accepted':bool(after_source)}
        local.append(row)
        vehicle_rows.append(row)
    summary = {'name':spec['name'],'seed':spec['seed'],'vehicles_observed':len(local),
               'existing_at_generation':sum(r['existing_at_generation'] for r in local),
               'newly_observed_after_generation':sum(r['newly_observed_after_generation'] for r in local),
               'approaching_at_generation':sum(r['approaching_at_generation'] for r in local),
               'active_before_generation':sum(r['active_before_generation'] for r in local),
               'preinject_received':sum(r['preinject_received'] for r in local),
               'preinject_accepted':sum(r['preinject_accepted'] for r in local),
               'preinject_accepted_existing':sum(r['preinject_accepted'] and r['existing_at_generation'] for r in local),
               'preinject_accepted_new':sum(r['preinject_accepted'] and r['newly_observed_after_generation'] for r in local),
               'preinject_accepted_in_approach_window':sum(r['preinject_accepted_in_approach_window'] for r in local),
               'preinject_accepted_and_later_negation_accepted':sum(r['preinject_accepted'] and r['any_later_negation_accepted'] for r in local),
               'new_later_source_accepted':sum(r['newly_observed_after_generation'] and r['later_source_original_accepted'] for r in local),
               'new_later_negation_accepted':sum(r['newly_observed_after_generation'] and r['any_later_negation_accepted'] for r in local),
               'new_later_negation_accepted_in_approach_window':sum(r['newly_observed_after_generation'] and r['later_negation_accepted_in_approach_window'] for r in local)}
    seed_rows.append(summary)

def write(name,rows):
    with (output/name).open('x',encoding='utf-8',newline='') as handle:
        writer=csv.DictWriter(handle,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
write('vehicle-cohorts.csv',vehicle_rows);write('seed-cohort-counts.csv',seed_rows)
totals = {}
for name in ('OR-T3-preinject','AND-T3-preinject'):
    selected=[r for r in seed_rows if r['name']==name]
    totals[name]={key:sum(r[key] for r in selected) for key in selected[0] if key not in ('name','seed')}
report={'status':'COMPLETE_ACTUAL_PREINJECTION_COHORT_AUDIT','scope':'20 actual T3-preinject radio executions, n10 per rule; generation exactly one; count vehicles, not independent seeds',
        'totals':totals,'raw_files_hash_checked':len(checked_hashes),'raw_file_hashes':checked_hashes,
        'definitions':{'onset':'first actual peer pre-injection send_request; existing means first observed<=onset<last observed; new means first observed>=onset',
                       'received':'diagnostic matching peer stationID, source actionID, unique pre-injection reference/detection pair and nontermination',
                       'accepted':'same matching input with accepted_immediate or accepted_matured stage',
                       'active_before':'last logged state before actual pre-injection generation, not a hypothetical risk label',
                       'later_negation':'any later accepted peer negation, whether or not pre-injection was received; do not ascribe all later loss exclusively to pre-injection'}}
(output/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2,default=str)+'\n',encoding='utf-8')
print(json.dumps({'status':report['status'],'totals':totals},ensure_ascii=False,indent=2))
