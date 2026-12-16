"""Independent post-clear count check for40 preserved clear-repeat executions.

No simulation, cryptographic packet re-verification, or original-file writes.
"""
import os
from collections import defaultdict
import csv
from decimal import Decimal as D
import hashlib
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
ROOT=Path(os.environ['DENM_EVAL_ROOT'])
PRIOR_AUDIT=HERE.parent/'full320/audit-report.json'
ACCEPT={'accepted_immediate','accepted_matured'}
NAMES=('OR-OFF-clear-repeat','AND-OFF-clear-repeat','OR-T3-clear-repeat','AND-T3-clear-repeat')


def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):
            h.update(block)
    return h.hexdigest()


def csv_read(path):
    with path.open(encoding='utf-8',newline='') as stream:
        return list(csv.DictReader(stream))


def write_csv(path,rows):
    with path.open('x',encoding='utf-8',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)


def main():
    prior=json.loads(PRIOR_AUDIT.read_text(encoding='utf-8'))
    if sha(ROOT/'plan.json')!=prior['plan_sha256'] or sha(ROOT/'primary-results.json')!=prior['primary_results_sha256']:
        raise ValueError('Plan or saved reference changed since completed primary audit')
    plan=json.loads((ROOT/'plan.json').read_text())
    reference=json.loads((ROOT/'primary-results.json').read_text())
    lookup={(r['name'],r['seed']):r for r in reference['runs']}
    consumed={}
    def checked(path):
        relative=path.relative_to(ROOT).as_posix();actual=sha(path)
        if actual!=prior['raw_file_hashes'].get(relative):
            raise ValueError('Raw hash changed or absent from previous verified index '+relative)
        consumed[relative]=actual
        return path
    vehicle_rows=[];seed_rows=[]
    for spec in plan['runs']:
        if spec['name'] not in NAMES:
            continue
        directory=ROOT/'main'/f"{spec['name']}-s{spec['seed']}"
        execution=json.loads(checked(directory/'execution.json').read_text())
        if execution['exit_code']!=0 or not execution['inputs_unchanged'] or execution['core_sha256']!=execution['core_sha256_end']:
            raise ValueError('Execution gate failed')
        if spec['resolution_s']!=60 or spec['duration_s']!=120:
            raise ValueError('Unexpected normal-clear observation design')
        cars=defaultdict(list)
        for row in csv_read(checked(directory/'routes.csv')):
            if row['role']!='honest' or 'rsu_' in row['module']:
                raise ValueError('Unexpected population')
            cars[row['module']].append(row)
        events=defaultdict(list)
        for path in sorted(directory.glob('receiver-*.csv')):
            rows=csv_read(checked(path))
            modules={r['module'] for r in rows}
            if len(modules)>1:
                raise ValueError('Receiver file spans multiple modules')
            for line,row in enumerate(rows,2):
                if row['module'] not in cars:
                    continue
                trace=events[row['module']]
                if trace and D(row['t'])<D(trace[-1]['t']):
                    raise ValueError('Receiver file time order regressed')
                row['source_line']=line
                row['source_file']=path.name
                trace.append(row)
        selected=[]
        for module,path_rows in cars.items():
            observed_at_clear=any(int(r['t_raw'])==60_000_000_000_000 for r in path_rows)
            covered=D(path_rows[0]['t'])<=60<D(path_rows[-1]['t'])
            trace=events[module]
            before=[r for r in trace if D(r['t'])<60]
            state_before=int(before[-1]['state']) if before else -1
            eligible=observed_at_clear and covered and state_before==0
            if not eligible:
                continue
            end=min(D(120),D(path_rows[-1]['t']))


            action=(before[-1]['originator'],before[-1]['sequence'])
            matching=[(i,r) for i,r in enumerate(trace) if (r['originator'],r['sequence'])==action and D(60)<=D(r['t'])<=end
                      and int(r['termination'])==1 and r['sender']!=r['originator']]
            received=next((r for i,r in matching if r['stage']=='diagnostic'),None)
            accepted=next(((i,r) for i,r in matching if r['stage'] in ACCEPT),None)
            reappeared=None
            if accepted:
                index,accepted_row=accepted
                if int(accepted_row['state'])!=2 or int(accepted_row['active'])!=0:
                    raise ValueError('Accepted negation did not enter NEGATED')
                for row in trace[index+1:]:
                    if D(row['t'])>end:
                        break
                    if (row['originator'],row['sequence'])==action and int(row['state'])==0:
                        reappeared=row
                        break
                if reappeared and (reappeared['stage'] not in ACCEPT or int(reappeared['termination'])!=-1):
                    raise ValueError('First ACTIVE restoration was not explicitly logged accepted nontermination')
            row={'name':spec['name'],'seed':spec['seed'],'traciId':path_rows[0]['traciId'],'module':module,
                 'observed_at_clear_raw_tick':observed_at_clear,'preclear_last_state':state_before,
                 'preclear_last_event_s':before[-1]['t'],'observation_end_s':end,
                 'termination_received':received is not None,'first_negation_received_s':received['t'] if received else None,
                 'termination_accepted':accepted is not None,'first_negation_accepted_s':accepted[1]['t'] if accepted else None,
                 'accepted_stage':accepted[1]['stage'] if accepted else None,
                 'accepted_source_file':accepted[1]['source_file'] if accepted else None,
                 'accepted_source_line':accepted[1]['source_line'] if accepted else None,
                 'active_reappeared_after_first_acceptance':reappeared is not None,
                 'first_active_reappearance_s':reappeared['t'] if reappeared else None,
                 'reappearance_source_file':reappeared['source_file'] if reappeared else None,
                 'reappearance_source_line':reappeared['source_line'] if reappeared else None}
            selected.append(row);vehicle_rows.append(row)
        ref=lookup[(spec['name'],spec['seed'])]
        ref_reappeared={r['id'] for r in ref['cost_details'] if r['recurrence']}
        actual_reappeared={r['traciId'] for r in selected if r['active_reappeared_after_first_acceptance']}
        actual_C={r['traciId'] for r in selected}
        actual_F={r['traciId'] for r in selected if r['termination_received']}
        actual_A={r['traciId'] for r in selected if r['termination_accepted']}
        if actual_C!=set(ref['cost_C_vehicle_ids']) or actual_F!=set(ref['cost_F_vehicle_ids']) or actual_A!=set(ref['cost_accepted_vehicle_ids']) or actual_reappeared!=ref_reappeared:
            raise ValueError('Independent event-count mismatch against preserved reference '+str((spec['name'],spec['seed'])))
        seed_rows.append({'name':spec['name'],'seed':spec['seed'],'C':len(actual_C),'F':len(actual_F),
                          'accepted':len(actual_A),'active_reappeared':len(actual_reappeared),
                          'C_ids':';'.join(sorted(actual_C)),'accepted_ids':';'.join(sorted(actual_A)),
                          'reappeared_ids':';'.join(sorted(actual_reappeared))})
    if len(seed_rows)!=40:
        raise ValueError('Expected40 independent saved executions')
    totals={name:{key:sum(r[key] for r in seed_rows if r['name']==name) for key in ('C','F','accepted','active_reappeared')} for name in NAMES}
    expected={NAMES[0]:{'C':40,'F':40,'accepted':40,'active_reappeared':0},
              NAMES[1]:{'C':40,'F':40,'accepted':40,'active_reappeared':40},
              NAMES[2]:{'C':40,'F':40,'accepted':2,'active_reappeared':0},
              NAMES[3]:{'C':40,'F':40,'accepted':2,'active_reappeared':1}}
    if totals!=expected:
        raise ValueError('Manuscript aggregate count mismatch')
    write_csv(HERE/'vehicle-count-details.csv',vehicle_rows)
    write_csv(HERE/'seed-counts.csv',seed_rows)
    report={'status':'PASS_INDEPENDENT_NORMAL_CLEAR_REPEAT_POSTCLEAR_COUNT_CHECK',
            'runs':40,'source_root_read_only':str(ROOT),'raw_files_hash_rechecked':len(consumed),
            'prior_measurement_audit_sha256':sha(PRIOR_AUDIT),'reused_frozen_source_hash_audit':prior['source_hashes_verified_against_frozen'],
            'totals':totals,'raw_file_hashes':consumed,
            'definitions':{'C':'honest observed vehicle with actual60s raw path tick, observation spanning60s, and last strictly pre60s logged state ACTIVE',
                           'F':'C vehicle with matching third-party negation diagnostic during60s to its actual observation end, capped120s',
                           'accepted':'first matching legitimate schedule negation with accepted_immediate/accepted_matured in actual source log order',
                           'reappeared':'any subsequent ACTIVE state before actual observation end; first restoration must explicitly be an accepted nontermination; equal-time records retain original file order',
                           'normal_truth':'danger-clear and legitimacy are the assigned clear-repeat schedule, not inferred from packet semantics',
                           'units':'vehicle counts across10 seeds per condition; no packet or vehicle count is treated as an independent experiment count',
                           'scope':'count validation only; no new wireless simulation, cryptographic re-verification, latency estimation or postclear display model',
                           'reference':'all C/F/accepted/reappeared vehicle identity sets independently agree with preserved per-run reference; aggregate expected manuscript counts also match'}}
    (HERE/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2,default=str)+'\n',encoding='utf-8')
    text=['Normal clear-repeat post-clear count check: PASS','',
          '40 preserved executions;10 seeds per rule/policy combination; no new simulation or cryptographic packet verification.',
          'Every input file was re-hashed against the earlier fully verified raw index; source hash audit was reused.','']
    for name,value in totals.items():
        text.append(f"{name}: C={value['C']}, F={value['F']}, accepted={value['accepted']}, ACTIVE reappeared={value['active_reappeared']}")
    text+=['','C includes actual observation at60s and ACTIVE immediately before60s.',
           'Reappearance is evaluated after first legitimate negation acceptance, in actual receiver event order, until last observed vehicle sample capped120s.',
           'Both T3 acceptors occur in seed5; vehicle details and raw line references are in vehicle-count-details.csv.',
           'Original input/source files were not modified.']
    (HERE/'README.txt').write_text('\n'.join(text)+'\n',encoding='utf-8')
    print(json.dumps({'status':report['status'],'runs':40,'totals':totals,'output':str(HERE)},ensure_ascii=False,indent=2))


if __name__=='__main__':
    main()
