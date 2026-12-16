"""Join completed primary outputs to quantify one-time-injection cohort impact.

No simulator and no Linux raw-data input are accessed by this script.
"""
from collections import defaultdict
import csv
from decimal import Decimal as D
import hashlib
import json
from pathlib import Path
import statistics


HERE = Path(__file__).resolve().parent
INPUTS = {
    'measurements': HERE/'full320/vehicle-metrics.csv',
    'seed_measurements': HERE/'full320/seed-metrics.csv',
    'cohorts': HERE/'preinject-cohorts-v2/vehicle-cohorts.csv',
}
OUTPUT = HERE/'cohort-impact-v1'
COHORTS = ('preinject_accepted', 'other_existing', 'later_arrivals')
METRICS = ('exposure_vehicle_s', 'sampled_absent_vehicle_s', 'event_absent_vehicle_s',
           'sampled_cohort_absence_pct', 'event_cohort_absence_pct',
           'sampled_contribution_to_total_pct_points', 'event_contribution_to_total_pct_points')


def read(path):
    with path.open(encoding='utf-8',newline='') as stream:
        return list(csv.DictReader(stream))


def stats(values):
    values=list(values)
    if len(values)!=10:
        raise ValueError('Ten seed-level observations required')
    mean=statistics.mean(values)
    half=2.2621571628540993*statistics.stdev(values)/(10**.5)
    return {'n':10,'mean':mean,'ci95_low':mean-half,'ci95_high':mean+half,
            'median':statistics.median(values),'min':min(values),'max':max(values)}


def write_csv(path,rows):
    with path.open('x',encoding='utf-8',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)


def main():
    OUTPUT.mkdir(exist_ok=False)
    measurement_rows=read(INPUTS['measurements'])
    cohort_rows=read(INPUTS['cohorts'])
    seed_lookup={(r['name'],int(r['seed'])):r for r in read(INPUTS['seed_measurements'])}
    measurement_lookup={(r['name'],int(r['seed']),r['traciId']):r for r in measurement_rows}
    if len(measurement_lookup)!=len(measurement_rows):
        raise ValueError('Duplicate vehicle measurement key')
    joined=[]
    seen=set()
    for c in cohort_rows:
        key=c['name'],int(c['seed']),c['traciId']
        if key in seen:
            raise ValueError('Duplicate cohort key')
        seen.add(key)
        row=measurement_lookup[key]
        if c['module']!=row['node']:
            raise ValueError('Vehicle/module identity mismatch')
        accepted=c['preinject_accepted']=='True'
        existing=c['existing_at_generation']=='True'
        later=c['newly_observed_after_generation']=='True'
        if existing==later or (accepted and not existing):
            raise ValueError('Invalid onset partition')
        group='preinject_accepted' if accepted else 'other_existing' if existing else 'later_arrivals'
        joined.append({'name':c['name'],'seed':int(c['seed']),'traciId':c['traciId'],'cohort':group,
                       **{k:D(row[k]) for k in ('exposure_vehicle_s','sampled_absent_vehicle_s','event_absent_vehicle_s')}})
    if len(joined)!=680:
        raise ValueError('Expected340 honest vehicles per rule')
    seed_groups=defaultdict(list)
    for row in joined:
        seed_groups[(row['name'],row['seed'])].append(row)
    aggregate=[]
    closure=[]
    for (name,seed),rows in sorted(seed_groups.items()):
        total=sum((r['exposure_vehicle_s'] for r in rows),D(0))
        if abs(total-D(seed_lookup[(name,seed)]['exposure_vehicle_s']))>D('1e-17'):
            raise ValueError('Partition denominator differs from primary result')
        local=[]
        for cohort in COHORTS:
            selected=[r for r in rows if r['cohort']==cohort]
            sums={k:sum((r[k] for r in selected),D(0)) for k in ('exposure_vehicle_s','sampled_absent_vehicle_s','event_absent_vehicle_s')}
            if sums['exposure_vehicle_s']<=0:
                raise ValueError('Empty per-seed cohort; cannot silently zero conditional ratio')
            entry={'name':name,'seed':seed,'cohort':cohort,'vehicles':len(selected),**sums,
                   'sampled_cohort_absence_pct':D(100)*sums['sampled_absent_vehicle_s']/sums['exposure_vehicle_s'],
                   'event_cohort_absence_pct':D(100)*sums['event_absent_vehicle_s']/sums['exposure_vehicle_s'],
                   'sampled_contribution_to_total_pct_points':D(100)*sums['sampled_absent_vehicle_s']/total,
                   'event_contribution_to_total_pct_points':D(100)*sums['event_absent_vehicle_s']/total}
            aggregate.append(entry);local.append(entry)
        for metric,reference in (('sampled_contribution_to_total_pct_points','sampled_absence_pct'),('event_contribution_to_total_pct_points','event_absence_pct')):
            error=sum((r[metric] for r in local),D(0))-D(seed_lookup[(name,seed)][reference])
            if abs(error)>D('1e-17'):
                raise ValueError('Cohort contributions do not reconstruct primary ratio')
            closure.append({'name':name,'seed':seed,'metric':metric,'closure_error_pct_points':error})
    summaries=[]
    for name in ('OR-T3-preinject','AND-T3-preinject'):
        for cohort in COHORTS:
            selected=[r for r in aggregate if r['name']==name and r['cohort']==cohort]
            pooled={k:sum((r[k] for r in selected),D(0)) for k in ('exposure_vehicle_s','sampled_absent_vehicle_s','event_absent_vehicle_s')}
            pooled['vehicles']=sum(r['vehicles'] for r in selected)
            pooled['sampled_absence_pct']=D(100)*pooled['sampled_absent_vehicle_s']/pooled['exposure_vehicle_s']
            pooled['event_absence_pct']=D(100)*pooled['event_absent_vehicle_s']/pooled['exposure_vehicle_s']
            summaries.append({'name':name,'cohort':cohort,
                              'seed_statistics':{k:stats(float(r[k]) for r in selected) for k in METRICS},
                              'pooled_descriptive_only':pooled})
    write_csv(OUTPUT/'joined-vehicles.csv',joined)
    write_csv(OUTPUT/'seed-cohort-impact.csv',aggregate)
    write_csv(OUTPUT/'partition-closure.csv',closure)
    flat=[]
    for entry in summaries:
        for metric,value in entry['seed_statistics'].items():
            flat.append({'name':entry['name'],'cohort':entry['cohort'],'metric':metric,**value})
    write_csv(OUTPUT/'summary-statistics.csv',flat)
    report={'status':'COMPLETE_JOIN_OF_PREVIOUSLY_VERIFIED_OUTPUTS_NO_NEW_RAW_EXECUTION',
            'input_sha256':{str(path):hashlib.sha256(path.read_bytes()).hexdigest() for path in INPUTS.values()},
            'definitions':{
                'cohorts':'preinject_accepted19 / other_existing21 / later_arrivals300 per rule, partition at actual one-time injection generation',
                'observation':'same existing approach exposure windows10--420s, 0<d<=1000m, original endpoint clipping, fixed RSU excluded',
                'conditional_absence':'cohort absent vehicle-seconds divided by cohort exposed vehicle-seconds; seed ratio first, n10 Student-t mean/individual95% CI',
                'contribution':'cohort absent vehicle-seconds divided by whole-seed exposed vehicle-seconds times100; three contributions add exactly to primary total absence percent within every seed',
                'exposure_absence_units':'vehicle-seconds; per-seed totals summarized across10 seeds, not average driver loss duration',
                'pooled':'sum across10 seeds is descriptive only; pooled percentage is not the manuscript mean of10 seed ratios and has no inferential CI here',
                'causal_scope':'cohort membership is based on actual attack reception; cohort contrast is descriptive, not a randomized causal effect or an isolated benefit of a defense',
                'ci':'individual symmetric t intervals, not simultaneous coverage; bounded/non-normal outcomes can make approximation uncertain',
            },
            'summaries':summaries,
            'max_partition_closure_error_pct_points':max(abs(r['closure_error_pct_points']) for r in closure)}
    (OUTPUT/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2,default=str)+'\n',encoding='utf-8')
    lines=['One-time pre-injection cohort impact; join of completed outputs only','',
           'Independent statistical unit:10 seeds per rule. No new simulator or raw-data run.',
           'Each cohort is defined at the actual first injection generation. All exposure uses the original approach denominator.',
           'The mean within-cohort percentage and the contribution to overall percentage have different denominators.','']
    for entry in summaries:
        if entry['name']!='OR-T3-preinject':
            continue
        pooled=entry['pooled_descriptive_only'];s=entry['seed_statistics']
        lines.extend([entry['cohort'],
            f"  Vehicles across10 seeds: {pooled['vehicles']}",
            f"  Total observed exposure: {pooled['exposure_vehicle_s']} vehicle-s",
            f"  Total sampled/event absence: {pooled['sampled_absent_vehicle_s']} / {pooled['event_absent_vehicle_s']} vehicle-s",
            f"  Mean seed conditional absence(sample): {s['sampled_cohort_absence_pct']['mean']:.9f}% [{s['sampled_cohort_absence_pct']['ci95_low']:.9f}, {s['sampled_cohort_absence_pct']['ci95_high']:.9f}]",
            f"  Mean seed conditional absence(event): {s['event_cohort_absence_pct']['mean']:.9f}% [{s['event_cohort_absence_pct']['ci95_low']:.9f}, {s['event_cohort_absence_pct']['ci95_high']:.9f}]",
            f"  Mean contribution to whole result(sample/event): {s['sampled_contribution_to_total_pct_points']['mean']:.9f} / {s['event_contribution_to_total_pct_points']['mean']:.9f} percentage points",''])
    lines.extend(['Pooled time sums above are descriptive totals, not independent statistical sample sizes.',
                  'Both rule-specific summaries, all seed intervals and mean95% CIs are in report.json and summary-statistics.csv.',
                  'Partition closure checks ensure cohort contributions reconstruct every existing primary per-seed result.'])
    (OUTPUT/'README.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print(json.dumps({'status':report['status'],'output':str(OUTPUT),'summaries':summaries},ensure_ascii=False,default=str,indent=2))


if __name__=='__main__':
    main()
