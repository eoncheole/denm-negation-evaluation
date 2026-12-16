"""Export already computed primary event audit statistics; no raw alteration."""
import csv
import json
from pathlib import Path
import statistics

here = Path(__file__).resolve().parent
root = here/'full320'
summary = json.loads((root/'condition-summary.json').read_text())
with (root/'condition-summary.csv').open('x',encoding='utf-8',newline='') as handle:
    rows = [{'name':name,'metric':metric,**value} for name,metrics in summary.items() for metric,value in metrics.items()]
    writer = csv.DictWriter(handle,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
with (root/'seed-metrics.csv').open(encoding='utf-8',newline='') as handle:
    seed_rows = list(csv.DictReader(handle))
lookup = {(r['name'],int(r['seed'])):r for r in seed_rows}
pairs = []
for name in summary:
    if not name.startswith('OR-'):
        continue
    other = 'AND-'+name[3:]
    for metric in ('sampled_absence_pct','event_absence_pct'):
        values = [float(lookup[(other,s)][metric])-float(lookup[(name,s)][metric]) for s in range(1,11)]
        mean = statistics.mean(values)
        half = 2.2621571628540993*statistics.stdev(values)/(10**.5)
        pairs.append({'comparison':other+' minus '+name,'metric':metric,'n':10,'mean_pct_points':mean,'ci95_low':mean-half,'ci95_high':mean+half,
                      'median':statistics.median(values),'min':min(values),'max':max(values)})
with (root/'paired-AND-minus-OR.csv').open('x',encoding='utf-8',newline='') as handle:
    writer = csv.DictWriter(handle,fieldnames=list(pairs[0]));writer.writeheader();writer.writerows(pairs)
lines = ['Independent primary CRW measurement results, 2026-10-20 (Asia/Seoul)',
         '', '320 original executions read; no simulation re-executed and no original file changed.',
         '9360 consumed raw files passed preserved SHA-256 checks; four core state/observer source files matched the frozen manifest.',
         'All original sampled metrics were independently reproduced; maximum percentage error2.842170943040401e-14 percentage points.',
         '', 'Means and individual Student-t95% intervals follow. n=10 seeds per condition.',
         'Bounded/bimodal seed results still limit the coverage interpretation of these symmetric intervals.', '']
for name in summary:
    if not name.endswith(('base','copy','preinject','clear-stop','clear-repeat','cancellation')):
        continue
    sm,ev,di = [summary[name][key] for key in ('sampled_absence_pct','event_absence_pct','event_minus_sampled_pct_points')]
    lines += [name,
        f"  sampled mean {sm['mean']:.9f}%",
        f"  event mean {ev['mean']:.9f}% [{ev['ci95_low']:.9f}, {ev['ci95_high']:.9f}], median{ev['median']:.9f}%, range{ev['min']:.9f}--{ev['max']:.9f}%",
        f"  event minus sampled {di['mean']:.9f} pp [{di['ci95_low']:.9f}, {di['ci95_high']:.9f}]",'']
lines += ['Normal-termination runs: approach availability stops at60s and therefore does not measure the post-clear cost.',
          'The existing normal-termination cost table is not replaced by these approach-availability values.',
          'See condition-summary.csv, seed-metrics.csv, vehicle-metrics.csv and audit-report.json for full data and semantics.',
          'See paired-AND-minus-OR.csv for within-seed rule contrasts; these are individual intervals, not simultaneous guarantees.']
(here/'RESULTS.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
print('Summary CSV, paired contrasts and RESULTS.txt written')
