"""Requested contrasts from completed per-seed output; no raw re-read."""
import csv
import json
import math
from pathlib import Path
import statistics

here = Path(__file__).resolve().parent
with (here/'full320/seed-metrics.csv').open(encoding='utf-8',newline='') as handle:
    rows = list(csv.DictReader(handle))
lookup = {(r['name'],int(r['seed'])):r for r in rows}

def summary(values):
    mean = statistics.mean(values)
    half = 2.2621571628540993*statistics.stdev(values)/math.sqrt(10)
    return {'n':10,'mean':mean,'ci95_low':mean-half,'ci95_high':mean+half,'per_seed':dict(zip(range(1,11),values))}

result = {'scope':'within-seed contrasts from independently recomputed full320 output; percentage-point units; individual Student-t95% intervals',
          'T3_copy_AND_minus_OR':{
              metric:summary([float(lookup[('AND-T3-copy',s)][metric])-float(lookup[('OR-T3-copy',s)][metric]) for s in range(1,11)])
              for metric in ('sampled_absence_pct','event_absence_pct')},
          'AND_OFF_copy_event_minus_sampled':summary([float(lookup[('AND-OFF-copy',s)]['event_minus_sampled_pct_points']) for s in range(1,11)])}
(here/'requested-contrasts.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:v for k,v in result.items() if k!='scope'},ensure_ascii=False,indent=2))
