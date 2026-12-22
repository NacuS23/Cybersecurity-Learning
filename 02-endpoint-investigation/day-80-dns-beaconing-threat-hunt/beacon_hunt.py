"""Day 80: DNS beaconing hunt on a fictional dataset.

Groups DNS queries by (host, domain), computes the gaps between queries and
flags pairs whose timing is suspiciously regular. Fictional data only.
"""
import json, statistics, sys
from collections import defaultdict
from datetime import datetime

MIN_QUERIES = 8      # need enough samples to judge regularity
MAX_CV = 0.10        # coefficient of variation: stdev / mean of gaps

def load(path):
    with open(path) as f:
        return json.load(f)

def analyse(events):
    groups = defaultdict(list)
    for e in events:
        groups[(e["host"], e["domain"])].append(datetime.fromisoformat(e["time"]))
    results = []
    for (host, domain), times in sorted(groups.items()):
        times.sort()
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        if len(times) < 2:
            results.append(dict(host=host, domain=domain, queries=len(times), mean_gap=None, cv=None, flag="too few"))
            continue
        mean = statistics.mean(gaps)
        sd = statistics.pstdev(gaps)
        cv = sd / mean if mean else 0
        if len(times) < MIN_QUERIES:
            flag = "too few"
        elif cv <= MAX_CV:
            flag = "REGULAR - review"
        else:
            flag = "irregular"
        results.append(dict(host=host, domain=domain, queries=len(times), mean_gap=round(mean, 1), cv=round(cv, 3), flag=flag))
    return results

if __name__ == "__main__":
    res = analyse(load(sys.argv[1]))
    print(f"{'host':8} {'domain':26} {'n':>3} {'mean_gap_s':>10} {'cv':>6}  flag")
    for r in res:
        print(f"{r['host']:8} {r['domain']:26} {r['queries']:>3} {str(r['mean_gap']):>10} {str(r['cv']):>6}  {r['flag']}")
