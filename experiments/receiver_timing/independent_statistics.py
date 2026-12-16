"""Independent, standard-library timing statistics. Never starts a benchmark.

The final completion/clock/frozen/functional gates are read BEFORE main timing
rows. This module writes only a new output directory after all checks pass.
No primary-analysis module is imported. Integer timings use exact Fractions.
"""
import argparse
import collections
import csv
import hashlib
import itertools
import json
import math
import statistics
import sys
from decimal import Decimal, localcontext
from fractions import Fraction
from pathlib import Path

sys.dont_write_bytecode = True
T9 = 2.2621571628540993

T11 = 2.2009851601
PRIMARY = "total_raw_us_per_receive"
CPU = "total_thread_cpu_us_per_receive"
RX = "receive_instrumented_raw_us_per_receive"
TICK = "timer_instrumented_raw_us_per_tick"
METRICS = {PRIMARY: (0, "raw_ns", "receives_per_loop", "us/receive"),
           CPU: (0, "thread_cpu_ns", "receives_per_loop", "us/receive"),
           RX: (1, "rx_instrumented_ns", "receives_per_loop", "us/receive"),
           TICK: (1, "timer_instrumented_ns", "ticks_per_loop", "us/tick")}
OUTCOME = ("digest", "outcome_counts_per_loop", "receives_per_loop", "ticks_per_loop",
           "notify_per_loop", "matured_per_loop", "expired_per_loop")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as src:
        for block in iter(lambda: src.read(1024*1024), b""):
            value.update(block)
    return value.hexdigest()


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def jsonl(path):
    with Path(path).open(encoding="utf-8-sig") as src:
        return [json.loads(line) for line in src if line.strip()]


def exact(value):
    if not isinstance(value, Fraction):
        value = Fraction(value)
    with localcontext() as ctx:
        ctx.prec = 50
        return str(Decimal(value.numerator)/Decimal(value.denominator))


def average(values):
    return sum(values, Fraction(0))/len(values)


def describe(values, critical):
    require(len(values) > 1, "At least two units required")
    mean = average(values)
    floating = [float(value) for value in values]
    sd = statistics.stdev(floating)
    half = critical*sd/math.sqrt(len(values))
    return dict(n=len(values), mean_exact=exact(mean), mean=float(mean),
                median=statistics.median(floating), min=min(floating), max=max(floating),
                sd=sd, ci95_low=float(mean)-half, ci95_high=float(mean)+half,
                ci95_halfwidth=half)


def write_csv(path, rows):
    require(rows, "Refusing an empty expected table")
    keys = list(dict.fromkeys(k for row in rows for k in row))
    with path.open("x", encoding="utf-8", newline="") as dst:
        writer = csv.DictWriter(dst, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def preflight(root, phase, functional_path):
    """Do not inspect timing pairs until all final run gates exist and pass."""
    consumed = {}
    def record(path):
        path = Path(path)
        require(path.is_file(), "Required completed-run artifact missing: "+str(path))
        consumed[str(path.resolve())] = sha(path)
        return load(path)

    plan = record(root/"plan.json")
    require(plan["status"] == "FROZEN_BEFORE_MAIN", "Plan is not frozen")
    require(plan["paired_repetitions"] == 12 and plan["warmup_loops"] == 2,
            "Unexpected R/W: independent review required before changing analysis")
    require(plan["input_seeds"] == list(range(1, 11)), "Expected exactly seeds1..10")
    require(plan["families"] == ["benign", "copy", "adaptive"], "Family scope changed")
    require(len(plan["models"]) == 2 and len(plan["cases"]) == 30, "Case/model scope changed")
    require(plan["planned_primary_pairs"] == plan["planned_auxiliary_pairs"] == 720,
            "Unexpected pair counts")
    phase_dir = root/"measurements"/phase
    complete = record(phase_dir/"completion.json")
    require(complete["status"] == "COMPLETE" and complete["phase"] == "main",
            "Final main completion not confirmed; no timing data read")
    require(complete["binary_sha256"] == plan["binary_sha256"], "Completion binary differs")
    quality = record(phase_dir/"clock-audit.json")
    require(quality["status"] == "PASS_RAW_QPC_WITH_SECONDARY_CLOCKS_REPORTED",
            "RAW/QPC clock gate has not passed")
    require(complete["clock_status"] == quality["status"], "Completion/clock status disagree")
    require(quality["final_ping_contained"] and quality["contained_rate_points"] > 0
            and not quality["failed_rate_points"] and quality["rate_tolerance_ppm"] == 500,
            "Strict long-span clock evidence incomplete")
    cpu_allowed = quality["cpu_auxiliary_guard"]["status"] == "PASS_BUSY_RATIO"
    for name in ["frozen-before.json", "frozen-after.json"]:
        frozen = record(phase_dir/name)
        require(frozen["status"] == "PASS_ACTUAL_LINUX_FROZEN_FILES"
                and frozen["files"] == len(plan["linux_files"]), "Actual Linux freeze gate missing/failed")
    for name, field in [("receiver_benchmark", "binary_sha256"),
                        ("receiver_benchmark.cc", "source_sha256"),
                        ("run_benchmark.py", "controller_sha256")]:
        consumed[str((root/name).resolve())] = sha(root/name)
        require(sha(root/name) == plan[field], "Current Windows counterpart differs from plan: "+name)
    manifest = record(root/"inputs/input-manifest.json")
    require(sha(root/"inputs/input-manifest.json") == plan["input_manifest_sha256"],
            "Input manifest changed")
    require(manifest["status"] == "PASS" and manifest["cases"] == 30, "Input corpus is incomplete")
    require(sha(root/"functional-audit-pilot-v1.json") == plan["functional_pilot_sha256"],
            "Planned pilot functional report changed")
    functional = record(functional_path)
    require(functional["status"] == "PASS" and functional["phase"] == "main"
            and functional["failure_count"] == 0 and functional["csv_policies"] == 120,
            "Independent main functional gate missing/failed")
    require(functional["binary_sha256"] == plan["binary_sha256"], "Functional binary differs")
    require(functional["input_manifest_sha256"] == plan["input_manifest_sha256"],
            "Functional report refers to a different input corpus")
    require(functional["commands_sha256"] == sha(phase_dir/"commands.jsonl"),
            "Functional command audit is stale")
    outcomes_path = root/"measurements/pilot/validation-outcomes.json"
    outcomes = record(outcomes_path)
    require(functional["validation_outcomes_sha256"] == sha(outcomes_path),
            "Functional outcome reference differs")
    controller = record(phase_dir/"controller.json")
    require(controller["binary_sha256"] == plan["binary_sha256"]
            and controller["controller_sha256"] == plan["controller_sha256"]
            and controller["cases"] == plan["cases"], "Actual controller identity/settings differ")

    return plan, phase_dir, manifest, functional, outcomes, controller, quality, cpu_allowed, consumed


def analyze(root, phase, functional_path, output):
    require(not output.exists(), "Output directory already exists; refusing replacement")
    data = preflight(root, phase, functional_path)
    plan, phase_dir, manifest, functional, outcomes, controller, quality, cpu_allowed, consumed = data
    cases = {c["index"]: c for c in plan["cases"]}
    corpus = {d["directory"]: d for d in manifest["datasets"]}
    require(set(cases) == set(range(30)), "Noncontiguous case indices")
    for case in cases.values():
        require(case["name"] == case["family"]+"-s"+str(case["seed"]), "Case identity mismatch")
        require(case["name"] in corpus, "Case missing from input corpus")
    commands_path = phase_dir/"commands.jsonl"
    commands = jsonl(commands_path)
    consumed[str(commands_path.resolve())] = sha(commands_path)
    require([r["seq"] for r in commands] == list(range(len(commands))), "Command sequence has gaps/duplicates")
    by_seq = {r["seq"]: r for r in commands}
    complete = load(phase_dir/"completion.json")
    require(complete["commands"] == len(commands), "Completion command count differs")
    run_commands = {}
    warmups = collections.Counter()
    boot = quality["boot_id"]
    previous_raw = None
    for record in commands:
        response = record["response"]
        clock = response.get("clock")
        if clock:
            require(clock["boot_id"] == boot and clock["raw_post_ns"] >= clock["raw_pre_ns"],
                    "Boot/RAW probe changed")
            if previous_raw is not None:
                require(clock["raw_pre_ns"] >= previous_raw, "RAW clock went backwards")
            previous_raw = clock["raw_post_ns"]
        tokens = record["command"].split()
        if not tokens or tokens[0] != "RUN":
            continue
        require(len(tokens) == 6, "Malformed RUN command")
        index, model, hold, loops, detail = map(int, tokens[1:])
        require(index in cases and model in (0, 1) and hold in (0, 1) and detail in (0, 1),
                "Command outside planned scope")
        expected = outcomes[f"{index}-{model}-{hold}"]
        require(response["kind"] == "result" and response["trace"] == "trace.txt", "Wrong response type")
        require((response["model"], response["hold"], response["loops"], response["detail"])
                == (model, hold, loops, detail), "RUN settings/response disagree")
        for field in OUTCOME:
            require(response[field] == expected[field], "Functional mismatch: "+field)
        d = corpus[cases[index]["name"]]
        require(response["receives_per_loop"] == d["receptions"]
                and response["ticks_per_loop"] == d["timer_ticks"], "Wrong workload denominator")
        require(sum(response["outcome_counts_per_loop"]) == response["receives_per_loop"],
                "Outcome counts are not all receive calls")
        require(response["raw_ns"] > 0, "Nonpositive RAW timed duration")
        if cpu_allowed:
            require(response["thread_cpu_ns"] > 0, "Nonpositive validated CPU duration")
        run_commands[record["seq"]] = (index, model, hold, loops, detail)
        if loops == plan["warmup_loops"]:
            require(detail == 0, "Unexpected warmup detail")
            warmups[(index, model, hold)] += 1
    expected_run_count = 30*2*12*2*2*2
    require(len(run_commands) == expected_run_count, "Missing/extra RUN commands")
    require(functional["commands_audited_counts"].get("RUN") == expected_run_count,
            "Functional audit did not cover all RUN commands")
    require(all(warmups[(i,m,h)] == 24 for i,m,h in itertools.product(range(30),range(2),range(2))),
            "Warmup command counts differ from fixed protocol")
    pairs_path = phase_dir/"main-pairs.json"
    pairs = load(pairs_path)
    consumed[str(pairs_path.resolve())] = sha(pairs_path)
    pairs_log_path = phase_dir/"pairs.jsonl"
    require(pairs == jsonl(pairs_log_path), "Final pairs differ from append-only pair log")
    consumed[str(pairs_log_path.resolve())] = sha(pairs_log_path)
    require(len(pairs) == 1440, "Expected exactly1440 final paired records")
    seen = set()
    measured_sequences = set()
    block_rows = []
    grouped = collections.defaultdict(lambda: {"off": [], "on": [], "delta": []})
    round_grouped = collections.defaultdict(list)
    active_metrics = [PRIMARY, RX, TICK] + ([CPU] if cpu_allowed else [])
    for pair in pairs:
        index, model, rep, detail = pair["case"]["index"], pair["model"], pair["rep"], pair["detail"]
        require(pair["case"] == cases[index], "Pair case metadata differs from plan")
        key = (index, model, rep, detail)
        require(key not in seen and model in (0,1) and rep in range(12) and detail in (0,1),
                "Duplicate or out-of-scope pair")
        seen.add(key)
        loops = plan["trace_loops"][f"{index}-{model}"]
        require(pair["loops"] == loops and loops != plan["warmup_loops"], "Wrong/ambiguous loop count")
        order = [(rep+index+model)%2, 1-(rep+index+model)%2]
        require(pair["order"] == order and set(pair["measurements"]) == {"0","1"}, "Pair order or policy missing")
        rows = [pair["measurements"][str(h)] for h in (0,1)]
        require(rows[order[0]]["seq"] < rows[order[1]]["seq"], "Measured order differs")
        for hold, record in enumerate(rows):
            seq = record["seq"]
            require(seq not in measured_sequences and record == by_seq.get(seq), "Pair/command identity mismatch")
            measured_sequences.add(seq)
            require(run_commands[seq] == (index,model,hold,loops,detail), "Pair references wrong RUN")
        case = cases[index]
        for metric in active_metrics:
            metric_detail, numerator, denominator, unit = METRICS[metric]
            if detail != metric_detail:
                continue
            values = [Fraction(r["response"][numerator], loops*r["response"][denominator]*1000)
                      for r in rows]
            delta = values[1]-values[0]
            group = grouped[(case["family"],model,case["seed"],metric)]
            for field, value in [("off",values[0]),("on",values[1]),("delta",delta)]:
                group[field].append(value)
            round_grouped[(case["family"],model,rep,metric)].append(delta)
            block_rows.append(dict(family=case["family"], seed=case["seed"], case=index,
                                   model=model, rep=rep, detail=detail, metric=metric, unit=unit,
                                   loops=loops, receives_per_loop=rows[0]["response"]["receives_per_loop"],
                                   ticks_per_loop=rows[0]["response"]["ticks_per_loop"],
                                   off_exact=exact(values[0]), on_exact=exact(values[1]),
                                   on_minus_off_exact=exact(delta), first_policy=order[0]))
    require(seen == set(itertools.product(range(30),range(2),range(12),range(2))),
            "Incomplete planned case/model/rep/detail grid")
    require(len(measured_sequences) == 2880, "Wrong measured command count")
    local_path = phase_dir/"local-clock-detectors.jsonl"
    local = jsonl(local_path)
    consumed[str(local_path.resolve())] = sha(local_path)
    local_keys = set()
    for record in local:
        key = (record["case"]["index"],record["model"],record["rep"])
        require(key not in local_keys and record["status"] == "PASS_LOCAL_GROSS_CHANGE_DETECTOR",
                "Missing/failed local clock detector")
        local_keys.add(key)
        require(record["before_seq"] in by_seq and record["after_seq"] in by_seq,
                "Local detector references a missing probe")
    require(local_keys == set(itertools.product(range(30),range(2),range(12))),
            "Local clock coverage is incomplete")

    seed_rows = []
    summaries = collections.defaultdict(lambda: {"off":[],"on":[],"delta":[]})
    precision = []
    target = plan["technical_precision_design"]["target_halfwidth_us"]
    require(target == .05, "Technical precision target changed")
    for (family,model,seed,metric), group in sorted(grouped.items()):
        require(all(len(v) == 12 for v in group.values()), "Wrong technical repeat count")
        means = {k: average(v) for k,v in group.items()}
        require(means["delta"] == means["on"]-means["off"], "Paired mean arithmetic mismatch")
        technical = describe(group["delta"], T11)
        seed_rows.append(dict(family=family,model=model,seed=seed,metric=metric,unit=METRICS[metric][3],
                              technical_pairs=12, off_mean_exact=exact(means["off"]),
                              on_mean_exact=exact(means["on"]), on_minus_off_mean_exact=exact(means["delta"]),
                              technical_delta_sd=technical["sd"],technical_df=11,
                              technical_delta_ci95_low=technical["ci95_low"],
                              technical_delta_ci95_high=technical["ci95_high"],
                              technical_delta_halfwidth=technical["ci95_halfwidth"]))
        for field,value in means.items():
            summaries[(family,model,metric)][field].append(value)
        if metric == PRIMARY:
            precision.append(dict(family=family,model=model,seed=seed,
                                  metric=metric,target_halfwidth_us=target,
                                  achieved_halfwidth_us=technical["ci95_halfwidth"],
                                  target_met=technical["ci95_halfwidth"] <= target))
    summary_rows = []
    for (family,model,metric), values in sorted(summaries.items()):
        row = dict(family=family,model=model,model_label=plan["models"][model],
                   metric=metric,unit=METRICS[metric][3],independent_seeds=10,
                   seed_df=9,technical_pairs_per_seed=12,
                   interpretation="individual approximate t95 CI across seed means; not simultaneous/equivalence")
        for field,v in values.items():
            require(len(v) == 10, "Summary is not based on ten independent seed means")
            row.update({field+"_"+k:value for k,value in describe(v,T9).items()})
        summary_rows.append(row)
    round_rows = []
    for (family,model,rep,metric), values in sorted(round_grouped.items()):
        require(len(values) == 10, "Incomplete descriptive round")
        round_rows.append(dict(family=family,model=model,rep=rep,metric=metric,
                               seed_count=10,mean_paired_delta_exact=exact(average(values)),
                               interpretation="technical time-block diagnostic, not additional independent seeds"))
    require(len(precision) == 60 and len(summary_rows) == 6*len(active_metrics), "Unexpected summary grid")
    require(not output.exists(), "Output appeared during validation; refusing replacement")
    output.mkdir(parents=True)
    write_csv(output/"paired-blocks.csv",block_rows)
    write_csv(output/"seed-means.csv",seed_rows)
    write_csv(output/"summaries.csv",summary_rows)
    write_csv(output/"round-means.csv",round_rows)
    write_csv(output/"technical-precision.csv",precision)
    audit = dict(status="PASS_INDEPENDENT_STATISTICS_AND_REQUIRED_RUN_GATES",phase=phase,
                 plan_sha256=sha(root/"plan.json"),code_sha256=sha(Path(__file__)),
                 final_paired_records=1440,primary_pairs=720,auxiliary_pairs=720,
                 measured_commands=2880,total_run_commands=expected_run_count,
                 independent_n_per_family_model=10,technical_pairs_per_seed=12,
                 summary_rows=len(summary_rows),active_metrics=active_metrics,
                 cpu_interpretation_allowed=cpu_allowed,
                 cpu_note="CPU auxiliary suppressed if planned busy guard fails; RAW summaries remain separate.",
                 technical_precision_target_us=target,technical_target_met=sum(r["target_met"] for r in precision),
                 technical_target_total=60,precision_miss_is_not_posthoc_exclusion=True,
                 outcome_direction_used_for_inclusion=False,accepted_only_denominator_used=False,
                 negative_differences_clamped=False,consumed_sha256=consumed,
                 limitations=["Timing workload includes fixed timer/dispatch/counter callbacks.",
                              "Instrumented receive/timer auxiliary includes timer overhead; no subtraction.",
                              "Warm cached decoded inputs; no actual ECDSA/UPER decoding in measured region.",
                              "Individual t intervals do not guarantee normality, simultaneous coverage, or deployment timing."])
    (output/"audit.json").write_text(json.dumps(audit,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:audit[k] for k in ["status","final_paired_records","summary_rows",
                                          "cpu_interpretation_allowed","technical_target_met","technical_target_total"]},indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=Path(__file__).resolve().parent)
    parser.add_argument("--phase",default="main",choices=["main"])
    parser.add_argument("--functional-audit",type=Path)
    parser.add_argument("--output",type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    functional = args.functional_audit or root/"functional-audit-main.json"
    output = args.output or root/"analysis-independent-main"
    analyze(root,args.phase,functional.resolve(),output.resolve())


if __name__ == "__main__":
    main()
