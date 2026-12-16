#!/usr/bin/env python3
"""Extract immutable, actual-UPER receiver workloads without changing source runs.

The benchmark receives no truth/role labels. R records preserve every selected
decoded_rx occurrence; only immutable UPER message definitions are deduplicated.
"""
import argparse
from collections import Counter, defaultdict, deque
import csv
from decimal import Decimal, ROUND_HALF_EVEN
import hashlib
import json
from pathlib import Path
import re
import shutil

PS = 10**12
STEP = PS // 10
MODULE = re.compile(r"^DeploymentWorld\.(?:node\[(\d+)\]|(rsu_probe))\.middleware\.DenService$")
FINAL = {
    "accepted_immediate", "deferred", "ignored_repeat_or_pending",
    "discarded_expired", "discarded_time_order", "discarded_other", "security_rejected",
}
FIELDS = (
    ("sender", "stationId"), ("originator", "originator"),
    ("sequence", "sequence"), ("reference", "reference"),
    ("detection", "detection"), ("termination", "termination"),
    ("protocolVersion", "protocolVersion"), ("messageID", "messageID"),
    ("causeCode", "causeCode"), ("validityDuration", "validityDuration"),
)
RX_FIELDS = [
    "t", "module", "stage", "originator", "sequence", "sender", "reference",
    "detection", "termination", "active", "pending", "warningChanged", "warning",
    "model", "secure", "liveness", "state", "stableServiceOrder", "protocolVersion",
    "messageID", "causeCode", "validityDuration",
]
PROFILE_FIELDS = [v for _, v in FIELDS] + [
    "stationType", "situation_present", "location_present", "alacarte_present",
    "subCauseCode", "relevanceDistance", "relevanceTrafficDirection", "trace_count",
    "trace_point_count", "eventLatitude", "eventLongitude",
]


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def read_csv(path, hashes):
    path = Path(path)
    hashes[str(path)] = sha(path)
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        for line, row in enumerate(reader, 2):
            row["_file"] = path.name
            row["_line"] = line
            yield row


def from_seconds(value):
    return int((Decimal(value) * PS).to_integral_value(rounding=ROUND_HALF_EVEN))


def selected(module):
    return MODULE.fullmatch(module) is not None


def node_sort(module):
    match = MODULE.fullmatch(module)
    return (1, 0) if match.group(2) else (0, int(match.group(1)))


def profile_key(row):
    assert row["scale_exp"] == "-12", row
    return (row["module"], int(row["t_raw"])) + tuple(int(row[b]) for _, b in FIELDS)


def receiver_key(row):
    return (row["module"], from_seconds(row["t"])) + tuple(int(row[a]) for a, _ in FIELDS)


def clean_rx(row):
    return {k: row[k] for k in RX_FIELDS}


def extract_case(raw_main, output, family, source_name, seed):
    source = raw_main / f"{source_name}-s{seed}" / "results"
    dest = output / f"{family}-s{seed}"
    dest.mkdir(parents=True, exist_ok=False)
    hashes = {}
    scalar = source / "result.sca"
    hashes[str(scalar)] = sha(scalar)
    phases = {}
    phase_text = {}
    for line in scalar.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] == "scalar" and parts[2] == "firstServiceUpdateTime":
            module = parts[1] + ".DenService"
            if selected(module):
                assert module not in phases, module
                phases[module] = from_seconds(parts[3])
                phase_text[module] = parts[3]
    assert phases, "firstServiceUpdateTime scalars absent"

    lifecycle = {}
    for name in ("routes.csv", "probe.csv"):
        for row in read_csv(source / name, hashes):
            module = row["module"]
            if not selected(module):
                continue
            raw = int(row["t_raw"])
            info = lifecycle.setdefault(module, {"sample_first_ps": raw, "sample_last_ps": raw, "sample_rows": 0})
            info["sample_first_ps"] = min(info["sample_first_ps"], raw)
            info["sample_last_ps"] = max(info["sample_last_ps"], raw)
            info["sample_rows"] += 1
    assert set(phases) == set(lifecycle), (set(phases) - set(lifecycle), set(lifecycle) - set(phases))
    nodes = sorted(lifecycle, key=node_sort)
    node_ids = {module: i for i, module in enumerate(nodes)}

    profiles = []
    profile_files = {}
    for path in sorted(source.glob("profile-*.csv")):
        for row in read_csv(path, hashes):
            if row["stage"] != "decoded_rx" or not selected(row["module"]):
                continue
            module = row["module"]
            assert module in lifecycle, module
            assert module not in profile_files or profile_files[module] == path.name, module
            profile_files[module] = path.name
            assert row["scale_exp"] == "-12", row
            assert abs(Decimal(row["t"]) * PS - int(row["t_raw"])) < Decimal("0.5"), row
            assert row["uper_hex"] and len(row["uper_hex"]) % 2 == 0, row
            assert bytes.fromhex(row["uper_hex"]).hex() == row["uper_hex"].lower(), row
            assert row["protocolVersion"] == "2" and row["messageID"] == "1", row
            profiles.append(row)
    profiles.sort(key=lambda row: (int(row["t_raw"]), node_ids[row["module"]], row["_line"]))

    diagnostic = defaultdict(deque)
    posts = defaultdict(deque)
    diagnostic_counter = Counter()
    final_counter = Counter()
    auxiliary_stages = Counter()
    receiver_files = {}
    for path in sorted(source.glob("receiver-*.csv")):
        for row in read_csv(path, hashes):
            if not selected(row["module"]):
                continue
            assert row["model"] == "text-v231" and row["secure"] == "1", row
            assert row["liveness"] == "0" and row["stableServiceOrder"] == "1", row
            module = row["module"]
            assert module not in receiver_files or receiver_files[module] == path.name, module
            receiver_files[module] = path.name
            key = receiver_key(row)
            if row["stage"] == "diagnostic":
                diagnostic[key].append(row)
                diagnostic_counter[key] += 1
            elif row["stage"] in FINAL:
                assert row["stage"] != "security_rejected", row
                posts[key].append(row)
                final_counter[key] += 1
            else:
                auxiliary_stages[row["stage"]] += 1
    profile_counter = Counter(profile_key(row) for row in profiles)
    assert profile_counter == diagnostic_counter, "decoded_rx versus diagnostic is not a one-to-one multiset"
    assert profile_counter == final_counter, "decoded_rx versus final handling is not a one-to-one multiset"
    assert profiles, "no selected decoded_rx"

    unique = {}
    messages = []
    events = []
    rx_counts = Counter()
    raw_min = {}
    raw_max = {}
    expected_fields = ["r_index", "t_raw_ps", "node_index", "message_index", "profile_file", "profile_line", "diagnostic_file", "diagnostic_line", "post_file", "post_line"]
    expected_fields += ["profile_" + field for field in PROFILE_FIELDS]
    expected_fields += [prefix + field for prefix in ("before_", "after_") for field in RX_FIELDS]
    with (dest / "expected-receptions.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=expected_fields)
        writer.writeheader()
        for r_index, row in enumerate(profiles):
            key = profile_key(row)
            before = diagnostic[key].popleft()
            after = posts[key].popleft()
            assert before["_file"] == after["_file"] and before["_line"] < after["_line"], (before, after)
            module = row["module"]
            raw = int(row["t_raw"])
            uper = row["uper_hex"].lower()
            if uper not in unique:
                unique[uper] = len(messages)
                messages.append({"message_index": len(messages), "uper_hex": uper, **{field: row[field] for field in PROFILE_FIELDS}})
            msg_index = unique[uper]
            events.append((raw, node_ids[module], 1, row["_line"], "R", msg_index))
            rx_counts[module] += 1
            raw_min[module] = min(raw_min.get(module, raw), raw)
            raw_max[module] = max(raw_max.get(module, raw), raw)
            expected = {"r_index": r_index, "t_raw_ps": raw, "node_index": node_ids[module], "message_index": msg_index,
                        "profile_file": row["_file"], "profile_line": row["_line"],
                        "diagnostic_file": before["_file"], "diagnostic_line": before["_line"],
                        "post_file": after["_file"], "post_line": after["_line"]}
            expected.update({"profile_" + field: row[field] for field in PROFILE_FIELDS})
            expected.update({"before_" + field: value for field, value in clean_rx(before).items()})
            expected.update({"after_" + field: value for field, value in clean_rx(after).items()})
            writer.writerow(expected)
    assert all(not queue for queue in diagnostic.values()) and all(not queue for queue in posts.values())

    timer_counts = Counter()
    lifecycle_report = []
    for module in nodes:
        info = lifecycle[module]
        known_alive_end = max(info["sample_last_ps"], raw_max.get(module, 0))
        first = phases[module]
        assert first >= info["sample_first_ps"], (module, first, info)
        ticks = range(first, known_alive_end + 1, STEP)
        for tick_index, raw in enumerate(ticks):
            events.append((raw, node_ids[module], 0, tick_index, "K", 0))
            timer_counts[module] += 1
        last = first + (timer_counts[module] - 1) * STEP if timer_counts[module] else None
        lifecycle_report.append({"node_index": node_ids[module], "module": module, **info,
                                 "first_service_update_time_scalar_s": phase_text[module],
                                 "reconstructed_first_tick_ps": first,
                                 "timer_step_ps": STEP, "timer_tick_count": timer_counts[module],
                                 "last_reconstructed_tick_ps": last, "known_alive_end_ps": known_alive_end,
                                 "rx_first_ps": raw_min.get(module), "rx_last_ps": raw_max.get(module),
                                 "rx_count": rx_counts[module],
                                 "unobserved_tail_before_possible_destruction": "No timer after the last observed alive timestamp is invented; a final sub-0.1 s interval may be omitted."})
    events.sort()
    rx_tick_ties = sum(1 for key, kinds in _event_kinds(events).items() if kinds == {"R", "K"})
    trace_path = dest / "trace.txt"
    with trace_path.open("w", encoding="ascii", newline="\n") as stream:
        stream.write("B1\n")
        for module in nodes:
            stream.write(f"N {node_ids[module]} {module}\n")
        for msg in messages:
            stream.write(f"M {msg['message_index']} {msg['uper_hex']}\n")
        for raw, node, _, _, kind, msg in events:
            stream.write(f"{kind} {raw} {node} {msg}\n")
    write_json(dest / "message-definitions.json", messages)
    write_json(dest / "lifecycle-and-timers.json", lifecycle_report)


    extracted_counter = Counter()
    parsed_nodes, parsed_messages = {}, {}
    parsed_k = Counter()
    previous_sort_key = None
    with trace_path.open(encoding="ascii") as stream:
        assert stream.readline().strip() == "B1"
        for line in stream:
            parts = line.split()
            if parts[0] == "N":
                assert int(parts[1]) not in parsed_nodes
                parsed_nodes[int(parts[1])] = parts[2]
            elif parts[0] == "M":
                assert int(parts[1]) not in parsed_messages
                parsed_messages[int(parts[1])] = parts[2]
            else:
                kind, raw, node, msg = parts[0], int(parts[1]), int(parts[2]), int(parts[3])
                assert node in parsed_nodes and kind in ("R", "K")
                sort_key = (raw, node)
                assert previous_sort_key is None or sort_key >= previous_sort_key
                previous_sort_key = sort_key
                if kind == "R":
                    extracted_counter[(parsed_nodes[node], raw, parsed_messages[msg])] += 1
                else:
                    assert msg == 0
                    parsed_k[node] += 1
    source_counter = Counter((row["module"], int(row["t_raw"]), row["uper_hex"].lower()) for row in profiles)
    assert extracted_counter == source_counter, "trace R occurrence omitted or added"
    assert sum(parsed_k.values()) == sum(timer_counts.values())
    for name in ("execution.json",):
        path = source.parent / name
        if path.exists():
            hashes[str(path)] = sha(path)
    for path, value in hashes.items():
        assert sha(path) == value, f"source changed during extraction: {path}"
    artifacts = {p.name: {"sha256": sha(p), "bytes": p.stat().st_size} for p in sorted(dest.iterdir()) if p.is_file()}
    manifest = {
        "schema": "denm-receiver-benchmark-input-v1", "status": "PASS",
        "family": family, "seed": seed, "source_case": source.parent.name,
        "source_results": str(source), "scale_exp": -12, "nodes": len(nodes),
        "decoded_rx_occurrences": len(profiles), "trace_r_occurrences": sum(extracted_counter.values()),
        "unique_uper_messages": len(messages), "timer_ticks": sum(timer_counts.values()),
        "rx_tick_exact_ps_ties": rx_tick_ties, "source_auxiliary_receiver_stages": dict(auxiliary_stages),
        "selection": "All decoded_rx for DeploymentWorld.node[*] and rsu_probe; source and peer excluded. No outcome or truth selection.",
        "format": "B1; N node module; M index actual_UPER_hex; R raw_ps node msgindex; K raw_ps node 0",
        "sort": "Event time raw_ps, natural node index; K before R for exact ties; R same-node ties preserve profile file row order. Exact K/R tie count is reported.",
        "timer_reconstruction": {
            "phase": "result.sca firstServiceUpdateTime for each middleware",
            "step_ps": STEP,
            "precision": "Scalar .dbl() serialization is rounded to nearest integer ps; original integer tick phase can differ by a few ps. This is not a verbatim raw trigger trace.",
            "end": "Up to max(last route/probe sample, last decoded reception). No unobserved final tick is invented.",
        },
        "security_scope": "Source runs require security and have no security_rejected final handling. Input benchmark consumes decoded UPER with already-successful lower-layer security metadata; it does not replay ECDSA.",
        "gates": {
            "profile_diagnostic_counter_one_to_one": True,
            "profile_final_handling_counter_one_to_one": True,
            "all_actual_receiver_model_text_security_on_hold_off_stable_order": True,
            "decoded_rx_to_trace_counter_one_to_one": True,
            "all_consulted_source_hashes_unchanged_after_extraction": True,
        },
        "source_files_sha256": hashes, "artifacts": artifacts,
    }
    write_json(dest / "input-manifest.json", manifest)
    return {"family": family, "seed": seed, "directory": dest.name, "source_case": source.parent.name,
            "nodes": len(nodes), "messages": len(messages), "receptions": len(profiles),
            "timer_ticks": sum(timer_counts.values()), "rx_tick_ties": rx_tick_ties,
            "trace_sha256": sha(trace_path), "manifest_sha256": sha(dest / "input-manifest.json")}


def _event_kinds(events):
    kinds = defaultdict(set)
    for raw, node, _, _, kind, _ in events:
        kinds[(raw, node)].add(kind)
    return kinds


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-main", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--windows-output", type=Path)
    parser.add_argument("--seeds", default="1,2,3,4,5,6,7,8,9,10")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    assert not list(args.output.iterdir()), "output directory must be empty"
    seeds = [int(x) for x in args.seeds.split(",")]
    families = [("benign", "adapt-OR-OFF-base"), ("copy", "phase-OR-p00"), ("adaptive", "adapt-OR-OFF-adaptive")]
    cases = []
    for family, case in families:
        for seed in seeds:
            result = extract_case(args.raw_main, args.output, family, case, seed)
            cases.append(result)
            print(json.dumps(result), flush=True)
    summary = {"status": "PASS", "cases": len(cases), "input_source": str(args.raw_main),
               "script_sha256": sha(__file__), "datasets": cases,
               "total_receptions": sum(case["receptions"] for case in cases),
               "total_timer_ticks": sum(case["timer_ticks"] for case in cases)}
    write_json(args.output / "input-manifest.json", summary)
    all_hashes = {str(p.relative_to(args.output)): sha(p) for p in sorted(args.output.rglob("*")) if p.is_file()}
    write_json(args.output / "files-sha256.json", all_hashes)
    if args.windows_output:
        if args.windows_output.exists():
            assert not list(args.windows_output.iterdir()), "Windows input copy directory must be empty"
        shutil.copytree(args.output, args.windows_output, dirs_exist_ok=True)
        for relative, value in all_hashes.items():
            assert sha(args.windows_output / relative) == value, relative
        assert sha(args.windows_output / "files-sha256.json") == sha(args.output / "files-sha256.json")
        write_json(args.output.parent / "input-copy-verification.json", {
            "status": "PASS", "linux_inputs": str(args.output), "windows_inputs": str(args.windows_output),
            "verified_files": len(all_hashes) + 1, "cases": len(cases),
            "hash_manifest_sha256": sha(args.output / "files-sha256.json"),
        })
    print(json.dumps({"status": "PASS", "cases": len(cases), "receptions": summary["total_receptions"], "timer_ticks": summary["total_timer_ticks"]}), flush=True)


if __name__ == "__main__":
    main()
