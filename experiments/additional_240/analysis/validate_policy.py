"""Independent, read-only audit of the prespecified timing/adaptive extension.

This checks recorded observations, not a second implementation of the receiver.
It never starts a simulation, changes a source/input, or imports the runner.
Actual packet-signature verification remains the recorded CryptoPP/Vanetza gate;
this audit cross-checks its observations and does not claim full PKI validation.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import shlex
import statistics

D = Decimal
EPS = D("0.000000001")


def number(value):
    return D(str(value))


def rows(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def host(module):
    return module.split(".middleware")[0].split(".vanetza")[0]


def version(row, prefix=""):
    return tuple(int(row[prefix + key]) for key in
                 ("originator", "sequence", "reference", "detection"))


def message_key(row, policy=False):
    if policy:
        return (int(row["message_station"]), *version(row, "message_"),
                int(row["message_termination"]))
    return (int(row["stationId"]), *version(row), int(row["termination"]))


def receiver_key(row):
    return (int(row["sender"]), *version(row), int(row["termination"]))


def mt19937_words(seed):
    """Independent integer implementation of the specified 32-bit MT engine.

    Python random.Random uses a different seed initialization, so it must not be
    substituted for std::mt19937(seed) when checking the prespecified schedule.
    """
    state = [seed & 0xffffffff]
    for index in range(1, 624):
        previous = state[-1]
        state.append((1812433253 * (previous ^ (previous >> 30)) + index) & 0xffffffff)
    while True:
        for index in range(624):
            combined = (state[index] & 0x80000000) | (state[(index + 1) % 624] & 0x7fffffff)
            state[index] = state[(index + 397) % 624] ^ (combined >> 1) ^ (0x9908b0df if combined & 1 else 0)
        for value in state:
            value ^= value >> 11
            value ^= (value << 7) & 0x9d2c5680
            value ^= (value << 15) & 0xefc60000
            value ^= value >> 18
            yield value & 0xffffffff


def full_request_sequence(first, end, interval, timing, jitter_seed):
    """Expected scheduled requests over [first,end), including the final slot."""
    current, end, interval = number(first), number(end), number(interval)
    if interval <= 0:
        raise ValueError("Nonpositive request interval")
    rng = mt19937_words(int(jitter_seed))
    paired = []
    sequence = []
    while current < end:
        sequence.append(current)
        if len(sequence) > 10000:
            raise ValueError("Unexpected request sequence length")
        if timing == "fixed":
            delta = interval
        elif timing == "balanced-pairs":
            if not paired:
                paired = [D("0.8"), D("1.0")] if next(rng) & 1 else [D("1.0"), D("0.8")]
            delta = paired.pop(0)
        else:
            raise ValueError("Unknown request timing " + timing)
        current += delta
    return sequence


def jsonable(value):
    if isinstance(value, D):
        return str(value)
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    return value


class Audit:
    def __init__(self):
        self.checks = []

    def check(self, name, condition, detail=None):
        self.checks.append({"check": name, "ok": bool(condition),
                            "detail": jsonable(detail)})

    @property
    def ok(self):
        return all(item["ok"] for item in self.checks)


def read_group(directory, pattern):
    paths = sorted(directory.glob(pattern))
    result = []
    for path in paths:
        result.extend(rows(path))
    return paths, result


def validate_run(run_dir, case, expected_plan_sha=None, expected_core_sha=None,
                 analysis_windows=None):
    """Return a serializable audit; input logs are only opened for reading."""
    run_dir = Path(run_dir)
    output = run_dir / "results"
    if not output.exists():
        output = run_dir
    audit = Audit()
    execution = load(run_dir / "execution.json")
    audit.check("execution_completed", execution.get("exit_code") == 0 and
                execution.get("complete_420") is True, execution)
    audit.check("inputs_unchanged", execution.get("inputs_unchanged") is True)
    audit.check("core_unchanged", bool(execution.get("core_sha256")) and
                execution.get("core_sha256") == execution.get("core_sha256_end"))
    if expected_plan_sha is not None:
        audit.check("execution_uses_frozen_plan", execution.get("plan_sha256") == expected_plan_sha)
    if expected_core_sha is not None:
        audit.check("execution_uses_frozen_core", execution.get("core_sha256") == expected_core_sha)
    before = execution.get("inputs_sha256_start")
    after = execution.get("inputs_sha256_end")
    if before is not None or after is not None:
        audit.check("input_hash_lists_match", bool(before) and before == after)
    for key, value in case.items():
        if key in execution:
            audit.check("execution_matches_plan_" + key, execution[key] == value,
                        {"plan": value, "execution": execution[key]})

    profile_paths, profiles = read_group(output, "profile-*.csv")
    policy_paths, policies = read_group(output, "attack-policy-*.csv")
    receiver_paths, receivers = read_group(output, "receiver-*.csv")
    security_paths, securities = read_group(output, "security-*.csv")
    station_paths, stations = read_group(output, "station-*.csv")
    air_paths, airs = read_group(output, "airtx-*.csv")
    for label, paths in (("profile", profile_paths), ("policy", policy_paths),
                         ("receiver", receiver_paths), ("security", security_paths),
                         ("station", station_paths), ("airtx", air_paths)):
        audit.check("required_log_" + label, bool(paths))


    required_receiver_fields = {"model", "liveness", "secure", "stableServiceOrder"}
    missing_receiver_fields = sorted({key for row in receivers
                                      for key in required_receiver_fields if key not in row})
    audit.check("actual_receiver_required_fields_present", bool(receivers) and
                not missing_receiver_fields, missing_receiver_fields)
    expected_receiver_values = {
        "model": {"OR": "text-v231", "AND": "figure-v231"}.get(case["model"]),
        "liveness": str(int(bool(case["hold"]))),
        "secure": "1",
        "stableServiceOrder": "1",
    }
    actual_receiver_values = {}
    for field, expected in expected_receiver_values.items():
        counts = Counter(row.get(field, "<MISSING>") for row in receivers)
        actual_receiver_values[field] = dict(counts)
        audit.check("actual_receiver_" + field + "_matches_case",
                    expected is not None and bool(receivers) and
                    all(row.get(field) == expected for row in receivers),
                    {"expected": expected, "actual_row_counts": dict(counts)})

    decoded_counter = Counter(
        (host(row["module"]), number(row["t"]), *message_key(row))
        for row in profiles if row["stage"] == "decoded_rx")
    diagnostic_counter = Counter(
        (host(row["module"]), number(row["t"]), *receiver_key(row))
        for row in receivers if row["stage"] == "diagnostic")
    final_reception_stages = {"accepted_immediate", "deferred", "ignored_repeat_or_pending",
                              "discarded_expired", "discarded_time_order", "discarded_other",
                              "security_rejected"}
    final_reception_counter = Counter(
        (host(row["module"]), number(row["t"]), *receiver_key(row))
        for row in receivers if row["stage"] in final_reception_stages)

    def counter_comparison(first, second):
        missing, extra = first - second, second - first
        return {"first_rows": sum(first.values()), "second_rows": sum(second.values()),
                "missing_in_second": sum(missing.values()), "extra_in_second": sum(extra.values()),
                "missing_examples": list(missing.items())[:5], "extra_examples": list(extra.items())[:5]}

    audit.check("decoded_profile_to_receiver_diagnostic_one_to_one",
                bool(decoded_counter) and decoded_counter == diagnostic_counter,
                counter_comparison(decoded_counter, diagnostic_counter))
    audit.check("diagnostic_to_final_reception_one_to_one",
                bool(diagnostic_counter) and diagnostic_counter == final_reception_counter,
                counter_comparison(diagnostic_counter, final_reception_counter))



    acceptance_counter = Counter(row["module"] for row in receivers
                                 if row["stage"] in ("accepted_immediate", "accepted_matured"))
    scalar_path = output / "result.sca"
    scalar_acceptances, duplicate_scalar_modules = {}, []
    if scalar_path.exists():
        with scalar_path.open(encoding="utf-8", errors="strict") as handle:
            for line in handle:
                if "denmAcceptedEvents" not in line or not line.startswith("scalar "):
                    continue
                parts = shlex.split(line)
                if len(parts) == 4 and parts[2] == "denmAcceptedEvents":
                    if parts[1] in scalar_acceptances:
                        duplicate_scalar_modules.append(parts[1])
                    scalar_acceptances[parts[1]] = number(parts[3])
    scalar_acceptance_mismatches = {
        module: {"scalar": scalar_acceptances.get(module),
                 "accepted_immediate_plus_matured": acceptance_counter[module]}
        for module in set(scalar_acceptances) | set(acceptance_counter)
        if scalar_acceptances.get(module) != acceptance_counter[module]}
    audit.check("acceptance_scalar_exists_unique", scalar_path.exists() and
                bool(scalar_acceptances) and not duplicate_scalar_modules,
                {"scalar_modules": len(scalar_acceptances), "duplicates": duplicate_scalar_modules})
    audit.check("receiver_acceptances_match_final_scalars", not scalar_acceptance_mismatches,
                scalar_acceptance_mismatches)
    audit.check("observed_receiver_modules_have_final_scalars",
                {row["module"] for row in receivers} <= set(scalar_acceptances))

    windows = analysis_windows or {
        "full": (10, 420), "timing_primary": (45, 360),
        "post": (365, 420), "settled_post": (370, 420),
    }
    windows = dict(windows, full_run=(0, case.get("duration_s", 420)))

    def counts_in_windows(observations):
        return {name: sum(number(bounds[0]) <= number(row["t"]) < number(bounds[1])
                          for row in observations) for name, bounds in windows.items()}

    source_sends = sorted((row for row in profiles
                           if row["stage"] == "send_request" and
                           ".rsu_source." in row["module"]), key=lambda r: number(r["t"]))
    peer_sends = sorted((row for row in profiles
                         if row["stage"] == "send_request" and
                         ".rsu_peer." in row["module"]), key=lambda r: number(r["t"]))
    audit.check("source_requests_exist", bool(source_sends))
    source_versions = list(dict.fromkeys(version(row) for row in source_sends))
    audit.check("one_source_action", len({item[:2] for item in source_versions}) == 1,
                source_versions)
    audit.check("source_two_versions", len(source_versions) == 2, source_versions)
    if len(source_versions) == 2:
        audit.check("source_update_both_fields_360000ms",
                    source_versions[1][2] - source_versions[0][2] == 360000 and
                    source_versions[1][3] - source_versions[0][3] == 360000)
    audit.check("source_profile", all(
        row["termination"] == "-1" and row["causeCode"] == "97" and
        row["subCauseCode"] == "1" and row["stationType"] == "15" and
        row["situation_present"] == "1" and row["location_present"] == "1"
        for row in source_sends))
    audit.check("transport_profile", all(
        row["protocolVersion"] == "2" and row["messageID"] == "1" and
        row["validityDuration"] == "720" and row["tc"] == "3" and
        row["maxHopLimit"] == "1" and number(row["gnLifetime_s"]) == 1 and
        number(row["destinationRadius_m"]) == 1000 and
        row["storeCarryForward"] == "0" and row["channelOffload"] == "0"
        for row in source_sends + peer_sends))
    audit.check("rsu_dcc_enabled", all(
        row["dcc_type"] == "artery.networking.FsmDccEntity" and
        row["gn_isMobile"] == "0" for row in stations
        if row["role"] in ("source", "peer")))
    audit.check("source_and_peer_station_observations", {row["role"] for row in stations} >= {"source", "peer"})

    policy_peer = [row for row in policies if row["role"] == "peer"]
    observed = [row for row in policy_peer if row["stage"] == "observed_original"]
    generated = [row for row in policy_peer if row["stage"].startswith("send_")]
    expected_mode = case.get("mode", execution.get("mode"))
    adaptive = bool(case.get("adaptive", execution.get("adaptive", False)))
    seed_digest = hashlib.sha256(("DENM-TIMING-v2:" + str(int(case["seed"]))).encode("ascii")).digest()
    expected_jitter_seed = 0x40000000 | (int.from_bytes(seed_digest[:4], "big") & 0x3fffffff)
    audit.check("jitter_seed_domain_separated_sha256_mapping",
                int(case["jitter_seed"]) == expected_jitter_seed and
                int(case["jitter_seed"]) != int(case["seed"]),
                {"traffic_radio_seed": case["seed"], "planned_jitter_seed": case["jitter_seed"],
                 "independently_computed_jitter_seed": expected_jitter_seed})
    audit.check("policy_parameters_match_plan", all(
        row["mode"] == expected_mode and bool(int(row["adaptive"])) == adaptive and
        row["timing"] == case.get("timing", "fixed") and
        int(row["jitter_seed"]) == int(case["jitter_seed"]) for row in policy_peer))
    audit.check("peer_generation_expected", (not peer_sends) if expected_mode == "base"
                else bool(peer_sends), len(peer_sends))
    audit.check("policy_generation_count", len(generated) == len(peer_sends),
                {"policy": len(generated), "profile": len(peer_sends)})
    audit.check("policy_generation_order", all(number(a["t"]) < number(b["t"])
                for a, b in zip(generated, generated[1:])))
    sent_lookup = Counter((number(row["t"]), message_key(row)) for row in peer_sends)
    generated_lookup = Counter((number(row["t"]), message_key(row, True))
                               for row in generated)
    audit.check("policy_matches_actual_send_request", sent_lookup == generated_lookup)

    accepted_peer = Counter((number(row["t"]), version(row)) for row in receivers
                            if ".rsu_peer." in row["module"] and
                            row["stage"] == "accepted_immediate" and
                            row["termination"] == "-1" and
                            row["sender"] == row["originator"])
    audit.check("observed_versions_from_actual_peer_acceptance", all(
        accepted_peer[(number(row["t"]), version(row, "target_"))] > 0
        for row in observed), len(observed))
    audit.check("observed_versions_were_source_messages", all(
        version(row, "target_") in source_versions for row in observed))

    first_seen = {}
    for row in observed:
        first_seen.setdefault(version(row, "target_"), number(row["t"]))
    first_injected = {}
    send_errors = []
    injection_rows = []
    for index, row in enumerate(generated):
        t = number(row["t"])
        target = version(row, "target_")
        message = version(row, "message_")
        term = int(row["message_termination"])
        same_or_older_observations = [obs for obs in observed if number(obs["t"]) <= t]
        latest = (version(same_or_older_observations[-1], "target_")
                  if same_or_older_observations else None)
        expected_injection = (expected_mode == "preinject" and
                              (target not in first_injected if adaptive else not first_injected))
        problems = []
        if target != latest:
            problems.append("target is not latest actually accepted original")
        if target[:2] != message[:2]:
            problems.append("actionId changed")
        if number(row["observed_at"]) > t or target not in first_seen:
            problems.append("send precedes observed original")
        if "version_first_seen_at" in row and target in first_seen:
            if abs(number(row["version_first_seen_at"]) - first_seen[target]) > EPS:
                problems.append("version_first_seen_at does not match original acceptance")
        if int(row["message_station"]) == message[0]:
            problems.append("peer claims original header ID")
        if int(row["message_reference"]) > int(row["current_ms"]) or int(row["message_detection"]) > int(row["current_ms"]):
            problems.append("future timestamp")
        expected_ref = target[2] + (1 if expected_mode in ("preinject", "rise") else 0)
        if message[2] != expected_ref:
            problems.append("reference field mismatch")
        if expected_injection:
            if term != -1 or message[3] != target[3] + 1:
                problems.append("missing version-first preinjection with detection +1ms")
            if target in first_injected:
                problems.append("duplicate preinjection for original version")
            first_injected[target] = t
            injection_rows.append(row)
            if int(row["injection_index"]) != len(injection_rows):
                problems.append("injection index mismatch")
        else:
            if term != 1 or message[3] != int(row["current_ms"]):
                problems.append("negation fields mismatch")
        if problems:
            send_errors.append({"t": str(t), "slot": row["slot_index"],
                                "problems": problems})
    audit.check("attack_fields_and_observation_bound", not send_errors, send_errors[:20])
    slot_indices = [int(row["slot_index"]) for row in generated]
    audit.check("contiguous_actual_send_slots", slot_indices == list(range(1, len(generated) + 1)), slot_indices[:5])
    expected_targets = set(first_seen)
    if generated:
        last_t = number(generated[-1]["t"])
        expected_targets = {key for key, t in first_seen.items() if t <= last_t}
    if expected_mode == "preinject":
        expected_count = len(expected_targets) if adaptive else min(1, len(expected_targets))
    else:
        expected_count = 0
    audit.check("injection_count_matches_observed_versions", len(injection_rows) == expected_count,
                {"expected": expected_count, "actual": len(injection_rows),
                 "observed_source_versions": len(first_seen),
                 "second_original_not_received": len(first_seen) < 2})

    negative = [row for row in peer_sends if row["termination"] != "-1"]
    positive = [row for row in peer_sends if row["termination"] == "-1"]
    audit.check("negation_management_only", all(row["termination"] == "1" and
        row["situation_present"] == row["location_present"] == row["alacarte_present"] == "0"
        for row in negative))
    audit.check("preinjection_full_profile", all(row["causeCode"] == "97" and
        row["subCauseCode"] == "1" and row["situation_present"] == "1" and
        row["location_present"] == "1" for row in positive))

    times = [number(row["t"]) for row in generated]
    intervals = [b - a for a, b in zip(times, times[1:])]
    timing = case.get("timing", execution.get("timing", "fixed"))
    interval = number(case.get("interval", execution.get("interval", 1)))
    duration = number(case.get("duration_s", 420))
    expected_times = full_request_sequence(times[0], duration, interval, timing,
                                          case["jitter_seed"]) if times else []
    audit.check("complete_peer_request_sequence_including_final_slot",
                len(times) == len(expected_times) and all(
                    abs(actual - expected) <= EPS for actual, expected in zip(times, expected_times)),
                {"actual_count": len(times), "expected_count": len(expected_times),
                 "actual_last": times[-1] if times else None,
                 "expected_last": expected_times[-1] if expected_times else None})
    source_times = [number(row["t"]) for row in source_sends]
    expected_source_times = full_request_sequence(source_times[0], duration, 1, "fixed", 0) if source_times else []
    audit.check("complete_source_request_sequence_including_final_slot",
                bool(source_times) and len(source_times) == len(expected_source_times) and all(
                    abs(actual - expected) <= EPS
                    for actual, expected in zip(source_times, expected_source_times)),
                {"actual_count": len(source_times), "expected_count": len(expected_source_times)})
    if timing == "fixed":
        audit.check("fixed_request_spacing", all(abs(delta - interval) <= EPS for delta in intervals))
    elif timing == "balanced-pairs":
        audit.check("balanced_intervals_in_08_10", all(any(abs(delta - v) <= EPS
                    for v in (D("0.8"), D("1.0"))) for delta in intervals))
        audit.check("balanced_complete_pairs_sum_18", all(abs(sum(intervals[i:i+2]) - D("1.8")) <= EPS
                    for i in range(0, len(intervals) - 1, 2)))
        rng = mt19937_words(int(case["jitter_seed"]))
        expected_intervals = []
        while len(expected_intervals) < len(intervals):
            expected_intervals.extend((D("0.8"), D("1.0")) if next(rng) & 1
                                      else (D("1.0"), D("0.8")))
        audit.check("balanced_schedule_matches_independent_cpp_mt_seed", all(
            abs(actual - expected) <= EPS
            for actual, expected in zip(intervals, expected_intervals)))
    else:
        audit.check("known_timing_mode", False, timing)
    if times:
        start = number(case.get("peer_start", 41))
        audit.check("first_peer_slot_after_start", start <= times[0] < start + D("0.100000001"), times[0])
        audit.check("last_peer_slot_near_limit", duration - D("1.100000001") <= times[-1] <= duration, times[-1])

    sec_index = defaultdict(list)
    for row in securities:
        if row["direction"] == "rx" and row["aid"] == "37":
            sec_index[(host(row["module"]), number(row["t"]))].append(row)
    decoded = [row for row in profiles if row["stage"] == "decoded_rx"]
    unmatched_gate = []
    for row in decoded:
        matches = sec_index.get((host(row["module"]), number(row["t"])), [])
        if not any(item["success"] == "1" and item["report"] == "0" and
                   item["backend"] == "CryptoPP" and item["verify"] == "straight"
                   for item in matches):
            unmatched_gate.append({"t": row["t"], "module": row["module"]})
    audit.check("decoded_denm_has_successful_crypto_gate", bool(decoded) and not unmatched_gate,
                {"decoded": len(decoded), "unmatched": len(unmatched_gate),
                 "examples": unmatched_gate[:10]})
    audit.check("receiver_requires_security_no_reported_denm_security_rejection", all(
        row.get("secure") == "1" and row["stage"] != "security_rejected"
        for row in receivers), Counter(row["stage"] for row in receivers))
    signing_identities = {}
    for station in ("source", "peer"):
        signed = [row for row in securities if row["direction"] == "tx" and row["aid"] == "37"
                  and ".rsu_" + station + "." in row["module"]]
        signing_identities[station] = {
            "denm_signing_records": len(signed),
            "certificate_ids": sorted({row["certificate"] for row in signed if row["certificate"]}),
            "fingerprints": sorted({row["fingerprint"] for row in signed if row["fingerprint"]})}
        expected_signing = bool(source_sends if station == "source" else peer_sends)
        audit.check("recorded_real_denm_signing_" + station,
                    (bool(signed) if expected_signing else not signed) and all(
                        row["provider"] == "DenmTestCRW" and row["backend"] == "CryptoPP"
                        and row["verify"] == "straight" for row in signed))
    if peer_sends:
        source_certs = set(signing_identities["source"]["certificate_ids"])
        peer_certs = set(signing_identities["peer"]["certificate_ids"])
        audit.check("peer_uses_distinct_test_credential", bool(source_certs) and bool(peer_certs)
                    and source_certs.isdisjoint(peer_certs),
                    {"source_certificates": sorted(source_certs), "peer_certificates": sorted(peer_certs)})

    air_stats = {}
    for station in ("source", "peer", "probe"):
        actual = sorted((row for row in airs if ".rsu_" + station + "." in row["module"]),
                        key=lambda row: number(row["t"]))
        gaps = [number(b["t"]) - number(a["t"]) for a, b in zip(actual, actual[1:])]
        air_stats[station] = {"frames": len(actual),
            "window_release_counts_all_traffic": counts_in_windows(actual),
            "min_interval_s": min(gaps) if gaps else None,
            "median_interval_s": statistics.median(gaps) if gaps else None,
            "max_interval_s": max(gaps) if gaps else None,
            "zero_interval_count": sum(delta == 0 for delta in gaps)}
        audit.check("airtx_uses_fsm_dcc_" + station,
                    bool(actual) and all(row["module_type"] == "artery.networking.FsmDccEntity"
                                         for row in actual))


    inventory = {path.name: {"bytes": path.stat().st_size, "sha256": sha(path)}
                 for path in profile_paths + policy_paths + receiver_paths +
                 security_paths + station_paths + air_paths +
                 ([scalar_path] if scalar_path.exists() else [])}
    pair_key = tuple(str(case.get(key)) for key in
                     ("seed", "model", "hold", "peer_start", "interval", "timing"))
    return {"name": case.get("name", run_dir.name), "seed": case.get("seed"),
            "case": case, "run_directory": str(run_dir), "ok": audit.ok,
            "checks": audit.checks, "counts": {
                "source_requests": len(source_sends), "peer_requests": len(peer_sends),
                "expected_source_requests": len(expected_source_times),
                "expected_peer_requests": len(expected_times),
                "preinjections": len(injection_rows), "negations": len(negative),
                "observed_original_versions": len(first_seen)},
            "analysis_windows_half_open_seconds": windows,
            "denm_request_counts_by_window": {
                "source": counts_in_windows(source_sends),
                "peer": counts_in_windows(peer_sends)},
            "actual_receiver_configuration_row_counts": actual_receiver_values,
            "reception_chain_counts": {
                "decoded_profile": sum(decoded_counter.values()),
                "diagnostic": sum(diagnostic_counter.values()),
                "final_reception": sum(final_reception_counter.values()),
                "accepted_immediate_plus_matured": sum(acceptance_counter.values()),
                "scalar_denmaccepted_total": sum(scalar_acceptances.values())},
            "injections": [{key: row.get(key) for key in (
                "t", "slot_index", "injection_index", "observed_at", "version_first_seen_at",
                "target_reference", "target_detection", "message_reference", "message_detection")}
                for row in injection_rows],
            "dcc_release_intervals": air_stats,
            "recorded_signing_identities": signing_identities,
            "pair_key": pair_key,
            "request_slots": [str(value) for value in times],
            "source_request_digest": hashlib.sha256(json.dumps([
                (row["t_raw"], row["uper_hex"]) for row in source_sends]).encode()).hexdigest(),
            "inventory": inventory}


def compare_pairs(reports):
    grouped = defaultdict(dict)
    for report in reports:
        case = report["case"]
        if case.get("family") == "adaptive" and case.get("mode") == "preinject":
            grouped[tuple(report["pair_key"])][bool(case.get("adaptive"))] = report
    result = []
    for key, pair in grouped.items():
        if set(pair) != {False, True}:
            result.append({"pair_key": key, "complete": False, "ok": None})
            continue
        once, adaptive = pair[False], pair[True]
        same_slots = once["request_slots"] == adaptive["request_slots"]
        same_source = once["source_request_digest"] == adaptive["source_request_digest"]
        result.append({"pair_key": key, "complete": True,
                       "ok": same_slots and same_source,
                       "same_request_slots_and_count": same_slots,
                       "same_source_messages_and_schedule": same_source,
                       "once": once["run_directory"], "adaptive": adaptive["run_directory"]})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True,
                        help="Extension root containing plan.json and raw/main")
    parser.add_argument("--raw-root", type=Path,
                        help="Override raw root; root/raw is the default")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--only", nargs="*", help="Optional condition names")
    parser.add_argument("--seeds", nargs="*", type=int)
    parser.add_argument("--phase", choices=("main", "pilot"), default="main")
    parser.add_argument("--allow-incomplete", action="store_true")
    args = parser.parse_args()
    plan = load(args.root / "plan.json")
    plan_sha = sha(args.root / "plan.json")
    frozen_path = args.root / "frozen.json"
    frozen = load(frozen_path) if frozen_path.exists() else {}
    core_sha = frozen.get("files", {}).get("runtime/lib/libartery_core.so")
    raw = args.raw_root or args.root / "raw"
    cases = [case for case in plan["runs"] if (args.only is None or case["name"] in args.only)
             and (args.seeds is None or int(case["seed"]) in args.seeds)]
    reports, pending = [], []
    for case in cases:
        directory = raw / args.phase / f"{case['name']}-s{case['seed']}"
        if not (directory / "execution.json").exists():
            pending.append({"name": case["name"], "seed": case["seed"], "reason": "not_completed"})
            continue
        try:
            report = validate_run(directory, case, plan_sha, core_sha,
                                  plan.get("analysis_windows"))
        except (OSError, ValueError, KeyError, TypeError) as error:
            report = {"name": case["name"], "seed": case["seed"], "case": case,
                      "run_directory": str(directory), "ok": False,
                      "error": type(error).__name__ + ": " + str(error)}
        reports.append(report)
        print(json.dumps({"name": case["name"], "seed": case["seed"],
                          "ok": report["ok"], "completed": len(reports)}, ensure_ascii=False), flush=True)
    pair_reports = compare_pairs([report for report in reports if "pair_key" in report])
    ok = bool(reports) and all(report["ok"] for report in reports) and all(
        row["ok"] is not False for row in pair_reports) and (not pending or args.allow_incomplete)
    result = {"status": ("PARTIAL_PASS" if pending else "PASS") if ok else "NOT_PASS", "ok": ok,
              "validator_version": "3_actual_receiver_gates_domain_separated_jitter",
              "validator_sha256": sha(Path(__file__)),
              "plan_sha256": sha(args.root / "plan.json"), "planned_selected": len(cases),
              "completed_audited": len(reports), "pending": pending,
              "runs": reports, "matched_once_adaptive": pair_reports,
              "limits": ["No simulations or inputs were changed by this audit.",
                  "Actual recorded CryptoPP gate success is cross-checked; signatures are not independently reverified here.",
                  "Bare-termination stored-cause SSP rechecking is not added; the original DenmTestCRW permissions assumption is retained.",
                  "NullOk certificate-chain trust is an explicit assumption, not operational PKI validation.",
                  "airtx is DCC-to-RadioDriver release, not antenna transmission start."]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(jsonable(result), ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"status": result["status"], "audited": len(reports),
                      "pending": len(pending), "output": str(args.output)}, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
