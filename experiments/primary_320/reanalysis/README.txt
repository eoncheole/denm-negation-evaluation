Portable primary CRW reanalysis code

Requirements: Python3.10 or later; Python standard library only. No pip packages,
simulator, compiler, signing library, network access or new wireless execution is
needed to reanalyze the provided records.

Run from any directory:
  python -B portable_reanalysis.py --root DATA_ROOT --expected EXPECTED_ROOT \
      --output NEW_OUTPUT --mode representative
  python -B portable_reanalysis.py --root DATA_ROOT --expected EXPECTED_ROOT \
      --output NEW_OUTPUT_FULL --mode full

DATA_ROOT is the extracted original-layout input directory containing plan.json,
frozen-manifest.json, primary-results.json, primary-run-metrics.csv, package/ index,
inputs/, src/ and main/. Paths recorded inside the original plan/execution records
are provenance. The wrapper maps run access to DATA_ROOT/main/<condition>-s<seed>.

EXPECTED_ROOT contains measurement/full320 and causality preserved outputs, or is
the measurement folder itself with causality as its sibling. Expected output is
an explicit CLI input; nothing is implicitly read from DATA_ROOT/expected.

NEW_OUTPUT must not exist and must be outside the raw input and preserved result
trees. Worker scripts are copied into NEW_OUTPUT/work and only those copies have
their historical path constants adapted. All subprocesses use sys.executable and
argument arrays with shell=False. Worker stdout/stderr is saved in logs/.

representative mode:
  AND-OFF-copy, OR-T3-copy, AND-T3-copy, seeds1--10 each:30 preserved executions.
  Recomputes sampled/event approach availability, per-seed/vehicle outputs, mean
  individual95% t intervals and requested paired contrasts. These are compared
  to the selected rows of the preserved expected results. The historical worker
  directory name work/measurement/full320 contains30 selected runs in this mode.

full mode:
  All32 conditions and320 preserved executions; additionally checks trajectories,
  pre-injection cohorts, cohort impact, legitimate clear-repeat acceptance and
  ACTIVE reappearance counts, T3-copy causal/security-log gap traces, and the
  original complete primary summary (normal costs, fixed RSU and one-shot data).
  portable_legacy_summary.py preserves the original calculation functions and
  compares its complete output against DATA_ROOT/primary-results.json.

Preflight checks the plan/frozen/index/reference identity chain, all indexed
receiver files for every selected run, required profiles/probes in full mode,
selected causal security records, input configurations and four frozen state/
observer source files. Missing receiver logs fail before any metric calculation.
Size/SHA mismatches and unsafe index paths also fail. Not all security packets
are shipped or cryptographically re-verified by this analysis.

Numerical/identity result comparisons use absolute tolerance1e-8 for numbers,
exact key/ID/text/boolean/NA checks, and documented normalization of historical
main/src absolute paths. Every recorded approach sample must agree with the event
timeline at the sample instant; differences between sampling and event integrals
can remain within the sample intervals. Expected comparisons fail nonzero.

The inference unit is seed, n=10 per condition. The symmetric individual t
intervals retain the manuscript limitations for bounded/bimodal outcomes and are
not simultaneous confidence guarantees. No collision/driver-response model is
introduced. Erlangen comparison scenarios and separate signed boundary trials
are outside this package's direct raw-data recomputation.

Integrity-only synthetic selftest (no experimental evidence):
  python -B selftest_portable.py --output NEW_SELFTEST_OUTPUT
It checks missing receiver refusal, intact fixture acceptance, changed-file
refusal and index path traversal refusal. independent_measurement.py also has
six hand-derived temporal integration fixtures invoked by the main wrapper.

Copied calculation sources under measurement/ and causality/ are preserved
originals. Do not run them in the preservation folders; use the wrapper so they
write to work/. Some historical scripts have intentionally fixed relative result
paths or refuse existing outputs. Three work-copy adaptations concern raw-root
paths and Windows-compatible relative manifest path spelling; no receiver or
metric decision rule is changed by those adaptations.

Successful outputs:
  preflight.json      selected input completeness/size/SHA evidence
  run-report.json     mode, actual commands, worker exits, expected-result checks
  README.txt          run scope and result locations
  logs/               worker process outputs
  work/measurement/   regenerated scientific outputs and staged code
  work/causality/     regenerated causal traces in full mode
  work/legacy-summary/ original full primary summary in full mode

The package's separate environment documents describe requirements for a new
wireless simulation build. This wrapper never invokes that execution path.
