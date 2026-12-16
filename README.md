# DENM negation receiver: core code release

This folder contains a small source package for the thesis experiments. It contains the receiver and attack implementation, the primary 320-run and additional 240-run controllers, selected analysis code, calibration code, and the receiver timing benchmark. It does **not** contain raw simulation results, binaries, generated build trees, the full A4MD/Artery or Vanetza source trees, or the supplementary Erlangen experiment package.

## Layout

| Path | Contents |
| --- | --- |
| `core/primary_320_overlay/` | Source files from the primary evaluation snapshot; copy over a matching A4MD/Artery checkout. |
| `core/additional_240_variant/` | Two DeploymentCrwUseCase files changed for the additional evaluation; apply after the primary overlay. |
| `core/vanetza_overlay/` | Modified Vanetza BTP data-indication files. |
| `experiments/primary_320/` | Primary plan, small scenario inputs, run controllers, and selected independent reanalysis. |
| `experiments/additional_240/` | Additional plan, small scenario inputs, run controller, and analysis. |
| `experiments/calibration/` | Synthetic receiver input and hold-threshold validation. |
| `experiments/receiver_timing/` | Source and scripts for receiver processing-time measurements. |
| `LICENSES/` | License texts from the source trees. |

## Source setup

Use a separate worktree of A4MD/Artery commit `70a61b32c87fe28c5acc3bc3d5c9a0c7de25d5fb`, with its Vanetza dependency at commit `7c02021b80647d54510f7532f8d0e8e5d1f45484`. The overlay includes research changes that were uncommitted in that base worktree, so a checkout of that commit alone is insufficient. Neither base commit is present in its locally known remote branches. **The base A4MD and Vanetza research branches, or sanitized base snapshots, must also be made available before others can build from this small package.** From this package root on Linux, once those bases exist:

```sh
export A4MD_ROOT=/path/to/a4md
cp -a core/primary_320_overlay/. "$A4MD_ROOT/"
cp -a core/vanetza_overlay/. "$A4MD_ROOT/extern/vanetza/"
```

For the additional 240-run variant, also apply:

```sh
cp -a core/additional_240_variant/. "$A4MD_ROOT/"
```

The public copy of `src/artery/CMakeLists.txt` adds `DeploymentObserver.cc` and `DeploymentCrwUseCase.cc` to the core target. The original evaluation compiled five changed translation units and relinked an existing `libartery_core.so` separately. The CMake route in this package is a portability adjustment and has **not** been verified as a full clean build. A4MD/Artery, Vanetza, OMNeT++ 5.6.3, SUMO 1.18.0, and the matching INET (`32f18480e94372ea10225fd9fff5427789e72224`) and Veins (`333c4f0a6e8426a6b9e811923f4f49e3153ddf74`) dependencies must be supplied separately. See the original A4MD build instructions for the complete dependency setup.

To enable the included focused C++ tests in the matching base checkout, apply `build-support/enable-denm-tests.patch` to its root `CMakeLists.txt` before configuring CMake. This patch only wires `tests/denm/` into the build; no clean C++ build was run for this public copy.

## Experiment paths

Personal machine paths have been replaced with environment variables. Set these to **new work directories**, not to the archived research inputs:

| Variable | Used by |
| --- | --- |
| `A4MD_ROOT` | Primary runner and timing build; source tree. |
| `A4MD_BUILD_ROOT` | Optional primary-runner path to the dependency build; defaults to `A4MD_ROOT/build563`. |
| `OMNETPP_ROOT`, `SUMO_ROOT` | Simulation runners; `OMNETPP_ROOT` also for the timing build. |
| `DENM_EVAL_ROOT` | Primary runner and primary reanalysis; a staged root containing `plan.json`, `inputs/`, `src/`, and `build/`. |
| `DENM_WORK_ROOT` | New output root for the additional study. |
| `DENM_ORIGINAL_CORE` | Path to the original core library when the optional old-core comparison is requested. |
| `DENM_BENCH_WORK_ROOT` | New output root for the timing benchmark. |
| `DENM_ADDITIONAL_SOURCE_ROOT`, `DENM_ADDITIONAL_RUN_ROOT` | Prepared additional source/runtime and run roots used by the timing setup. |
| `WSL_DISTRO`, `WSL_USER`, `CPU_AFFINITY` | Optional Windows/WSL timing-controller settings. |

The primary controller expects the archived layout under `DENM_EVAL_ROOT`, including built libraries under `build/`. The additional controller expects staged `runtime/` and `src/` folders next to its script before `freeze` is run. The timing setup expects a prepared additional runtime. These generated or external dependencies are intentionally outside this small source package. The historical host-specific setup scripts were not included because they reused existing object files and local build trees; the path changes here do not imply a turnkey rerun.

The primary `plan.json` contains the same scientific cases but its personal directory fields have been rewritten to relative paths. The timing `recorded-plan.json` is a historical reference: it includes checksums for the original controller and must not be used as a frozen plan for this edited public copy. Generate a fresh plan with `freeze_plan.py` after setting up a new benchmark. Recomputed hashes of these public files will differ from the historical archive.

## Checks and licensing

The package was checked by parsing all Python, JSON and XML files, scanning for personal paths and common credential patterns, and running `experiments/additional_240/analysis/analyze.py --self-test`. These checks do not establish that the full simulation builds or that past numerical results can be reproduced without the raw results and original environment.

Copyright and license notices in source files are retained. `LICENSES/A4MD-COPYING` contains GPLv2; `LICENSES/Vanetza-LICENSE.md` includes the LGPLv3 and GPLv3 texts. The LGPLv3 text also accompanies the individual LGPLv3-or-later notices in `Asn1PacketVisitor.h` and `DenService.ned`. Follow the notice in each file and the matching upstream source tree when redistributing.
