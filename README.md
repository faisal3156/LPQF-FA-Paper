# LPQF-FA artifacts

Artifacts for the paper **"LPQF-FA: Lightweight post-quantum, fork-aware device authentication for healthcare fog
networks"** by Rana Faisal Hayat and Subhan Ullah (FAST-NUCES, Islamabad), submitted to the *Journal of Information
Security and Applications*.

LPQF-FA authenticates medical devices at hospital fog nodes with post-quantum primitives. The device never generates key
pairs or signatures: routine re-authentication is symmetric, and one ML-KEM-512 encapsulation in every eleven
authentications heals a leaked credential. The always-online home fog detects *forks*: when a thief uses a stolen
credential, it is cut off at the legitimate device's next full-path contact, and the legitimate device is never locked
out without an alarm.

This repository contains everything needed to reproduce the numbers of the paper.

## Contents

| Directory | What it holds |
|---|---|
| `notebook/` | `LPQF_FA_revE_kaggle.ipynb`, the evaluation notebook (revision E). It builds PQClean and ProVerif, compiles and emulates the Cortex-M4 benchmark, runs the implementation tests, the simulations and the ProVerif models, and writes all tables and figures. |
| `results/` | Output of one full run of the notebook on the Kaggle CPU runtime (30 seeds, 352.9 minutes): `tables/`, `figures/`, `proverif_models/` and `results_summary.json`. |
| `protocol/` | `lpqf_protocol_revE.py` (notebook parts 1 and 2: primitives and protocol code) and `lpqf_tests_revE.py` (notebook part 3: attack and legitimate-use tests). The checker and the instrumented run load these files. |
| `checker/` | Bounded checker `fork_check6.py`, its results for all eight variants (`fork_bmc_*.json`), the results on revision D (`revD/`), earlier checker versions (`history/`) and `run_all.sh`. |
| `tamarin/` | Tamarin 1.10 models: `main/` (41 lemmas, including no false alarms), `persistence/` (22 lemmas, strict persistence), the goal-ranking oracles, proof scripts and results, and earlier models (`history/`). See `tamarin/README_models.md`. |
| `proverif/` | The ten ProVerif models and the results of the Kaggle run (20 queries hold, 3 negative controls fail); `local_run/` holds an independent run with ProVerif 2.05. |
| `firmware/` | Cortex-M4 benchmark firmware `lpqf_dev_bench.c`, its build script, the QEMU timing and stack logs, the pqm4 stack benchmark output, and the size and linker map of the device-only build. |
| `figures/` | `make_figs.py`, which draws Figs. 4 to 6 of the paper from `results/tables/`. |
| `instrumented/` | `fork_rate.py` and its output: a re-run of the theft tests that records whether the alarm was raised in each attempt. |

Tables whose names start with `aaps_` come from an alarm-scheduling experiment that the notebook still runs but that the
paper does not use.

## Reproducing the results

**Evaluation notebook.** Upload `notebook/LPQF_FA_revE_kaggle.ipynb` to Kaggle (CPU runtime, internet on) and run all
cells. Our full run took 352.9 minutes; set the environment variable `LPQF_QUICK=1` for a short test run. Locally, the
notebook needs Python 3, a C compiler and OCaml (it downloads and builds PQClean and ProVerif 2.05). With
`arm-none-eabi-gcc`, `qemu-system-arm` and a clone of pqm4 it repeats the Cortex-M4 run; otherwise it uses the recorded
run (QEMU 8.2.2, arm-none-eabi-gcc 13.2.1, pqm4 3d30868). Its working directory is `lpqf_out/` (or `$LPQF_WORK`).

**Bounded checker (Table 4).** From the repository root:

```bash
bash checker/run_all.sh          # all variants, depth 6; a few minutes per variant
```

A single variant: `python3 checker/fork_check6.py protocol/lpqf_protocol_revE.py 6 [variant]`, where `variant` is empty
(the implementation) or one of `nofirstbind noretrybind noproof nofork nograce noretx extracted`. The first run builds
PQClean in `lpqf_out/`.

**Instrumented theft tests.**

```bash
python3 instrumented/fork_rate.py protocol/lpqf_protocol_revE.py protocol/lpqf_tests_revE.py 200
```

**Tamarin.** With `tamarin-prover` 1.10 and Maude 3.4 on the `PATH` (or `TAMARIN=/path/to/tamarin-prover`):

```bash
cd tamarin/main && ./verify.sh < lemmas_re.txt
cd ../persistence && ./verify.sh < lemmas_p1.txt
```

Each lemma runs separately with its oracle; `T` sets the time limit per lemma in seconds and `MEM` the memory limit.

**ProVerif.** `proverif proverif/<model>.pv` for each model (ProVerif 2.05).

**Cortex-M4 firmware.** With a clone of [pqm4](https://github.com/mupq/pqm4):

```bash
PQM4=/path/to/pqm4 ./firmware/build_mps2.sh
qemu-system-arm -M mps2-an386 -nographic -semihosting -icount shift=0 -kernel firmware/lpqf_dev_bench_mps2.elf
# device-only footprint build:
EXTRA="-DDEVICE_ONLY -ffunction-sections -fdata-sections" OUT=lpqf_device_only_mps2.elf PQM4=/path/to/pqm4 ./firmware/build_mps2.sh
```

The firmware reads the Cortex-M4 cycle counter, so the same code also measures real cycles on a board.

**Figures.** `python3 figures/make_figs.py results <output-dir>`.

## Main results (from `results/` and the paper)

| Result | Value |
|---|---|
| Full step on an emulated Cortex-M4 at 64 MHz (estimate) | 8.42 ms |
| Amortized device energy per authentication (nRF52840 estimate) | 0.066 mJ |
| Device-only firmware | 41,352 B flash, 2,776 B static RAM, at most 5,604 B stack |
| Fork-detection state at the fog | at most 1,376 B per device |
| Handover burst (400 devices within 1 s) | 53–91 % faster on average than four post-quantum IoMT schemes |
| Bounded check | 351,493 executions per variant; no violation for the implementation |
| Tamarin | 41/41 lemmas (main model), 22/22 lemmas (persistence model) |
| ProVerif | 20 queries hold, 3 negative controls fail |

Device timings and energy are estimates from emulation and published cycle counts, not measurements on a board.

## License

Code is licensed under the MIT License (`LICENSE`). Results and data are licensed under CC BY 4.0
(`LICENSE-DATA.md`). The PhysioNet and VitalDB recordings, PQClean, pqm4 and ProVerif are not redistributed here and
keep their own licenses.

## Citation

See `CITATION.cff`. Citation details will be added after publication.
