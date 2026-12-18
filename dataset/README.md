# Dataset

Everything the notebooks read. Files under `raw/` are never modified; a notebook accepts a file only if its SHA-256
digest equals the recorded one.

| Folder | Content | Origin | Licence |
|---|---|---|---|
| `raw/PiAudit/run01/` | platform measurements: clock and counter, backend reference cost, telemetry step response and noise, randomness, memory protection, key reuse within a lifetime (10 files) | measured on the Raspberry Pi 5, notebook 01 | own data |
| `raw/PiThreat/run01/` | stage costs, input-dependent timing, response times with and without a retained key, power between classes of work (13 files) | measured on the board, notebook 02 | own data |
| `raw/PiSessions/run01/` | known-answer results, single-operation costs, development sessions and per-request logs, leakage simulations, timing tests, memory and stack checks, development telemetry (118 files) | measured on the board by the common harness, notebooks 03–05 | own data |
| `raw/PiConfirmation/run01/` | sessions on 66 reserved schedules with per-request logs, encapsulation, equal-memory sessions, simulation and timing of the frozen binary, telemetry campaigns A and B, telemetry by processing path (90 files) | measured on the board by the frozen harness, notebook 06 | own data |
| `raw/TestVectors/NIST_ACVP/` | `internalProjection.json` of the bundles `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` and `ML-KEM-encapDecap-FIPS203-tr1` | `usnistgov/ACVP-Server`, commit `975de31eb83d87039ec88934fdc47d8c312b892d`, retrieved 18 October 2026 | work of the United States Government; notice in `NIST_ACVP/README.md` |
| `raw/TestVectors/Wycheproof/` | `mlkem_768_test.json`, `mlkem_768_encaps_test.json`, `mlkem_768_keygen_seed_test.json`, `mlkem_768_semi_expanded_decaps_test.json` | `C2SP/wycheproof`, commit `7a325932231bd7a724c791c8b0d65ea4d6d2f435`, retrieved 18 October 2026 | Apache-2.0; `Wycheproof/LICENSE` |
| `raw/TestVectors/GostCurve/` | 1,236 reference records of the classical component: field and scalar arithmetic, scalar multiplication from one, two and three shares, invalid points, key agreements of OpenSSL 3.5.7, digests of GOST R 34.11-2012 | generated in notebook 01 | own data |
| `interim/` | the official ML-KEM-768 tests converted to one line per test for the harness | derived from `raw/TestVectors/` in notebook 03 | as the sources |
| `provenance/dataset_manifest.csv` | source address, revision, retrieval time, size, SHA-256 digest and licence of every test-vector file | | |
| `provenance/run01/` | one record per collection: name, start time and the SHA-256 digest of each file, computed on the board and checked after the transfer | | |

## File kinds

* `*_<family>.csv` (sessions): one row per session with the configuration, the schedule family and seed, the processor
  time per request, service and response time quantiles, hits and misses, refreshes, random bytes per request, retained
  and unshared bytes, the age of the oldest stored representation, timer lateness, mismatches and peak memory.
* `*_<family>_requests.csv`: one row per request for the configurations whose response times are analysed: release
  mode, byte budget, key, whether share state was present, service and response time.
* `power*_blocks.csv` and `power*_samples.csv`: class and timing of each one-second block of a telemetry campaign, and
  the samples of core-rail current, voltage and processor temperature taken during it.
* `simulation_*.csv`: per instruction of a simulated execution, the statistic of the fixed-against-random test in the
  value model and in the transition model.
* `timing_*.csv`: user-mode cycles of single calls with the class of their input.
* `kat*.csv`, `curve_kat*.csv`: number of tests and failures per function on every code path.

## Rules

* Measurements are produced on the board and mirrored here; a mirrored file is accepted only if its digest equals the
  digest computed on the board.
* A collection that already exists is verified against its record and is not repeated.
* Secret keys, seeds and shared secrets are not stored in any file.
* Request schedules are reproducible from the seeds in `support/configs/experiment.yaml`.
* The other ML-KEM parameter sets, the schemas and the documentation pages of the two vector sources are not copied
  here, because no notebook reads them; they are available at the addresses above.
