<h1 align="center">MaSCAR-HKEM</h1>

<p align="center">
  <b>Protection of the long-term keys of a hybrid post-quantum key encapsulation mechanism on a resource-constrained device</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/ML--KEM--768-FIPS%20203-0B5FA5?style=flat-square" alt="ML-KEM-768, FIPS 203">
  <img src="https://img.shields.io/badge/Curve-GOST%20R%2034.10--2012%20(GC256B)-8A2BE2?style=flat-square" alt="Curve of GOST R 34.10-2012, GC256B">
  <img src="https://img.shields.io/badge/Hash-GOST%20R%2034.11--2012-8A2BE2?style=flat-square" alt="Hash function of GOST R 34.11-2012">
  <img src="https://img.shields.io/badge/Masking-first%20order-2E8B57?style=flat-square" alt="First-order masking">
</p>
<p align="center">
  <img src="https://img.shields.io/badge/Raspberry%20Pi%205-Cortex--A76-A22846?style=flat-square&logo=raspberrypi&logoColor=white" alt="Raspberry Pi 5">
  <img src="https://img.shields.io/badge/Debian-13-A81D33?style=flat-square&logo=debian&logoColor=white" alt="Debian 13">
  <img src="https://img.shields.io/badge/C11-GCC%2014.2-00599C?style=flat-square&logo=c&logoColor=white" alt="C11, GCC 14.2">
  <img src="https://img.shields.io/badge/Python-3.11-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11">
  <img src="https://img.shields.io/badge/Jupyter-6%20notebooks-F37626?style=flat-square&logo=jupyter&logoColor=white" alt="Six Jupyter notebooks">
</p>
<p align="center">
  <img src="https://img.shields.io/badge/known--answer%20tests-4%2C658%20passed-brightgreen?style=flat-square" alt="4,658 known-answer tests passed">
  <img src="https://img.shields.io/badge/replay-no%20board%20needed-brightgreen?style=flat-square" alt="Replay without the board">
  <img src="https://img.shields.io/badge/measurements-231%20files%20%C2%B7%20144%20MB-0B5FA5?style=flat-square" alt="231 measurement files, 144 MB">
  <img src="https://img.shields.io/github/last-commit/ZharaskhanNazira/mascar-hkem?style=flat-square" alt="Last commit">
</p>

<p align="center">
  <a href="#-data">Data</a> ·
  <a href="#-main-results">Main results</a> ·
  <a href="#%EF%B8%8F-what-limits-the-protection">Limits</a> ·
  <a href="#-frozen-configuration">Configuration</a> ·
  <a href="#-repository-layout">Layout</a> ·
  <a href="#-running-the-notebooks">Running</a> ·
  <a href="#%EF%B8%8F-figure-index">Figures</a> ·
  <a href="#-references">References</a>
</p>

---

MaSCAR-HKEM is a method for a responder that serves many key pairs of a hybrid key encapsulation mechanism on a small device. The hybrid combines ML-KEM-768 (FIPS 203) [1] with a key agreement on the 256-bit curve of GOST R 34.10-2012 (parameter set GC256B, p = 2²⁵⁶ − 617) [5, 6, 8] and derives the session key with the hash function of GOST R 34.11-2012 [7]. Both long-term secrets, the secret of ML-KEM-768 and the scalar of the curve key, exist only as three additive shares that are replaced every 10 ms. The lattice part runs on first-order masked gadgets, the product on the curve is computed share by share on one public doubling chain, a value-density controller decides under a byte budget which share states are worth keeping, and every reply leaves 620 µs after processing began. The outputs are those of the standards: the method changes how the keys are stored and processed, not the algorithms.

All numbers in this repository were measured by native programs on one Raspberry Pi 5. The six notebooks hold the complete pipeline with their saved outputs, and they run again from the stored measurements without the board.

<table align="center">
  <tr>
    <td align="center"><b>−1.57 %</b><br><sub>CPU per request against the same service<br>without retained shares, 95 % CI [−1.59, −1.55]</sub></td>
    <td align="center"><b>−22.1 %</b><br><sub>from the share-wise product on the curve,<br>cheaper on 66 of 66 schedules</sub></td>
    <td align="center"><b>18.9–27.2 %</b><br><sub>cheaper than four share-based<br>schemes of the literature</sub></td>
  </tr>
  <tr>
    <td align="center"><b>10.63 ms</b><br><sub>oldest stored representation<br>at a refresh period of 10 ms</sub></td>
    <td align="center"><b>0 of 1,591,467</b><br><sub>simulated values depend on a long-term secret<br>(value model, two runs)</sub></td>
    <td align="center"><b>4,658 / 0</b><br><sub>tests and checks against the specifications<br>passed / failed</sub></td>
  </tr>
</table>

<p align="center">
  <img src="figures/2_mascar_hkem_architecture.png" width="94%" alt="Internal architecture of MaSCAR-HKEM">
</p>

## 📦 Data

The repository contains one primary data set measured in this work, two public sets of test vectors and one set of reference records generated here. No other external data were used. Every measurement file has a SHA-256 record in `dataset/provenance/run01/`, written when the file was mirrored from the board; every test-vector file is listed in `dataset/provenance/dataset_manifest.csv` with its source address, revision, retrieval time, size, digest and licence. The notebooks verify these digests before they read a file.

**1. Native measurements on a Raspberry Pi 5 (primary, this work).** Board: Raspberry Pi 5 Model B Rev 1.1, four Cortex-A76 cores, 8 GB, Debian 13, kernel 6.12.47, GCC 14.2.0. The measured program is pinned to one core under the `performance` governor at 2.4 GHz; the telemetry sampler and the timing observer run on other cores. The arithmetic of ML-KEM-768 comes from the mlkem-native library [4]; the field and curve arithmetic, the hash function, the combiner, the share-based core and the service program were written for this work (`support/native/`). Time is taken from the clocks and the cycle counter of the board itself, so network delay does not enter any value. The 231 files (144 MB) are grouped by stage:

| Collection | Files | Content | Notebook |
|---|---:|---|---|
| `raw/PiAudit` | 10 | resolution of the clock and the cycle counter, cost of the unprotected backend, step response and noise of the power and thermal telemetry, cost of randomness, memory-protection mechanisms, key reuse within a lifetime | 01 |
| `raw/PiThreat` | 13 | stage costs of decapsulation, input-dependent timing, response times with and without a retained key, power between classes of work | 02 |
| `raw/PiSessions` | 118 | known-answer results, costs of single operations, 33 development schedules for existing, protected and candidate configurations, per-request logs, leakage simulations, timing tests, memory and stack checks, development telemetry | 03–05 |
| `raw/PiConfirmation` | 90 | 66 reserved schedules for all schemes with per-request logs, encapsulation sessions, comparison at equal memory, simulation and timing tests of the frozen binary, telemetry campaigns A and B, telemetry by processing path | 06 |

A session is one process that enrols 64 key pairs and serves 1,000 complete hybrid requests at scheduled times; its summary row holds the processor time per request, service and response time quantiles, hits, refreshes, random bytes, retained bytes, the age of the oldest stored representation and the lateness of timers. Secret keys, seeds and shared secrets are not stored in any file.

**2. NIST ACVP example vectors for ML-KEM [2].** Key-generation and encapsulation/decapsulation bundles `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` and `ML-KEM-encapDecap-FIPS203-tr1` from the ACVP-Server repository (commit `975de31e`, retrieved on 18 October 2026). The three `internalProjection.json` files are kept; they contain 145 tests for ML-KEM-768. The files are a work of the United States Government; the notice of the source is reproduced in `dataset/raw/TestVectors/NIST_ACVP/README.md`.

**3. Project Wycheproof vectors for ML-KEM-768 [3].** Four files of `testvectors_v1` (commit `7a325932`, retrieved on 18 October 2026, Apache-2.0): 575 tests, 178 of which must be rejected. They exercise input checking and implicit rejection.

**4. Reference records of the classical component (generated in this work).** No public set of test vectors covers share-based evaluation on this curve, so notebook 01 builds 1,236 records: 400 for field arithmetic, 300 for scalar arithmetic and 182 scalar multiplications from one, two and three shares, all in exact integer arithmetic; 3 points that must be rejected; 200 key agreements computed on the same curve by OpenSSL 3.5.7 on the board from explicit parameters; and 151 digests of the hash function, of which 2 are the examples printed in the standard [7] and 149 were computed by LibreSSL 3.3.6 on the workstation. The two libraries share no code with this work. All 200 key agreements agree with the exact arithmetic, and both examples of the standard are reproduced.

**5. Request schedules.** Schedules are synthetic. The harness generates them from a family name and a seed: ten base families (uniform, Poisson, Zipf, bursty, periodic, non-stationary, abrupt change, thrashing, hot and cold keys, varying number of active keys), which are those used for SCAR-MLKEM [11], and a duty-cycled family with silences of 30–240 ms. Seeds come from disjoint namespaces fixed in `support/configs/experiment.yaml`: 33 development schedules (3 seeds per family) served every design decision, and 66 reserved schedules (6 seeds per family) were generated only after the configuration had been frozen. They are controlled workloads, not traces of a production service.

<p align="center">
  <img src="figures/1_data_preparation.png" width="94%" alt="Preparation of the inputs before the method runs">
</p>

## 📊 Main results

All configurations served the same 66 reserved schedules; configurations with a byte budget ran at 32, 64 and 128 KiB. Processor time is the time of the serving thread over the whole request phase divided by the number of requests, so it includes every timer-driven action of a scheme. The last column is the relative difference of mean processor time of MaSCAR-HKEM against the scheme on identical schedules (negative: the method is cheaper); the 95 % cluster-bootstrap intervals are at most ±0.06 percentage points wide and are listed in `artifacts/nb06_all_schemes_summary.csv`.

| Scheme | CPU per request, µs (mean ± SD) | Key state, KiB | Unshared secret in memory, bytes (time average) | Oldest stored representation, ms | MaSCAR-HKEM against it, % |
|---|---:|---:|---:|---:|---:|
| *Existing, unprotected* | | | | | |
| Reconstruction from the seed | 325.9 ± 0.4 | 6 | 6,254 | n/a | +63.5 |
| Expanded key | 305.7 ± 0.4 | 152 | 155,648 | n/a | +74.3 |
| Permanently expanded state | 292.2 ± 0.3 | 486 | 102,400 | n/a | +82.4 |
| Bounded retention, 10 ms lifetime | 314.4 ± 10.2 | 79 | 14,085 | n/a | +69.5 |
| *Current protection* | | | | | |
| Key encrypted in memory | 426.3 ± 0.4 | 1,176 | 335 | n/a | +25.0 |
| Secret-memory mapping | 305.8 ± 0.4 | 152 | 155,648 | n/a | +74.2 |
| Shares stored, no refresh | 657.0 ± 1.0 | 464 | 0 | 3,701 | −18.9 |
| Shares stored, refresh at every use | 658.7 ± 0.9 | 464 | 0 | 3,701 | −19.1 |
| Masked, secret vector from the seed | 683.0 ± 0.6 | 398 | 0 | 3,701 | −22.0 |
| Masked, full reconstruction | 732.3 ± 0.5 | 12 | 0 | 3,701 | −27.2 |
| *Same protections as the method* | | | | | |
| Without retained share state (comparator) | 542.1 ± 4.0 | 89 | 0 | 10.63 | −1.7 |
| **MaSCAR-HKEM** | **532.8 ± 11.7** | **92** | **0** | **10.63** | |

Among the schemes that keep no long-term secret in the clear, MaSCAR-HKEM has the lowest processor time per request and is the only one, together with its comparator, that bounds the memory and the age of every stored representation. The schemes that hold the secret in the clear are 1.63 to 1.82 times cheaper; that factor is the price of share-based processing on this processor.

<p align="center">
  <img src="figures/3_cost_all_schemes.png" width="62%" alt="Processor time per request of all schemes on reserved schedules">
</p>

**Primary hypothesis.** The method was compared with the same share-based service that derives the secret vector for every request under the same byte budget, controller, release rule and curve evaluation.

| Scope | Difference in CPU per request, % | 95 % interval | Schedules with lower cost | p (signed rank) |
|---|---:|---|---:|---:|
| Ten base families (primary) | −1.57 | [−1.59, −1.55] | 48 of 60 | 9.1 × 10⁻¹⁰ |
| All eleven families | −1.72 | [−1.74, −1.70] | 54 of 66 | 6.5 × 10⁻¹¹ |
| All families, 32 KiB | −1.20 | [−1.23, −1.16] | 54 of 66 | 1.2 × 10⁻¹⁰ |
| All families, 64 KiB | −1.84 | [−1.87, −1.81] | 54 of 66 | 1.9 × 10⁻¹⁰ |
| All families, 128 KiB | −2.13 | [−2.16, −2.10] | 54 of 66 | 8.4 × 10⁻¹¹ |
| Lattice component alone, ten families | −4.96 | [−5.00, −4.92] | 48 of 60 | 1.1 × 10⁻⁹ |

The gain from retaining shares is small and it is absent on uniform and Poisson schedules, where a key rarely returns within its lifetime. The larger part of the advantage over the masked schemes of the literature comes from the share-wise product on a common doubling chain, which lowers the cost by 22.1 % [22.1, 22.1] against independent passes per share on all 66 schedules.

<p align="center">
  <img src="figures/4_h2_by_family.png" width="62%" alt="Change in processor time per request by schedule family">
</p>

**Outcome of the hypotheses on reserved data.**

| | Statement | Result | Outcome |
|---|---|---|---|
| H1 | Outputs identical to the specifications | 4,658 tests and checks, 0 failures (720 official ML-KEM-768 tests, 3,938 checks on the reference records) | supported |
| H2 | Stored shares cost less than derivation for every request | −1.6 % [−1.6, −1.6] on the ten base families | supported |
| H3 | The cost of protection is quantified | share-based processing costs 1.7 times the unprotected retention under the same controller | descriptive |
| H4 | No unshared secret; bounded age of stored representations | 0 copies in writable memory, 0 residual stack bytes; oldest representation 10.63 ms at a period of 10 ms | supported up to the tick lateness |
| H5 | No timing or telemetry difference between input classes | power differences −0.04 mW and −0.07 mW in two campaigns (detectable 2.13 mW); no timing difference above 45 cycles | supported at the detectable sizes |
| H6 | The release rule hides the retained state from response times | AUC 0.542 [0.538, 0.546] with the rule against 0.915 without | reduced, not removed; not for the power telemetry |
| H7 | The share-wise product costs less than independent passes | −22.1 % [−22.1, −22.1], cheaper in 66 of 66 schedules | supported |
| H8 | No computed value depends on a long-term secret (instruction-level simulation, value model) | 0 of 1,591,467 samples in two runs; the unprotected controls are flagged; 522 samples in the transition model | supported under the value model |

**Comparison at equal memory.** Three schemes of the literature were also run under the byte budget, with eviction by recency, without the time base, the lifetime and the release rule of the method. Two of them were run a second time with the share-wise product of this work, which separates the storage rule from the curve evaluation. Mean processor time per request in µs:

| Configuration | Time base, lifetime, release | 32 KiB | 64 KiB | 128 KiB | 256 KiB | 512 KiB |
|---|:---:|---:|---:|---:|---:|---:|
| **MaSCAR-HKEM** | yes | 537.7 | 531.9 | 528.9 | 527.1 | 525.2 |
| Whole key states by recency | yes | 546.9 | 538.3 | 533.5 | 527.5 | 525.0 |
| Without retained share state | yes | 544.2 | 541.9 | 540.4 | 538.9 | 537.6 |
| Shares stored, refresh at every use | no | 690.2 | 679.5 | 673.8 | 665.5 | 659.8 |
| Shares stored, no refresh | no | 688.4 | 677.7 | 671.9 | 663.5 | 658.0 |
| Derivation per request, public records kept | no | 690.8 | 688.8 | 686.3 | 684.9 | 683.7 |
| Shares stored, refresh at every use, share-wise product | no | 540.1 | 529.2 | 523.7 | 515.2 | 509.6 |
| Shares stored, no refresh, share-wise product | no | 538.2 | 527.4 | 521.9 | 513.3 | 507.9 |

With the same curve evaluation and without the three protections, stored shares are cheaper than the method from 64 KiB upwards, by 0.5 % to 3.4 %. That difference is what replacing every stored representation on a time base and holding replies cost.

<p align="center">
  <img src="figures/5_equal_memory.png" width="62%" alt="Processor time per request against the byte budget">
</p>

## ⚠️ What limits the protection

* The retained state is visible in the power telemetry of the board: requests served from stored shares and requests that derive them differ by 34.7 mW and 34.6 mW of mean core-rail power in campaigns A and B under the frozen release rule, and by 19.2 mW and 19.5 mW with replies held busy. The sensor is readable only by accounts of the group that owns the device.
* In the transition model of the simulation, 522 register updates of the masked lattice operations depend on the secret, because the compiler reuses registers without regard to shares. Removing them needs assembly with a fixed register plan, which was not written.
* The protection is of first order, and all statements are at the level of the algorithm, of the values computed by the compiled program, or of what the measurements could resolve. No physical side-channel measurement with an oscilloscope or probe was made.
* One hybrid operation on the share-based path takes 374 µJ of core-rail energy above idle against 167 µJ on the unprotected path, a factor of 2.2.
* The classical component is not post-quantum. The hash function of GOST R 34.11-2012 is not among the functions that NIST SP 800-227 [9] approves for combining shared secrets, so conformance is claimed for the ML-KEM component only.
* One board, one compiler, one library and synthetic schedules; no second platform and no external data set were available.

## 🔒 Frozen configuration

| Element | Value | Chosen by |
|---|---|---|
| Stored shares | three additive shares of the secret vector, of the seed values and of the scalar | exhaustive check of 15,594,306 reading sequences and the component criterion |
| Working shares in a call | two, from a freshly masked working pair | first-order core |
| Refresh | on a time base, period 10 ms | fixed in advance as a security parameter |
| Lifetime of unused share state | 10 periods, counted from the last use | break-even rule (refresh 8,223 cycles, derivation with storage 76,484 cycles) |
| Retention rule | value density per byte, half-life 32 requests | selection on development schedules |
| Release of replies | 620 µs after processing began, waiting asleep | component criterion |
| Product on the curve | share-wise on a common doubling chain | component criterion |
| Session key | hash of GOST R 34.11-2012 over both shared secrets, the ephemeral point, the public point and a label | profile of the work |
| Byte budgets | 32, 64 and 128 KiB | search space |

The configuration is stored in `support/configs/frozen_model.yaml` with the SHA-256 digests of the harness sources and of the binary; 43 configurations were tried on development data before the freeze, and none after it.

## 📁 Repository layout

```
notebooks/   six notebooks with their saved outputs (run in numerical order)
dataset/     measurements from the board, test vectors, reference records and their digest records
artifacts/   result tables (CSV) written by the notebooks
figures/     figures 1–8 and supplementary figures S1–S9 (PNG at 350 dpi and vector PDF)
support/     configurations and the C sources of the harness
```

| Notebook | Content |
|---|---|
| `01_dataset_analysis_and_research_design` | platform, clocks and counters, backend against published cycle counts, power and thermal telemetry, randomness, memory protection, asset inventory, test vectors, key reuse within a lifetime, reference records of the classical component |
| `02_feature_analysis_and_leakage_safe_preprocessing` | where decapsulation depends on the secret and what each stage costs, input-dependent timing, response time against retained keys, power between classes of work |
| `03_baseline_models_and_error_diagnostics` | the common harness, known-answer tests on every code path, costs of single operations, four existing schemes on development schedules, validity control of the leakage simulation |
| `04_modern_models_and_comparative_diagnostics` | six current protected schemes, cost of first-order masking and of three ways to protect the scalar, exhaustive check of the gadgets, simulation of the compiled operations, timing, memory and stack checks |
| `05_proposed_model_development_and_ablations` | the method, two propositions with an exhaustive check, retention rule, ablations, component decisions, sensitivity to the period, release rule, encapsulation, freeze |
| `06_frozen_evaluation_statistics_and_publication_results` | 66 reserved schedules for all schemes, hypotheses H1–H8, frozen variants, release rule, timing and simulation of the frozen binary, telemetry campaigns A and B, comparison at equal memory, energy by processing path |

## 🚀 Running the notebooks

```bash
git clone --depth 1 https://github.com/ZharaskhanNazira/mascar-hkem.git
cd mascar-hkem
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
jupyter lab notebooks/
```

* Python 3.11 with the package versions pinned in `requirements.txt`. The figures use Times New Roman; without it another serif face is substituted and the layout check of the figures is skipped.
* **Replay (default).** No board is needed. Each collection is verified against its recorded SHA-256 digest, and all statistics, tables and figures are computed again from the stored files. The six notebooks take about three minutes in total on a laptop. The bootstrap seed is fixed in the configuration, so the tables in `artifacts/` are reproduced exactly.
* **New measurements.** Set `PI_SETUP_DIR` to a folder that holds an `ssh_config` for the alias named in `support/configs/experiment.yaml` and, for the steps that fix the frequency governor, `private/credentials.json`. The board needs GCC, OpenSSL 3.5 and a copy of mlkem-native [4] under `Native/vendor/mlkem-native` in its working folder. A collection whose record exists is never repeated, so new measurements require a new `run_id` in the configuration.
* Three values cannot be read without the board and are taken from the stored tables in replay: the platform passport (notebook 01), the attribution of flagged instructions to functions of the binary (notebook 04) and the access rights of the sensors (notebook 06).

## 🖼️ Figure index

| File | Content | Notebook |
|---|---|---|
| `1_data_preparation` | preparation of the inputs: sources, build and verification on the board, enrolment, schedules, calibration | – |
| `2_mascar_hkem_architecture` | controller, refresh tick, state of a key pair, masked decapsulation, share-wise product, session key and release | – |
| `3_cost_all_schemes` | processor time per request of all schemes on reserved schedules | 06 |
| `4_h2_by_family` | change in processor time against the comparator by schedule family | 06 |
| `5_equal_memory` | processor time against the byte budget | 06 |
| `6_simulation_decapsulation` | leakage simulation of the masked decapsulation, value and transition model | 04 |
| `7_release_response_times` | response times with and without the release rule | 05 |
| `8_telemetry_power_differences` | differences of mean core-rail power between classes in campaigns A and B | 06 |
| `S1`, `S2` | step response of the telemetry; key reuse within a lifetime | 01 |
| `S3`, `S4` | response time against a retained key; power by class of work | 02 |
| `S5` | existing schemes by schedule family | 03 |
| `S6` | cost of the protected schemes | 04 |
| `S7`–`S9` | retention rule by family; sensitivity to half-life and period; frozen candidate by family | 05 |

## 📚 References

1. National Institute of Standards and Technology. *Module-Lattice-Based Key-Encapsulation Mechanism Standard*; FIPS 203; 2024. https://doi.org/10.6028/NIST.FIPS.203
2. National Institute of Standards and Technology. *ACVP-Server: Automated Cryptographic Validation Protocol server and generated test vectors*. https://github.com/usnistgov/ACVP-Server (commit 975de31eb83d87039ec88934fdc47d8c312b892d).
3. Community Cryptography Specification Project (C2SP). *Project Wycheproof: test vectors for cryptographic libraries*. https://github.com/C2SP/wycheproof (commit 7a325932231bd7a724c791c8b0d65ea4d6d2f435), Apache License 2.0.
4. PQ Code Package. *mlkem-native: a secure, fast and portable C90 implementation of ML-KEM*. https://github.com/pq-code-package/mlkem-native
5. Dolmatov, V.; Degtyarev, A. *GOST R 34.10-2012: Digital Signature Algorithm*; RFC 7091; 2013. https://doi.org/10.17487/RFC7091
6. Popov, V.; Kurepkin, I.; Leontiev, S. *Additional Cryptographic Algorithms for Use with GOST 28147-89, GOST R 34.10-94, GOST R 34.10-2001, and GOST R 34.11-94 Algorithms*; RFC 4357; 2006. https://doi.org/10.17487/RFC4357
7. Dolmatov, V.; Degtyarev, A. *GOST R 34.11-2012: Hash Function*; RFC 6986; 2013. https://doi.org/10.17487/RFC6986
8. Smyshlyaev, S.; Alekseev, E.; Griboedova, E.; Babueva, A.; Nikiforova, L. *GOST Cipher Suites for Transport Layer Security (TLS) Protocol Version 1.3*; RFC 9367; 2023. https://doi.org/10.17487/RFC9367
9. Alagic, G.; Barker, E.; Chen, L.; Moody, D.; Robinson, A.; Silberg, H.; Waller, N. *Recommendations for Key-Encapsulation Mechanisms*; NIST SP 800-227; 2025. https://doi.org/10.6028/NIST.SP.800-227
10. OpenSSL Project. *OpenSSL 3.5*. https://www.openssl.org; OpenBSD Project. *LibreSSL*. https://www.libressl.org
11. *SCAR-MLKEM: security-constrained adaptive reconstruction and caching for ML-KEM-768 on a constrained device*. https://github.com/ZharaskhanNazira/scar-mlkem
