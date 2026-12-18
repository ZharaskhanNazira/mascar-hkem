# Supporting inputs

| Folder | Content |
|---|---|
| `configs/experiment.yaml` | every value the notebooks read: curve parameters, board settings, compiler flags, seed namespaces, workload, sample sizes, statistics |
| `configs/search_spaces.yaml` | the candidates examined during development and the selection rule |
| `configs/frozen_model.yaml` | the frozen configuration of MaSCAR-HKEM, its variants, and the SHA-256 digests of the harness sources and of the binary |
| `native/mascar_core.h` | first-order share-based arithmetic core of the lattice component: masked permutation, sampling, comparison, conversion, refresh |
| `native/mascar_ec.h` | field and curve arithmetic, scalar multiplication on every evaluation path, hash function of GOST R 34.11-2012, combiner |
| `native/mascar_service.c` | the service program: schedules, sessions of every scheme, controller, timers, release rule, single-purpose measurements and the instruction-level simulation |
| `native/threat_probe.c` | stage costs, timing tests and telemetry campaigns of notebook 02 |
| `native/state_check.c` | exhaustive check of the handling of stored shares (notebook 05) |
| `native/ossl_reference.c` | reference key agreements and costs of the cryptographic library installed on the board |

The sources are written by the notebooks and compiled on the board with the flags in `experiment.yaml`. The three files
named in `frozen_model.yaml` must keep their digests: notebook 06 refuses to run with a changed harness. The lattice
arithmetic is linked from mlkem-native, which is not copied into this repository.
