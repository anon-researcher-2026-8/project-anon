# Vault reproduction report

Date: 2026-11-30
Paper checked against: `vault.tex` (13-page PoPETs 2027 submission), "Directory
Position Maps for Oblivious RAM".
Package: this repository, revised and validated against the current paper.

## 1. Environment

| Component | Value |
|---|---|
| OS | Windows 10/11 x64 |
| Compiler | MSVC 14.51.36231 (Visual Studio 18 Community), `/std:c++20 /O2` |
| Python | 3.14.7 (system interpreter) |
| Backends | in-memory tree; loopback HTTP/1.1 object store on 127.0.0.1:8099 |
| Seeds | fixed client key in `bench`/`e2e`; stash run seeds 20261130 and 7 |

The build scripts locate `vcvars64.bat` through `vswhere`. In the sandbox used for
this report `vcvars` could not run because it invokes `reg.exe`, which the sandbox
blocks; every binary here was therefore compiled with the same flags against an
explicitly populated `INCLUDE`/`LIB` environment (same MSVC and Windows SDK
10.0.26100.0). The `build.bat` path itself is unchanged in behaviour but was not
exercised end to end in that sandbox.

## 2. What was repaired against the current paper

The earlier snapshot implemented an older version of the construction. The
following differences were found by reading `src/` against Sections 3-6 of the
paper, and each is fixed in this package.

| # | Earlier snapshot | Current specification | Where |
|---|---|---|---|
| 1 | Revival only cleared the deleted flag, so a revived name was served from the *same* leaf identifier its deletion used | Revival advances the retained counter once before the first access | `Client::access`, revival branch |
| 2 | New and recycled entries drew a random 31-bit counter; no high-water mark existed | Persistent high-water mark; new or recycled entries receive `c_max + 1`; every non-delete access updates the mark | `Client::allocateEntry`, `Client::access`, `Client::cd` |
| 3 | 31-bit counters advanced modulo 2^31 | 63-bit counters, no wrap; the client refuses to advance past the bound (A3) | `params.h`, `Client::access` |
| 4 | Freshly allocated slots stayed all-zero and were recognisable as never written | Initialization fills every slot with a freshly encrypted dummy | `PathStore::initializeTree`, both backends |
| 5 | 8-byte entries, `F = 128` | 12-byte entries (32 + 63 + 1 bits), `F = floor(s/12) = 85` | `params.h`, directory codecs |
| 6 | Stash capacity 200; README quoted ~200 KB of client state | `R = lambda = 128`; resident state is `2 + lambda = 130` blocks = `(2+lambda)*s` bytes | `params.h`, `README.md` |
| 7 | Leaf derived by `digest % numLeaves` from a 4-byte counter | Low `log2 N` bits of the digest, counter serialised as 8 bytes | `Client::computeLeaf` |
| 8 | `delete` accepted subdirectories | Refused: emptiness cannot be decided in one access and recursive deletion is outside the interface | `Client::del` |
| 9 | Path reads could append a second copy of a resident block | Duplicates are dropped, keeping the single-copy invariant explicit | `Client::readPathIntoStash` |
| 10 | Benchmark hard-coded the recursive heights and quoted an older two-access comparison; the e2e driver hard-coded cloud RTTs and an interactivity threshold | Benchmark measures and fits; closed forms live in `experiments/model.py`; cloud RTTs are measured, with paper values clearly marked when probing is off | `bench/bench.cpp`, `experiments/e2e.cpp` |
| 11 | Build scripts assumed VS2022 paths and `build_e2e.bat` changed into a directory that does not exist | `vswhere` discovery, no absolute project paths, one shared script | `build*.bat` |
| 12 | Package name, section numbers and cost vocabulary were those of the earlier paper | Vault, Sections 3-6 and 9, ORAM accesses counted as one path read plus its write-back | throughout |

Item 1 is a security-relevant defect, not a cosmetic one: reusing the deletion's
leaf identifier repeats a hash input, which is exactly what the freshness argument
of Section 5.3 rules out. Test group 4 now pins the property by recording the path
of every access and asserting that the revival is served from
`hash(K || fname || c_del + 1)`.

## 3. Correctness tests

```
build\test.exe   ->  All checks passed.  (12 groups, 0 failures)
```

Groups 9-12 are new and cover the repairs above: high-water-mark discipline and
63-bit entry round-trip, dummy-filled initialization (576 slots inspected, 0
empty), `F = 85` capacity with recycling, and the one-path-per-access shape.

`experiments/repro.cpp` (in-memory) and `experiments/repro2.cpp` (HTTP) both
complete 200 put/get pairs with 0 put failures and 0 get failures.

## 4. Class-M measurements

### 4.1 ORAM accesses per command (paper: one per command, `cd` one per level)

| Command | Measured accesses |
|---|---|
| put / get / mkdir / delete | 1 |
| cd, one level | 1 |
| cdRoot (root cached) | 0 |
| ls (local) | 0 |

### 4.2 Bandwidth per access (measured equals the physical model exactly)

| L | Measured B | `2*Z*L*slot` | `2*Z*L*s` payload |
|---|---|---|---|
| 9 | 80064 | 80064 | 73728 |
| 11 | 97856 | 97856 | 90112 |
| 13 | 115648 | 115648 | 106496 |

Loopback HTTP backend, 400 accesses: 80064 B per access against a model of 80064 B,
and 1.00 ORAM access per command.

### 4.3 Local time at height 10, 1 KiB blocks, fixed key, 500 operations

| Command | Paper (ms) | This machine (ms) |
|---|---|---|
| put | 3.9 | 1.218 |
| get | 2.1 | 1.190 |
| cd | 2.1 | 0.934 |
| mkdir | matches put | 1.231 |

The paper's figures are not reproduced numerically on this machine: local work is
roughly 2-3x faster here, consistently across commands. The structural claims do
reproduce: `mkdir` matches `put` to within 1%, `cd` is the cheapest command, and
per-command time is milliseconds.

Height scaling of `get`, 300 operations per height:

| L | 9 | 10 | 11 | 12 | 13 |
|---|---|---|---|---|---|
| ms | 0.970 | 1.213 | 1.236 | 1.341 | 1.550 |

Least-squares fit `t(L) = -0.1537 + 0.1287 L` ms, giving **3.84 ms at L = 31**,
inside the paper's "under 15 ms" extrapolation.

### 4.4 Loopback latency decomposition (200 put/get pairs, 400 accesses)

Two runs:

| Quantity | Paper (ms) | Run 1 (ms) | Run 2 (ms) |
|---|---|---|---|
| wall time per access | 5.1 | 1.382 | 1.647 |
| path read | 0.67 | 0.142 | 0.203 |
| awaited write-back | 0.83 | 0.144 | 0.235 |
| server processing | 0.22 | 0.024 | 0.034 |
| local work (remainder) | 3.38 | 1.072 | 1.175 |
| put/get failures | 0 | 0 / 0 | 0 / 0 |

The absolute times are smaller on this machine; the decomposition has the same
shape, with local work dominating the loopback total.

Dependent accesses scale linearly, as the recursive baseline requires (run 1):
a = 1, 2, 3, 4 cost 0.227, 0.414, 0.586, 0.728 ms.

### 4.5 Large-scale stash run (Section 3.3)

`stash.exe 26 50000000 <seed>`: height 26, `N = 2^25` blocks, cyclic `i mod N`.

| Seed | Mean stash | Maximum stash | Runtime |
|---|---|---|---|
| paper | 0.04 | 41 | - |
| 20261130 | 0.03427 | 25 | 198 s |
| 7 | 0.03493 | 25 | 199 s |

The mean reproduces closely and stably across seeds (0.0343 and 0.0349 against the
paper's 0.04). The maximum does not reproduce numerically: both seeds peak at 25
where the paper reports 41. The maximum is a tail statistic of a random process,
and this run also simulates occupancy at bucket-tag granularity rather than
encrypting real slots, so a different peak is expected to be reachable; the two
runs agree with each other and stay far inside `R = lambda = 128`. The paper's
peak figure should be read as one sample of that tail, not as a value this
package reproduces.

## 5. Class-C closed-form reproduction

```
python experiments\model.py vault.tex
-> 120 checks, 0 mismatches
```

Every value is computed by a model function and compared against the number
parsed out of the paper source. Covered: entry packing and `F = 85`; 130 resident
blocks against 513 for recursive Path ORAM; flat-map 3.75 GiB; the recursive level
structure, reproduced exactly as

| Level | Blocks (model) | Height (model) | Paper |
|---|---|---|---|
| 0 | 1073741824 | 31 | `2^30`, 31 |
| 1 | 3933121 | 23 | 3,933,121, 23 |
| 2 | 10573 | 15 | 10,573, 15 |
| 3 | 19 | 6 | 19, 6 |
| top map | 19 entries of 5 bits = 12 B | - | 1 block, 12 B |

and 248 / 600 / 1200 KiB payload, 269.3 / 651.6 KiB physical, 38-59% and 69-79%
savings, all nine directory-session rows plus the third-access point, all 42
plotted points of the block-size sweep, the Zipf depth table (2.21 / 4.14 / 2.81
expected depths and their amortised counts), and all 16 derived network-only
latencies.

## 6. Cloud RTT probes

Median of 25 warm TLS requests per endpoint, two runs:

| Endpoint | Paper (ms) | Run 1 (ms) | Run 2 (ms) |
|---|---|---|---|
| Aliyun OSS, Hangzhou | 34.1 | 28.1 | 26.2 |
| Tencent COS, Guangzhou | 56.5 | 53.6 | 48.2 |
| AWS S3, Tokyo | 109.4 | 1146.2 | 975.6 |
| AWS S3, us-east-1 | 274.9 | 1237.7 | 1203.7 |

The two domestic endpoints reproduce the paper's magnitudes. Both AWS endpoints
are consistently near one second from this network, roughly 10x and 4x the paper's
values, and stable across runs. This is a property of the network path used here,
not of the protocol: the latency table is a closed-form substitution of `r` into
`(2a-1)r` and `2ar`, and those substitutions verify exactly for any measured `r`.
Reproducing the paper's AWS rows requires a network with comparable routes to
those regions.

## 7. Reproduce everything

```cmd
build.bat all
build\test.exe
build\bench.exe
build\stash.exe 26 50000000 20261130
python experiments\model.py path\to\vault.tex
cd experiments && python storage_server.py 8099 9
build\e2e.exe 127.0.0.1 8099 --rtt
```

The stash run allocates about 1.1 GB for bucket tags at height 26 and takes a few
minutes; use a smaller height for a quick check, e.g. `stash.exe 11 200000`.
Raw program output from the runs reported here is included under
`experiments/results/`.
