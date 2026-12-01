# Vault: Directory Position Maps for Oblivious RAM

Vault is a reference implementation of an ORAM whose position map is **loaded one
directory at a time**. A directory block *is* the position map of its own entries:
each entry carries a 63-bit access counter, and a block's leaf identifier is
derived locally as `hash(K || fname || c)`. There is no global position map and no
recursive position-map ORAM.

The cost of an access follows the working set instead of the store size:

- a block of the resident working directory costs **one ORAM access** — one path
  read plus the write-back of that same path — so a hot block is `O(1)` and moves
  `O(log N)` payload bytes;
- a block outside it costs `d+1` accesses at directory depth `d`, so a cold block
  is `O(d)`, and entering a directory of depth `d` costs `d` accesses;
- over `m` accesses to the blocks of one directory the mean is `1 + d/m`;
- client state stays **fixed**: a stash of `R = lambda` blocks plus two resident
  directory blocks, i.e. `2 + lambda = 130` blocks = `(2 + lambda) * s` bytes,
  independent of `N`. The block size `s` is a deployment parameter; what is fixed
  is the block count.

The interface is six commands confined to the working directory: `cd`, `ls`,
`mkdir`, `put`, `get`, `delete`.

## Features

- **Dynamically loaded directory position map**: the map is fetched on `cd` and
  released on exit, and it needs no validation, epoch, or re-fetch, because the
  identifier is derived rather than stored.
- **Fresh leaf identifiers by construction**: a persistent high-water mark and
  retained counters keep hash inputs non-repeating across deletion, revival and
  slot recycling. A revival advances the retained counter *before* its first
  access, so it never reuses the deletion's leaf identifier.
- **Uniform access pattern**: every access reads one path and writes that same
  path back; unused slots are refilled with freshly encrypted dummies, and
  initialization fills every slot with an encrypted dummy.
- **Self-contained C++20**: BLAKE2b and AES-128-CTR are implemented in
  `src/crypto.cpp`, verified against the RFC 7693 and FIPS 197 test vectors.

## Directory Structure

```
vault/
|-- src/                    # Core library (standard library only)
|   |-- params.h            # Block size, fanout, counter width, stash bound
|   |-- crypto.h/.cpp       # BLAKE2b and AES-128-CTR
|   |-- oram.h/.cpp         # One non-recursive Path ORAM tree and its store interface
|   |-- vault.h/.cpp        # Algorithm 1 and the six commands
|-- tests/test.cpp          # 12 correctness and protocol-shape test groups
|-- bench/bench.cpp         # Prototype measurements: accesses, bandwidth, local time, stash
|-- shell/shell.cpp         # Interactive shell (REPL)
|-- experiments/
|   |-- storage_server.py   # Loopback HTTP/1.1 object store
|   |-- remote_store.h      # Winsock backend implementing the same store interface
|   |-- e2e.cpp             # Loopback latency decomposition + live cloud RTT probes
|   |-- stash.cpp           # Height-26 cyclic stash run over 5*10^7 operations
|   |-- model.py            # Closed-form reproduction of the paper's class-C tables
|   |-- results/            # Raw program output from the reproduction runs
|   |-- repro.cpp           # Access-pattern driver against the in-memory tree
|   `-- repro2.cpp          # Access-pattern driver against the HTTP store
|-- build/                  # Generated binaries (not distributed in the source ZIP)
|-- build.bat               # MSVC build: tests, bench, shell, experiments, all
|-- build_shell.bat         # Wrapper for build.bat shell
|-- build_e2e.bat           # Wrapper for build.bat experiments
`-- README.md
```

## Build

Prerequisites: a C++20 compiler (MSVC 2022 or later, GCC 11+, Clang 14+), and
Python 3.8+ for the object-store server and the closed-form models. Only the
experiments use platform libraries: Winsock for the loopback store and WinHTTP
for the cloud RTT probes.

```cmd
build.bat            REM build and run the correctness tests
build.bat bench      REM prototype benchmark
build.bat shell      REM interactive shell
build.bat experiments
build.bat all
```

The script locates `vcvars64.bat` through `vswhere`, so it does not assume a
Visual Studio version or edition.

Equivalent manual commands on other platforms:

```bash
g++ -std=c++20 -O2 -I src tests/test.cpp src/crypto.cpp src/oram.cpp src/vault.cpp -o build/test
g++ -std=c++20 -O2 -I src bench/bench.cpp src/crypto.cpp src/oram.cpp src/vault.cpp -o build/bench
g++ -std=c++20 -O2 -I src shell/shell.cpp src/crypto.cpp src/oram.cpp src/vault.cpp -o build/shell
```

`experiments/stash.cpp` is freestanding. `experiments/e2e.cpp` and
`experiments/repro2.cpp` are Windows-only as shipped, because their HTTP client
uses Winsock and WinHTTP; porting them means replacing that transport, not the
construction.

## Usage

### 1. Correctness tests

```cmd
build\test.exe
```

Twelve groups: the two primitive test vectors; put/get/overwrite; delete, revival
and counter continuation; navigation and its cost; a randomised workload checked
against an STL reference model; stash occupancy against `R`; one ORAM access per
command; high-water-mark and 63-bit counter discipline; dummy-filled
initialization; directory capacity `F = 85` with slot recycling; and a
path-recording check that one access reads and writes a single path while a
revival is served from the advanced counter.

### 2. Prototype benchmark

```cmd
build\bench.exe
```

Reports ORAM accesses per command, measured bandwidth against both closed forms
(`2*Z*L*s` payload and `2*Z*L*slot` physical), local time per command at height
10 with a fixed key, a linear height fit extrapolated to `L = 31`, and cyclic
stash occupancy.

### 3. Interactive shell

```cmd
build\shell.exe 12
```

```
> mkdir notes
> cd notes
> put todo "buy milk"
> get todo
> ls
> delete todo
> status
> cd /
> quit
```

`status` prints the working directory, stash occupancy, ORAM access count,
high-water mark and resident block count.

### 4. End-to-end object-store experiment

```cmd
cd experiments
python storage_server.py 8099 9
```

then, in another terminal:

```cmd
build\e2e.exe 127.0.0.1 8099 --rtt
```

The experiment runs 200 `put`/`get` pairs (400 ORAM accesses) over HTTP/1.1,
reports wall time per access decomposed into path read, awaited write-back,
server processing and local work, and checks the measured physical bytes against
`2*Z*L*slot`. It then measures the cost of `a` dependent accesses, probes the four
cloud endpoints for a median RTT over 25 warm TLS requests, and derives the
network-only terms `(2a-1)*r` and `2a*r` for `a = 1` (hot Vault) and `a = 4`
(recursive Path ORAM at the four-tree capacity point).

Without `--rtt` the cloud probes are skipped and the latency table is computed
from the RTTs printed in the paper, marked as such per row. An endpoint that
cannot be reached is reported as unreachable.

### 5. Large-scale stash run

```cmd
build\stash.exe 26 50000000 20261130
```

Reproduces the height-26 cyclic-access run of Section 3.3: mean and maximum stash
occupancy over `5*10^7` operations. A height-26 tree of encrypted 1 KiB slots
would need hundreds of gigabytes, so this program simulates the same
access-and-eviction discipline at bucket-tag granularity, which is all occupancy
depends on: padding never enters the stash, and eviction reads only leaf tags.
No encryption or timing is simulated.

### 6. Closed-form models

```cmd
python experiments\model.py path\to\vault.tex
```

Recomputes the paper's class-C quantities from model functions and compares them
against values parsed out of the paper source: entry packing and `F`, resident
and recursive client blocks, flat-map bytes, the recursive level structure,
payload and physical bandwidth, the recursion savings, the directory-session
table, all seven block sizes of the bandwidth sweep, the Zipf depth table, and
the network-only latency terms. Writes `experiments/model_results.txt` and exits
non-zero if any comparison fails.

## Parameters

All parameters live in `src/params.h`.

| Parameter | Value | Meaning |
|-----------|-------|---------|
| `kBlockSize` | 1024 | `s`, payload bytes per block; directory and secret blocks alike |
| `kSlotsPerBucket` | 4 | `Z`, slots per tree bucket |
| `kEntrySize` | 12 | 32-bit name handle + 63-bit counter + 1 deleted bit |
| `kDirFanout` | 85 | `F = floor(s/12)`, entries per directory block |
| `kCounterBits` | 63 | counters never wrap (assumption A3) |
| `kStashCapacity` | 128 | `R = lambda`, overflow bound `2^-128` (assumption A4) |
| `kResidentBlocks` | 130 | `2 + lambda` resident blocks, `(2+lambda)*s` bytes |
| `kKeySize` | 64 | padded absolute-path field in a slot |
| `kNonceSize` | 16 | fresh AES-CTR nonce per slot write-back |
| `kSlotBytes` | 1112 | physical slot encoding: nonce + key + value + leaf |

At the paper's capacity point (`N = 2^30`, `s = 1 KiB`, `Z = 4`) one Vault ORAM
access moves 248 KiB of payload, while recursive Path ORAM with four trees of
heights 31, 23, 15, 6 moves 600 KiB per operation with a cached root and 1200 KiB
without. With matched root caching, position-map recursion accounts for 38–59% of
the payload.

## Security Model

- **Leakage**: the pair `(L, t)` — the tree height and the total number of
  accesses. Each access presents one complete path of ciphertexts and takes the
  same path back; nothing ties a path to a block, a command, or a directory.
- **Guarantee**: Vault is `(L, t)`-statistically secure against a passive,
  honest-but-curious server, under the paper's four assumptions: a truly random
  keyed hash (A1), counter-mode encryption modelled as information-theoretically
  secure with key material derived from `K` and a fresh nonce (A2), no counter
  wrap with persistence across clean restarts (A3), and no stash overflow (A4).
- **Scope**: one trusted client, no concurrent writers. Integrity, rollback
  protection and malicious-server behaviour are outside the model.

## Limitations

- Every secret is exactly one fixed-size block; larger data is organised as more
  secrets. Each directory occupies one block of at most `F = 85` entries, and
  overflow requires explicit subdirectories.
- The protocol operates on opaque 32-bit handles. The prototype packs up to four
  7-bit ASCII characters into a handle and truncates longer names, so callers who
  want human-readable names must keep those handles unique themselves; alias
  resolution is outside the fixed-cost command interface.
- `rename` is not a command: the name is part of the hash input, so a rename is a
  `get` plus a `put` under the new name and a `delete` of the old entry.
  Recursive deletion of a nonempty directory is outside the interface, and the
  prototype refuses to delete a subdirectory.
- The reference client always initialises a fresh tree. Persisting and reloading
  the stash, directory block, nonce state and high-water mark across a clean
  restart is part of the protocol model but is not wired into this prototype, and
  an in-flight crash is outside it.
- Multi-client access, concurrent writers, key rotation, variable-size objects
  and multi-device synchronisation require additional mechanisms.

## Reference

Directory Position Maps for Oblivious RAM (Vault). The construction, the
loaded-map freshness invariant, the `(L, t)` security analysis and the evaluation
methodology are described there; this repository is the accompanying prototype
and reproduction package.
