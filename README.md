# Vault: Oblivious RAM with Dynamically Loaded Directory Position Maps

OliveFS is a reference implementation of an oblivious file system that delivers every file operation in a **single round trip (1 RT)** with O(log N) bandwidth and O(lambda) client storage. It eliminates the recursive position map entirely via deterministic leaf computation, co-designing the oblivious layer with file-system semantics (directory navigation, working-directory locality, and a six-command interface).

## Features

- **Single-round-trip access**: every put/get/delete/mkdir/cd completes in one server round trip within the working directory
- **Statistical security**: provably oblivious under the random-oracle + ideal-cipher model
- **Micro-file native**: supports arbitrary small block sizes (256 B, 1 KB, 4 KB) with no lower bound
- **File-system interface**: six commands (cd, ls, mkdir, put, get, delete) with directory metadata doubling as the position map
- **Self-contained C++20**: no external cryptographic dependencies (BLAKE2b and AES-CTR implemented from scratch)

## Directory Structure

```
olivefs/
|-- src/                    # Core library
|   |-- params.h            # Tunable parameters (block size, fanout, stash bound, etc.)
|   |-- crypto.h            # Cryptographic primitive interfaces
|   |-- crypto.cpp          # BLAKE2b hash + AES-128-CTR implementation
|   |-- oram.h              # Non-recursive Path ORAM tree interface
|   |-- oram.cpp            # ORAM tree read-path / write-path / eviction
|   |-- olivefs.h           # File-system layer interface
|   `-- olivefs.cpp         # Six-command oblivious file system implementation
|-- tests/
|   `-- test.cpp            # Correctness test suite (8 test groups)
|-- bench/
|   `-- bench.cpp           # Performance benchmark (local CPU time, bandwidth)
|-- shell/
|   `-- shell.cpp           # Interactive OliveFS shell (REPL)
|-- experiments/
|   |-- storage_server.py   # HTTP/1.1 object-store server for end-to-end tests
|   |-- remote_store.h      # Remote storage client interface
|   |-- e2e.cpp             # End-to-end cloud validation experiment
|   |-- repro.cpp           # Reproducibility script 1
|   `-- repro2.cpp          # Reproducibility script 2
|-- build/                  # Compiled binaries (after build)
|   |-- test.exe
|   |-- bench.exe
|   |-- shell.exe
|   |-- e2e.exe
|   |-- repro.exe
|   `-- repro2.exe
|-- build.bat               # Build script (test + bench)
|-- build_shell.bat         # Build script for the interactive shell
|-- build_e2e.bat           # Build script for end-to-end experiments
`-- README.md               # This file
```

## Build Instructions

### Prerequisites

- A C++20-capable compiler (MSVC 2022+, GCC 11+, or Clang 14+)
- Python 3.8+ (only for the end-to-end storage server)
- Windows (build scripts are .bat; on Linux/macOS use the equivalent g++ commands shown below)

### Build All (Windows)

```cmd
build.bat
```

This compiles tests/test.cpp and bench/bench.cpp and outputs binaries to build/.

### Build the Interactive Shell

```cmd
build_shell.bat
```

### Build End-to-End Experiments

```cmd
build_e2e.bat
```

### Manual Build (Linux / macOS / generic)

```bash
# Core library + test
g++ -std=c++20 -O2 -I src tests/test.cpp src/crypto.cpp src/oram.cpp src/olivefs.cpp -o build/test

# Benchmark
g++ -std=c++20 -O2 -I src bench/bench.cpp src/crypto.cpp src/oram.cpp src/olivefs.cpp -o build/bench

# Shell
g++ -std=c++20 -O2 -I src shell/shell.cpp src/crypto.cpp src/oram.cpp src/olivefs.cpp -o build/shell

# End-to-end (requires WinHTTP on Windows; porting needed for POSIX)
g++ -std=c++20 -O2 -I src -I experiments experiments/e2e.cpp src/crypto.cpp src/oram.cpp src/olivefs.cpp -o build/e2e -lwinhttp
```

## Usage

### 1. Run Correctness Tests

```cmd
build\test.exe
```

Runs 8 test groups covering:
- Basic put/get/delete
- Directory creation and navigation
- Counter monotonicity and leaf freshness
- Stash eviction correctness
- Delete-and-recreate path-replay resistance
- Long-name alias resolution
- Large-file multi-block organization
- Worst-case cyclic access stash behavior

All tests print PASS/FAIL with a summary at the end.

### 2. Run Performance Benchmark

```cmd
build\bench.exe
```

Reports:
- Per-operation local CPU time (put, get, mkdir, cd)
- Bandwidth per access (bytes moved per path read+write)
- Stash occupancy statistics (average, max, tail)

Default parameters: tree height 8, Z=4, 256-byte blocks, 500 operations per command. Edit src/params.h to change the configuration.

### 3. Interactive Shell

```cmd
build\shell.exe
```

Starts a REPL with the following commands:

| Command | Description | Round Trips |
|---------|-------------|-------------|
| cd <dir> | Change to a subdirectory of the current working directory | 1 per level |
| ls | List entries in the current directory (local, no network) | 0 |
| mkdir <name> | Create a new subdirectory | 1 |
| put <name> <content> | Upload a file (one block) | 1 |
| get <name> | Download and print a file content | 1 |
| delete <name> | Delete a file | 1 |
| status | Show current path, stash size, and block count | 0 |
| help | Show command reference | 0 |
| quit | Exit the shell | 0 |

Example session:

```
> mkdir notes
> cd notes
> put todo "buy milk, write paper"
> put diary "day 1: started OliveFS"
> ls
  todo
  diary
> get todo
buy milk, write paper
> delete todo
> ls
  diary
> cd ..
> status
Path: /
Stash: 3 blocks
Total files: 2
```

### 4. End-to-End Cloud Validation

First, start the storage server:

```cmd
cd experiments
python storage_server.py
```

This starts an HTTP/1.1 object store on http://localhost:8080 that accepts GET/PUT requests keyed by bucket index, simulating a production object-store backend.

Then, in another terminal:

```cmd
build\e2e.exe
```

The end-to-end experiment:
- Drives the actual OliveFS client against the HTTP object store
- Measures round-trip count per access (target: 1.00)
- Measures wall-clock latency and decomposes it into read / write-back / server-processing
- Validates zero failures across 200 operations
- Combines with live cloud-storage RTTs to estimate wide-area latency

## Tunable Parameters

All parameters live in src/params.h:

| Parameter | Default | Description |
|-----------|---------|-------------|
| kBlockSize | 1024 | Logical block size in bytes (256 / 1024 / 4096 recommended) |
| kSlotsPerBucket | 4 | Z: slots per ORAM tree bucket |
| kDirFanout | 128 | Max entries per directory block (= kBlockSize / kEntrySize) |
| kEntrySize | 8 | Bytes per directory entry (4-byte name + 4-byte counter) |
| kStashCap | 200 | Max stash blocks (lambda = 200, failure prob. 2^{-Omega(200)}) |
| kMaxNameLen | 4 | Max short name characters (7-bit ASCII per character) |
| kCounterMask | 0x7FFFFFFF | 31-bit access counter mask |
| kDeletedFlag | 0x80000000 | 1-bit deleted flag (MSB of counter field) |

## Security Model

- **Hash**: BLAKE2b keyed with a client-held secret K, modeled as a random oracle
- **Cipher**: AES-128 in counter mode with a fresh nonce per write-back, modeled as an ideal cipher
- **Guarantee**: statistical obliviousness -- the server view is simulatable from the operation count alone (see the accompanying paper for the full proof)
- **Scope**: honest-but-curious server, single trusted client, no concurrency

## Limitations

- Single client only (no concurrent multi-client access)
- Honest-but-curious adversary model (no active tampering)
- Directory navigation costs 1 RT per level (working-set locality amortizes this)
- Client storage is O(lambda) blocks (~200 KB at 1 KB blocks), larger than O(1)-client hierarchical ORAMs but still sub-megabyte

## License

This reference implementation is released for research and evaluation purposes. See the accompanying paper for citation details.