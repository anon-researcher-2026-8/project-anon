// Vault -- compile-time parameters and on-the-wire block formats.
//
// This header fixes every constant that the construction depends on. The
// notation follows Sections 3.1-3.3 of "Directory Position Maps for Oblivious
// RAM" (Vault): one non-recursive Path ORAM tree carries directory blocks and
// secret blocks, and a directory block is the position map of its own entries.
//
// Everything here is a compile-time constant, so a deployment picks its
// setting by editing this file and recompiling.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace vault {

// ---------------------------------------------------------------------------
// Section 3.2 -- blocks
// ---------------------------------------------------------------------------

// s: payload size of every block, directory or secret alike. The paper's
// setting is 1 KiB. Every secret is exactly one block; larger data is
// organised as more secrets, never as larger ones. The block size is a
// deployment parameter chosen from the number of secrets, small for a small
// store: what stays fixed is the resident block count, not the byte count.
constexpr std::size_t kBlockSize = 1024;

// Maximum length of an absolute path (fname), which doubles as the block's
// server-side key. Paths are stored zero-padded to this width so that every
// slot serialises to the same length.
constexpr std::size_t kKeySize = 64;

// A directory entry is 12 bytes: a 32-bit name handle carrying the type flag,
// and a 64-bit field carrying a 63-bit access counter plus the deleted flag.
constexpr std::size_t kEntrySize = 12;

// F = floor(s / 12): entries per directory block, 85 at 1 KiB. A directory
// occupies one block, so overflow forces entries into subdirectories.
constexpr std::size_t kDirFanout = kBlockSize / kEntrySize;

// ---------------------------------------------------------------------------
// Section 3.1 -- server-side tree
// ---------------------------------------------------------------------------

// Z: slots per bucket. The paper uses Z = 4 throughout.
constexpr std::size_t kSlotsPerBucket = 4;

// AES-CTR nonce written alongside every slot. A fresh nonce per write-back is
// what makes the ciphertext replacement in the security argument statistical
// rather than computational.
constexpr std::size_t kNonceSize = 16;

// ---------------------------------------------------------------------------
// Section 3.2 -- entry layout
// ---------------------------------------------------------------------------

// The name handle is 32 bits. Bit 0 is the type flag (0 = secret,
// 1 = subdirectory) and the remaining bits carry the handle. The core protocol
// operates on opaque handles; resolving human-readable aliases is outside the
// fixed-cost command interface, so the prototype packs up to four 7-bit ASCII
// characters here and nothing in the access path depends on them.
constexpr std::uint32_t kTypeFlagMask = 0x1u;
constexpr std::uint32_t kTypeDirectory = 0x1u;
constexpr std::uint32_t kTypeFile = 0x0u;

// The count field is 64 bits: a 63-bit counter plus the deleted flag in the
// top bit. Counters never wrap: the analysis assumes that the total number of
// allocations and non-delete accesses stays below 2^63 (assumption A3), and
// the client refuses to advance past that point instead of wrapping.
constexpr unsigned kCounterBits = 63;
constexpr std::uint64_t kCounterModulus = std::uint64_t{1} << kCounterBits;
constexpr std::uint64_t kCounterMask = kCounterModulus - 1;   // bits 0..62
constexpr std::uint64_t kDeletedFlag = std::uint64_t{1} << 63;

// ---------------------------------------------------------------------------
// Section 3.3 -- client-side state
// ---------------------------------------------------------------------------

// lambda: the stash capacity R. The paper takes R = lambda = 128, which leaves
// a Path ORAM overflow bound of 2^-128 (assumption A4). What stays resident
// across accesses is this stash plus two directory blocks (the permanently
// cached root and the loaded working directory), i.e. 2 + lambda = 130 blocks
// or (2 + lambda) * s bytes, independent of N; the current path is transient.
constexpr std::size_t kStashCapacity = 128;
constexpr std::size_t kResidentBlocks = 2 + kStashCapacity;

// ---------------------------------------------------------------------------
// Serialisation
// ---------------------------------------------------------------------------

// A slot's plaintext is key || value || leaf, encrypted under a fresh nonce.
// Fixed width by construction: nothing here depends on the payload.
constexpr std::size_t kSlotPlaintextSize = kKeySize + kBlockSize + 8;

// A slot on the server is the nonce followed by the ciphertext (CTR is a
// stream mode, so the ciphertext is the same length as the plaintext).
// 16 + 64 + 1024 + 8 = 1112 bytes, the physical encoding that Section 9.2
// distinguishes from the 2*Z*L*s payload count.
constexpr std::size_t kSlotBytes = kNonceSize + kSlotPlaintextSize;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

using Leaf = std::uint64_t;
using Counter = std::uint64_t;
using Bytes = std::vector<unsigned char>;
using Key = std::array<unsigned char, 32>;  // secret K, 256 bits

// A block in the clear, as the client sees it.
struct Block {
    std::string fname;                             // absolute path == key
    std::array<unsigned char, kBlockSize> value{}; // payload
    Leaf leaf = 0;                                 // assigned leaf identifier
    bool dummy = true;                             // true => holds no data
};

// One directory entry, in decoded form.
struct DirEntry {
    std::uint32_t name = 0;   // type flag in bit 0, handle above it
    std::uint64_t count = 0;  // deleted flag in bit 63, counter in bits 0..62

    bool isDirectory() const { return (name & kTypeFlagMask) == kTypeDirectory; }
    bool isDeleted() const { return (count & kDeletedFlag) != 0; }
    Counter counter() const { return count & kCounterMask; }
    void setCounter(Counter c) {
        count = (count & ~kCounterMask) | (c & kCounterMask);
    }
    void setDeleted(bool d) {
        count = d ? (count | kDeletedFlag) : (count & ~kDeletedFlag);
    }
};

}  // namespace vault
