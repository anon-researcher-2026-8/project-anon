// OliveFS -- compile-time parameters and on-the-wire block formats.
//
// This header fixes every constant that the paper's construction depends on.
// The notation follows Sections 3.1-3.3 of "OliveFS: A Single-Round Oblivious
// File System with O(log N) Complexity for Micro-File Workloads".
//
// Everything here is a compile-time constant, so a deployment picks its
// setting by editing this file and recompiling.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace olivefs {

// ---------------------------------------------------------------------------
// Section 3.2 -- blocks
// ---------------------------------------------------------------------------

// b: payload size of every block, file or directory alike. The paper's
// setting is 1 KB. Every file is exactly one block; larger data is organised
// as more files, never as larger ones.
constexpr std::size_t kBlockSize = 1024;

// Maximum length of an absolute path (fname), which doubles as the block's
// server-side key. Paths are stored zero-padded to this width so that every
// slot serialises to the same length -- a slot's size must not depend on its
// contents, or the encryption would leak the name length.
constexpr std::size_t kKeySize = 64;

// A directory entry is 8 bytes: a 32-bit name carrying the type flag, and a
// 32-bit field carrying a 31-bit access counter plus the deleted flag.
constexpr std::size_t kEntrySize = 8;

// F = b / 8: entries per directory metadata block (128 at 1 KB).
constexpr std::size_t kDirFanout = kBlockSize / kEntrySize;

// ---------------------------------------------------------------------------
// Section 3.1 -- server-side tree
// ---------------------------------------------------------------------------

// Z: slots per bucket. The paper uses Z = 4 throughout.
constexpr std::size_t kSlotsPerBucket = 4;

// AES-CTR nonce written alongside every slot. A fresh nonce per write-back is
// what makes the ciphertext replacement in the security proof statistical
// rather than computational (Section 5, hybrid H2).
constexpr std::size_t kNonceSize = 16;

// ---------------------------------------------------------------------------
// Section 3.2 -- entry layout
// ---------------------------------------------------------------------------

// The name field is 32 bits. Bit 0 is the type flag (0 = file, 1 = directory)
// and the remaining bits carry a short ASCII alias of roughly four characters.
constexpr std::uint32_t kTypeFlagMask = 0x1u;
constexpr std::uint32_t kTypeDirectory = 0x1u;
constexpr std::uint32_t kTypeFile = 0x0u;

// The count field is 32 bits: a 31-bit counter plus the deleted flag in the
// top bit. Counters advance modulo 2^31 and start from a fresh random value.
constexpr std::uint32_t kCounterBits = 31;
constexpr std::uint32_t kCounterModulus = 1u << kCounterBits;  // 2^31
constexpr std::uint32_t kCounterMask = kCounterModulus - 1;    // bits 0..30
constexpr std::uint32_t kDeletedFlag = 1u << 31;

// ---------------------------------------------------------------------------
// Section 3.3 -- client-side state
// ---------------------------------------------------------------------------

// lambda: the stash bound. The paper provisions 200 blocks and reports a
// measured maximum of 41 with mean 0.04, so this is a ~4x conservative margin.
constexpr std::size_t kStashCapacity = 200;

// ---------------------------------------------------------------------------
// Serialisation
// ---------------------------------------------------------------------------

// A slot's plaintext is key || value || leaf, encrypted under a fresh nonce.
// Fixed width by construction: nothing here depends on the payload.
constexpr std::size_t kSlotPlaintextSize = kKeySize + kBlockSize + 8;

// A slot on the server is the nonce followed by the ciphertext (CTR is a
// stream mode, so the ciphertext is the same length as the plaintext).
constexpr std::size_t kSlotBytes = kNonceSize + kSlotPlaintextSize;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

using Leaf = std::uint64_t;
using Bytes = std::vector<unsigned char>;
using Key = std::array<unsigned char, 32>;  // secret K, 256 bits

// A block in the clear, as the client sees it.
struct Block {
    std::string fname;                             // absolute path == key
    std::array<unsigned char, kBlockSize> value{}; // payload
    Leaf leaf = 0;                                 // assigned leaf
    bool dummy = true;                             // true => holds no data
};

// One directory entry, in decoded form.
struct DirEntry {
    std::uint32_t name = 0;   // type flag in bit 0, ASCII alias above it
    std::uint32_t count = 0;  // deleted flag in bit 31, counter in bits 0..30

    bool isDirectory() const { return (name & kTypeFlagMask) == kTypeDirectory; }
    bool isDeleted() const { return (count & kDeletedFlag) != 0; }
    std::uint32_t counter() const { return count & kCounterMask; }
    void setCounter(std::uint32_t c) {
        count = (count & ~kCounterMask) | (c & kCounterMask);
    }
    void setDeleted(bool d) {
        count = d ? (count | kDeletedFlag) : (count & ~kDeletedFlag);
    }
};

}  // namespace olivefs
