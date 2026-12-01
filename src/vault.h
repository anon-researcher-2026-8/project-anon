// Vault -- the client: deterministic leaf identifiers, the one-access
// operation of Algorithm 1, and the six oblivious commands of Section 6.
//
// The client holds (Section 3.3): a stash, the permanently cached root
// directory block, the dynamically loaded working-directory block, the working
// directory's absolute path, and a persistent high-water mark. It keeps no
// global position map -- the loaded working-directory block *is* the position
// map of its own entries, because it carries the access counter from which
// every entry's leaf identifier is recomputed as hash(K || fname || c).
//
// Every command except `ls` (purely local) and `cd` (one ORAM access per
// directory level) costs exactly one ORAM access: one path read followed by a
// write-back of that same path. The new leaf identifier derived after an
// access fixes where the block may later be evicted; it selects no path for
// the access that has already been paid for.

#pragma once

#include "oram.h"
#include "params.h"

#include <optional>
#include <string>
#include <vector>

namespace vault {

class Client {
public:
    // `store` is the untrusted storage provider; `key` is the secret K
    // prepended to every hash input. The client never assumes the store is
    // local, so the same code runs against the in-memory tree and against the
    // networked object store used by the end-to-end experiment.
    //
    // Construction initialises a freshly allocated tree: every slot is filled
    // with a freshly encrypted dummy (Section 3). The prototype always starts
    // from a new tree; reloading a persisted stash, directory block and
    // high-water mark after a clean restart is part of the protocol model but
    // is not wired into this reference client.
    Client(PathStore& store, const Key& key);

    // --- the six oblivious commands (Section 6) ----------------------------

    // put: stores a secret of at most kBlockSize bytes in the working
    // directory. One ORAM access. An absent name is allocated above the
    // high-water mark; a deleted name is revived by advancing its retained
    // counter once first, so a revival never reuses the deletion's leaf
    // identifier; a recycled slot receives c_max + 1.
    bool put(const std::string& name, const Bytes& data);

    // get: reads a secret back. One ORAM access. Returns nullopt if the name
    // is absent or deleted.
    std::optional<Bytes> get(const std::string& name);

    // del: an ordinary access with the remap omitted -- the block is dropped,
    // so eviction refills its slot with a fresh dummy. The deleted flag is set
    // and the entry and counter are retained for revival or recycling.
    // Deleting a subdirectory is refused: deciding whether it is empty would
    // need its block, and recursive deletion is outside the interface.
    bool del(const std::string& name);

    // mkdir: as put, with the entry's type flag marking a directory.
    bool mkdir(const std::string& name);

    // ls: parses the loaded working-directory block locally, skipping deleted
    // entries. No network interaction at all; covers only the working
    // directory.
    std::vector<std::string> ls() const;

    // cd: enters an immediate subdirectory. One ORAM access. Returns false if
    // `name` is absent, deleted, or not a directory.
    bool cd(const std::string& name);

    // Returns to the root. The root block is permanently cached, so this costs
    // no ORAM access; the outgoing block is released to the stash.
    void cdRoot();

    // Navigates to an absolute path from the root, one level at a time.
    // Reaching depth d costs d ORAM accesses (Section 4.2); there is no direct
    // upward navigation, so ".." is a re-traversal from the root.
    bool cdPath(const std::string& absolute);

    // --- state -------------------------------------------------------------

    const std::string& cwd() const { return cwd_path_; }
    std::size_t stashSize() const { return stash_.size(); }
    std::size_t residentBlocks() const { return stash_.size() + 2; }

    // --- stash and counter accounting (Sections 4.3, 3.2) ------------------

    std::size_t maxStashSeen() const { return max_stash_; }
    double meanStash() const { return accesses_ ? double(stash_sum_) / accesses_ : 0.0; }
    std::uint64_t accesses() const { return accesses_; }

    // The persistent high-water mark: the maximum counter value issued by any
    // allocation or access. It never decreases.
    Counter highWaterMark() const { return c_max_; }

    // Entry inspection, so tests can check the counter discipline directly
    // without decoding directory blocks themselves.
    std::optional<Counter> counterOf(const std::string& name) const;
    bool isDeleted(const std::string& name) const;

    // Leaf identifier computation: the low log2(N) bits of hash(K||fname||c).
    Leaf computeLeaf(const std::string& fname, Counter counter) const;

    // --- errors ------------------------------------------------------------

    const std::string& lastError() const { return last_error_; }

private:
    enum class Mode { Read, Write, Drop };

    // Algorithm 1, with `Drop` covering delete (remap omitted). The three
    // initial branches -- allocation, revival of a retained name, ordinary
    // existing entry -- are handled here rather than in the commands, so that
    // every counter advance goes through this one code path.
    bool access(const std::string& fname, const std::string& short_name,
                bool is_directory, Mode mode, const Bytes* data, Bytes* out,
                Block* fetched);

    // Installs a fresh entry above the high-water mark, reusing a deleted slot
    // when the directory is full. Returns false when the directory holds F
    // live entries (overflow forces entries into subdirectories) or when the
    // counter space is exhausted (assumption A3).
    bool allocateEntry(std::vector<DirEntry>& entries,
                       const std::string& short_name, bool is_directory,
                       int& slot);

    void readPathIntoStash(Leaf leaf);
    void evictPath(Leaf accessed_leaf);
    Slot encryptBlock(const Block& b) const;
    Slot encryptDummy(Leaf leaf) const;
    bool decryptSlot(const Slot& s, Block& out) const;

    // Entry lookup in the loaded block, matching deleted entries too, so that
    // re-creation can revive them.
    static int findEntry(const std::vector<DirEntry>& entries,
                         const std::string& short_name);

    PathStore& store_;
    Key key_;

    std::vector<Block> stash_;
    Block root_dir_;    // permanently cached, never uploaded or evicted
    Block cwd_dir_;     // the dynamically loaded directory position map
    std::string cwd_path_;
    Counter c_max_ = 0;  // persistent high-water mark, Section 3.2

    std::size_t max_stash_ = 0;
    std::uint64_t stash_sum_ = 0;
    std::uint64_t accesses_ = 0;

    std::string last_error_;
};

// --- directory block helpers (Section 3.2) ---------------------------------

// Encodes a handle plus its type flag into the 32-bit name field: bit 0 is the
// type flag and the remaining bits carry up to four 7-bit ASCII characters.
// Handles are the only names the protocol itself uses; longer human-readable
// aliases are resolved outside the fixed-cost command interface.
std::uint32_t encodeName(const std::string& short_name, bool is_directory);
std::string decodeName(std::uint32_t name_field);

// Reads and writes the F entries of a directory block's value field, 12 bytes
// per entry: a 32-bit name handle and a 64-bit counter-plus-flag field.
std::vector<DirEntry> decodeDirectory(const Block& dir);
void encodeDirectory(Block& dir, const std::vector<DirEntry>& entries);

}  // namespace vault
