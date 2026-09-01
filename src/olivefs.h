// OliveFS -- the client: deterministic leaf computation, the single-round-trip
// access of Algorithm 1, and the six oblivious commands of Section 4.4.
//
// The client holds (Section 3.3): a stash, the permanently cached root
// directory block, the cached working-directory block, and the working
// directory's absolute path. It keeps no position map -- the cached
// working-directory block *is* the position map, reduced to a single block,
// because it carries the access counter from which every entry's leaf is
// recomputed.
//
// Every command except `ls` (purely local) and `cd` (one round per directory
// level) costs exactly one round trip.

#pragma once

#include "oram.h"
#include "params.h"

#include <optional>
#include <string>
#include <vector>

namespace olivefs {

class Client {
public:
    // `store` is the untrusted storage provider; `key` is the secret K
    // prepended to every oracle query. The client never assumes the store is
    // local, so the same code runs against the in-memory tree and against the
    // networked object store used by the end-to-end experiment.
    Client(PathStore& store, const Key& key);

    // --- the six oblivious commands (Section 4.4) ---------------------------

    // put: stores a file of at most kBlockSize bytes in the working directory.
    bool put(const std::string& name, const Bytes& data);

    // get: reads a file back. Returns nullopt if the name is absent or deleted.
    std::optional<Bytes> get(const std::string& name);

    // del: drops the block and sets the entry's deleted flag, retaining the
    // entry and its counter so that a later re-creation of the same name
    // continues the counter and can never replay a predecessor's paths.
    bool del(const std::string& name);

    // mkdir: as put, with the entry's type flag marking a directory.
    bool mkdir(const std::string& name);

    // ls: parses the cached working-directory metadata locally. No network
    // interaction at all; covers only the current directory.
    std::vector<std::string> ls() const;

    // cd: enters an immediate subdirectory. One round trip. Returns false if
    // `name` is absent, deleted, or not a directory.
    bool cd(const std::string& name);

    // Returns to the root. The root block is permanently cached, so this costs
    // no round trip.
    void cdRoot();

    // Navigates to an absolute path from the root, one level at a time.
    // Reaching depth d costs d round trips (Section 4.2); there is no direct
    // upward navigation, so ".." is a re-traversal from the root.
    bool cdPath(const std::string& absolute);

    // --- state -------------------------------------------------------------

    const std::string& cwd() const { return cwd_path_; }
    std::size_t stashSize() const { return stash_.size(); }

    // --- stash accounting (Section 4.3) ------------------------------------

    std::size_t maxStashSeen() const { return max_stash_; }
    double meanStash() const { return accesses_ ? double(stash_sum_) / accesses_ : 0.0; }
    std::uint64_t accesses() const { return accesses_; }

    // Leaf computation, exposed so tests and benchmarks can inspect the
    // counter discipline directly.
    Leaf computeLeaf(const std::string& fname, std::uint32_t counter) const;

    // --- errors ------------------------------------------------------------

    // The last failure reason, for diagnostics.
    const std::string& lastError() const { return last_error_; }

private:
    enum class Mode { Read, Write, Drop };

    // Algorithm 1, with `Drop` covering delete (remap omitted).
    // `entry_dir` is the directory block holding the entry for `fname`.
    bool access(const std::string& fname, const std::string& short_name,
                Mode mode, const Bytes* data, Bytes* out, Block* fetched);

    void readPathIntoStash(Leaf leaf);
    void evictPath(Leaf accessed_leaf);
    Slot encryptBlock(const Block& b) const;
    bool decryptSlot(const Slot& s, Block& out) const;

    // Entry lookup in `dir`: by short name, skipping nothing (deleted entries
    // are matched too, so that re-creation can revive them).
    int findEntry(const Block& dir, const std::string& short_name) const;
    int findLiveEntry(const Block& dir, const std::string& short_name) const;
    int firstFreeSlot(const Block& dir) const;
    int firstRecyclableSlot(const Block& dir) const;

    static Bytes packEntryName(std::uint32_t name_field);

    PathStore& store_;
    Key key_;

    std::vector<Block> stash_;
    Block root_dir_;    // permanently cached, never uploaded or evicted
    Block cwd_dir_;     // the reduced, single-block position map
    std::string cwd_path_;

    std::size_t max_stash_ = 0;
    std::uint64_t stash_sum_ = 0;
    std::uint64_t accesses_ = 0;

    std::string last_error_;
};

// --- directory block helpers (Section 3.2) ---------------------------------

// Encodes a short name plus its type flag into the 32-bit name field: bit 0 is
// the type flag and the remaining bits carry up to four 7-bit ASCII
// characters. Longer names use distinct aliases (Section 3.2, engineering
// notes); the full name lives in a dedicated metadata block.
std::uint32_t encodeName(const std::string& short_name, bool is_directory);
std::string decodeName(std::uint32_t name_field);

// Reads and writes the F entries of a directory block's value field.
std::vector<DirEntry> decodeDirectory(const Block& dir);
void encodeDirectory(Block& dir, const std::vector<DirEntry>& entries);

}  // namespace olivefs
