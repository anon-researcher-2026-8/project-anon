// Vault -- the server side: one non-recursive Path ORAM tree.
//
// The server is honest-but-curious and holds nothing but ciphertext. It stores
// a single full binary tree (Section 3.1) in which every node is a bucket of
// Z slots, and each slot holds one encrypted (key, value, leaf) triple under a
// nonce. There is no global or recursive position map anywhere: a directory
// block is the position map of its own entries, and the client derives each
// block's leaf identifier from the entry's counter. An access reads one path
// and writes the same path back, so the server view over a session is t paths
// over a tree of height L: the pair (L, t).
//
// The tree is kept in memory here so that the prototype can be built and
// measured without a network; the cost accounting below is what the paper's
// figures are derived from.

#pragma once

#include "params.h"

#include <functional>
#include <random>
#include <vector>

namespace vault {

// One slot as it sits on the server: nonce || ciphertext of
// (key || value || leaf). Fixed width, so the server learns nothing from size.
struct Slot {
    std::array<unsigned char, kSlotBytes> bytes{};

    // A slot that has never been written is all zeros. Initialization fills
    // every slot with a freshly encrypted dummy, so a correctly initialised
    // store contains no such slot; the check remains as a tolerance for a
    // backend that was never initialised, and treating it as ciphertext would
    // decrypt to meaningless bytes.
    bool isEmpty() const {
        for (unsigned char b : bytes)
            if (b != 0) return false;
        return true;
    }
};

// A bucket is Z slots. Nothing here is interpreted by the server.
struct Bucket {
    std::array<Slot, kSlotsPerBucket> slots;
};

// Everything the client needs from its storage provider. The in-memory tree
// below implements it, and so does the networked store used by the end-to-end
// experiment; the client is written against this interface alone, so the
// experiment exercises exactly the same code path as the prototype.
//
// Note that the tree *shape* is not a server concern: the client knows L and
// computes leaf paths locally. Only the two bulk operations cross the wire.
class PathStore {
public:
    explicit PathStore(std::size_t levels) : levels_(levels) {
        num_leaves_ = std::size_t{1} << (levels - 1);
    }
    virtual ~PathStore() = default;

    std::size_t levels() const { return levels_; }
    std::size_t numLeaves() const { return num_leaves_; }

    // Deepest level at which the paths to two leaves share a bucket. A block
    // remapped to `other` may be written back, while the path to `current` is
    // being evicted, at this level or any shallower one (Section 4.3: a block
    // goes into the intersection of the accessed path and its own leaf path,
    // as deep as possible).
    std::size_t deepestSharedLevel(Leaf current, Leaf other) const {
        if (current == other) return levels_ - 1;
        Leaf diff = current ^ other;
        std::size_t differing_bits = 0;
        while (diff != 0) {
            ++differing_bits;
            diff >>= 1;
        }
        // The leaves agree on the top (levels_ - 1 - differing_bits) bits.
        return levels_ - 1 - differing_bits;
    }

    // A uniformly random leaf, used for the fresh dummies that fill slots
    // which receive no real block.
    Leaf randomLeaf() {
        static std::mt19937_64 rng{std::random_device{}()};
        std::uniform_int_distribution<Leaf> dist(0, num_leaves_ - 1);
        return dist(rng);
    }

    // Section 3: the tree is pre-allocated at its full capacity and
    // initialization fills every slot with a freshly encrypted dummy, so no
    // slot is ever distinguishable as "never written". `makeDummy` is the
    // client's encryption of a padding block for a given leaf.
    virtual void initializeTree(const std::function<Slot(Leaf)>& makeDummy) = 0;

    // Reads the whole path to `leaf`: the first half of one ORAM access.
    virtual std::vector<Slot> readPath(Leaf leaf) = 0;

    // Writes the whole path to `leaf` back: the second half of the same
    // access. Read and write-back are two request-response exchanges on a
    // synchronous object store; the protocol counts the pair as one ORAM
    // access, and Section 9.5 reports read-visible and durable latency
    // separately.
    virtual void writePath(Leaf leaf, const std::vector<Slot>& slots) = 0;

    // --- cost accounting -------------------------------------------------
    std::uint64_t bytesRead() const { return bytes_read_; }
    std::uint64_t bytesWritten() const { return bytes_written_; }
    std::uint64_t roundTrips() const { return round_trips_; }
    void resetCounters() {
        bytes_read_ = 0;
        bytes_written_ = 0;
        round_trips_ = 0;
    }

protected:
    std::size_t levels_;
    std::size_t num_leaves_;
    std::uint64_t bytes_read_ = 0;
    std::uint64_t bytes_written_ = 0;
    std::uint64_t round_trips_ = 0;
};

// The in-memory implementation: a single full binary tree, used by the
// prototype and the tests because it lets the whole construction be exercised
// without a network.
class OramTree : public PathStore {
public:
    // `levels` is L, the number of buckets on a path. The tree therefore has
    // N = 2^(L-1) leaves. The paper's deployment setting is N = 2^30 blocks at
    // 1 KiB, i.e. L = 31; prototypes use far smaller trees.
    explicit OramTree(std::size_t levels);

    void initializeTree(const std::function<Slot(Leaf)>& makeDummy) override;

    std::size_t numNodes() const { return nodes_.size(); }

    // Index of the bucket at `level` on the path to `leaf`.
    std::size_t pathNode(Leaf leaf, std::size_t level) const;

    // The L bucket indices on the path from the root down to `leaf`.
    std::vector<std::size_t> path(Leaf leaf) const;

    std::vector<Slot> readPath(Leaf leaf) override;
    void writePath(Leaf leaf, const std::vector<Slot>& slots) override;

private:
    std::vector<Bucket> nodes_;
};

}  // namespace vault
