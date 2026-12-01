// Vault -- implementation of the in-memory tree declared in oram.h.
//
// The tree shape, leaf paths and cost accounting live in the PathStore base
// class; only the storage of buckets is specific to this implementation.

#include "oram.h"

#include "crypto.h"

#include <stdexcept>

namespace vault {

OramTree::OramTree(std::size_t levels) : PathStore(levels) {
    if (levels == 0 || levels > 62)
        throw std::invalid_argument("OramTree: levels out of range");
    // A full binary tree of L levels has 2^L - 1 nodes. Every slot starts as
    // an all-zero placeholder, which the client reads as "never written" and
    // overwrites with a genuine dummy encryption on its first eviction.
    nodes_.resize((std::size_t{1} << levels) - 1);
}

void OramTree::initializeTree(const std::function<Slot(Leaf)>& makeDummy) {
    // Every slot of the freshly allocated tree receives its own freshly
    // encrypted dummy, so the initial server state is already a full tree of
    // uniform ciphertexts rather than a tree of recognisable empty slots.
    for (Bucket& bucket : nodes_)
        for (Slot& slot : bucket.slots) slot = makeDummy(randomLeaf());
}

std::size_t OramTree::pathNode(Leaf leaf, std::size_t level) const {
    // Nodes are indexed level by level: level `i` occupies indices
    // [2^i - 1, 2^(i+1) - 1). Walking from the leaf upward, the offset within
    // level `i` is the leaf's top `i` bits.
    std::size_t base = (std::size_t{1} << level) - 1;
    std::size_t offset = leaf >> (levels_ - 1 - level);
    return base + offset;
}

std::vector<std::size_t> OramTree::path(Leaf leaf) const {
    std::vector<std::size_t> out;
    out.reserve(levels_);
    for (std::size_t level = 0; level < levels_; ++level)
        out.push_back(pathNode(leaf, level));
    return out;
}

std::vector<Slot> OramTree::readPath(Leaf leaf) {
    auto indices = path(leaf);
    std::vector<Slot> out;
    out.reserve(indices.size() * kSlotsPerBucket);
    for (std::size_t node : indices)
        for (std::size_t s = 0; s < kSlotsPerBucket; ++s)
            out.push_back(nodes_[node].slots[s]);

    bytes_read_ += out.size() * kSlotBytes;
    // No access is charged here: the read and the write-back that follows it
    // are the two halves of one ORAM access, which writePath accounts for.
    return out;
}

void OramTree::writePath(Leaf leaf, const std::vector<Slot>& slots) {
    auto indices = path(leaf);
    if (slots.size() != indices.size() * kSlotsPerBucket)
        throw std::invalid_argument("writePath: wrong number of slots");

    std::size_t k = 0;
    for (std::size_t node : indices)
        for (std::size_t s = 0; s < kSlotsPerBucket; ++s)
            nodes_[node].slots[s] = slots[k++];

    bytes_written_ += slots.size() * kSlotBytes;
    // One ORAM access = one path read plus one path write to that same path.
    ++round_trips_;
}

}  // namespace vault
