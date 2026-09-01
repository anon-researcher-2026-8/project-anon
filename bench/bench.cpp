// OliveFS -- benchmark.
//
// Reports the four quantities the paper's evaluation rests on:
//
//   1. Bandwidth per operation, measured from the bytes the server actually
//      accounts for, and compared against the analytic model 2*Z*L*b.
//   2. Round trips per operation, which is the paper's central claim: one.
//   3. Stash occupancy -- peak and mean -- against the O(lambda) bound.
//   4. Local (CPU-side) time per command, so that the network round trip can
//      be seen to dominate.
//
// The tree here is far smaller than the 1 TB deployment setting (N = 2^30,
// L = 31) because it is held in memory; the last section extrapolates the
// bandwidth to that setting using the model, which is exact rather than
// asymptotic.

#include "../src/crypto.h"
#include "../src/olivefs.h"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <string>

namespace {

using Clock = std::chrono::high_resolution_clock;

double msSince(Clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

void reportBandwidth() {
    std::cout << "1. Bandwidth per operation\n";
    std::cout << "   (measured on the prototype; Z = " << olivefs::kSlotsPerBucket
              << ", block = " << olivefs::kBlockSize << " B)\n\n";
    std::cout << "   " << std::left << std::setw(8) << "levels" << std::setw(12)
              << "leaves" << std::setw(16) << "bytes/access" << std::setw(16)
              << "model 2*Z*L*b" << std::setw(12) << "round trips"
              << "\n";
    std::cout << "   " << std::string(62, '-') << "\n";

    // The tree is held in memory, so these stay small: a tree of L levels has
    // 2^L - 1 buckets of Z slots each.
    for (std::size_t levels : {std::size_t{9}, std::size_t{11}, std::size_t{13}}) {
        olivefs::OramTree tree(levels);
        olivefs::Key key = olivefs::randomKey();
        olivefs::Client client(tree, key);

        olivefs::Bytes payload(olivefs::kBlockSize, 0);
        for (int i = 0; i < 20; ++i) client.put("f" + std::to_string(i), payload);

        tree.resetCounters();
        const int kOps = 200;
        for (int i = 0; i < kOps; ++i) client.get("f" + std::to_string(i % 20));

        double per_access = double(tree.bytesRead() + tree.bytesWritten()) / kOps;
        double model = 2.0 * olivefs::kSlotsPerBucket * double(levels) *
                       olivefs::kBlockSize;
        double rounds = double(tree.roundTrips()) / kOps;

        std::cout << "   " << std::left << std::setw(8) << levels
                  << std::setw(12) << tree.numLeaves() << std::setw(16)
                  << std::fixed << std::setprecision(0) << per_access
                  << std::setw(16) << model << std::setw(12)
                  << std::setprecision(2) << rounds << "\n";
    }
    std::cout << "\n   The measured figure exceeds the model because a slot\n"
              << "   also carries the key, the leaf field and a fresh nonce;\n"
              << "   the model counts payload bytes only, as the paper does.\n\n";
}

void reportRoundTrips() {
    std::cout << "2. Round trips per command\n\n";
    olivefs::OramTree tree(11);
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    client.put("a", payload);
    client.mkdir("d");

    struct Case {
        const char* name;
        std::uint64_t trips;
    };
    std::vector<Case> cases;

    auto timed = [&](const char* label, auto&& fn) {
        std::uint64_t before = tree.roundTrips();
        fn();
        cases.push_back({label, tree.roundTrips() - before});
    };

    timed("put", [&] { client.put("a", payload); });
    timed("get", [&] { client.get("a"); });
    client.mkdir("d");
    timed("cd", [&] { client.cdRoot(); client.cd("d"); });
    client.cdRoot();
    timed("cdRoot (cached)", [&] { client.cdRoot(); });
    timed("delete", [&] { client.del("a"); });
    client.put("a", payload);
    timed("ls (local)", [&] { client.ls(); });

    for (const Case& c : cases)
        std::cout << "   " << std::left << std::setw(20) << c.name << c.trips << "\n";
    std::cout << "\n   Every file operation is one round trip; ls touches no\n"
              << "   network at all, and returning to the root is free.\n\n";
}

void reportStash() {
    std::cout << "3. Stash occupancy\n\n";
    std::cout << "   " << std::left << std::setw(8) << "levels" << std::setw(12)
              << "accesses" << std::setw(10) << "peak" << std::setw(12) << "mean"
              << std::setw(12) << "bound"
              << "\n";
    std::cout << "   " << std::string(52, '-') << "\n";

    for (std::size_t levels : {std::size_t{11}, std::size_t{13}}) {
        olivefs::OramTree tree(levels);
        olivefs::Key key = olivefs::randomKey();
        olivefs::Client client(tree, key);

        olivefs::Bytes payload(olivefs::kBlockSize, 0);
        const int kFiles = 40;
        for (int i = 0; i < kFiles; ++i) client.put("f" + std::to_string(i), payload);

        // A cyclic pattern is the worst case for stash occupancy, since it
        // revisits every block before any of them can drift deeper.
        const int kOps = 5000;
        for (int i = 0; i < kOps; ++i) client.get("f" + std::to_string(i % kFiles));

        std::cout << "   " << std::left << std::setw(8) << levels << std::setw(12)
                  << kOps << std::setw(10) << client.maxStashSeen()
                  << std::setw(12) << std::fixed << std::setprecision(3)
                  << client.meanStash() << std::setw(12)
                  << olivefs::kStashCapacity << "\n";
    }
    std::cout << "\n   Occupancy is far inside the O(lambda) bound; it is\n"
              << "   independent of block size because every operation moves\n"
              << "   exactly one path (Section 4.3).\n\n";
}

void reportLocalTime() {
    std::cout << "4. Local (CPU-side) time per command\n\n";
    olivefs::OramTree tree(9);  // N = 2^8, the paper's prototype scale
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    for (int i = 0; i < 20; ++i) client.put("f" + std::to_string(i), payload);
    client.mkdir("d1");
    client.mkdir("d2");

    const int kOps = 500;

    auto bench = [&](const char* label, auto&& fn) {
        auto t0 = Clock::now();
        for (int i = 0; i < kOps; ++i) fn(i);
        double ms = msSince(t0) / kOps;
        std::cout << "   " << std::left << std::setw(10) << label
                  << std::fixed << std::setprecision(3) << ms << " ms\n";
    };

    bench("put", [&](int i) { client.put("f" + std::to_string(i % 20), payload); });
    bench("get", [&](int i) { client.get("f" + std::to_string(i % 20)); });
    bench("cd", [&](int i) {
        client.cdRoot();
        client.cd(i % 2 ? "d1" : "d2");
    });

    std::cout << "\n   Against an 80 ms cloud round trip, local work is\n"
              << "   negligible: the design is network-bound, not CPU-bound.\n\n";
}

void reportExtrapolation() {
    std::cout << "5. Extrapolation to the deployment setting\n\n";
    // The paper's setting: 1 TB of 1 KB blocks, i.e. N = 2^30 and L = 31.
    const double Z = olivefs::kSlotsPerBucket;
    const double b = olivefs::kBlockSize;

    // Recursive Path ORAM stores the position map in successively smaller
    // ORAMs (Section 6.2.1): at N = 2^30 with 1 KB blocks the four trees have
    // heights L0 = 31, L1 = 23, L2 = 15 and L3 = 6. A logical access reads one
    // path in each of them.
    const double L0 = 31, L1 = 23, L2 = 15, L3 = 6;
    const double olive = 2 * Z * L0 * b;
    const double path_access = 2 * Z * (L0 + L1 + L2 + L3) * b;
    // A put or get touches two blocks (the file and the root-directory entry).
    // OliveFS caches the root, so it performs one Access; recursive Path ORAM
    // does not, so it performs two.
    const double path_operation = 2 * path_access;

    std::cout << "   " << std::left << std::setw(30) << "OliveFS, per operation"
              << std::fixed << std::setprecision(0) << olive / 1024
              << " KB   (1 tree, L0 = 31)\n";
    std::cout << "   " << std::left << std::setw(30)
              << "Path ORAM, per Access" << path_access / 1024
              << " KB   (4 trees, L0+..+L3 = " << std::setprecision(0)
              << (L0 + L1 + L2 + L3) << ")\n";
    std::cout << "   " << std::left << std::setw(30)
              << "Path ORAM, per operation" << path_operation / 1024
              << " KB   (2 Accesses)\n";

    std::cout << "\n   Saving per Access    : " << std::fixed
              << std::setprecision(1) << 100.0 * (path_access - olive) / path_access
              << "%  -- attributable to dropping the position map alone\n";
    std::cout << "   Saving per operation : "
              << 100.0 * (path_operation - olive) / path_operation
              << "%  -- the figure quoted in the paper\n";
    std::cout << "\n   The gap between the two is the root-directory cache:\n"
              << "   recursive Path ORAM could cache that one block as well,\n"
              << "   in which case the like-for-like saving is 58.7%. Section\n"
              << "   6.2.1 reports both and states which part is specific to\n"
              << "   OliveFS.\n\n";
}

}  // namespace

int main() {
    // Unbuffered, so that an allocation failure still shows how far it got.
    std::cout << std::unitbuf;
    std::cout << "\nOliveFS benchmark\n";
    std::cout << "=================\n\n";
    reportBandwidth();
    reportRoundTrips();
    reportStash();
    reportLocalTime();
    reportExtrapolation();
    return 0;
}
