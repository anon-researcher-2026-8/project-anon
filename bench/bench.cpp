// Vault -- prototype benchmark (the M-class measurements of Section 9).
//
// What is measured here, and how it maps to the paper:
//
//   1. ORAM accesses per command. Every command except `ls` (local) and `cd`
//      (one access per level) performs exactly one ORAM access, where an access
//      is one path read plus the write-back of that same path.
//   2. Bandwidth per access, measured from the bytes the store actually moves
//      and compared against the two closed forms the paper separates: the
//      payload count 2*Z*L*s and the physical slot encoding 2*Z*L*kSlotBytes.
//   3. Local time per command at height 10 with 1 KiB blocks, the paper's
//      prototype operating point, measured with a fixed key so that runs are
//      comparable. `mkdir` is expected to match `put`.
//   4. Height scaling: local time is fitted linearly in L over several heights
//      and extrapolated to the deployment height L = 31 (an X-class figure).
//   5. Stash occupancy under a cyclic pattern, against R = lambda = 128.
//
// The tree is held in memory, so these heights are far below L = 31; nothing
// here depends on N beyond the height of the path each access walks. The
// closed-form capacity and latency tables are reproduced by
// experiments/model.py, not by this program.

#include "../src/crypto.h"
#include "../src/vault.h"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using vault::Bytes;
using vault::Key;

double msSince(Clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

// A fixed key, so that the reported means are reproducible run to run.
Key fixedKey() {
    Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(i * 7 + 1);
    return k;
}

Bytes samplePayload() {
    Bytes payload(vault::kBlockSize, 0);
    for (std::size_t i = 0; i < 16; ++i) payload[i] = static_cast<unsigned char>(i);
    return payload;
}

void reportAccesses() {
    std::cout << "1. ORAM accesses per command (one path read + its write-back)\n\n";
    vault::OramTree tree(11);
    vault::Client client(tree, fixedKey());
    Bytes payload = samplePayload();
    client.put("a", payload);
    client.mkdir("d");

    struct Case { const char* name; std::uint64_t accesses; };
    std::vector<Case> cases;
    auto counted = [&](const char* label, auto&& fn) {
        std::uint64_t before = tree.roundTrips();
        fn();
        cases.push_back({label, tree.roundTrips() - before});
    };
    counted("put", [&] { client.put("a", payload); });
    counted("get", [&] { client.get("a"); });
    counted("mkdir", [&] { client.mkdir("e"); });
    counted("cd (one level)", [&] { client.cdRoot(); client.cd("d"); });
    counted("cdRoot (root cached)", [&] { client.cdRoot(); });
    counted("delete", [&] { client.cdRoot(); client.del("a"); });
    counted("ls (local)", [&] { client.ls(); });

    for (const Case& c : cases)
        std::cout << "   " << std::left << std::setw(26) << c.name << c.accesses << "\n";
    std::cout << "\n";
}

void reportBandwidth() {
    std::cout << "2. Bandwidth per ORAM access\n";
    std::cout << "   Z = " << vault::kSlotsPerBucket << ", s = " << vault::kBlockSize
              << " B, slot encoding = " << vault::kSlotBytes << " B\n\n";
    std::cout << "   " << std::left << std::setw(8) << "L" << std::setw(14)
              << "measured B" << std::setw(14) << "2*Z*L*s" << std::setw(16)
              << "2*Z*L*slot" << "\n";
    std::cout << "   " << std::string(52, '-') << "\n";

    for (std::size_t levels : {std::size_t{9}, std::size_t{11}, std::size_t{13}}) {
        vault::OramTree tree(levels);
        vault::Client client(tree, fixedKey());
        Bytes payload = samplePayload();
        for (int i = 0; i < 20; ++i) client.put("f" + std::to_string(i), payload);

        tree.resetCounters();
        const int kOps = 200;
        for (int i = 0; i < kOps; ++i) client.get("f" + std::to_string(i % 20));

        double measured = double(tree.bytesRead() + tree.bytesWritten()) / kOps;
        double payload_model = 2.0 * vault::kSlotsPerBucket * levels * vault::kBlockSize;
        double physical_model = 2.0 * vault::kSlotsPerBucket * levels * vault::kSlotBytes;
        std::cout << "   " << std::left << std::setw(8) << levels << std::fixed
                  << std::setprecision(0) << std::setw(14) << measured << std::setw(14)
                  << payload_model << std::setw(16) << physical_model << "\n";
        // The physical encoding is what the store moves; the payload count is
        // what the paper's tables quote. They must agree exactly.
        if (std::fabs(measured - physical_model) > 0.5)
            std::cout << "   MISMATCH against the physical model\n";
    }
    std::cout << "\n";
}

// Mean local time of one command at a given height, in milliseconds.
double timeCommand(std::size_t levels, const std::string& what, int ops) {
    vault::OramTree tree(levels);
    vault::Client client(tree, fixedKey());
    Bytes payload = samplePayload();
    for (int i = 0; i < 20; ++i) client.put("f" + std::to_string(i % 20), payload);
    for (int i = 0; i < 2; ++i) client.mkdir("d" + std::to_string(i));

    auto body = [&](int i) {
        if (what == "put") client.put("f" + std::to_string(i % 20), payload);
        else if (what == "get") client.get("f" + std::to_string(i % 20));
        else if (what == "mkdir") client.mkdir("d" + std::to_string(i % 2));
        else if (what == "cd") { client.cdRoot(); client.cd("d" + std::to_string(i % 2)); }
    };
    // Warm-up, so that the measured loop runs in a steady stash state.
    for (int i = 0; i < 50; ++i) body(i);
    auto t0 = Clock::now();
    for (int i = 0; i < ops; ++i) body(i);
    return msSince(t0) / ops;
}

void reportLocalTime() {
    std::cout << "3. Local time per command at L = 10, 1 KiB blocks (fixed key)\n\n";
    const int kOps = 500;
    for (const char* what : {"put", "get", "mkdir", "cd"}) {
        double ms = timeCommand(10, what, kOps);
        std::cout << "   " << std::left << std::setw(10) << what << std::fixed
                  << std::setprecision(3) << ms << " ms\n";
    }
    std::cout << "\n   The paper quotes 3.9 ms (put), 2.1 ms (get), 2.1 ms (cd) at\n"
              << "   this operating point, with mkdir matching put; these are\n"
              << "   machine-dependent prototype measurements.\n\n";
}

void reportHeightScaling() {
    std::cout << "4. Height scaling and the L = 31 extrapolation (X)\n\n";
    std::vector<double> xs, ys;
    std::cout << "   " << std::left << std::setw(8) << "L" << "get (ms)\n";
    for (std::size_t levels : {std::size_t{9}, std::size_t{10}, std::size_t{11},
                               std::size_t{12}, std::size_t{13}}) {
        double ms = timeCommand(levels, "get", 300);
        xs.push_back(double(levels));
        ys.push_back(ms);
        std::cout << "   " << std::left << std::setw(8) << levels << std::fixed
                  << std::setprecision(3) << ms << "\n";
    }
    // Least-squares fit of t = a + b*L: an access walks L buckets, so the local
    // work is linear in the height.
    double n = double(xs.size()), sx = 0, sy = 0, sxx = 0, sxy = 0;
    for (std::size_t i = 0; i < xs.size(); ++i) {
        sx += xs[i]; sy += ys[i]; sxx += xs[i] * xs[i]; sxy += xs[i] * ys[i];
    }
    double b = (n * sxy - sx * sy) / (n * sxx - sx * sx);
    double a = (sy - b * sx) / n;
    double at31 = a + b * 31.0;
    std::cout << "\n   fit: t(L) = " << std::fixed << std::setprecision(4) << a
              << " + " << b << " * L  (ms)\n";
    std::cout << "   extrapolated t(31) = " << std::setprecision(2) << at31 << " ms\n";
    std::cout << "   paper's extrapolation: under 15 ms at height 31\n\n";
}

void reportStash() {
    std::cout << "5. Stash occupancy under a cyclic pattern\n\n";
    std::cout << "   " << std::left << std::setw(8) << "L" << std::setw(12)
              << "accesses" << std::setw(10) << "peak" << std::setw(12) << "mean"
              << "bound R\n";
    std::cout << "   " << std::string(50, '-') << "\n";
    for (std::size_t levels : {std::size_t{11}, std::size_t{13}}) {
        vault::OramTree tree(levels);
        vault::Client client(tree, fixedKey());
        Bytes payload = samplePayload();
        const int kFiles = 40;
        for (int i = 0; i < kFiles; ++i) client.put("f" + std::to_string(i), payload);
        const int kOps = 5000;
        for (int i = 0; i < kOps; ++i) client.get("f" + std::to_string(i % kFiles));
        std::cout << "   " << std::left << std::setw(8) << levels << std::setw(12)
                  << kOps << std::setw(10) << client.maxStashSeen() << std::fixed
                  << std::setprecision(4) << std::setw(12) << client.meanStash()
                  << vault::kStashCapacity << "\n";
    }
    std::cout << "\n   Resident client state is the stash plus two directory blocks:\n"
              << "   2 + lambda = " << vault::kResidentBlocks << " blocks = (2+lambda)*s bytes,\n"
              << "   independent of N. The large-scale cyclic run of Section 3.3 is\n"
              << "   reproduced by experiments/stash.cpp.\n\n";
}

}  // namespace

int main() {
    std::cout << std::unitbuf;
    std::cout << "\nVault prototype benchmark\n";
    std::cout << "=========================\n";
    std::cout << "Directory Position Maps for Oblivious RAM -- Section 9, class M\n\n";
    reportAccesses();
    reportBandwidth();
    reportLocalTime();
    reportHeightScaling();
    reportStash();
    return 0;
}
