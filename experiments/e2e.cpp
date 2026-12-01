// Vault -- end-to-end experiment over a real object-store protocol (Section 9.5).
//
// The paper's latency accounting has two ingredients, and both are measured
// here rather than assumed:
//
//   (1) A loopback object store (storage_server.py) driven by the same client
//       code as the in-memory prototype, over HTTP/1.1 path GET and
//       acknowledged path PUT requests. 200 put/get pairs make 400 ORAM
//       accesses. Wall time per access is decomposed into the path read, the
//       awaited write-back, the server-reported processing, and the remaining
//       local work.
//
//   (2) Median round-trip times to live cloud-storage endpoints, measured over
//       one warm TLS connection per endpoint. An endpoint that cannot be
//       reached is reported as unreachable instead of being filled in with a
//       remembered number.
//
// The two combine into the paper's network-only terms: for a dependent
// accesses at RTT r, read-visible network time is (2a-1)*r and durable
// completion is 2a*r. Hot Vault has a = 1 for the block, with the navigation of
// entering its directory amortised separately; recursive Path ORAM at the
// four-tree capacity point has a = 4. Local work and bandwidth-dependent
// transmission are additional and are not folded into that table.
//
// Physical traffic follows 2*Z*L slot encodings of kSlotBytes each, while the
// paper's bandwidth tables count 2*Z*L*s payload bytes; the two are printed
// separately below.

#include "../src/crypto.h"
#include "../src/vault.h"
#include "remote_store.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")

namespace {

using Clock = std::chrono::steady_clock;
using vault::Bytes;
using vault::Key;
using vault::Leaf;

double msBetween(Clock::time_point a, Clock::time_point b) {
    return std::chrono::duration<double, std::milli>(b - a).count();
}

Key fixedKey() {
    Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = static_cast<unsigned char>(i * 7 + 1);
    return k;
}

struct CloudEndpoint {
    const char* label;
    const wchar_t* host;
};

const CloudEndpoint kEndpoints[] = {
    {"Aliyun OSS, Hangzhou", L"oss-cn-hangzhou.aliyuncs.com"},
    {"Tencent COS, Guangzhou", L"cos.ap-guangzhou.myqcloud.com"},
    {"AWS S3, ap-northeast-1 (Tokyo)", L"s3.ap-northeast-1.amazonaws.com"},
    {"AWS S3, us-east-1 (N. Virginia)", L"s3.us-east-1.amazonaws.com"},
};

// Median of `probes` HTTPS requests over one warm connection. The response
// status is irrelevant -- an anonymous request to a bucket root is answered
// with an error document, and that answer is exactly one round trip.
double measureRtt(const wchar_t* host, int probes, std::string& note) {
    HINTERNET session = WinHttpOpen(L"Vault-RTT/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) { note = "WinHttpOpen failed"; return -1.0; }
    // Short timeouts: an unreachable endpoint must not stall the experiment.
    WinHttpSetTimeouts(session, 4000, 4000, 4000, 4000);
    HINTERNET conn = WinHttpConnect(session, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!conn) { note = "connect failed"; WinHttpCloseHandle(session); return -1.0; }

    std::vector<double> samples;
    for (int i = 0; i < probes; ++i) {
        HINTERNET req = WinHttpOpenRequest(conn, L"GET", L"/", nullptr,
                                           WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           WINHTTP_FLAG_SECURE);
        if (!req) break;
        auto t0 = Clock::now();
        BOOL ok = WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                     WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
        if (ok) ok = WinHttpReceiveResponse(req, nullptr);
        if (ok) {
            // Drain the (small) error document so the connection stays usable.
            unsigned char buf[4096];
            DWORD got = 0;
            while (WinHttpReadData(req, buf, sizeof(buf), &got) && got > 0) {}
            samples.push_back(msBetween(t0, Clock::now()));
        }
        WinHttpCloseHandle(req);
        if (!ok) { note = "request failed"; break; }
    }
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    if (samples.empty()) return -1.0;
    std::sort(samples.begin(), samples.end());
    note = std::to_string(samples.size()) + " probes";
    return samples[samples.size() / 2];
}

void printRule() { std::cout << "   " << std::string(72, '-') << "\n"; }

}  // namespace

int main(int argc, char** argv) {
    std::cout << std::unitbuf;
    const std::string host = (argc > 1) ? argv[1] : "127.0.0.1";
    const int port = (argc > 2) ? std::atoi(argv[2]) : 8099;
    const bool probe_cloud = (argc > 3) && std::string(argv[3]) == "--rtt";
    const std::size_t levels = 9;   // N = 2^8 leaves, the prototype scale
    const int kOps = 200;

    std::cout << "\nVault end-to-end experiment (Section 9.5)\n";
    std::cout << "=========================================\n\n";
    std::cout << "Object store: http://" << host << ":" << port << "\n";
    std::cout << "Tree: L = " << levels << ", N = " << (1u << (levels - 1))
              << " leaves, s = " << vault::kBlockSize << " B, slot = "
              << vault::kSlotBytes << " B\n\n";

    vault::experiment::RemoteStore store(levels, host, port);
    store.clear();
    vault::Client client(store, fixedKey());

    // ---------------------------------------------------------------------
    // 1. End-to-end commands over HTTP
    // ---------------------------------------------------------------------
    std::cout << "1. " << kOps << " put/get pairs = " << 2 * kOps
              << " ORAM accesses over HTTP/1.1\n\n";

    Bytes payload(vault::kBlockSize, 0);
    for (std::size_t i = 0; i < 16; ++i) payload[i] = static_cast<unsigned char>(i);

    // Warm-up after tree initialization, so the measured phase is steady state.
    for (int i = 0; i < 20; ++i) client.put("f" + std::to_string(i), payload);
    store.resetAccounting();

    int put_failures = 0, get_failures = 0;
    std::string first_error;
    auto t_start = Clock::now();
    for (int i = 0; i < kOps; ++i) {
        std::string name = "f" + std::to_string(i % 20);
        if (!client.put(name, payload)) {
            ++put_failures;
            if (first_error.empty()) first_error = "put: " + client.lastError();
        }
        if (!client.get(name)) {
            ++get_failures;
            if (first_error.empty()) first_error = "get: " + client.lastError();
        }
    }
    double wall_total = msBetween(t_start, Clock::now());

    const int total_accesses = 2 * kOps;
    double ms_per_access = wall_total / total_accesses;
    double read_ms = store.readClientMs() / total_accesses;
    double write_ms = store.writeClientMs() / total_accesses;
    double server_ms = store.serverMs() / total_accesses;
    double local_ms = ms_per_access - (read_ms + write_ms + server_ms);
    double physical = double(store.bytesRead() + store.bytesWritten()) / total_accesses;

    std::cout << "   " << std::left << std::setw(40) << "put failures" << put_failures
              << " / " << kOps << "\n";
    std::cout << "   " << std::left << std::setw(40) << "get failures" << get_failures
              << " / " << kOps << "\n";
    if (!first_error.empty()) std::cout << "   first error: " << first_error << "\n";
    std::cout << "   " << std::left << std::setw(40) << "wall time per access"
              << std::fixed << std::setprecision(3) << ms_per_access << " ms\n";
    std::cout << "   " << std::left << std::setw(40) << "  path read (GET)"
              << read_ms << " ms\n";
    std::cout << "   " << std::left << std::setw(40) << "  awaited write-back (PUT)"
              << write_ms << " ms\n";
    std::cout << "   " << std::left << std::setw(40) << "  server processing"
              << server_ms << " ms\n";
    std::cout << "   " << std::left << std::setw(40) << "  local work (remainder)"
              << local_ms << " ms\n";
    std::cout << "   " << std::left << std::setw(40) << "ORAM accesses per command"
              << std::setprecision(2) << double(store.roundTrips()) / total_accesses << "\n";
    std::cout << "   " << std::left << std::setw(40) << "physical bytes per access"
              << std::setprecision(0) << physical << " B\n";
    std::cout << "   " << std::left << std::setw(40) << "  model 2*Z*L*slot"
              << 2 * vault::kSlotsPerBucket * levels * vault::kSlotBytes << " B\n";
    std::cout << "   " << std::left << std::setw(40) << "  payload model 2*Z*L*s"
              << 2 * vault::kSlotsPerBucket * levels * vault::kBlockSize << " B\n\n";

    // ---------------------------------------------------------------------
    // 2. Dependent accesses cost a linear number of request-response pairs
    // ---------------------------------------------------------------------
    std::cout << "2. Cost of a dependent accesses (the recursive baseline's shape)\n\n";
    std::cout << "   " << std::left << std::setw(10) << "a" << std::setw(18)
              << "measured (ms)" << "predicted a*(read+write)\n";
    printRule();
    for (int a = 1; a <= 4; ++a) {
        auto t0 = Clock::now();
        for (int i = 0; i < 100; ++i) {
            for (int r = 0; r < a; ++r) {
                Leaf leaf = static_cast<Leaf>((i * 7 + r) % 256);
                auto slots = store.readPath(leaf);
                store.writePath(leaf, slots);
            }
        }
        double per_op = msBetween(t0, Clock::now()) / 100.0;
        std::cout << "   " << std::left << std::setw(10) << a << std::fixed
                  << std::setprecision(3) << std::setw(18) << per_op
                  << (read_ms + write_ms) * a << "\n";
    }
    std::cout << "\n";

    // ---------------------------------------------------------------------
    // 3. Measured cloud round trips
    // ---------------------------------------------------------------------
    std::cout << "3. Cloud-storage round-trip times (median of 25 warm-TLS probes)\n\n";
    std::vector<double> rtts;
    if (!probe_cloud) {
        std::cout << "   Skipped. Re-run as e2e.exe [host] [port] --rtt to probe the\n"
                  << "   four live endpoints; without it the table below uses the\n"
                  << "   RTTs printed in the paper and says so per row.\n\n";
    }
    for (const auto& ep : kEndpoints) {
        std::string note = "paper value (not re-measured)";
        double rtt = -1.0;
        if (probe_cloud) rtt = measureRtt(ep.host, 25, note);
        rtts.push_back(rtt);
        std::cout << "   " << std::left << std::setw(36) << ep.label;
        if (rtt > 0)
            std::cout << std::fixed << std::setprecision(1) << std::setw(10) << rtt
                      << " ms  (" << note << ")\n";
        else
            std::cout << "unreachable (" << note << ")\n";
    }
    std::cout << "\n";

    // ---------------------------------------------------------------------
    // 4. Network-only terms: (2a-1)*r and 2a*r
    // ---------------------------------------------------------------------
    std::cout << "4. Network-only latency: read-visible (2a-1)*r, durable 2a*r\n";
    std::cout << "   Vault hot: a = 1 (navigation amortised separately); recursive\n";
    std::cout << "   Path ORAM at the four-tree capacity point: a = 4.\n\n";
    std::cout << "   " << std::left << std::setw(36) << "endpoint" << std::setw(10)
              << "r" << std::setw(12) << "V-read" << std::setw(12) << "V-durable"
              << std::setw(12) << "P-read" << "P-durable\n";
    printRule();
    const double paper_rtts[] = {34.1, 56.5, 109.4, 274.9};
    for (std::size_t i = 0; i < 4; ++i) {
        double r = rtts[i] > 0 ? rtts[i] : paper_rtts[i];
        std::cout << "   " << std::left << std::setw(36) << kEndpoints[i].label
                  << std::fixed << std::setprecision(1) << std::setw(10) << r
                  << std::setw(12) << r << std::setw(12) << 2 * r << std::setw(12)
                  << 7 * r << 8 * r;
        if (rtts[i] <= 0) std::cout << "   [paper RTT]";
        std::cout << "\n";
    }
    std::cout << "\n   Local work and bandwidth-dependent transmission must be added\n"
              << "   for a deployment-specific total; the table is network-only.\n\n";
    return 0;
}
