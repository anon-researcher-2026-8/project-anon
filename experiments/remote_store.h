// Vault -- networked storage backend for the end-to-end experiment.
//
// This is the only part of the repository that is not standard-library-only,
// because C++ has no HTTP in its standard library: it uses Winsock to talk to
// the object-store server in storage_server.py. It is experiment scaffolding --
// the construction itself (src/) stays dependency-free.
//
// The point of this class is that it implements the same PathStore interface as
// the in-memory tree, so the end-to-end experiment drives *exactly* the same
// client code: the same leaf computation, the same encryption, the same
// eviction, and the same one-read-one-write discipline. Only the bytes now
// travel over a real socket instead of a vector.
//
// It also records how long each request took on the client and how much of
// that the server attributed to its own processing, which is what lets the
// experiment separate network time from everything else.

#pragma once

#include "../src/oram.h"

#include <chrono>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

namespace vault {
namespace experiment {

// Wall-clock and server-reported time for a single request, in milliseconds.
struct RequestTiming {
    double client_ms = 0.0;  // send request -> response fully received
    double server_ms = 0.0;  // as reported by the server
};

class RemoteStore : public PathStore {
public:
    RemoteStore(std::size_t levels, const std::string& host, int port)
        : PathStore(levels), host_(host), port_(std::to_string(port)) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
            throw std::runtime_error("RemoteStore: WSAStartup failed");
        connect();
    }

    ~RemoteStore() override {
        if (sock_ != INVALID_SOCKET) ::closesocket(sock_);
        WSACleanup();
    }

    void initializeTree(const std::function<Slot(Leaf)>& makeDummy) override {
        // One write per leaf path covers every bucket of the tree, so the
        // freshly allocated store starts out as uniform ciphertext. This runs
        // once, before the experiment resets its accounting.
        std::vector<Slot> slots(levels_ * kSlotsPerBucket);
        for (Leaf leaf = 0; leaf < num_leaves_; ++leaf) {
            for (Slot& s : slots) s = makeDummy(randomLeaf());
            writePath(leaf, slots);
        }
    }

    std::vector<Slot> readPath(Leaf leaf) override {
        const std::string key = "/object/path/" + std::to_string(leaf);
        Response resp = sendRequest("GET", key, nullptr, 0);

        const std::size_t slots_per_path = levels_ * kSlotsPerBucket;
        std::vector<Slot> out(slots_per_path);
        if (!resp.body.empty()) {
            if (resp.body.size() != slots_per_path * kSlotBytes)
                throw std::runtime_error("RemoteStore: short path read");
            std::memcpy(out.data(), resp.body.data(), resp.body.size());
        }

        bytes_read_ += slots_per_path * kSlotBytes;
        last_read_ = resp.timing;
        read_client_ms_ += resp.timing.client_ms;
        server_ms_ += resp.timing.server_ms;
        return out;
    }

    void writePath(Leaf leaf, const std::vector<Slot>& slots) override {
        const std::string key = "/object/path/" + std::to_string(leaf);
        const std::size_t n = slots.size() * kSlotBytes;
        std::vector<unsigned char> buf(n);
        std::memcpy(buf.data(), slots.data(), n);

        Response resp = sendRequest("PUT", key, buf.data(), n);
        bytes_written_ += n;
        ++round_trips_;  // one access = one path read + one path write
        last_write_ = resp.timing;
        write_client_ms_ += resp.timing.client_ms;
        server_ms_ += resp.timing.server_ms;
    }

    // --- accounting -------------------------------------------------------
    const RequestTiming& lastRead() const { return last_read_; }
    const RequestTiming& lastWrite() const { return last_write_; }
    double readClientMs() const { return read_client_ms_; }
    double writeClientMs() const { return write_client_ms_; }
    double serverMs() const { return server_ms_; }

    // Clears the remote store between experiment phases.
    void clear() { sendRequest("DELETE", "/object/all", nullptr, 0); }

    // Resets byte, access and timing accounting, so that the tree
    // initialization above is not mixed into the measured phase.
    void resetAccounting() {
        resetCounters();
        read_client_ms_ = 0.0;
        write_client_ms_ = 0.0;
        server_ms_ = 0.0;
    }

private:
    struct Response {
        int status = 0;
        std::vector<unsigned char> body;
        RequestTiming timing;
    };

    static double nowMs() {
        using Clock = std::chrono::steady_clock;
        return std::chrono::duration<double, std::milli>(
                   Clock::now().time_since_epoch())
            .count();
    }

    void connect() {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        addrinfo* res = nullptr;
        if (getaddrinfo(host_.c_str(), port_.c_str(), &hints, &res) != 0)
            throw std::runtime_error("RemoteStore: cannot resolve host");
        sock_ = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (sock_ == INVALID_SOCKET) {
            freeaddrinfo(res);
            throw std::runtime_error("RemoteStore: socket failed");
        }
        if (::connect(sock_, res->ai_addr, static_cast<int>(res->ai_addrlen)) != 0) {
            freeaddrinfo(res);
            throw std::runtime_error("RemoteStore: connect failed");
        }
        freeaddrinfo(res);

        // Disable Nagle: a path read and a path write are large, single-shot
        // messages, and coalescing would only add latency.
        int one = 1;
        setsockopt(sock_, IPPROTO_TCP, TCP_NODELAY,
                   reinterpret_cast<const char*>(&one), sizeof(one));
    }

    static void sendAll(SOCKET s, const char* data, std::size_t len) {
        std::size_t sent = 0;
        while (sent < len) {
            int n = ::send(s, data + static_cast<int>(sent),
                           static_cast<int>(len - sent), 0);
            if (n <= 0) throw std::runtime_error("RemoteStore: send failed");
            sent += static_cast<std::size_t>(n);
        }
    }

    static std::size_t recvSome(SOCKET s, char* buf, std::size_t cap) {
        int n = ::recv(s, buf, static_cast<int>(cap), 0);
        if (n <= 0) throw std::runtime_error("RemoteStore: recv failed");
        return static_cast<std::size_t>(n);
    }

    Response sendRequest(const char* method, const std::string& path,
                         const unsigned char* body, std::size_t body_len) {
        std::string head;
        head += method;
        head += " ";
        head += path;
        head += " HTTP/1.1\r\nHost: ";
        head += host_;
        head += "\r\nConnection: keep-alive\r\n";
        head += "Content-Length: " + std::to_string(body_len) + "\r\n\r\n";

        const double t0 = nowMs();
        sendAll(sock_, head.data(), head.size());
        if (body_len) sendAll(sock_, reinterpret_cast<const char*>(body), body_len);

        // Read the header block, then exactly Content-Length bytes of body.
        std::string raw;
        char buf[8192];
        std::size_t header_end = std::string::npos;
        while (header_end == std::string::npos) {
            std::size_t n = recvSome(sock_, buf, sizeof(buf));
            raw.append(buf, n);
            header_end = raw.find("\r\n\r\n");
        }
        const std::string header = raw.substr(0, header_end);
        std::string rest = raw.substr(header_end + 4);

        std::size_t content_len = 0;
        double server_ms = 0.0;
        {
            std::size_t pos = 0;
            while (pos < header.size()) {
                std::size_t eol = header.find("\r\n", pos);
                if (eol == std::string::npos) eol = header.size();
                std::string line = header.substr(pos, eol - pos);
                pos = eol + 2;
                auto lower = line;
                for (char& c : lower) c = static_cast<char>(::tolower(c));
                if (lower.rfind("content-length:", 0) == 0)
                    content_len = std::stoul(line.substr(15));
                else if (lower.rfind("x-server-process-ms:", 0) == 0)
                    server_ms = std::stod(line.substr(20));
            }
        }

        std::vector<unsigned char> out;
        out.insert(out.end(), rest.begin(), rest.end());
        while (out.size() < content_len) {
            std::size_t n = recvSome(sock_, buf, sizeof(buf));
            out.insert(out.end(), buf, buf + n);
        }
        const double t1 = nowMs();

        Response r;
        r.body = std::move(out);
        r.timing.client_ms = t1 - t0;
        r.timing.server_ms = server_ms;
        r.status = std::stoi(header.substr(header.find(' ') + 1, 3));
        return r;
    }

    std::string host_;
    std::string port_;
    SOCKET sock_ = INVALID_SOCKET;

    RequestTiming last_read_, last_write_;
    double read_client_ms_ = 0.0;
    double write_client_ms_ = 0.0;
    double server_ms_ = 0.0;
};

}  // namespace experiment
}  // namespace vault
