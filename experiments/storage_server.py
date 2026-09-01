#!/usr/bin/env python3
"""A minimal object store standing in for a cloud storage backend.

It speaks plain HTTP/1.1 and offers exactly the two operations an ORAM client
needs:

    GET /object/path/<leaf>   read one ORAM path (already encrypted)
    PUT /object/path/<leaf>   write one ORAM path

Storage is organised **by bucket, not by path**, and that detail matters.
Adjacent paths in a Path ORAM tree share buckets -- the root bucket lies on
every path -- so storing a whole path as one opaque object would give the same
bucket independent replicas in different objects, which then diverge. The
server therefore unpacks each path into the buckets it touches and stores those
buckets, exactly as a real deployment would store its buckets. The client still
issues one request per path, so the round-trip structure of the protocol is
unchanged.

The server is assumed honest-but-curious: it stores opaque bytes, learns only
the path indices (which is precisely what the construction is designed to be
safe against), and never sees a plaintext block. It reports its own processing
time in a response header so the client can separate server work from
network time.

Run it before the C++ experiment:

    python storage_server.py [port] [levels]

Binds to 127.0.0.1, since the wide-area round-trip times are measured
separately against live cloud endpoints.
"""

import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_LOG_N = [0]
def dbg(msg):
    if _LOG_N[0] < 12:
        _LOG_N[0] += 1
        print("[srv]", msg, file=sys.stderr, flush=True)

# Matches src/params.h in the reference implementation.
SLOTS_PER_BUCKET = 4
KEY_SIZE = 64
NONCE_SIZE = 16
LEAF_SIZE = 8
BLOCK_SIZE = 1024
SLOT_BYTES = NONCE_SIZE + KEY_SIZE + BLOCK_SIZE + LEAF_SIZE  # 1112


class Store:
    """Bucket-addressed storage plus the request counters the client reads."""

    def __init__(self, levels):
        self.levels = levels
        self.buckets = {}
        self.stats = {"gets": 0, "puts": 0, "get_bytes": 0, "put_bytes": 0}

    def path_nodes(self, leaf):
        """Bucket indices on the path from the root down to `leaf`.

        Mirrors OramTree::pathNode: level `i` occupies indices
        [2^i - 1, 2^(i+1) - 1), and the offset within level `i` is the leaf's
        top `i` bits.
        """
        return [((1 << level) - 1) + (leaf >> (self.levels - 1 - level))
                for level in range(self.levels)]

    def read_path(self, leaf):
        out = bytearray()
        slot_size = SLOT_BYTES
        empty = bytes(SLOT_BYTES * SLOTS_PER_BUCKET)
        for node in self.path_nodes(leaf):
            out += self.buckets.get(node, empty)
        return bytes(out)

    def write_path(self, leaf, data):
        per_bucket = SLOT_BYTES * SLOTS_PER_BUCKET
        nodes = self.path_nodes(leaf)
        if len(data) != per_bucket * len(nodes):
            return False
        for i, node in enumerate(nodes):
            self.buckets[node] = data[i * per_bucket:(i + 1) * per_bucket]
        return True

    def clear(self):
        self.buckets.clear()
        for k in self.stats:
            self.stats[k] = 0


STORE = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the console readable
        pass

    def _send(self, code, body=b"", extra_headers=()):
        self.send_response(code)
        for k, v in extra_headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        t0 = time.perf_counter()
        if self.path == "/stats":
            import json
            self._send(200, json.dumps({"levels": STORE.levels,
                                        "buckets": len(STORE.buckets),
                                        **STORE.stats}).encode(),
                       (("Content-Type", "application/json"),))
            return
        if "/object/path/" in self.path:
            leaf = int(self.path.rsplit("/", 1)[1])
            body = STORE.read_path(leaf)
            STORE.stats["gets"] += 1
            STORE.stats["get_bytes"] += len(body)
            dbg("GET leaf=%d body=%d" % (leaf, len(body)))
            elapsed = (time.perf_counter() - t0) * 1000.0
            self._send(200, body,
                       (("X-Server-Process-Ms", "%.4f" % elapsed),
                        ("Content-Type", "application/octet-stream")))
            return
        self._send(404, b"not found")

    def do_PUT(self):
        t0 = time.perf_counter()
        if "/object/path/" in self.path:
            leaf = int(self.path.rsplit("/", 1)[1])
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""
            ok = STORE.write_path(leaf, body)
            dbg("PUT leaf=%d recv=%d ok=%s" % (leaf, length, ok))
            if not ok:
                self._send(400, b"bad path size")
                return
            STORE.stats["puts"] += 1
            STORE.stats["put_bytes"] += len(body)
            elapsed = (time.perf_counter() - t0) * 1000.0
            self._send(200, b"ok", (("X-Server-Process-Ms", "%.4f" % elapsed),))
            return
        self._send(404, b"not found")

    def do_DELETE(self):
        STORE.clear()
        self._send(200, b"cleared")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    levels = int(sys.argv[2]) if len(sys.argv) > 2 else 9
    global STORE
    STORE = Store(levels)
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("object store on 127.0.0.1:%d  (levels=%d, bucket-addressed, "
          "slot=%d B)" % (port, levels, SLOT_BYTES))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
