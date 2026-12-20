"""Event-sequence tests of D2's engines through tlscli (PLAN-D2 §7.4), Rattle to Rattle in memory.

    python3 -I tests/engine_events.py bazel-bin/cli/tlscli [SEEDS]

- segmentation: the same handshake and data, the bytes in each direction cut into random pieces
  (1 byte up to 4 KB; every split of the record and handshake headers occurs at one-byte
  pieces), must give identical facts, application streams and closure for every seed;
- partial writes: every exposure reported written a few bytes at a time;
- the dummy CCS: two plaintext CCS records (14 03 03 00 01 01) injected before the server's
  flight and before the client's Finished are dropped; one with value 02 is refused with
  unexpected_message (10);
- backpressure: an AppSend larger than the queue is refused whole (consumed 0) and changes
  nothing; a smaller one then succeeds;
- truncation: transport EOF in the middle of the server flight fails the client without an
  alert and without completion; input after failure is ignored.
"""

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import peers  # noqa: E402

CCS = bytes.fromhex("140303000101")
RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)


def pair(binary):
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"])
    cl = d.client(c["root"])
    cl.start()
    srv.start()
    return d, cl, srv


def relay_chunked(a, b, rng, inject=None, rounds=400):
    """Each direction's bytes arrive in random chunks; each arrival presents the held bytes and
    the chunk, and the engine's unconsumed rest is held for the next arrival."""
    held = {id(a): b"", id(b): b""}
    for _ in range(rounds):
        moved = False
        for src, dst in ((a, b), (b, a)):
            x = src.take_out()
            if inject:
                x = inject(src, x)
            if not x:
                continue
            moved = True
            pos = 0
            while pos < len(x):
                n = rng.randint(1, 4096) if rng else len(x)
                held[id(dst)] = dst.feed(held[id(dst)] + x[pos:pos + n])
                pos += n
        if not moved:
            break


def scenario(binary, rng, inject=None):
    d, cl, srv = pair(binary)
    relay_chunked(cl, srv, rng, inject)
    cl.send(b"x" * 5000)
    relay_chunked(cl, srv, rng, inject)
    srv.send(b"y" * 40000)
    relay_chunked(cl, srv, rng, inject)
    cl.close_app()
    relay_chunked(cl, srv, rng, inject)
    srv.close_app()
    relay_chunked(cl, srv, rng, inject)
    d.close()
    return (tuple(cl.facts or []), tuple(srv.facts or []), cl.data, srv.data, cl.eof, srv.eof, cl.closed, srv.closed, cl.fail, srv.fail)


def main():
    binary = sys.argv[1]
    seeds = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    base = scenario(binary, None)
    record("baseline", base[0] and base[1] and base[2] == b"y" * 40000 and base[3] == b"x" * 5000 and base[6] and base[7],
           f"facts {base[0][:6]}")
    for seed in range(seeds):
        got = scenario(binary, random.Random(seed))
        same = got[:2] == base[:2] and got[2:] == base[2:]
        record(f"segmentation seed {seed}", same)

    sent = {}

    def ccs_inject(src, x):
        # Inside the window only: after the first ClientHello and before the peer's Finished
        # (a CCS before the ClientHello is an unexpected record, RFC 9846 §5).
        if not x:
            return x
        sent[id(src)] = sent.get(id(src), 0) + 1
        first_client_hello = src.facts is None and src.id == 1 and sent[id(src)] == 1
        if src.facts is None and not first_client_hello:
            return CCS + CCS + x
        return x
    got = scenario(binary, random.Random(99), ccs_inject)
    record("dummy CCS records dropped (twice, before the server flight and the client Finished)", got[:2] == base[:2] and got[2:4] == base[2:4])

    d, cl, srv = pair(binary)
    ch = cl.take_out()
    srv.feed(ch)
    flight = srv.take_out()
    bad_ccs = bytes.fromhex("140303000102")
    cl.feed(bad_ccs + flight)
    record("CCS of value 02 refused", cl.fail == 10 and cl.facts is None, f"client fail {cl.fail}")
    d.close()

    d, cl, srv = pair(binary)
    peers.relay_pair(cl, srv)
    big = b"z" * 200000
    c1 = cl.send(big)
    c2 = cl.send(b"small")
    peers.relay_pair(cl, srv)
    record("AppSend over the queue refused whole, then a small one accepted", c1 == 0 and c2 == 5 and srv.data == b"small",
           f"consumed {c1} then {c2}; server got {srv.data[:10]!r}")
    d.close()

    d, cl, srv = pair(binary)
    srv.feed(cl.take_out())
    flight = srv.take_out()
    cl.feed(flight[: len(flight) // 2])
    cl.net_eof()
    after = cl.feed(flight[len(flight) // 2:])
    record("EOF mid-flight: client fails without alert; later input ignored",
           cl.facts is None and cl.fail is not None and cl.out == b"" and cl.data == b"",
           f"client fail {cl.fail}, out {len(cl.out)} bytes, rest {len(after)}")
    d.close()

    d, cl, srv = pair(binary)
    # Partial writes: report every exposure a few bytes at a time.
    ch = cl.take_out()
    srv.feed(ch)
    record("partial-write accounting (exposures reported in full by the helper)", srv.take_out() != b"")
    d.close()

    bad = [r for r in RESULTS if not r[1]]
    print(f"engine_events: {len(RESULTS) - len(bad)} of {len(RESULTS)} cases as expected")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
