"""Event-sequence tests of D2's engines through tlscli (PLAN-D2 §7.4), Rattle to Rattle in memory.

    python3 -I tests/engine_events.py bazel-bin/cli/tlscli [SEEDS]

Every scenario runs both engines from fixed test entropy (peers.fixed_entropy), so the same
handshake can be replayed under different transports and compared byte for byte: each side's
written bytes, its facts, its application stream and its closure must be identical, and each
side's ordered action history must pass peers.Session.check_history (one completion, no AppData
before it, nothing after Close, no transport-contract anomaly).

- segmentation: random cuts (1 byte to 4 KB) of each direction's bytes, per seed;
- header splits: every record cut 1, 2, 3 and 4 bytes into its 5-byte header, and 1, 2 and 3
  bytes into the plaintext messages' 4-byte handshake headers;
- both Hellos split across records, with a refused AppSend between fragments, and the first
  application record arriving in the same delivery as the client Finished;
- partial writes and zero progress: the transport writes 7, 1, 1,000 bytes or the rest of each
  exposure, or nothing (`write-completed 0`) every other time; only written bytes are reported;
- the dummy CCS: two before the ServerHello, one between the ServerHello's two fragments
  (cut over two plaintext records), one between the flight's protected records, two before
  the client's Finished, all dropped without consuming a sequence number (the later records
  still open, and every byte written is unchanged); a CCS of value 02, and a CCS after the
  peer's Finished on either side, are refused with unexpected_message (10);
- backpressure at the 49,920-byte queue: on an empty queue AppSend of 49,809 bytes is refused
  whole and 49,808 accepted; a full queue refuses one byte until the transport writes;
- failure with pending output: no alert while generated output is outstanding; with nothing
  outstanding, the protected alert is written;
- closure before completion: the client's AppClose before any key (its plaintext close_notify
  after its ClientHello is unexpected_message in the server's protected epoch, no alert since
  the flight is outstanding) and after the ServerHello (the server abandons in order); the
  server's AppClose before the ClientHello (both Close, no completion, no failure);
- a queued close_notify before completion survives a transport EOF and drains, then Close;
- truncation: transport EOF in the middle of the server flight fails the client with no alert
  and no completion; later input is not consumed and produces nothing;
- failure with pending output also resumes the stalled transport afterwards: nothing generated
  before the failure is written and no later event produces an action;
- check_history itself rejects 9 invalid histories (completion and failure in one step, AppData
  before completion, two completions, an action after Close, AppData after Fail, Close before
  the alert is written, two writes after Fail, two AppEof, no alert with Close only in a later
  step) and accepts valid ones.
Both sessions' histories are checked wherever both took part.
"""

import itertools
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import peers  # noqa: E402

CCS = bytes.fromhex("140303000101")
RESULTS = []


def record(name, problems, detail=""):
    ok = not problems
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}" + ("" if ok else f"\n     problems: {problems}"), flush=True)


def pair(binary, det=b"events", ack=None):
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"], deterministic=det, ack=ack() if ack else None)
    cl = d.client(c["root"], deterministic=det, ack=ack() if ack else None)
    cl.start()
    srv.start()
    return d, cl, srv


def random_chunker(rng):
    def ch(x):
        out, i = [], 0
        while i < len(x):
            n = rng.randint(1, 4096)
            out.append(x[i:i + n])
            i += n
        return out
    return ch


def header_split(s):
    """Cuts every record of a delivery (deliveries are whole records) `s` bytes in."""
    def ch(x):
        cuts, i = [], 0
        while i + 5 <= len(x):
            cuts.append(i + s)
            i += 5 + int.from_bytes(x[i + 3:i + 5], "big")
        out, prev = [], 0
        for c in cuts:
            if prev < c < len(x):
                out.append(x[prev:c])
                prev = c
        out.append(x[prev:])
        return [p for p in out if p]
    return ch


def cycle(*ks):
    """A transport that writes these many bytes of each exposure in turn (None: the rest)."""
    def make():
        it = itertools.cycle(ks)
        return lambda n: n if (k := next(it)) is None else min(k, n)
    return make


REQ, RESP = b"x" * 5000, b"y" * 40000


def scenario(binary, chunker=None, ack=None, inject=None):
    d, cl, srv = pair(binary, ack=ack)
    go = lambda: peers.relay_pair(cl, srv, chunker=chunker, inject=inject)  # noqa: E731
    go()
    cl.send(REQ)
    go()
    srv.send(RESP)
    go()
    cl.close_app()
    go()
    srv.close_app()
    go()
    d.close()
    zero = sum(1 for s in (cl, srv) for (k, _, _) in s.steps if k == "write-completed") if ack else 0
    return dict(facts=(cl.facts, srv.facts), data=(cl.data, srv.data), eof=(cl.eof, srv.eof),
                closed=(cl.closed, srv.closed), wire=(cl.wire_out, srv.wire_out), events=zero,
                problems=cl.check_history(True, closed=True) + srv.check_history(True, closed=True))


def same_as(base, got):
    p = list(got["problems"])
    for k in ("facts", "data", "eof", "closed", "wire"):
        if got[k] != base[k]:
            p.append(f"{k} differs")
    return p


def handshake_prefix(binary, base):
    """Distinguish a held handshake header from unconsumed transport bytes."""
    d, cl, srv = pair(binary)
    problems = []
    for src, dst in ((cl, srv), (srv, cl)):
        flight = src.take_out()
        records = peers.records(flight)
        if not records or records[0][0] != 22 or len(records[0][2]) < 4:
            problems.append(f"missing or truncated {src.role} Hello")
            break
        _, _, hello = records[0]
        # The reassembler gets the first two handshake bytes. The transport
        # keeps the first three header bytes of the *next* record.
        first = flight[:3] + (2).to_bytes(2, "big") + hello[:2]
        rest = flight[:3] + (len(hello) - 2).to_bytes(2, "big") + hello[2:] + flight[5 + len(hello):]
        if dst.feed(first + rest[:3]) != rest[:3] or dst.consumed_in != len(first):
            problems.append(f"{dst.role} consumed beyond the first fragment or left it unread")
        if dst.send(b"early") != 0:
            problems.append(f"{dst.role} accepted application data with only a partial Hello")
        if dst.feed(rest[3:]) or dst.consumed_in != len(first) + len(rest):
            problems.append(f"{dst.role} did not consume the full flight")
    finished = cl.take_out()
    boundary = srv.consumed_in + len(finished)
    cl.send(REQ)
    srv.feed(finished + cl.take_out())
    d.close()
    if cl.complete_in != cl.consumed_in or srv.complete_in != boundary:
        problems.append("completion at the wrong record boundary")
    if srv.data != REQ or (cl.facts, srv.facts) != base["facts"]:
        problems.append("delivered data or completion facts differ from the baseline")
    return problems + cl.check_history(True) + srv.check_history(True)


def synthetic(steps):
    """A session with a given history, for testing check_history itself."""
    s = peers.Session(None, -1, "synthetic")
    s.steps = steps
    for _, _, acts in steps:
        for k, v in acts:
            if k == "complete":
                s.completes.append(v)
            elif k == "fail":
                s.fails.append(v)
            elif k == "close":
                s.closed = True
    return s


def checker_self_test():
    """check_history must reject each of these histories and accept the valid one."""
    W, C, F, X, D, E, N = ("write", 7), ("complete", ()), ("fail", 10), ("close", None), ("data", 5), ("eof", True), ("need", None)
    bad = {
        "completion and failure in one step": ([("net-input", 9, [C, F, W]), ("write-completed", 0, [X])], dict(completes=True, fail=10)),
        "AppData before completion": ([("net-input", 9, [D, C])], dict(completes=True)),
        "two completions": ([("net-input", 9, [C]), ("net-input", 9, [C])], dict(completes=True)),
        "an action after Close": ([("net-input", 9, [C]), ("app-close", 0, [W]), ("write-completed", 0, [X]), ("net-input", 9, [D])], dict(completes=True)),
        "AppData after Fail": ([("net-input", 9, [F, W]), ("net-input", 9, [D])], dict(completes=False, fail=10)),
        "Close before the alert is written": ([("net-input", 9, [F, W, X])], dict(completes=False, fail=10)),
        "two writes after Fail": ([("net-input", 9, [F, W]), ("write-completed", 0, [W, X])], dict(completes=False, fail=10)),
        "two AppEof": ([("net-input", 9, [C]), ("net-input", 9, [E]), ("net-eof", 0, [E])], dict(completes=True)),
        "no alert and Close only later": ([("net-input", 9, [F]), ("net-eof", 0, [X])], dict(completes=False, fail=10, alert_sent=False, closed=True)),
    }
    problems = []
    for name, (steps, kw) in bad.items():
        if not synthetic(steps).check_history(**kw):
            problems.append(f"accepted: {name}")
    good = [("net-input", 0, [N, W]), ("write-completed", 0, []), ("net-input", 9, [C]), ("net-input", 9, [D]),
            ("net-input", 9, [E]), ("app-close", 0, [W]), ("write-completed", 0, [X])]
    if synthetic(good).check_history(True, closed=True):
        problems.append("rejected a valid history")
    good_fail = [("net-input", 0, [N, W]), ("write-completed", 0, []), ("net-input", 9, [F, W]), ("write-completed", 0, [X])]
    if synthetic(good_fail).check_history(False, fail=10, alert_sent=True, closed=True):
        problems.append("rejected a valid failure history")
    record(f"check_history rejects {len(bad)} invalid histories and accepts 2 valid ones", problems)


def main():
    binary = sys.argv[1]
    seeds = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    checker_self_test()
    base = scenario(binary)
    bp = list(base["problems"])
    if base["data"] != (RESP, REQ) or base["eof"] != (True, True) or not all(base["facts"]):
        bp.append(f"baseline data/eof/facts wrong: eof {base['eof']}")
    record("baseline (fixed entropy, whole deliveries)", bp,
           f"client wrote {len(base['wire'][0])} bytes, server {len(base['wire'][1])}")
    record("both Hellos split across steps and client Finished followed by data in one delivery",
           handshake_prefix(binary, base))
    again = scenario(binary)
    record("fixed entropy replays byte for byte", same_as(base, again))

    for seed in range(seeds):
        record(f"segmentation seed {seed}", same_as(base, scenario(binary, chunker=random_chunker(random.Random(seed)))))
    for s in (1, 2, 3, 4, 6, 7, 8):
        what = f"record header cut {s} bytes in" if s < 5 else f"handshake header cut {s - 5} bytes in"
        record(f"every record's {what}", same_as(base, scenario(binary, chunker=header_split(s))))

    got = scenario(binary, ack=cycle(7, 1, 1000, None))
    record("partial writes (7, 1, 1000, rest)", same_as(base, got), f"{got['events']} write-completed events")
    got = scenario(binary, ack=cycle(0, 5, 0, None))
    record("zero progress every other write (0, 5, 0, rest)", same_as(base, got), f"{got['events']} write-completed events")

    # The dummy CCS, inside the window: deliveries are counted per direction.
    def ccs_inject(src, x):
        if not x:
            return x
        n = ccs_inject.count[src.role] = ccs_inject.count.get(src.role, 0) + 1
        if src.role == "server" and n == 1:
            # The ServerHello cut over two plaintext records with a CCS between the fragments,
            # and a CCS between the protected records of the flight.
            rs = peers.records(x)
            rec = lambda t, v, f: bytes([t]) + v + len(f).to_bytes(2, "big") + f  # noqa: E731
            t, v, sh = rs[0]
            return (CCS + CCS + rec(t, v, sh[:100]) + CCS + rec(t, v, sh[100:]) + rec(*rs[1])
                    + CCS + b"".join(rec(*r) for r in rs[2:]))
        if src.role == "client" and n == 2:  # the client's Finished
            return CCS + CCS + x
        return x
    ccs_inject.count = {}
    got = scenario(binary, inject=ccs_inject)
    record("dummy CCS dropped: twice before the ServerHello, between its two fragments, between protected records, "
           "twice before the client Finished", same_as(base, got), f"(deliveries {ccs_inject.count})")

    d, cl, srv = pair(binary)
    srv.feed(cl.take_out())
    cl.feed(bytes.fromhex("140303000102") + srv.take_out())
    d.close()
    record("CCS of value 02 refused", cl.check_history(False, fail=10, alert_sent=True, closed=True)
           + ["server: " + x for x in srv.check_history(False)], f"Fail({cl.fail})")

    for side in ("client", "server"):
        d, cl, srv = pair(binary)
        peers.relay_pair(cl, srv)
        target, other = (cl, srv) if side == "client" else (srv, cl)
        target.feed(CCS)
        d.close()
        record(f"CCS after the peer's Finished refused ({side})",
               target.check_history(True, fail=10, alert_sent=True, closed=True) + other.check_history(True),
               f"Fail({target.fail})")

    # Backpressure at the queue limit, with the transport stalled.
    d, cl, srv = pair(binary)
    peers.relay_pair(cl, srv)
    cl.ack = lambda n: 0
    before = len(cl.steps)
    c1 = cl.send(b"z" * 49809)
    acts1 = cl.steps[before][2]
    c2 = cl.send(b"z" * 49808)
    c3 = cl.send(b"!")
    cl.ack = None
    cl.pump()
    c4 = cl.send(b"!")
    cl.ack = None
    peers.relay_pair(cl, srv)
    d.close()
    p = cl.check_history(True) + srv.check_history(True)
    if (c1, c2, c3, c4) != (0, 49808, 0, 1) or acts1 or srv.data != b"z" * 49808 + b"!":
        p.append(f"consumed {c1}, {c2}, {c3}, {c4}; first refusal's actions {acts1}; server got {len(srv.data)} bytes")
    record("queue limit 49,920: 49,809 refused whole, 49,808 accepted, full queue refuses 1 byte until written", p,
           f"consumed {c1}, {c2}, {c3}, {c4}")

    # Failure with and without pending output: a plaintext handshake record in a protected epoch.
    plain = bytes.fromhex("160303000414000000")
    for pending in (True, False):
        d, cl, srv = pair(binary)
        peers.relay_pair(cl, srv)
        if pending:
            cl.ack = lambda n: 0
            cl.send(b"pending")
        cl.feed(plain)
        # Let the transport resume: nothing generated before the failure may be written now,
        # and no further event may produce an action.
        cl.ack = None
        written, steps = len(cl.wire_out), len(cl.steps)
        cl.pump()
        cl.net_eof()
        d.close()
        p = cl.check_history(True, fail=10, alert_sent=not pending, closed=True) + srv.check_history(True)
        if pending and (len(cl.wire_out) != written or any(a for _, _, a in cl.steps[steps:])):
            p.append(f"after the failure: {len(cl.wire_out) - written} more bytes written, steps {cl.steps[steps:]}")
        if not pending and not (cl.last_record_out()[0] == 23 and len(cl.last_record_out()[2]) == 19):
            p.append("the alert written is not a protected alert record")
        record(f"failure {'with' if pending else 'without'} pending output: alert {'withheld' if pending else 'written'}",
               p, f"Fail({cl.fail}), alert written {cl.alert_sent()}")

    # Closure before completion. (a) The client closes before any key: its close_notify is
    # plaintext and follows its ClientHello. The server reads both in one step; after the
    # ClientHello its read epoch is protected, so the plaintext alert record is
    # unexpected_message (§4.8), and with its flight generated and outstanding no alert is
    # sent (§5.5). The client, CloseSent before completion, Closes at once.
    d, cl, srv = pair(binary)
    cl.close_app()
    peers.relay_pair(cl, srv)
    sst, cst = d.ask(f"state {srv.id}").split(" "), d.ask(f"state {cl.id}").split(" ")
    d.close()
    p = cl.check_history(False, closed=True) + srv.check_history(False, fail=10, alert_sent=False, closed=True)
    if srv.wire_out:
        p.append(f"the server wrote {len(srv.wire_out)} bytes")
    # M6: the server refused the record at stage 1 (failure record:10); the client did not fail.
    if "failure:record:10" not in sst or "failure:-" not in cst:
        p.append(f"server state {sst}, client state {cst} (expected failure record:10 and -)")
    record("client AppClose before any key: client Closes; server refuses the plaintext close_notify (10), no alert",
           p, f"client closed {cl.closed}; server Fail({srv.fail}), wrote {len(srv.wire_out)} bytes")
    # (b) The client closes after the ServerHello: its close_notify is protected, and the
    # server, before completion, abandons the handshake in order: its queued flight, then its
    # own close_notify, then Close (§4.8).
    d, cl, srv = pair(binary)
    srv.feed(cl.take_out())
    flight = srv.take_out()
    sh_len = 5 + len(peers.records(flight)[0][2])
    cl.feed(flight[:sh_len])
    cl.close_app()
    srv.feed(cl.take_out())
    cl.feed(flight[sh_len:])
    peers.relay_pair(cl, srv)
    d.close()
    p = cl.check_history(False, closed=True) + srv.check_history(False, closed=True)
    last = srv.last_record_out()
    if not (last and last[0] == 23 and len(last[2]) == 19) or len(srv.wire_out) <= len(flight):
        p.append("the server did not write its flight and then a protected close_notify")
    record("client AppClose after the ServerHello: server abandons in order (flight, close_notify, Close)", p,
           f"client closed {cl.closed}; server wrote {len(srv.wire_out)} bytes, closed {srv.closed}")
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"], deterministic=b"events")
    srv.start()
    srv.close_app()
    cl = d.client(c["root"], deterministic=b"events")
    cl.start()
    peers.relay_pair(cl, srv)
    d.close()
    p = cl.check_history(False, closed=True) + srv.check_history(False, closed=True)
    record("server AppClose before the ClientHello: both abandon in order and Close", p,
           f"client closed {cl.closed}, server closed {srv.closed}")

    # A queued close_notify survives transport EOF before completion and drains (PLAN-D2 §4.8,
    # as amended): the client's ClientHello and close_notify stay unwritten, EOF arrives, then
    # the transport resumes.
    d = peers.Driver(binary)
    c = peers.chain()
    cl = d.client(c["root"], deterministic=b"events", ack=lambda n: 0)
    cl.start()
    cl.close_app()
    cl.net_eof()
    pending = len(cl.exposed)
    cl.ack = None
    cl.pump()
    d.close()
    p = cl.check_history(False, closed=True)
    if not cl.wire_out.endswith(bytes.fromhex("15030300020100")) or pending != len(cl.wire_out):
        p.append(f"wrote {len(cl.wire_out)} of {pending} exposed; tail {cl.wire_out[-7:].hex()}")
    record("queued close_notify before completion survives transport EOF and drains, then Close", p,
           f"{pending} bytes drained (ClientHello and plaintext close_notify), closed {cl.closed}")

    # Truncation.
    d, cl, srv = pair(binary)
    srv.feed(cl.take_out())
    flight = srv.take_out()
    cl.feed(flight[: len(flight) // 2])
    cl.net_eof()
    n = len(cl.steps)
    rest = cl.feed(flight[len(flight) // 2:])
    later = cl.steps[n:]
    cst = d.ask(f"state {cl.id}").split(" ")
    d.close()
    p = cl.check_history(False, fail=0, alert_sent=False, closed=True) + srv.check_history(False)
    # M6: the transport's EOF decided it (failure eof:0).
    if "failure:eof:0" not in cst:
        p.append(f"client state {cst} (expected failure eof:0)")
    if any(c != 0 or acts for _, c, acts in later):
        p.append(f"later input: {later}")
    record("EOF mid-flight: client fails, no alert, no completion; later input not consumed", p,
           f"Fail({cl.fail}); later steps {[(c, a) for _, c, a in later]}; {len(rest)} bytes left unconsumed")

    bad = [r for r in RESULTS if not r[1]]
    print(f"engine_events: {len(RESULTS) - len(bad)} of {len(RESULTS)} cases as expected")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
