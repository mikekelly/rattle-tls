"""A real TLS_AES_256_GCM_SHA384 session, recorded by OpenSSL, through tlscli.

    python3 -I tests/illustrated.py bazel-bin/cli/tlscli

The session is The Illustrated TLS 1.3 Connection (https://tls13.xargs.org, Michael Driscoll,
github.com/syncsynchalt/illustrated-tls13 at commit 67adca03a49e, MIT; testdata/illustrated-tls13
has its records, its keylog and its licence). Its group is X25519, so its shared secret is 32
bytes; the hybrid group's 64-byte secrets are exercised by tests/differential.py.

From the shared secret and the transcript (hashed here with Python's hashlib), the driver's
`schedule` must give the published handshake secret, and the client and server handshake and
application traffic secrets and the exporter secret of OpenSSL's keylog; `traffic` the
published keys and IVs; `open-records` must open every protected record of the session, in
order, from sequence number 0 under each key, to the published plaintexts; `seal-records` must
give back the session's records byte for byte; `finished` the verify_data of both Finished
messages. Values typed from the published page are marked as such.
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from driver import answers, check, hx  # noqa: E402

DATA = os.path.join(HERE, "..", "testdata", "illustrated-tls13")

# Typed from https://tls13.xargs.org ("Server Handshake Keys Calc" and the following steps).
SHARED = "df4a291baa1eb7cfa6934b29b474baad2697e29f1f920dcc77c8a0a088447624"
HELLO_HASH = ("e05f64fcd082bdb0dce473adf669c2769f257a1c75a51b7887468b5e0e7a7de4"
              "f4d34555112077f16e079019d5a845bd")
HANDSHAKE_SECRET = ("bdbbe8757494bef20de932598294ea65b5e6bf6dc5c02a960a2de2eaa9b07c92"
                    "9078d2caa0936231c38d1725f179d299")
HANDSHAKE_HASH = ("fa6800169a6baac19159524fa7b9721b41be3c9db6f3f93fa5ff7e3db3ece204"
                  "d2b456c51046e40ec5312c55a86126f5")
KEYS = {  # secret name: (key, iv), typed from the page
    "SERVER_HANDSHAKE_TRAFFIC_SECRET": ("9f13575ce3f8cfc1df64a77ceaffe89700b492ad31b4fab01c4792be1b266b7f",
                                        "9563bc8b590f671f488d2da3"),
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET": ("1135b4826a9a70257e5a391ad93093dfd7c4214812f493b3e3daae1eb2b1ac69",
                                        "4256d2e0e88babdd05eb2f27"),
    "SERVER_TRAFFIC_SECRET_0": ("01f78623f17e3edcc09e944027ba3218d57c8e0db93cd3ac419309274700ac27",
                                "196a750b0c5049c0cc51a541"),
    "CLIENT_TRAFFIC_SECRET_0": ("de2f4c7672723a692319873e5c227606691a32d1c59d8b9f51dbb9352e9ca9cc",
                                "bb007956f474b25de902432f"),
}
# Protected records under each secret, in sequence order, with their plaintext files
# (TLSInnerPlaintext: content, then the type byte; OpenSSL sent no padding).
RECORDS = {
    "SERVER_HANDSHAKE_TRAFFIC_SECRET": [("serverencextensions", "serverextensions"),
                                        ("serverenccert", "servercert"),
                                        ("serverenccertverify", "servercertverify"),
                                        ("serverencfinished", "serverfinished")],
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET": [("clientencfinished", "clientfinished")],
    "SERVER_TRAFFIC_SECRET_0": [("serverencticket1", "serverticket1"),
                                ("serverencticket2", "serverticket2"),
                                ("serverencdata", "serverdata")],
    "CLIENT_TRAFFIC_SECRET_0": [("clientencdata", "clientdata")],
}


def cap(name):
    with open(os.path.join(DATA, "caps", name), "rb") as f:
        return f.read()


def keylog():
    out = {}
    with open(os.path.join(DATA, "keylog.txt")) as f:
        for line in f:
            label, _random, secret = line.split()
            out[label] = secret
    return out


def main():
    binary = sys.argv[1]
    log = keylog()
    ch, sh = cap("clienthello")[5:], cap("serverhello")[5:]
    inner = lambda name: cap(name)[:-1]  # noqa: E731  the handshake message, without its type byte
    assert hashlib.sha384(ch + sh).hexdigest() == HELLO_HASH, "the hello hash"
    to_cv = ch + sh + inner("serverextensions") + inner("servercert")
    to_sfin = to_cv + inner("servercertverify")
    to_cfin = to_sfin + inner("serverfinished")
    assert hashlib.sha384(to_cfin).hexdigest() == HANDSHAKE_HASH, "the handshake hash"
    fin_hash = hashlib.sha384(to_cfin).hexdigest()  # ClientHello ... server Finished

    lines, wanted, labels = [], [], []
    lines.append(f"schedule {SHARED} {HELLO_HASH} {fin_hash}")
    # early, handshake, c hs, s hs, main, c ap, s ap, exp master; early and main are checked
    # only through what follows from them.
    labels.append("schedule")
    wanted.append(None)

    for name, (key, iv) in KEYS.items():
        lines.append(f"traffic {log[name]}")
        wanted.append(f"{key} {iv}")
        labels.append(f"traffic {name}")
        recs = RECORDS[name]
        lines.append(f"open-records {key} {iv} " + ",".join(cap(e).hex() for e, _ in recs))
        wanted.append(" ".join(f"{cap(p)[-1]}:{hx(cap(p)[:-1])}" for _, p in recs))
        labels.append(f"open {name}")
        lines.append(f"seal-records {key} {iv} " + ",".join(f"{cap(p)[-1]}:{hx(cap(p)[:-1])}:0" for _, p in recs))
        wanted.append(" ".join(cap(e).hex() for e, _ in recs))
        labels.append(f"seal {name}")

    sfin = hashlib.sha384(to_sfin).hexdigest()
    lines.append(f"finished {log['SERVER_HANDSHAKE_TRAFFIC_SECRET']} {sfin}")
    labels.append("server Finished")
    wanted.append(None)
    lines.append(f"finished {log['CLIENT_HANDSHAKE_TRAFFIC_SECRET']} {fin_hash}")
    labels.append("client Finished")
    wanted.append(None)

    out = answers(binary, lines)
    sched = out[0].split()
    if len(sched) != 8:
        raise SystemExit(f"FAIL: schedule gave {len(sched)} fields")
    _early, hs, c_hs, s_hs, _main, c_ap, s_ap, exp = sched
    wanted[0] = " ".join([sched[0], HANDSHAKE_SECRET, log["CLIENT_HANDSHAKE_TRAFFIC_SECRET"],
                          log["SERVER_HANDSHAKE_TRAFFIC_SECRET"], sched[4],
                          log["CLIENT_TRAFFIC_SECRET_0"], log["SERVER_TRAFFIC_SECRET_0"],
                          log["EXPORTER_SECRET"]])
    # The Finished answers are `FINISHED_KEY VERIFY_DATA`; the key is not published, so it is
    # taken from the answer and the verify_data compared with the message's body.
    wanted[-2] = out[-2].split()[0] + " " + cap("serverfinished")[4:-1].hex()
    wanted[-1] = out[-1].split()[0] + " " + cap("clientfinished")[4:-1].hex()
    check("illustrated", lines, wanted, out, labels)
    nrec = sum(len(r) for r in RECORDS.values())
    print(f"illustrated: schedule (6 secrets), 4 traffic keys and IVs, {nrec} records opened and "
          f"{nrec} resealed byte for byte, 2 Finished values")


if __name__ == "__main__":
    main()
