# Handshake message and completion mutations

The focused checker rejected all four changes on disposable copies of the
engine sources at `0d2f9d0` in the generated `tls_engine.dev` runfiles.
Each trial used one replacement from `tools/plants.py` and exited 1.
The original sources passed the [full build verdict and test suite](../TESTING.md).

To repeat a trial, use the script containing these four plants and a
disposable linked checkout with the same engine sources.
Use `client_message` for `MATCH-client`, `server_message` for `MATCH-role`
and `MATCH-server`, and `impl-Client-step` for `MATCH-run`.

```sh
PLANT_JOBS=1 PLANT_ONLY=client_message python3 -I tools/plants.py /path/to/disposable /tmp/match-client.md MATCH-client
```

## MATCH-role

A server completion reports the client role in `tls/engine/src/lib.rt`.

Replace

```
                role: TlsRole::Server,
```

with

```
                role: TlsRole::Client,
```

Both `server_message-returns-in-AwaitClientFinished-clause-hist` and
`server_message-returns-in-AwaitClientFinished-clause-wire` require the server role.

```
error: expected type `TlsRole-make-Client {𝓁} ≡ Server`, but this has type `TlsRole-make-Client {𝓁} ≡ TlsRole-make-Client {𝓁}` — both types are shown computed, as a hole's goal is
    --> tls/engine/proofs/Lib.antt:1460:32
     |
1460 |          rw (sn, al) r.6, r.7, refl))
     |                                ^^^^
```

## MATCH-client

The client witness swaps Certificate and CertificateVerify in `tls/engine/specs/Lib.antt`.

Replace

```
(true, w.ee), (true, w.cert), (true, w.cv), (true, w.sfin)
```

with

```
(true, w.ee), (true, w.cv), (true, w.cert), (true, w.sfin)
```

In `client_message-returns-in-AwaitFinished-clause-wire`, the segments carried
through CertificateVerify no longer agree with `client_segments`.

```
error: as printed, the two types first differ where one has `Path` (expected), at the start, and the other has `◌++◌ {A = Seg} ((true, (subst (λ ph. CTrack known.args.c.old ph xs) known.in-AwaitFinished.is t…[328 bytes]….now) ∷ (false, known.finished_message-fin.result) ∷ [])`
    --> tls/engine/proofs/Lib.antt:1643:21
     |
1643 |              rw u.1 refl, refl, refl, u.0.4, refl, refl, refl))))
     |                     ^^^^
```

## MATCH-server

The server witness counts its own Finished as received in `tls/engine/specs/Lib.antt`.

Replace

```
server_segments w = server_flight w ++ [ (true, w.cfin) ]
```

with

```
server_segments w = server_flight w ++ [ (true, w.sfin), (true, w.cfin) ]
```

In `server_message-returns-in-AwaitClientFinished-clause-wire`, the last message
no longer matches the suffix in `server_segments`.

```
error: as printed, the two types differ only where one has `(true, (coe 0 1 (i. STrack known.args.s.old (known.in-AwaitClientFinished.is i) xs) tr).0.0.ch) ∷ …[584 bytes]…s i) xs) tr).0.0.sfin) ∷ (true, known.args.msg.now) ∷ []`
    --> tls/engine/proofs/Lib.antt:1721:21
     |
1721 |              rw u.1 refl, refl, refl, r.4, r.5, refl))))
     |                     ^^^^
```

## MATCH-run

The history counts offered but unconsumed network bytes in `tls/engine/lemmas/Wire.antt`.

Replace

```
trace-input (s ∷ ss) = take s.1 (evbytes s.0) ++ trace-input ss
```

with

```
trace-input (s ∷ ss) = evbytes s.0 ++ trace-input ss
```

In `trace-run`, the input described by `trace-input` no longer agrees with the
consumed prefix in `EvTrace`.

```
error: `rw`: no occurrence of the path's left endpoint in the goal. […]
   --> tls/engine/lemmas/Wire.antt:429:5
    |
429 |     rw (h.6.0, h.6.1, h.6.2, append-nil (take s.1 (evbytes s.0)), append-nil s.5) (h.0 run h.1 nc h.2 h.3)
    |     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
```
