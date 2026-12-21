# D2 planted bugs and executable checks made by the lead

Each was applied alone and reverted; source files restored byte for byte (`cp` of the original
and `cmp`). Diagnostics as the build or test printed them.

## The test helper (20 December, re-review finding 1)

`tests/peers.py` with the exposure revocation removed (a copy in a scratch directory, never in
the repository): the `fail:` arm's `self.exposed = b""` deleted, the `close` arm's
`self.exposed = b""` deleted, and `while self.exposed and not self.closed:` → `while
self.exposed:`. `engine_events.py` on that copy:

```
FAIL failure with pending output: alert withheld Fail(10), alert written False
     problems: ['step 6: Close with 29 bytes exposed', "after the failure: 29 more bytes written, steps [('write-completed', 0, []), ('net-eof', 0, [])]"]
engine_events: 31 of 32 cases as expected
```

## The seal-budget KATs (`tls/engine/spec/lemmas/Budget.antt`)

Replaced `        × (alert_room (Some (state k iv 16777215 false)) ≡ false)` by
`        × (alert_room (Some (state k iv 16777215 false)) ≡ true)`; `//tls/engine/spec:tls_engine_spec`:

```
error: as printed, the two types differ only where one has `true` (expected), right after `alert_room (Some (state k iv 16777215 false)) ≡`
39 | kat-alert-room k iv = (refl, refl, refl, refl)
```

## `Client::new`'s contract (CR-8 follow-up)

Replaced `            (result.e.conn.complete ≡ false) × (specs.mlog_id result.e.m ≡ log.id)` by
`            (result.e.conn.complete ≡ true) × (specs.mlog_id result.e.m ≡ log.id)` in
`tls/engine/src/lib.rt`; `//tls/engine:tls_engine`:

```
error: `impl-Client-new` has goals that its tactic doesn't prove
    goal returns-clause-start, line 1650 : ⟦(result.e.conn.complete ≡ true) × (specs.mlog_id result.e.m ≡ log.id) × (specs.mlog_start result.e.m ≡ length log.entries)⟧ …
```

## The exported run lemmas (`tls/engine/lemmas/Run.antt`)

Replaced `    → hcs (emittedc pre) ≡ 1` (`client-no-early-appdata`'s conclusion) by
`    → hcs (emittedc pre) ≡ 2`; `//tls/engine:tls_engine`:

```
error: list a lemma about the terms that it did not look into — `grind` found no proof.
   --> tls/engine/lemmas/Run.antt:208:5
    |
208 |     grind (client-at-most-once false pre os.0, lt)
```

## Executable checks on a planted driver

The D2 plants whose "Tests" column in the plant table (`docs/plants/README.md`) names a suite were run on a driver built from the
planted source in a disposable copy (H4's reports in `D2-records.md`: P11's two drivers,
`e2bfb01d…` and `20e7e21d…`, passed `handshakes.py` 12/12 and `matrix.py` 35/35, hence *neither*).
