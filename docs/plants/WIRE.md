# HIST handshake input mutations

The checked sources were at `ced2592a1392540fcd449dc16a9484cd7f585ac1`.
`tools/plants.py` applied one change at a time in the isolated linked checkout, restored
the file and checked its SHA-256 after each trial. The diagnostics below come from the
focused Rattle checker. These trials give no build verdict. [TESTING.md](../TESTING.md)
records the full verdict and tests for the intact sources.

To reproduce, use a disposable linked checkout of that revision. Run these commands
from the repository root with `wt` set to the path of that checkout.

```sh
export PLANT_JOBS=1
PLANT_ONLY=impl-Engine-step python3 -I tools/plants.py "$wt" run.md WIRE-run
PLANT_ONLY=impl-Client-new python3 -I tools/plants.py "$wt" start.md WIRE-start
PLANT_ONLY=impl-Engine-step python3 -I tools/plants.py "$wt" held.md WIRE-held
```

## WIRE-run

The run counts all offered input, including the unconsumed suffix

- Source file `tls/engine/lemmas/Wire.antt` (SHA-256 e21725e07d181844… before and after)
- Checked with `tools/b run --jobs=1 //tls/engine:tls_engine.dev -- --only impl-Engine-step`
- Result was **trial refused (10 s)**

Original text

```
consumed-wire (s ∷ ss) = take s.1 (evbytes s.0) ++ consumed-wire ss
```

Replacement

```
consumed-wire (s ∷ ss) = evbytes s.0 ++ consumed-wire ss
```

Diagnostic

```
error: computed as far as they go, the two types differ only where one has `evbytes s.0` (expected) and the other has `take s.1 (evbytes s.0)` (found)
   --> tls/engine/lemmas/Wire.antt:263:5
      as printed, the two types differ only where one has `consumed-wire (s ∷ ss)` (expected), right after `WireBytes c0 m0 rs0 cf mf rsf (bytes ++`
      expected type `WireBytes c0 m0 rs0 cf mf rsf (bytes ++ consumed-wire (s ∷ ss))`, but this has type `WireBytes c0 m0 rs0 cf mf rsf (bytes ++ (take s.1 (evbytes s.0) ++ consumed-wire ss))`
```

## WIRE-start

The client's initial reassembly buffer is claimed to hold a byte

- Source file `tls/engine/src/lib.rt` (SHA-256 b415a777f6389dbd… before and after)
- Checked with `tools/b run --jobs=1 //tls/engine:tls_engine.dev -- --only impl-Client-new`
- Result was **trial refused (13 s)**

Original text

```
(specs.mphase result.e.m ≡ acc.AwaitServerHello) × (result.e.reasm ≡ [])
```

Replacement

```
(specs.mphase result.e.m ≡ acc.AwaitServerHello) × (result.e.reasm ≡ [ 0 ])
```

Diagnostic

```
error: `impl-Client-new` has goals that its tactic doesn't prove
    --> tls/engine/src/lib.rt:2079:5
      ranges : { cfg-expected-facts : vec-Vec-facts ℕ alloc-Global-Value target (λ item. item < (2 ^ 8)) (λ item. NoFact) args.cfg.expected; e-random-length : length args.e.random ≡ 32; e-random-items : EachItem ℕ (λ item. item < (2 ^ 8)) args.e.random; e-mlkem_seed-length : length args.e.mlkem_seed ≡ 64; e-mlkem_seed-items : EachItem ℕ (λ item. item < (2 ^ 8)) args.e.mlkem_seed; e-x25519-length : length args.e.x25519 ≡ 32; e-x25519-items : EachItem ℕ (λ item. item < (2 ^ 8)) args.e.x25519; }
        as_slice : { result : slice-RefSlice-Value ℕ; ensures : { value : ⟦result.now ≡ self.now⟧ where self = { now = args.cfg.expected; }, result = as_slice.result; }; range-length : (2 * (length as_slice.result.now)) < (address_space target); range-items : EachItem ℕ (λ item. item < (2 ^ 8)) as_slice.result.now; }
    goal returns-clause-wire_start, line 2144 : ⟦(specs.mphase result.e.m ≡ acc.AwaitServerHello) × (result.e.reasm ≡ [ 0 ]) × (result.e.conn.read ≡ None)⟧ where e = args.e, result = { e = { conn = if-log_start-ne0.conn; reasm = new-2.result; m = Machine-make-C { phase = Phase-make-AwaitServerHello; log = args.log; log_id = id-log_id.result; log_start = len-log_start.result; th = if-log_start-ne0.th; cfg = args.cfg; private = client_share-kex.result.private; hs = option-Option-make-None HandshakeSecrets-Value; peer = option-Option-make-None ValidatedPeer-Value; peer_key = new-3.result; validated = false; validated_at = 0; cv_index = 0; version = 0; suite = 0; group = 0; cv_scheme = 0; cert_scheme = 0; alpn = new-4.result; app = option-Option-make-None AppSecrets-Value; refused = option-Option-make-None ValidationError-Value; }; report = report.result; failure = option-Option-make-None Failure-Value; rx = 0; tx = 0; }; }
    if a goal is false, fix the code, its contract or an invariant
    otherwise answer each goal in proofs/, like this:
      pub impl-Client-new-returns-clause-wire_start {𝓁} : impl-Client-new-returns-clause-wire_start-goal {𝓁}
```

## WIRE-held

The engine discards held handshake bytes at the end of each step

- Source file `tls/engine/src/lib.rt` (SHA-256 b415a777f6389dbd… before and after)
- Checked with `tools/b run --jobs=1 //tls/engine:tls_engine.dev -- --only impl-Engine-step`
- Result was **trial refused (10 s)**

Original text

```
        self.end();
        let n = app_bytes(actions.as_slice());
```

Replacement

```
        self.end();
        self.reasm = Reassembler::new();
        let n = app_bytes(actions.as_slice());
```

Diagnostic

```
error: `rw`: no occurrence of the path's left endpoint in the goal. Write the family yourself and transport, `subst (λ x. …) (sym e) t`. The search is in what the goal computes to. A call of which no clause has fired shows only its arguments, unless the list names its definition, as in `rw (e, d) t`. Looked for `known.borrow-end.new.reasm` in the goal `(x : List Seg) × mth known.borrow-event-2.new.m ≡ mth known.borrow-start.new.m ++ allof x × known.borrow-start.new.reasm ++ (known.event-consumed.ensures.wire (coe 1 0 (i. running (known.start-actions.ensures.quietd.1 i) ≡ true) r0) (coe 1 0 (i. (known.start-actions.ensures.quietd.1 i).complete ≡ false) cp) (coe 1 0 (i. mphase (known.start-actions.ensures.quietd.2 i) ≡ Connected → ⊥) nc) (known.finish.ensures.quietd.2 (λ i. hcom 0 1 (r3 i) [ i = 0 ↦ x'. elim (known.end.ensures.once x').status as (λ x''. Bool) [ SRunning ↦ true | SFailed ↦ false | SClosed ↦ false ] | i = 1 ↦ x'. true ])).1 (known.finish.ensures.wmono.0 (λ i. hcom 0 1 (wo3 i) [ i = 0 ↦ x'. elim (known.end.ensures.once x').wside as (λ x''. Bool) [ WOpen ↦ true | WCloseQueued ↦ false | WCloseSent ↦ false ] | i = 1 ↦ x'. true ]))).2 ≡ rcvof x ++ known.new-reasm.result × (elim known.borrow-start.new.m as (λ x'. Type 0) [ C field-0 ↦ (x' : List ℕ) × allof x ≡ rcvof x ++ x' × (known.borrow-end.new.conn.complete ≡ false → x' ≡ []) | S field-0 ↦ ⊤ ])`
    --> tls/engine/proofs/Lib.antt:1725:10
```
