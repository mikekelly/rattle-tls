# Outbound handshake checks

The generated `tls_engine.dev` checker ran on disposable copies of the
engine sources at `c80d9e9`, with `--only PREFIX --no-callees` and one
replacement from [tools/plants.py](../../tools/plants.py) per trial.
All five trials in the table exited 1 with proof diagnostics.
The [full build and tests](../TESTING.md#build-record-and-driver-hashes)
use the unmodified sources. These trials check that the corresponding
proofs depend on the indicated facts.

| Plant | Function prefix | Change | Where the proof fails |
|---|---|---|---|
| `FLIGHT-hello` | `impl-Client-new` | Frame the ClientHello with legacy version 0x0303. | The constructor can no longer establish `returns-clause-outbound`, which requires the queue to begin with the 0x0301 framing. |
| `FLIGHT-epoch` | `client_message` | Attribute the client Finished records to the server handshake epoch. | The client's `AwaitFinished` wire proof supplies the fresh client key and IV. |
| `FLIGHT-condition` | `server_message` | Require CCS for an empty session id and omit it for a nonempty id. | The `AwaitClientHello` wire proof obtains the opposite condition from `accept_ccs_if`. |
| `FLIGHT-server` | `accept_flight` | Queue CertificateVerify in place of Certificate. | `returns-clause-flight` requires `SealsFour` for the actual four messages in order. |
| `FLIGHT-written` | `impl-Engine-event` | Count the entire queue as written on each acknowledgement. | The output expression in `returns-in-NetWriteCompleted-clause-wire` differs from the acknowledged prefix supplied by `completed`. |

At `c80d9e9` the diagnostics point to `tls/engine/src/lib.rt` lines 2199
and 1593 for the constructor and four-message acceptance goals. In
`tls/engine/proofs/Lib.antt`, the changed client epoch failed at the
`seals-prepend` application on line 1675. The reversed CCS test produced
a mismatch between `eqb` and `ltb` at line 1741. The altered write history
expected the entire queue where the step gave `take k` at line 1948.

For a repeat with callees included, use the script containing the five
plants with a disposable linked checkout of the same engine sources.
Substitute the corresponding prefix and plant ID from the table.

```sh
PLANT_JOBS=1 PLANT_ONLY=impl-Client-new python3 -I tools/plants.py /path/to/disposable /tmp/flight-hello.md FLIGHT-hello
```

Two exploratory changes were inconclusive. Changing the client's Finished
content type from 22 to 23 exhausted `grind`'s default step budget. Reversing
the CCS condition at the call site reached its default case split depth.
The table excludes both trials. The witness checks use the unchanged prover
settings.
