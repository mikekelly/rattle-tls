"""Runs the tlscli driver: one request per line in, one answer per line out.

Adapted from rattle-sha2's tests/driver.py (MIT, Copyright (c) 2026 Mike Kelly)."""

import subprocess


def run(binary, lines):
    """Sends the lines, and returns the exit status and the lines printed."""
    proc = subprocess.run([binary], input="".join(line + "\n" for line in lines),
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout.splitlines()


def run_bytes(binary, data):
    """Sends raw bytes, and returns the exit status and the lines printed."""
    proc = subprocess.run([binary], input=data, capture_output=True)
    return proc.returncode, proc.stdout.decode().splitlines()


def answers(binary, lines):
    """Answers to well-formed requests: one line each, and exit status 0."""
    status, out = run(binary, lines)
    if status != 0:
        raise SystemExit(f"FAIL: the driver exited with status {status} on well-formed input "
                         f"(answered {len(out)} of {len(lines)}; next: {lines[len(out)][:120] if len(out) < len(lines) else ''})")
    if len(out) != len(lines):
        raise SystemExit(f"FAIL: {len(lines)} requests but {len(out)} answers")
    return out


def hx(data):
    """Bytes as the protocol's hex, `-` for none."""
    return data.hex() if data else "-"


def unhx(text):
    """The protocol's hex back to bytes."""
    return b"" if text == "-" else bytes.fromhex(text)


def check(name, lines, wanted, out, labels):
    """Compares answers with wanted ones; prints a summary, exits 1 at any mismatch."""
    if not len(lines) == len(wanted) == len(out) == len(labels):
        raise SystemExit(f"FAIL: {len(lines)} requests, {len(wanted)} answers wanted, "
                         f"{len(out)} given, {len(labels)} labels")
    bad = [(label, line, w, o) for label, line, w, o in zip(labels, lines, wanted, out) if w != o]
    for label, line, w, o in bad[:10]:
        print(f"FAIL {label}: {line[:100]}\n  want {w[:140]}\n  got  {o[:140]}")
    print(f"{name}: {len(lines) - len(bad)} of {len(lines)} requests agree")
    if bad:
        raise SystemExit(1)
    return len(lines)
