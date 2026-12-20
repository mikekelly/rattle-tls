"""Reads NIST CAVP .rsp files out of the zips in testdata/cavp.

Adapted from rattle-sha2's tools/nist.py (MIT, Copyright (c) 2026 Mike Kelly): records may
carry a bare flag line (FAIL in gcmDecrypt*.rsp), kept as a key with an empty value, and a
section header like [ENCRYPT] with no `=` starts a new section."""

import os
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ZIPS = [os.path.join(HERE, "..", "testdata", "cavp", name)
        for name in ("gcmtestvectors.zip", "KAT_AES.zip", "aesmct.zip")]


def rsp(name):
    """Yields each record of one .rsp file as a dict, with the section headers, such as
    [Keylen = 256] or [ENCRYPT], merged in."""
    for path in ZIPS:
        with zipfile.ZipFile(path) as z:
            found = [n for n in z.namelist() if n == name or n.endswith("/" + name)]
            if found:
                text = z.read(found[0]).decode()
                break
    else:
        raise FileNotFoundError(name)
    header, record = {}, {}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            continue
        if line.startswith("["):
            if record:
                yield {**header, **record}
                record = {}
            inner = line[1:-1]
            if "=" in inner:
                key, value = inner.split("=", 1)
                header[key.strip()] = value.strip()
            else:
                header["section"] = inner.strip()
        elif "=" in line:
            key, value = line.split("=", 1)
            if key.strip() == "COUNT" and record:
                yield {**header, **record}
                record = {}
            record[key.strip()] = value.strip()
        elif line:
            record[line] = ""
        elif record:
            yield {**header, **record}
            record = {}
    if record:
        yield {**header, **record}
