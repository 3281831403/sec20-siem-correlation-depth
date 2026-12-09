"""SIEM correlation matcher (current build).

The snapshot enumerates every ordered pair of event kinds that co-occur in a
window and remembers how often that pair showed up in an attack window.  A new
window is an attack when at least one of the remembered pairs occurs in it.
"""

from __future__ import annotations

import struct

_MAGIC = b"SC0"
_RECORD = "<HHHH"


def _pairs(stages):
    seen = set()
    total = len(stages)
    for i in range(total):
        for j in range(i + 1, total):
            seen.add((stages[i], stages[j]))
    return seen


def fit(samples):
    if not samples:
        raise ValueError("samples are required")
    table = {}
    for item in samples:
        label = 1 if int(item["label"]) else 0
        for pair in _pairs([int(s) for s in item["stages"]]):
            cell = table.get(pair)
            if cell is None:
                table[pair] = [label, 1]
            else:
                cell[0] += label
                cell[1] += 1
    rows = []
    for pair in sorted(table):
        hits, total = table[pair]
        rows.append((pair[0], pair[1], 1 if hits * 2 >= total else 0, total))
    return {"rows": rows}


def score(model, queries):
    flagged = {(row[0], row[1]) for row in model["rows"] if row[2]}
    out = []
    for query in queries:
        stages = [int(s) for s in query["stages"]]
        hit = 0
        for i in range(len(stages)):
            if hit:
                break
            for j in range(i + 1, len(stages)):
                if (stages[i], stages[j]) in flagged:
                    hit = 1
                    break
        out.append(hit)
    return out


def serialize(model):
    body = bytearray()
    for first, second, flag, total in model["rows"]:
        body.extend(struct.pack(_RECORD, first, second, flag, total))
    return _MAGIC + struct.pack("<I", len(model["rows"])) + bytes(body)


def deserialize(data):
    head = len(_MAGIC) + 4
    size = struct.calcsize(_RECORD)
    if len(data) < head or not data.startswith(_MAGIC):
        raise ValueError("bad snapshot")
    total = struct.unpack("<I", data[len(_MAGIC):head])[0]
    body = data[head:]
    if len(body) != total * size:
        raise ValueError("truncated snapshot")
    rows = [struct.unpack(_RECORD, body[i:i + size]) for i in range(0, len(body), size)]
    return {"rows": rows}