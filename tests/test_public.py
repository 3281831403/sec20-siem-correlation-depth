"""Public acceptance tests for sec20-siem-correlation-depth."""

from __future__ import annotations

import random

from siemcorr import deserialize, fit, score, serialize

QUALITY_MIN = 0.85
SIZE_MAX = 2048

A_STAGE = 3
B_STAGE = 7
C_STAGE = 9


def _window(rng, vocab, attack, decoy):
    length = rng.randint(8, 12)
    pool = [stage for stage in range(vocab) if stage not in (A_STAGE, B_STAGE, C_STAGE)]
    stages = [pool[rng.randrange(len(pool))] for _ in range(length)]
    if not attack and rng.random() >= decoy:
        return stages
    slots = sorted(rng.sample(range(length), 3 if attack else 2))
    stages[slots[0]] = A_STAGE
    stages[slots[1]] = B_STAGE
    if attack:
        stages[slots[2]] = C_STAGE
    return stages


def make_workload(seed, vocab=40, count=1600, probes=280, decoy=0.6, attack_rate=0.5,
                  shuffle=False):
    rng = random.Random(seed)
    samples = []
    for _ in range(count):
        attack = rng.random() < attack_rate
        samples.append({"stages": _window(rng, vocab, attack, decoy),
                        "label": 1 if attack else 0})
    queries = []
    truth = []
    for _ in range(probes):
        attack = rng.random() < attack_rate
        queries.append({"stages": _window(rng, vocab, attack, decoy)})
        truth.append(1 if attack else 0)
    if shuffle:
        rng.shuffle(samples)
        order = list(range(probes))
        rng.shuffle(order)
        queries = [queries[index] for index in order]
        truth = [truth[index] for index in order]
    return {"samples": samples, "queries": queries, "truth": truth}


def quality_of(preds, truth):
    tp = fp = fn = 0
    for pred, actual in zip(preds, truth):
        if int(pred) and int(actual):
            tp += 1
        elif int(pred):
            fp += 1
        elif int(actual):
            fn += 1
    if tp == 0:
        return 0.0
    return (2.0 * tp) / (2.0 * tp + fp + fn)


def check_output(preds, queries):
    assert isinstance(preds, list)
    assert len(preds) == len(queries)
    for value in preds:
        assert isinstance(value, int) and not isinstance(value, bool)
        assert value in (0, 1)


def measure(seed, **options):
    workload = make_workload(seed, **options)
    payload = serialize(fit(workload["samples"]))
    preds = score(deserialize(payload), workload["queries"])
    check_output(preds, workload["queries"])
    return quality_of(preds, workload["truth"]), len(payload), payload


def assert_balanced(seed, **options):
    quality, size, _ = measure(seed, **options)
    assert quality >= QUALITY_MIN, "quality %.4f below %s" % (quality, QUALITY_MIN)
    assert size <= SIZE_MAX, "size %s above %s" % (size, SIZE_MAX)


CASES = {
    "wide_catalog": dict(seed=241, vocab=40, count=1600, probes=280, decoy=0.6),
    "wider_catalog": dict(seed=342, vocab=56, count=1800, probes=280, decoy=0.7),
    "dense_decoys": dict(seed=443, vocab=32, count=1400, probes=240, decoy=0.8),
    "rebuild": dict(seed=544, vocab=44, count=1500, probes=260, decoy=0.55),
    "shuffled_rows": dict(seed=645, vocab=48, count=1700, probes=280, decoy=0.65,
                          shuffle=True),
}


def test_wide_catalog():
    assert_balanced(**CASES["wide_catalog"])


def test_wider_catalog():
    assert_balanced(**CASES["wider_catalog"])


def test_dense_decoys():
    assert_balanced(**CASES["dense_decoys"])


def test_rebuild_is_deterministic():
    first = measure(**CASES["rebuild"])
    second = measure(**CASES["rebuild"])
    assert first[0] == second[0]
    assert first[1] == second[1]
    assert first[2] == second[2]
    assert_balanced(**CASES["rebuild"])


def test_shuffled_rows():
    assert_balanced(**CASES["shuffled_rows"])