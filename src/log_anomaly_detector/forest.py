"""Isolation forest written from scratch (Liu, Ting and Zhou, 2008)."""
from __future__ import annotations

import math
import random


def average_path(n: int) -> float:
    """Expected depth of an unsuccessful search in a binary tree with n nodes."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2 * (math.log(n - 1) + 0.5772156649) - 2 * (n - 1) / n


class IsolationForest:
    """Points that need few random cuts to be alone are unusual."""

    def __init__(self, trees=120, sample=256, seed=0):
        self.n_trees, self.sample, self.seed = trees, sample, seed
        self.trees, self.norm = [], 1.0

    def fit(self, rows: list[list[float]]):
        if not rows:
            raise ValueError("no data to learn from")
        rng = random.Random(self.seed)
        size = min(self.sample, len(rows))
        limit = math.ceil(math.log2(max(size, 2)))
        self.norm = average_path(size) or 1.0
        self.trees = [self._grow(rng.sample(rows, size), 0, limit, rng) for _ in range(self.n_trees)]
        return self

    def _grow(self, rows, depth, limit, rng):
        if depth >= limit or len(rows) <= 1:
            return len(rows)
        options = [(i, min(c), max(c)) for i, c in enumerate(zip(*rows)) if min(c) < max(c)]
        if not options:
            return len(rows)
        i, low, high = rng.choice(options)
        cut = rng.uniform(low, high)
        left = [r for r in rows if r[i] < cut]
        right = [r for r in rows if r[i] >= cut]
        return (i, cut, self._grow(left, depth + 1, limit, rng), self._grow(right, depth + 1, limit, rng))

    def score(self, row) -> float:
        """0 to 1. Around 0.5 is normal, close to 1 is unusual."""
        total = 0.0
        for node in self.trees:
            depth = 0
            while isinstance(node, (tuple, list)):
                node = node[2] if row[node[0]] < node[1] else node[3]
                depth += 1
            total += depth + average_path(node)
        return 2 ** (-total / len(self.trees) / self.norm)

    def to_dict(self):
        return {"trees": self.trees, "norm": self.norm}

    @classmethod
    def from_dict(cls, d):
        f = cls()
        f.trees, f.norm = d["trees"], d["norm"]
        return f
