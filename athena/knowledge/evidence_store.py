"""In-memory evidence store with stable IDs for explainability."""

from __future__ import annotations

from typing import Iterable

from athena.models.contracts import EvidenceRef


class EvidenceStore:
    def __init__(self):
        self._items: dict[str, EvidenceRef] = {}

    def add(self, ref: EvidenceRef) -> EvidenceRef:
        self._items[ref.evidence_id] = ref
        return ref

    def add_many(self, refs: Iterable[EvidenceRef]) -> list[EvidenceRef]:
        out = []
        for r in refs:
            out.append(self.add(r))
        return out

    def get(self, evidence_id: str) -> EvidenceRef | None:
        return self._items.get(evidence_id)

    def resolve(self, ids: list[str]) -> list[EvidenceRef]:
        return [self._items[i] for i in ids if i in self._items]

    def all(self) -> list[EvidenceRef]:
        return list(self._items.values())

    def as_dicts(self) -> list[dict]:
        return [e.model_dump(mode="json") for e in self._items.values()]
