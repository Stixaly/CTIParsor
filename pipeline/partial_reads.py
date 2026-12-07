"""A stage that read only part of a document says so (issue #940, ADR-0110).

Several stages read a bounded prefix or sample of a long document — a cost
choice, not a fault.  When a bound actually cuts, the stage records a
`PartialRead` for its stage-report entry: which bound, how much was read, of
how much, and the environment variable that sets the bound when there is one.
`docs/pipeline.md` lists every bound; the review page shows the entries as
warnings, and `/metrics` counts the reports that carry them, per stage.

The signal is a `partial_reads` list on the stage outcome, not a new stage
status: the stage ran and its result is usable, exactly as before — only part
of the document was read.  The key is absent from the entry when nothing was
cut, so a document under every bound produces no warning.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class PartialRead:
    """One bound that cut: `read` of `total` `unit`s were read, `limit` is the
    bound's value, `env` the variable that sets it (None when fixed)."""

    bound: str            # machine id of the bound, e.g. "spacy_max_chars"
    label: str            # what reads, human: "spaCy NER"
    unit: str             # "characters", "figures", "chunks", "candidates", ...
    read: int
    total: int
    limit: int
    env: str | None = None
    note: str = ""        # replaces the (env=limit) tail of the message when set

    def message(self) -> str:
        """One readable line, e.g. "<label> read <read> of <total> <unit>
        (<ENV>=<limit>)", as "document-level relations (3doc) read 299,500 of
        412,300 characters (LLM_DOC_MAX_PROMPT_LENGTH=300000)"."""
        head = f"{self.label} read {self.read:,} of {self.total:,} {self.unit}"
        if self.note:
            return f"{head} ({self.note})"
        if self.env:
            return f"{head} ({self.env}={self.limit})"
        return f"{head} (limit {self.limit})"

    def as_dict(self) -> dict:
        """The read as stored in the stage report and served by the API, message included."""
        return {
            "bound": self.bound,
            "label": self.label,
            "unit": self.unit,
            "read": self.read,
            "total": self.total,
            "limit": self.limit,
            "env": self.env,
            "message": self.message(),
        }

    def merge(self, other: "PartialRead") -> None:
        """Add another cut of the same bound (same `bound` id): read and total sum."""
        self.read += other.read
        self.total += other.total


def partial_read(bound: str, label: str, unit: str, *, read: int, total: int,
                 limit: int, env: str | None = None, note: str = "") -> PartialRead | None:
    """A `PartialRead` when the bound cut (`read < total`), else None: a document
    under the bound produces no warning."""
    if read >= total:
        return None
    return PartialRead(bound=bound, label=label, unit=unit, read=read, total=total,
                       limit=limit, env=env, note=note)


def merge_into(acc: list[PartialRead], pr: PartialRead | None) -> None:
    """Accumulate one cut into `acc`: a new bound gets its own entry, a repeat of
    a bound already in `acc` sums its read and total."""
    if pr is None:
        return
    for existing in acc:
        if existing.bound == pr.bound:
            existing.merge(pr)
            return
    acc.append(pr)
