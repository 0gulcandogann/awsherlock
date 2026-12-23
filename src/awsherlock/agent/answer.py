"""The result of one question, whichever program answered it."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Answer:
    text: str
    stopped: str | None  # Why there is no complete answer; None when answered.
    turns: int
    tokens: int
    source: str = ""  # The plan that paid, when a subscription answered.

    @property
    def usage(self) -> str:
        if self.source:
            return self.source + (f", {self.tokens:,} tokens" if self.tokens else "")
        turns = "1 model turn" if self.turns == 1 else f"{self.turns} model turns"
        return f"{turns}, {self.tokens:,} tokens"
