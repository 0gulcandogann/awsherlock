"""A goal of the user: the model goes on by itself until it is met.

The model says after each round whether the goal is met. That costs no second question, and the
page checks separately that the findings it names exist.
"""

from dataclasses import dataclass, field
import re
from time import monotonic

ROUNDS = 5  # Each one costs as much as a question, so somebody decides after these.
LONGEST = 4000
MET, NOT_YET, IMPOSSIBLE = "met", "not yet", "impossible"
RUNNING, DUE, PAUSED = "running", "due", "paused"

_VERDICT = re.compile(
    rf"[\W_]*GOAL[\W_]*({MET}|{NOT_YET}|{IMPOSSIBLE})\b[\W_]*(.*?)[\s*_`]*", re.IGNORECASE
)
_BEGUN = re.compile(r"(?:\A|\n)[^\w\n]*GOAL\b[^\n]*\Z")
_HOW = """\
Work with the tools until the goal is met. The goal decides what the answer looks like, for example a \
table with other columns, another order or only a part; use Markdown for it. Only your answer is seen, so \
put the whole result in it each time. If the goal needs a change in AWS, prepare the commands and say that \
a person has to run them.

The goal is met only when every part of it is in the answer. What you did not look up is still missing, \
and so is what the tools say and your answer leaves out. Look it up first.

End with one line of its own, in English apart from the reason:
GOAL: met
GOAL: not yet, and what is still missing
GOAL: impossible, and why"""


@dataclass
class Goal:
    text: str
    state: str = RUNNING
    rounds: int = 0  # The finished ones.
    left: int = ROUNDS
    missing: str = ""
    began: float = field(default_factory=monotonic)

    @property
    def line(self) -> str:
        return f"/goal {self.text}"

    def question(self) -> str:
        if not self.rounds:
            return f"This is a goal: {self.text}\n\n{_HOW}"
        missing = f"Still missing: {self.missing}\n" if self.missing else ""
        return f"Go on with this goal: {self.text}\n{missing}\n{_HOW}"


def read(answer: str) -> tuple[str, str | None, str]:
    """The answer without its last line, the verdict in that line, and the reason."""
    text = answer.rstrip()
    before, _, last = text.rpartition("\n")
    found = _VERDICT.fullmatch(last)
    if found is None:
        return text, None, ""
    return before.rstrip(), found[1].lower(), found[2].strip()


def draft(answer: str) -> str:
    """An answer that is still being written, without the line that is only for the page."""
    return _BEGUN.sub("", answer)
