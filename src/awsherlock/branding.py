"""Text from AWS, files and people, made safe for a terminal."""

import unicodedata


def terminal_text(value: str, *, multiline: bool = False) -> str:
    """Show untrusted terminal controls as visible escapes, never instructions."""
    return "".join(
        (
            char
            if (multiline and char in "\n\t") or unicodedata.category(char) not in {"Cc", "Cf"}
            else char.encode("unicode_escape").decode("ascii")
        )
        for char in value
    )
