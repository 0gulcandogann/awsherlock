"""Terminal identity fits narrow terminals and legacy encodings."""

import re


from awsherlock.screen.drawing import BANNER


def test_wide_wordmark_rows_share_a_left_edge():
    rows = BANNER.splitlines()[8:14]
    # A's cap starts one cell inside its two vertical strokes.
    assert rows[0].index("█") == 55
    assert [row.index("█") for row in rows[1:5]] == [54] * 4
    assert rows[5].index("╚") == 54


def test_portrait_rows_share_one_width():
    # A short row shifts everything after the gap and breaks the ear outline.
    portrait = [re.split(r" {4,}", row, maxsplit=1)[0] for row in BANNER.splitlines()]
    assert {len(row) for row in portrait} == {50}
