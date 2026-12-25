"""Colors and layout: AWSherlock's own purple and ink on a calm paper page."""

PAPER = "#ECEDE7"
INK = "#1E142E"  # Ink and purple match the HTML report.
PURPLE = "#7B0AD1"  # SHERLOCK, and everything a person can use: prompt, menu, links.
ON_DARK = "#F1EAFB"
ALERT = "#A21746"  # High severity and problems only, so the accent never means danger.
ORANGE = "#E0661B"  # AWS, in the wordmark only.

# Ink and purple mixed into paper, so nothing is a neutral gray, pure black or pure white.
MUTED = "#655A70"
HAIRLINE = "#CDC6D3"
RAISED = "#E1DDE5"
# Paper inside a box. It looks the same, but the particles only settle on PAPER itself.
LENS = "#ECEDE6"

# The same page at night. Every color above has exactly one partner here.
NIGHT = {
    PAPER: "#15111C",
    INK: "#ECE7F2",
    PURPLE: "#B388FF",
    ON_DARK: "#15111C",  # Text on purple, which is light at night.
    ALERT: "#FF7A93",
    ORANGE: "#F0803C",
    MUTED: "#9D92AB",
    HAIRLINE: "#3B3247",
    RAISED: "#231C2E",
    LENS: "#15111D",
}

CSS = f"""
Screen {{ background: {PAPER}; color: {INK}; layers: base menu; }}
#page {{ width: 100%; height: 100%; }}
#main {{ width: 1fr; height: 100%; padding: 1 4 1 4; }}
#dock {{ width: 100%; height: auto; align-horizontal: center; }}

/* Two states: home until the first command, then a conversation. */
#hero, .space, #edition {{ display: none; }}
.home #hero {{ display: block; width: 100%; margin-bottom: 1; content-align: center middle; }}
.home .space {{ display: block; height: 1fr; }}
.home #edition {{ display: block; width: 100%; height: 1; text-align: right; color: {MUTED}; }}
.home #log {{ display: none; }}

#log {{
    height: 1fr;
    width: 100%;
    background: {PAPER};
    margin-bottom: 1;
    scrollbar-size-vertical: 0;  /* The line below the prompt says when there is more. */
}}
#log > * {{ height: auto; margin-bottom: 1; }}

/* What a person typed: a raised block with a purple edge, in line with the answer below. */
.asked {{
    width: 100%;
    background: {RAISED};
    color: {INK};
    border-left: outer {PURPLE};
    padding: 1 2;
    text-style: bold;
}}

/* Boxes are drawn from dots by cards.py: a line above and below, a rim on both sides. */
.line {{ width: 100%; height: 1; }}
.rim {{ width: 1; height: 100%; }}
#entry {{ width: 100%; height: 5; }}
#card {{ width: 100%; height: 3; }}
#field {{ width: 1fr; height: 3; padding: 0 3; background: {LENS}; }}
.home #entry, .home #hints {{ width: 92; max-width: 100%; }}
#prompt {{ width: 100%; height: 1; border: none; padding: 0; background: {LENS}; color: {INK}; }}
#prompt:focus {{ border: none; background: {LENS}; background-tint: {LENS} 0%; }}
#prompt > .input--cursor {{ background: {PURPLE}; color: {ON_DARK}; text-style: none; }}
#prompt > .input--placeholder {{ color: {MUTED}; }}
#prompt > .input--selection {{ background: {INK}; color: {ON_DARK}; }}
#scope {{
    height: 1;
    width: 100%;
    margin-top: 1;
    text-wrap: nowrap;
    link-color: {MUTED};
    link-background: {LENS};
    link-style: none;
    link-color-hover: {PURPLE};
    link-background-hover: {LENS};
    link-style-hover: bold;
}}
#menu-box {{
    display: none;
    overlay: screen;
    constrain: inside inside;
    offset-y: -100%;
    width: 92;
    max-width: 100%;
    height: 12;
}}
#menu-box.open {{ display: block; }}
#menu-body {{ width: 100%; height: 1fr; }}
#menu {{
    width: 1fr;
    height: 100%;
    max-height: 100%;
    background: {LENS};
    color: {INK};
    border: none;
    padding: 0;
    scrollbar-size-vertical: 1;
    scrollbar-color: {HAIRLINE};
    scrollbar-background: {LENS};
}}
#menu > .option-list--option {{ padding: 0 1; }}
#menu > .option-list--option-highlighted {{ background: {LENS}; color: {INK}; }}
#hints {{ width: 100%; height: 1; margin-top: 1; }}
#keys {{ width: 1fr; height: 1; padding-left: 3; text-wrap: nowrap; text-overflow: ellipsis; }}
#totals {{ width: auto; color: {MUTED}; margin-left: 3; }}

/* Beside the conversation, only where there is room to spare. */
#side {{ display: none; width: 40; height: 100%; padding: 1 4 1 1; scrollbar-size-vertical: 0; }}
.wide #side {{ display: block; }}
.home #side {{ display: none; }}

Markdown {{ background: {PAPER}; color: {INK}; padding: 0 0 0 3; margin: 0; max-width: 112; }}
Markdown > * {{ margin: 0 0 1 0; }}
MarkdownFence {{ background: {RAISED}; }}
"""
