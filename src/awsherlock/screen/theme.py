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
}

CSS = f"""
Screen {{ background: {PAPER}; color: {INK}; layers: base menu; }}
#page {{ width: 100%; height: 100%; }}
#main {{ width: 1fr; height: 100%; padding: 1 4 1 4; }}
#dock {{ width: 100%; height: auto; align-horizontal: center; }}

/* Two states: home until the first command, then a conversation. */
#hero, .space, #edition {{ display: none; }}
#brand {{ width: 100%; height: auto; margin-bottom: 1; }}
.home #brand {{ display: none; }}
.home #hero {{ display: block; width: 100%; margin-bottom: 1; content-align: center middle; }}
.home .space {{ display: block; height: 1fr; }}
.home #edition {{ display: block; width: 100%; height: 1; text-align: right; color: {MUTED}; }}
.home #log {{ display: none; }}

#log {{
    height: 1fr;
    width: 100%;
    background: {PAPER};
    margin-bottom: 1;
    scrollbar-size-vertical: 1;
    scrollbar-color: {HAIRLINE};
    scrollbar-color-hover: {MUTED};
    scrollbar-color-active: {PURPLE};
    scrollbar-background: {PAPER};
    scrollbar-background-hover: {PAPER};
    scrollbar-background-active: {PAPER};
}}
#log > * {{ height: auto; margin-bottom: 1; }}

/* What a person types sits on a raised block with a purple edge, before and after sending. */
.asked, #entry {{ background: {RAISED}; border-left: outer {PURPLE}; padding: 1 2; }}
.asked {{ color: {INK}; text-style: bold; }}
#entry {{ width: 100%; height: auto; }}
.home #entry, .home #hints {{ width: 92; max-width: 100%; }}
#prompt {{ width: 100%; height: 1; border: none; padding: 0; background: {RAISED}; color: {INK}; }}
#prompt:focus {{ border: none; background: {RAISED}; background-tint: {RAISED} 0%; }}
#prompt > .input--cursor {{ background: {PURPLE}; color: {ON_DARK}; text-style: none; }}
#prompt > .input--placeholder {{ color: {MUTED}; }}
#prompt > .input--selection {{ background: {INK}; color: {ON_DARK}; }}
#scope {{
    height: 1;
    margin-top: 1;
    color: {MUTED};
    text-wrap: nowrap;
    text-overflow: ellipsis;
}}
#menu {{
    display: none;
    overlay: screen;
    constrain: inside inside;
    offset-y: -100%;
    width: 92;
    max-width: 100%;
    height: auto;
    max-height: 10;
    background: {RAISED};
    color: {INK};
    border: none;
    border-left: outer {HAIRLINE};
    padding: 0;
    scrollbar-size-vertical: 1;
    scrollbar-color: {HAIRLINE};
    scrollbar-background: {RAISED};
}}
#menu > .option-list--option {{ padding: 0 2; }}
#menu > .option-list--option-highlighted {{ background: {PURPLE}; color: {ON_DARK}; }}
#menu.open {{ display: block; }}
#hints {{ width: 100%; height: 1; margin-top: 1; }}
#keys {{ width: 1fr; height: 1; padding-left: 3; text-wrap: nowrap; text-overflow: ellipsis; }}
#totals {{ width: auto; color: {MUTED}; margin-left: 3; }}

/* Beside the conversation, only where there is room to spare. */
#side {{ display: none; width: 38; height: 100%; padding: 2 4 1 2; scrollbar-size-vertical: 0; }}
.wide #side {{ display: block; }}
.home #side {{ display: none; }}

Markdown {{ background: {PAPER}; color: {INK}; padding: 0 0 0 3; margin: 0; max-width: 112; }}
Markdown > * {{ margin: 0 0 1 0; }}
MarkdownFence {{ background: {RAISED}; }}
"""
