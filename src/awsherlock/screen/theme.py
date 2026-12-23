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
Screen {{
    background: {PAPER};
    color: {INK};
    layers: base menu;
}}
#page {{ width: 100%; height: 100%; padding: 1 4 0 4; }}
#head {{ height: 1; }}
#wordmark {{ width: 1fr; }}
#edition {{ width: auto; color: {MUTED}; }}
#rule {{ height: 1; color: {INK}; }}
#log {{
    height: 1fr;
    background: {PAPER};
    padding: 1 1 0 0;
    scrollbar-size-vertical: 1;
    scrollbar-color: {HAIRLINE};
    scrollbar-color-hover: {MUTED};
    scrollbar-color-active: {PURPLE};
    scrollbar-background: {PAPER};
    scrollbar-background-hover: {PAPER};
    scrollbar-background-active: {PAPER};
}}
#log > * {{ height: auto; margin-bottom: 1; }}
#welcome {{ height: auto; margin: 0 0 1 0; }}
#hero {{ width: 100%; height: auto; margin: 0 0 1 0; }}
#intro {{ width: 100%; height: auto; }}
.asked {{ color: {INK}; text-style: bold; }}
.quiet {{ color: {MUTED}; }}
Markdown {{ background: {PAPER}; color: {INK}; padding: 0; margin: 0; max-width: 112; }}
Markdown > * {{ margin: 0 0 1 0; }}
MarkdownFence {{ background: {RAISED}; }}
#menu {{
    display: none;
    height: auto;
    max-height: 14;
    background: {PAPER};
    color: {INK};
    border: none;
    border-top: solid {HAIRLINE};
    padding: 0;
    scrollbar-size-vertical: 1;
    scrollbar-color: {HAIRLINE};
    scrollbar-background: {PAPER};
}}
#menu > .option-list--option {{ padding: 0 1; }}
#menu > .option-list--option-highlighted {{ background: {PURPLE}; color: {ON_DARK}; }}
#menu.open {{ display: block; }}
#entry {{ height: 3; border-top: solid {INK}; border-bottom: solid {HAIRLINE}; }}
#mark {{ width: 3; color: {PURPLE}; text-style: bold; padding: 0 0 0 1; }}
#prompt {{ width: 1fr; height: 1; border: none; padding: 0; background: {PAPER}; color: {INK}; }}
#prompt:focus {{ border: none; background: {PAPER}; background-tint: {PAPER} 0%; }}
#prompt > .input--cursor {{ background: {PURPLE}; color: {ON_DARK}; text-style: none; }}
#prompt > .input--placeholder {{ color: {MUTED}; }}
#prompt > .input--selection {{ background: {INK}; color: {ON_DARK}; }}
#status {{ height: 1; margin-bottom: 1; }}
#scope {{
    width: 1fr;
    height: 1;
    color: {MUTED};
    padding: 0 0 0 1;
    text-wrap: nowrap;
    text-overflow: ellipsis;
}}
#totals {{ width: auto; color: {MUTED}; margin-left: 3; }}
"""
