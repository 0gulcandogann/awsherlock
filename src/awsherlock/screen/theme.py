"""Brand colors and layout. Three colors, flat fills, one accent."""

PAPER = "#ECEDE7"
INK = "#14181F"
RUST = "#D95448"
ON_DARK = "#E6E9ED"

# Ink mixed into paper, so nothing is a neutral gray, pure black or pure white.
MUTED = "#5D6062"
HAIRLINE = "#C9CBC6"
RAISED = "#E2E3DD"
RUST_TEXT = "#B23C31"  # Rust darkened for small text on paper.

CSS = f"""
Screen {{
    background: {PAPER};
    color: {INK};
    align-horizontal: center;
    layers: base menu;
}}
#page {{ width: 100%; max-width: 104; height: 100%; padding: 1 4 0 4; }}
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
    scrollbar-color-active: {RUST};
    scrollbar-background: {PAPER};
    scrollbar-background-hover: {PAPER};
    scrollbar-background-active: {PAPER};
}}
#log > * {{ height: auto; margin-bottom: 1; }}
#welcome {{ height: auto; margin: 0 0 1 0; }}
#mascot {{ width: 38; height: auto; }}
#intro {{ width: 1fr; height: auto; }}
.asked {{ color: {INK}; text-style: bold; }}
.quiet {{ color: {MUTED}; }}
Markdown {{ background: {PAPER}; color: {INK}; padding: 0; margin: 0; }}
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
#menu > .option-list--option-highlighted {{ background: {INK}; color: {ON_DARK}; }}
#menu.open {{ display: block; }}
#entry {{ height: 3; border-top: solid {INK}; border-bottom: solid {HAIRLINE}; }}
#mark {{ width: 3; color: {RUST}; text-style: bold; padding: 0 0 0 1; }}
#prompt {{ width: 1fr; height: 1; border: none; padding: 0; background: {PAPER}; color: {INK}; }}
#prompt:focus {{ border: none; background: {PAPER}; background-tint: {PAPER} 0%; }}
#prompt > .input--cursor {{ background: {RUST}; color: {ON_DARK}; text-style: none; }}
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
