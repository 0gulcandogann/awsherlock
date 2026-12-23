# AWSherlock harness screen (v0.8) design

Status: approved by the maintainer on 2026-12-23, with the colors and mascot below.

## Why

Typing `claude`, `codex` or `kiro-cli` opens a place to work. Typing `awsherlock` prints a
help page. v0.8 makes it open a screen where a person scans, reads findings and asks
questions without learning options first. CI/CD moves to v0.9, load and scaling to v0.10.

## Rules

1. **Useful without a model.** Scanning, findings, leads, coverage and reports cost nothing.
   No model is chosen at the start, and none is called until the user chooses one.
2. **Scripts do not break.** The screen opens only when `awsherlock` runs alone with a
   terminal on both input and output. Otherwise the current help text appears. Every
   existing command is unchanged, and none of them imports the screen.
3. **Read-only**, with the same session, tools and answer checks as `awsherlock agent`.
4. Text from AWS or a model is never interpreted as markup or terminal control codes.

## Look

A calm printed page, not a dashboard: one column, wide margins, hairline rules, small
uppercase section labels, flat fills, and one accent.

| Name | Hex | Use |
| --- | --- | --- |
| Paper | `#ECEDE7` | Whole background |
| Ink | `#1E142E` | Text, header rule |
| Purple | `#7B0AD1` | SHERLOCK, prompt, menu: everything a person can use |
| Orange | `#E0661B` | AWS, in the wordmark only |
| Alert | `#A21746` | High severity and problems only |
| Light | `#F1EAFB` | Text on purple |

Ink and purple come from AWSherlock's own HTML report. The first version used the
maintainer's latentshift.ai brand sheet; they found it too close to a copy and asked for
purple.

Never pure black or white, no gradients, no shadows. Muted text and hairlines are ink mixed
into paper. Severity is always written as a word, so color is never the only signal.

The opening picture is the name itself. An orange cloud of dots carries AWS from the left, a
purple one carries SHERLOCK from the right, and they collide in the S that both words share.
It follows the maintainer's Cervus banner, with ink on paper instead of light on black. The
same terminal size always gives the same picture. Several cat mascots were tried and dropped
at the maintainer's request; the original banner cat stays in the other commands.

## Screen

```text
 awsherlock                                                    READ-ONLY  0.8.0
 ------------------------------------------------------------------------------
 (AWSHERLOCK in two colliding clouds; profile, region, model)

 conversation: commands, scan results, findings, answers

 > input
 production  eu-west-1                                 8 findings  2 leads
```

| Input | Result |
| --- | --- |
| `/scan [services]` | Scan now, always fresh |
| `/findings [severity or service]` | Numbered findings |
| `/leads` | Numbered leads |
| a number | Open that item from the last list |
| `/coverage` | What could not be checked |
| `/report [file]` | Save the HTML report; never overwrites |
| `/open FILE` | Load a saved snapshot |
| `/profile [name]`, `/region [names]` | Show or change the scope; starts a new session |
| `/model [bedrock, anthropic or none]` | Choose where questions go |
| `/clear`, `/help`, `/exit` | |
| anything else | A question for the chosen model |

Typing `/` lists matching commands; arrow keys and Tab choose.

## Approaches considered

1. **Full-screen Textual app (chosen).** The paper background must cover the whole terminal,
   which only a full-screen app can guarantee. Textual also provides scrolling, text
   selection, background work and testable screenshots. It adds about 7 MB on top of Rich,
   which AWSherlock already uses.
2. **Scrolling prompt with prompt_toolkit.** Proposed first. Lighter and keeps the
   terminal's own history, but the terminal decides the background.
3. **Plain `input()` with Rich.** No dependency, but no command list and no layout.

## Code

`src/awsherlock/screen/`: `theme.py` (colors, layout), `hero.py` (opening picture), `views.py` (data to
text, no Textual import), `app.py` (input, commands, background work). It reuses
`agent/session.py`. Textual becomes a normal dependency because the screen is the default
entrance; it is imported only when the screen opens.

## Testing

Textual's headless pilot drives every command against synthetic data: no AWS, model or
network. Screenshots at 80, 100 and 140 columns are reviewed by eye.
