# Using AWSherlock with an AI subscription

Status: requested by the maintainer on 2026-12-23. Somebody who already pays for an AI plan
should not have to pay again for an API to ask AWSherlock a question.

## What each vendor allows

Read on 2026-12-23. These rules change; check them before changing this feature.

| Plan | Allowed | So AWSherlock |
| --- | --- | --- |
| ChatGPT | `codex exec` from scripts, on Plus and Pro | asks the user's Codex and shows the answer |
| Kiro | `kiro-cli chat --no-interactive` with a stored sign-in | asks the user's Kiro and shows the answer |
| Claude | The user's own Claude Code. Not another product sending requests through a Claude plan | opens the user's Claude Code with the tools attached |

Sources: [Claude Code legal page](https://code.claude.com/docs/en/legal-and-compliance),
[Codex non-interactive mode](https://learn.chatgpt.com/docs/non-interactive-mode),
[Kiro headless mode](https://kiro.dev/docs/cli/headless/).

Claude Max, Ultra and Team plans also include monthly API credits. After claiming them, a
subscriber can use `--provider anthropic`
([rules](https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers)).

AWSherlock never reads, copies or stores a sign-in. It starts the official program, which
uses its own.

## How it works

1. The screen or `awsherlock agent` writes its scans to a private temporary folder.
2. It starts Codex or Kiro with one MCP server: `awsherlock mcp --session-dir FOLDER`.
3. That server offers the usual read-only tools and records new scans and used IDs there.
4. The answer comes back to AWSherlock, which loads the new scans, checks the cited IDs and
   prints coverage gaps, as for every other provider. The folder is deleted.

Codex runs without the user's own configuration, in an empty folder, with a read-only sandbox
and with its shell, browser, app and web tools turned off. The question goes through standard
input, never through a command line. AWS variables are forwarded by name, not by value.

`awsherlock claude`, or `/claude` in the screen, hands the terminal to Claude Code and returns
when it closes. Claude Code writes the answers there, so AWSherlock cannot check citations.

## Checked

The real Codex 0.179 ran the whole path against a scripted model on this computer: it offered
the tools, called one and returned the answer. That showed `required = true` is needed;
without it Codex sends the question before the tools are ready.

One real question then ran on a ChatGPT plan with the demo snapshot: 15 seconds and 42,415
tokens. The answer was accurate but skipped the leads, so the instructions now ask for them.

## Limits

- Kiro was written from its documentation. It was not available to test.
- A Codex signed in with an API key is billed by use; the screen says which sign-in it found.
- The plan's own usage limits apply.
