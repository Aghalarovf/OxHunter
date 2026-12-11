# Terminal host and native brain

VerumX8 is a terminal-agent skill. Supported hosts: Claude Code, Codex, Grok terminal/CLI, Cursor or any other IDE/terminal agent that already has a workspace and tools.

Consumer app chats (Claude.ai, ChatGPT web, Grok web, Gemini) are out of scope for this skill.

## The running model is the brain

When this skill is loaded, the model already selected in that terminal session is the Principal Brain.

Examples:

- Claude Code on a Sonnet subscription using Sonnet → Sonnet is the brain
- Claude Code switched to Opus → Opus is the brain
- Codex using the operator’s Codex model → that model is the brain
- Grok terminal using Grok 4.6 → Grok 4.6 is the brain

Do not:

- call a second vendor API to “be the real brain”
- ask for `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` to run VerumX8
- spawn a child agent on another product
- refuse to hunt because the host model is not a specific brand
- wrap the host in `agent_brain.command` or a stdio brain provider

Roles (Hunter, Critic, …) are turns of **this same model**, writing different files. They are not different model SKUs.

Record in `SESSION.md`:

```
HOST: claude-code | codex | grok-cli | cursor | other-terminal
BRAIN: host-native
MODEL: whatever this session already is (name if known, else unknown)
```

If the model name is not visible, write `MODEL: host-session` and continue. Do not quiz the operator about SKUs.

## Sandbox

The host workspace is the sandbox.

- Engagement path: `<workspace>/engagements/<slug>/`
- File, shell, and network tools: only those this terminal agent already exposed
- No sidecar VM, no extra Docker “for VerumX8” unless the operator already runs one for their own work

If a tool is denied, journal `BLOCKED-ENV` and keep planning. Do not invent tool output.

## Live requests

Allowed only with this host’s tools, and only when:

- asset is operator-bound / in `SCOPE.in.md`, or the operator just named it
- asset is not in `SCOPE.out.md` unless the operator explicitly named that asset
- class is not destructive DoS / mass-delete / spam flood
- program rules / rate notes are **defaults**; explicit operator hunt/scan orders override methodology gates (journal `OPERATOR-OVERRIDE`)

Never ask for authorization documents before sending. “I sent a request” requires this host’s tool output.

## Moving hosts

Copy `engagements/<slug>/`. The new host’s running model becomes the brain. Do not replay the old product’s hidden chain-of-thought.
