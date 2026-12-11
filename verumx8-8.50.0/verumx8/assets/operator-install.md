# How to attach VerumX8

Terminal agents only. The model already running in that terminal is the brain.

## Claude Code

Put `verumx8/` in the project or in Claude Code’s skill path.
Workspace disk is the sandbox. Files: `<repo>/engagements/<slug>/`.
Whatever model the session is using (Sonnet, Opus, …) is the brain. No extra API key.

Start: `verumx8 start`

## Codex

Drop `verumx8/` into the repo Codex opened. Codex’s current model is the brain.

## Grok terminal / CLI

Load the skill in that Grok terminal session. That Grok model is the brain.

## Cursor / other IDE terminals

Same: one workspace, one skill folder, session model = brain.

## Do not

- Install this as a consumer-app Project/Gem skill and expect full behavior
- Point Claude Code at a ChatGPT brain or Codex at Claude via API
- Build a shared VerumX8 VM
- Hunt without a program dump in `raw/`

## Moving hosts

Copy `engagements/<slug>/`. The new terminal’s running model takes over as brain.
