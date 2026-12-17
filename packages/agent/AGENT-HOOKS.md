# Deliver messages to existing CLI sessions

Codex already supports its own message queue. Claude Code, Grok and Antigravity can receive an AI Commander follow-up in an open conversation using a local Stop hook on macOS and Linux. Run the machine agent and the coding CLI as the same ordinary OS user.

The first eligible `agent_send` queue request adds AI Commander's Stop hook to the provider's local configuration when the machine agent can safely update it. Existing settings and hooks are preserved. The response includes `integration` with the setup result. `agent_list` reports the saved configuration and uses `active: null` when activation has not been verified. An already open conversation may need to reload its configuration or reopen under the same session ID. The CLI's existing permission settings apply.

If the local listener fails to start, `integration.listener_available` is false and the message stays queued. AI Commander retries the listener while processing the queue and can install a missing hook once the listener starts. Resuming a conversation requires a fresh provider result for the exact session that permits resume.

Run `aicommander-agent agent-hooks remove [provider]` as the ordinary OS user to remove AI Commander's managed entries and disable their automatic installation. Run `aicommander-agent agent-hooks enable [provider]` to allow installation again on the next eligible send. Omit the provider to apply the action to all three providers. On macOS, the packaged app's executable also accepts these commands. Run removal before uninstalling AI Commander or to opt out for a provider.

To configure a hook manually, merge the relevant example into your provider's existing configuration and point it to your installed `aicommander-agent` executable.

## Claude Code

Add a `Stop` entry in `~/.claude/settings.json` or the project's `.claude/settings.local.json`.

```json
{
  "hooks": {
    "Stop": [{
      "hooks": [{
        "type": "command",
        "command": "/path/to/aicommander-agent agent-hook claude",
        "timeout": 5
      }]
    }]
  }
}
```

[Claude Code hooks reference](https://code.claude.com/docs/en/hooks)

## Grok

Create `~/.grok/hooks/aicommander.json` or configure the hook only in a project you trust. Use `/hooks` to check that Grok loaded the entry.

```json
{
  "hooks": {
    "Stop": [{
      "hooks": [{
        "type": "command",
        "command": "/path/to/aicommander-agent",
        "args": ["agent-hook", "grok"],
        "timeout": 5
      }]
    }]
  }
}
```

Grok can receive up to 10,000 characters in a Stop hook follow-up. Send longer messages to a session that can be resumed.

[Grok Build hooks reference](https://docs.grok.com/build/features/hooks)

## Antigravity

Add a `Stop` entry in `~/.gemini/config/hooks.json` or the workspace's `.agents/hooks.json`. Use `/hooks` to check that Antigravity loaded the entry.

```json
{
  "aicommander": {
    "Stop": [{
      "type": "command",
      "command": "/path/to/aicommander-agent agent-hook agy",
      "timeout": 5
    }]
  }
}
```

[Antigravity hooks reference](https://antigravity.google/docs/hooks/)

## Send and read a reply

Use the provider session ID from `agent_list` in `agent_send` with `mode: "queue"` or omit the mode. When a matching Stop event occurs, the hook takes one pending message and asks the CLI to continue the same conversation. Claude Code and Antigravity take at most one message per original turn through the hook. Grok can also receive follow-ups after a hook-triggered continuation, up to its provider limit. An open conversation already waiting for input needs another turn to reach the hook. If the conversation safely supports resume, AI Commander may instead deliver the message by resuming its existing ID.

Inspect the session with `agent_read` for replies and delivery state. When a managed conversation is reopened externally, a hook handoff includes its native session ID in `last_queued_message.session_id`. Read that ID for the new replies. The provider may still fail to handle the message or finish its work. Pending messages require a fresh machine access check at handoff and can expire.
