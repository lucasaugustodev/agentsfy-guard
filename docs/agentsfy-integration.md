# Agentsfy Integration

Agentsfy Guard is a standalone product. Agentsfy should consume it as a library and later as an optional sidecar.

## Integration Points

### Incoming Chat

Before a user message creates an agent run:

```ts
guard.scan({
  surface: "user_prompt",
  content,
  workspaceId,
  userId
});
```

### Tool Output

Before any tool result is appended to model context:

```ts
guard.scan({
  surface: "tool_output",
  toolName,
  content: JSON.stringify(toolResult),
  workspaceId,
  userId
});
```

### Tool Call

Before executing high-risk tools:

```ts
guard.scan({
  surface: "tool_call",
  toolName,
  content: JSON.stringify(toolArgs),
  workspaceId,
  userId
});
```

High-risk tools should include:

- Bash / shell / desktop tools
- Google Workspace write actions
- GitHub write actions
- Oracle / Bitrix write actions
- deploy/project/secrets tools
- memory write tools

### Memory

Before writing memory:

```ts
guard.scan({
  surface: "memory_write",
  content: memoryText,
  workspaceId,
  userId
});
```

Before injecting memory into prompts:

```ts
guard.scan({
  surface: "memory_read",
  content: memoryText,
  workspaceId,
  userId
});
```

### Agent Creation And Automation

Agent system prompts and scheduled tasks are privileged configuration surfaces:

- `agent_config`
- `automation_config`
- `scheduled_task`

They should default to stricter thresholds than normal chat.

## Decision Mapping

- `allow`: continue normally.
- `review`: allow only in monitor mode or ask a contextual judge.
- `block`: stop execution, record incident, notify admin if policy requires.

Agentsfy should store:

- score
- labels
- evidence
- normalized preview
- sanitized preview
- source surface
- workspace/user IDs
- model/rule version

## Product Boundary

The guard repository owns:

- local detection
- policy engine
- evidence model
- benchmark harness
- model adapters

Agentsfy owns:

- user blocking
- admin UI
- notification
- workspace-specific policy
- incident storage
- enterprise audit workflow
