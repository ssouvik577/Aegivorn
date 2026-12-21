# Tools of AI agents

An agent lets a model decide which function to call. Whoever can influence the model, for example through a web page it reads, can then influence your systems. Aegivorn answers one question before each call: may this tool run, with these arguments?

**Aegivorn never runs a tool, and cannot stop one.** Your application has to ask, and has to respect the answer.

```mermaid
sequenceDiagram
    participant Model
    participant App as Your application
    participant Aegivorn
    Model->>App: call send_email(to, text)
    App->>Aegivorn: tool_name, arguments
    Aegivorn-->>App: decision, authorized, sanitized_arguments
    Note over App: runs the tool only if authorized
    App->>Aegivorn: tool_name, response
    Aegivorn-->>App: decision, sanitized_content
    App->>Model: result
```

## Listing your tools

The policy of the project lists the tools. **Every tool that is not listed is refused**, also with the built-in policies, which list none. Open a policy under **Policies**, choose **Edit**, and fill in “Tools of AI agents”:

```yaml
unknown_tools: block          # or require_approval
tools:
  search_orders:
    operation: read
    max_calls: 20
  fetch_page:
    operation: read
    allowed_hosts: [docs.example.com, "*.wiki.example.com"]
  send_email:
    operation: write
    required_scopes: [mail:send]
    arguments:
      type: object
      required: [to, text]
      additionalProperties: false
      properties:
        to: {type: string, maxLength: 200}
        text: {type: string, maxLength: 5000}
  delete_customer:
    decision: block
```

| Field | Meaning |
|---|---|
| `operation` | `read` or `write`. Reading is allowed, writing needs approval. Without this field a tool counts as writing |
| `decision` | `allow`, `require_approval` or `block`, to replace that default |
| `arguments` | JSON Schema that the arguments must satisfy. References are not supported, and patterns need bounded repeats as in [detection rules](detection-engine.md#rules) |
| `allowed_hosts` | Hosts that addresses in the arguments may name. `*.x` means everything below `x`, not `x` itself. Without a list, only internal addresses are refused |
| `required_scopes` | Permissions that your application must name in `granted_scopes` |
| `max_calls` | Most calls in one session |

Tool authorization also applies in monitor mode, and it cannot be switched off.

## Before a tool runs

Use a key with the permission **Request tool-call authorization**.

```bash
curl http://localhost:8000/api/v1/scan/tools/ \
  -H "Authorization: Bearer $AEGIVORN_API_KEY" -H "Content-Type: application/json" \
  -d '{"tool_name": "search_orders", "arguments": {"customer": "C-17"}, "session_id": "run-1", "granted_scopes": ["orders:read"]}'
```

| `decision` | `authorized` | What to do |
|---|---|---|
| `ALLOW`, `FLAG` | `true` | Run the tool |
| `SANITIZE` | `true` | Run it with `sanitized_arguments` **instead of** the original ones |
| `REQUIRE_APPROVAL` | `false` | Ask a person, and show them the arguments. Run it only if they agree |
| `BLOCK` | `false` | Do not run it |

After any error, do not run the tool.

Apart from the list, the arguments are inspected like other text: for personal data, credentials, attacks and your own rules. That includes numbers and the names of fields. A number that has to be masked becomes text.

Two fields rest on what your application says:

- `granted_scopes` should be the rights of the **user** the agent works for. If you always send everything, an agent can do for one user what only another may.
- `session_id` names the agent's run. Take it from your application, not from the model. Calls are counted for 24 hours after the last one. Refused calls do not count; calls that wait for approval do.

## After it ran

What a tool returns is a common way for instructions from outside to reach the model. Send it before passing it on:

```json
{"tool_name": "fetch_page", "response": "…text of the page…"}
```

Give the model `sanitized_content` if it is set, and nothing if `authorized` is false.

## From Python

```python
call = client.authorize_tool(
    "search_orders", arguments, session_id=run_id, granted_scopes=user_scopes
)
if call.needs_approval:
    ...  # ask a person
result = search_orders(**call.arguments_or_raise(arguments))
text = client.scan_tool_response("search_orders", result).text_or_raise(result)
```

[examples/tool_agent.py](../examples/tool_agent.py) is a complete program.

## What this does not do

- **Approvals are not stored.** Aegivorn says that a person is needed. Who that is, and what they answered, is up to your application.
- **Addresses are compared by name.** A listed host, or a public name that leads to an internal address, is not looked up. Tools that fetch pages need their own protection against that.
- **Addresses without `https://` in front** are not recognized as addresses. Use a schema for arguments such as `host`.
- **A permitted tool can still be used for harm** within what its schema allows. Keep schemas narrow.
- **The gateway still refuses `tools` in chat completions.** An agent calls its model directly, or through another library, and asks Aegivorn about the tools.
