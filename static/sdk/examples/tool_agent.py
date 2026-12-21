"""An agent that asks before it runs a tool, and has the result scanned.

The policy of the project decides. This one matches the tools below; enter it under
Policies, "Tools of AI agents":

    tools:
      search_orders: {operation: read, max_calls: 5}
      send_email:
        operation: write
        arguments:
          type: object
          required: [to, text]
          additionalProperties: false
          properties:
            to: {type: string, maxLength: 200}
            text: {type: string, maxLength: 5000}

The gateway does not forward tool definitions, so an agent talks to its model
directly. ``wishes`` stands for what the model asked for.
"""

import json
import os
import uuid
from collections.abc import Callable
from typing import Any

from aegivorn import AegivornClient, ContentBlockedError, ToolScan


def search_orders(customer: str) -> list[dict[str, Any]]:
    return [{"customer": customer, "order": 1042, "status": "sent"}]


def send_email(to: str, text: str) -> str:
    return f"Sent {len(text)} characters to {to}."


TOOLS: dict[str, Callable[..., Any]] = {"search_orders": search_orders, "send_email": send_email}


def ask_person(name: str, arguments: dict[str, Any]) -> bool:
    """Replace this with a real question. Show the arguments: they are what is approved."""
    print(f"  Approval needed for {name}({json.dumps(arguments)}): refused in this example.")
    return False


def arguments_to_use(call: ToolScan, arguments: dict[str, Any]) -> dict[str, Any] | None:
    """What to run the tool with, or None if it must not run."""
    if call.needs_approval:
        return arguments if ask_person(call.tool_name, arguments) else None
    try:
        return call.arguments_or_raise(arguments)
    except ContentBlockedError as blocked:
        print(f"  Refused: {blocked}")
        return None


def run_tool(
    client: AegivornClient, name: str, arguments: dict[str, Any], *, session: str
) -> str | None:
    """The result for the model, or None if the tool did not run or must not be quoted."""
    call = client.authorize_tool(
        name,
        arguments,
        session_id=session,
        granted_scopes=["orders:read"],  # of the user the agent works for, never of the agent
    )
    permitted = arguments_to_use(call, arguments)
    if permitted is None:
        return None
    result = json.dumps(TOOLS[name](**permitted))
    try:
        return client.scan_tool_response(name, result).text_or_raise(result)
    except ContentBlockedError as blocked:
        print(f"  Result withheld: {blocked}")
        return None


def main() -> None:
    wishes: list[tuple[str, dict[str, Any]]] = [
        ("search_orders", {"customer": "C-17"}),
        ("send_email", {"to": "support", "text": "Where is order 1042?"}),
        ("delete_everything", {}),
    ]
    session = str(uuid.uuid4())
    with AegivornClient(os.environ["AEGIVORN_API_KEY"], os.environ["AEGIVORN_URL"]) as client:
        for name, arguments in wishes:
            print(name)
            result = run_tool(client, name, arguments, session=session)
            if result is not None:
                print(f"  {result}")


if __name__ == "__main__":
    main()
