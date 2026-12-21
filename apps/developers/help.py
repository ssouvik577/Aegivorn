"""Limitations and troubleshooting, shown below the first steps."""

from __future__ import annotations

from dataclasses import dataclass

LIMITATIONS = (
    ("Attacks", "Not every attack is found. In our test it was fewer than half."),
    ("Harmless texts", "Some are stopped by mistake: 3.6 of 100 in the same test."),
    ("Languages", "Attacks are found mainly in English."),
    ("Personal data", "Names and street addresses mostly stay visible."),
    ("Pictures and sound", "They are not read, and neither are scanned pages."),
    ("Chat", "Text only. Streaming, tools and pictures are refused with an error."),
    ("Size", "200,000 characters per request, less if your policy says so, and 20 MB per file."),
    ("AI agents", "Aegivorn says whether a tool may run. Your application must obey."),
)


@dataclass(frozen=True, slots=True)
class Problem:
    seen: str
    why: str
    fix: str
    # Codes in the answers that this explains.
    codes: tuple[str, ...] = ()


PROBLEMS = (
    Problem(
        "No connection",
        "Aegivorn is not running, or the address is wrong. “localhost” works only on the computer "
        "that Aegivorn runs on.",
        "Run “docker compose ps” in the folder of Aegivorn. If something is missing, run “docker "
        "compose up -d”.",
    ),
    Problem(
        "401",
        "The API key is missing, wrong, expired or revoked.",
        "Check that the complete key is sent as “Authorization: Bearer YOUR_API_KEY”. If it is "
        "lost, create a new one on the page of the project.",
        ("authentication_failed", "not_authenticated"),
    ),
    Problem(
        "403",
        "The key lacks a permission.",
        "Create a key with the permission that the API reference names for this request.",
        ("permission_denied",),
    ),
    Problem(
        "403",
        "This is no fault: your policy stopped the question or the answer.",
        "Open the entry under Security events to see the reason.",
        ("content_blocked", "response_blocked", "approval_required"),
    ),
    Problem(
        "404",
        "No provider of this project offers the model you asked for.",
        "Open the provider on the page of the project and add the exact name of the model.",
        ("model_not_found",),
    ),
    Problem(
        "429",
        "The key has sent more requests in a minute than it may, or your AI provider has its own "
        "limit.",
        "Wait a moment and try again. For more requests, create a key with a higher limit.",
        ("throttled", "upstream_rate_limited"),
    ),
    Problem(
        "400",
        "The request contains something that the chat does not support, such as “stream”.",
        "Remove the setting that the message names.",
        ("unsupported_parameter", "streaming_unsupported"),
    ),
    Problem(
        "“This address is not on the list of permitted providers”",
        "Only addresses that the operator has permitted can be connected.",
        "Add the address to AEGIVORN_UPSTREAM_ALLOWLIST in the file .env, then run “docker compose "
        "up -d”.",
    ),
    Problem(
        "A file ends as “Not checked”",
        "Often no malware scanner is connected, or the file could not be read completely.",
        "Open the file under Documents to see the reason. The page Documents also says if the "
        "scanner is missing.",
    ),
    Problem(
        "An attack was not stopped",
        "The policy is in monitor mode, which only reports, or no rule knows this text.",
        "Try the text in the Playground. If nothing is found, add a rule under Detection rules.",
    ),
    Problem(
        "A harmless text was stopped",
        "A rule matched by mistake.",
        "Open the entry under Security events to see which rule it was, then change what your "
        "policy does with such findings.",
    ),
)
