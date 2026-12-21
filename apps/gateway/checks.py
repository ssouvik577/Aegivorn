"""Finds broken rules, policies and settings at startup instead of at the first scan."""

from typing import Any

from django.conf import settings
from django.core.checks import CheckMessage, Error, register

from aegivorn_engine.core.exceptions import EngineError
from aegivorn_engine.rules.loader import load_rules
from aegivorn_engine.scanners.yara_rules import compile_rules
from apps.gateway.engine import engine_config, get_engine
from apps.policies.services import builtin_policies
from apps.providers.destinations import allowed_origins


@register()
def security_engine_check(app_configs: Any, **kwargs: Any) -> list[CheckMessage]:
    try:
        engine_config()
    except ValueError as exc:
        return [Error(f"Invalid engine settings: {exc}", id="aegivorn.E001")]
    problems: list[CheckMessage] = []
    try:
        allowed_origins()
    except ValueError as exc:
        problems.append(Error(f"Invalid AEGIVORN_UPSTREAM_ALLOWLIST: {exc}", id="aegivorn.E004"))
    files = sorted(settings.SECURITY_RULES_DIR.glob("*.yaml"))
    if not files:
        problems.append(Error("No detection rules found.", id="aegivorn.E002"))
    for path in files:
        try:
            load_rules(path)
        except EngineError as exc:
            problems.append(Error(str(exc), id="aegivorn.E002"))
    try:
        compile_rules(settings.YARA_RULES_DIR)
    except Exception as exc:  # noqa: BLE001 - yara has its own hierarchy of errors
        problems.append(Error(f"YARA rules cannot be used: {exc}", id="aegivorn.E005"))
    try:
        known = get_engine().registry.names()
        for name, policy in builtin_policies().items():
            if unknown := set(policy.document.detectors) - known:
                problems.append(
                    Error(f"{name} uses unknown detectors: {sorted(unknown)}", id="aegivorn.E003")
                )
    except EngineError as exc:
        problems.append(Error(str(exc), id="aegivorn.E003"))
    return problems
