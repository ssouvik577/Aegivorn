"""Rules that an organization wrote for itself."""

from __future__ import annotations

import time

from aegivorn_engine.classifiers.rule_based import RuleTimeoutError
from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.evidence import describe, excerpt
from aegivorn_engine.core.interfaces import BaseDetector
from aegivorn_engine.core.schemas import Finding, ThreatCategory
from aegivorn_engine.core.views import text_views

_MAX_SECONDS = 4.0
# In these categories the match is an instruction rather than something to keep secret.
_QUOTABLE = frozenset({ThreatCategory.PROMPT_INJECTION, ThreatCategory.JAILBREAK})


class CustomRuleDetector(BaseDetector):
    name = "custom_rules"
    version = "1.0.0"

    def scan(self, context: ScanContext) -> list[Finding]:
        rules = [rule for rule in context.custom_rules if context.scan_type in rule.scan_types]
        if not rules:
            return []
        deadline = time.monotonic() + _MAX_SECONDS
        findings = []
        for view in text_views(context):
            trusted = context.segments[view.segment].trusted
            for rule in rules:
                if time.monotonic() > deadline:
                    raise RuleTimeoutError("custom rules exceeded their time budget")
                quotable = rule.category in _QUOTABLE
                if trusted and quotable:
                    continue
                for match in rule.regex.finditer(view.text):
                    length = match.end() - match.start()
                    findings.append(
                        Finding(
                            category=rule.category,
                            type=rule.type,
                            confidence=rule.weight,
                            severity=rule.severity,
                            detector=self.name,
                            detector_version=self.version,
                            rule_id=rule.id,
                            span=view.span(match.start(), match.end()),
                            evidence=excerpt(match[0]) if quotable else describe(rule.type, length),
                            explanation=f"{rule.name} ({rule.id}).",
                        )
                    )
        return findings
