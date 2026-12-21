"""Authorization of tool calls. The application runs the tools, never Aegivorn."""

from __future__ import annotations

import redis
from django.utils.crypto import salted_hmac
from rest_framework.exceptions import ValidationError

from aegivorn_engine import Decision, ScanResult
from aegivorn_engine.tools.authorizer import ToolCall, authorize, strings
from aegivorn_engine.tools.policy import ToolsPolicy
from apps.core.exceptions import ServiceUnavailable
from apps.core.ratelimit import redis_client
from apps.projects.models import Project

MAX_TEXTS = 1000
# A session that has been quiet for this long starts from zero.
_SESSION_SECONDS = 24 * 60 * 60


def texts_of(arguments: dict[str, object]) -> list[str]:
    try:
        texts = [text for _, text in strings(arguments)]
    except ValueError:
        raise ValidationError({"arguments": ["The arguments are nested too deeply."]}) from None
    if len(texts) > MAX_TEXTS:
        raise ValidationError({"arguments": [f"At most {MAX_TEXTS} names and values."]})
    return texts or [""]


class SessionCounter:
    """Counts the calls of one tool in one session.

    A call is counted before it is judged, so that simultaneous ones cannot slip
    under the limit together, and taken back if it is refused.
    """

    def __init__(self, project: Project, tool: str, session: str) -> None:
        identity = f"{len(tool)}:{tool}:{session}"
        digest = salted_hmac("aegivorn.toolcalls", identity, algorithm="sha256").hexdigest()
        self._key = f"aegivorn:toolcalls:{project.pk}:{digest[:32]}"

    def add(self) -> int:
        """Returns how many calls there were before."""
        try:
            pipeline = redis_client().pipeline()
            pipeline.incr(self._key)
            pipeline.expire(self._key, _SESSION_SECONDS)
            return int(pipeline.execute()[0]) - 1
        except redis.RedisError:
            raise ServiceUnavailable("Tool calls cannot be counted at the moment.") from None

    def take_back(self) -> None:
        try:
            redis_client().decr(self._key)
        except redis.RedisError:
            return  # one call too many is counted, which errs on the safe side


class Authorization:
    """One call from its first check to its result."""

    def __init__(  # noqa: PLR0913 - keyword-only
        self,
        *,
        project: Project,
        policy: ToolsPolicy,
        tool: str,
        arguments: dict[str, object],
        granted_scopes: list[str],
        session: str | None,
    ) -> None:
        rule = policy.tools.get(tool)
        limited = rule is not None and rule.max_calls is not None
        self._counter = SessionCounter(project, tool, session) if session and limited else None
        previous = self._counter.add() if self._counter else None
        self.facts = authorize(
            ToolCall(
                name=tool,
                arguments=arguments,
                granted_scopes=frozenset(granted_scopes),
                previous_calls=previous,
            ),
            policy,
        )

    def finish(self, result: ScanResult | None) -> None:
        """Call this in every case, with None if there is no result."""
        refused = result is None or result.decision in (Decision.BLOCK, Decision.QUARANTINE)
        if self._counter and refused:
            self._counter.take_back()
