"""Structured exceptions raised by the engine.

Every exception carries a stable ``code`` that callers may log or return. The
messages never contain scanned content.
"""

from __future__ import annotations


class EngineError(Exception):
    """Base class for all engine errors."""

    code = "engine_error"


class InputValidationError(EngineError):
    """The scan context violates a hard limit or is malformed."""

    code = "invalid_input"


class DetectorRegistrationError(EngineError):
    """A detector was registered twice or under an empty name."""

    code = "detector_registration_error"


class DetectorNotRegisteredError(EngineError):
    """A detector was requested that the registry does not know about."""

    code = "detector_not_registered"


class DetectorInitializationError(EngineError):
    """A detector factory raised or returned an unusable object."""

    code = "detector_initialization_failed"


class InvalidFindingError(EngineError):
    """A detector returned a finding that breaks the engine contract."""

    code = "invalid_finding"


class PipelineStageError(EngineError):
    """A non-detector stage failed, so no trustworthy decision exists.

    Callers must treat this as a denial: there is no result to fall back on.
    """

    code = "pipeline_stage_failed"

    def __init__(self, stage: str) -> None:
        super().__init__(f"Pipeline stage '{stage}' failed")
        self.stage = stage
