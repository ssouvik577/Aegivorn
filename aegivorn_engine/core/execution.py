"""Runs detectors with bounded concurrency and per-detector deadlines."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextvars import copy_context
from dataclasses import dataclass

from aegivorn_engine.core.context import ScanContext
from aegivorn_engine.core.exceptions import EngineError, InvalidFindingError
from aegivorn_engine.core.interfaces import BaseDetector, DetectorPlan
from aegivorn_engine.core.registry import DetectorRegistry
from aegivorn_engine.core.schemas import DetectorRun, DetectorStatus, Finding

logger = logging.getLogger("aegivorn.engine")


@dataclass(frozen=True, slots=True)
class ExecutionReport:
    findings: tuple[Finding, ...]
    runs: tuple[DetectorRun, ...]

    @property
    def complete(self) -> bool:
        return not any(run.status.is_failure for run in self.runs)


@dataclass(frozen=True, slots=True)
class _Completed:
    applicable: bool
    version: str
    findings: tuple[Finding, ...] = ()
    duration_ms: float = 0.0


@dataclass(frozen=True, slots=True)
class _Submitted:
    plan: DetectorPlan
    future: Future[_Completed]
    started: float


class DetectorExecutor:
    """Executes planned detectors on a shared, bounded thread pool.

    Python cannot kill a running thread, so a detector that overruns its deadline
    is abandoned, not stopped, and keeps its worker until it returns. Admission is
    therefore capped: once ``max_workers + max_pending`` runs are in flight, new
    ones are reported as OVERLOADED instead of queueing without limit. Every
    failure is reported as a run; none is ever dropped.
    """

    def __init__(
        self, registry: DetectorRegistry, *, max_workers: int = 4, max_pending: int = 32
    ) -> None:
        if max_workers < 1 or max_pending < 0:
            raise ValueError("max_workers must be >= 1 and max_pending >= 0")
        self._registry = registry
        self._pool = ThreadPoolExecutor(max_workers, thread_name_prefix="aegivorn-detector")
        self._slots = threading.BoundedSemaphore(max_workers + max_pending)

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    def run(self, context: ScanContext, plans: Sequence[DetectorPlan]) -> ExecutionReport:
        submitted = [self._submit(context, plan) for plan in plans]
        findings: list[Finding] = []
        runs: list[DetectorRun] = []
        found: tuple[Finding, ...]
        for item in submitted:
            if isinstance(item, DetectorRun):
                run, found = item, ()
            else:
                run, found = self._collect(item)
            runs.append(run)
            findings.extend(found)
            if run.status.is_failure:
                logger.warning(
                    "detector did not complete",
                    extra={
                        "scan_request_id": context.request_id,
                        "detector": run.detector,
                        "detector_status": run.status.value,
                        "error_code": run.error_code,
                    },
                )
        return ExecutionReport(findings=tuple(findings), runs=tuple(runs))

    def _submit(self, context: ScanContext, plan: DetectorPlan) -> _Submitted | DetectorRun:
        started = time.perf_counter()
        if not self._slots.acquire(blocking=False):
            return _failed(plan, DetectorStatus.OVERLOADED, "executor_saturated", started)
        try:
            future = self._pool.submit(copy_context().run, self._execute, context, plan)
        except BaseException:
            self._slots.release()
            raise
        future.add_done_callback(lambda _: self._slots.release())
        return _Submitted(plan=plan, future=future, started=started)

    def _execute(self, context: ScanContext, plan: DetectorPlan) -> _Completed:
        # Built here, not in the caller, so slow model loading counts against the
        # detector's own deadline.
        detector = self._registry.get(plan.detector)
        if context.scan_type not in detector.scan_types:
            return _Completed(applicable=False, version=detector.version)
        started = time.perf_counter()
        findings = tuple(detector.scan(context))
        duration_ms = _elapsed_ms(started)
        for finding in findings:
            _check_finding(finding, detector, context)
        return _Completed(
            applicable=True,
            version=detector.version,
            findings=findings,
            duration_ms=duration_ms,
        )

    def _collect(self, item: _Submitted) -> tuple[DetectorRun, tuple[Finding, ...]]:
        plan, future = item.plan, item.future
        remaining = item.started + plan.timeout_seconds - time.perf_counter()
        # wait() rather than future.result(timeout): the latter cannot tell an
        # expired deadline from a detector that itself raised TimeoutError.
        if not wait([future], timeout=max(0.0, remaining)).done:
            future.cancel()
            return _failed(plan, DetectorStatus.TIMEOUT, "deadline_exceeded", item.started), ()
        error = future.exception()
        if error is not None:
            status, code = _classify(error)
            return _failed(plan, status, code, item.started), ()
        completed = future.result()
        run = DetectorRun(
            detector=plan.detector,
            version=completed.version,
            status=DetectorStatus.OK if completed.applicable else DetectorStatus.NOT_APPLICABLE,
            mandatory=plan.mandatory,
            duration_ms=completed.duration_ms,
            finding_count=len(completed.findings),
        )
        return run, completed.findings


def _classify(error: BaseException) -> tuple[DetectorStatus, str]:
    if isinstance(error, InvalidFindingError):
        return DetectorStatus.FAILED, error.code
    if isinstance(error, EngineError):
        return DetectorStatus.UNAVAILABLE, error.code
    # Only the type is reported: third-party libraries often quote their input in
    # error messages, and here the input may be sensitive.
    return DetectorStatus.FAILED, type(error).__name__


def _failed(plan: DetectorPlan, status: DetectorStatus, code: str, started: float) -> DetectorRun:
    return DetectorRun(
        detector=plan.detector,
        version=None,
        status=status,
        mandatory=plan.mandatory,
        duration_ms=_elapsed_ms(started),
        error_code=code,
    )


def _check_finding(finding: Finding, detector: BaseDetector, context: ScanContext) -> None:
    if finding.detector != detector.name:
        raise InvalidFindingError("finding is attributed to another detector")
    span = finding.span
    if span is None:
        return
    if span.segment >= len(context.segments):
        raise InvalidFindingError("finding refers to a segment that does not exist")
    if span.end > len(context.segments[span.segment].text):
        raise InvalidFindingError("finding span is outside the scanned content")


def _elapsed_ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)
