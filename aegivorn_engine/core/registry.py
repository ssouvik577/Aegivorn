"""Detector registry: adds detectors without touching the pipeline."""

from __future__ import annotations

import threading
from collections.abc import Callable

from aegivorn_engine.core.exceptions import (
    DetectorInitializationError,
    DetectorNotRegisteredError,
    DetectorRegistrationError,
)
from aegivorn_engine.core.interfaces import BaseDetector

DetectorFactory = Callable[[], BaseDetector]


class DetectorRegistry:
    """Maps detector names to factories and builds each detector at most once.

    Construction is lazy because some detectors load large models. A failing
    factory is not cached, so a transient failure can recover on a later scan.
    """

    def __init__(self) -> None:
        self._factories: dict[str, DetectorFactory] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._instances: dict[str, BaseDetector] = {}

    def register(self, name: str, factory: DetectorFactory) -> None:
        if not name:
            raise DetectorRegistrationError("Detector name must not be empty")
        if name in self._factories:
            raise DetectorRegistrationError(f"Detector '{name}' is already registered")
        self._locks[name] = threading.Lock()
        self._factories[name] = factory

    def names(self) -> frozenset[str]:
        return frozenset(self._factories)

    def get(self, name: str) -> BaseDetector:
        instance = self._instances.get(name)
        if instance is not None:
            return instance
        if name not in self._factories:
            raise DetectorNotRegisteredError(f"Detector '{name}' is not registered")
        with self._locks[name]:
            if name not in self._instances:
                self._instances[name] = self._build(name)
            return self._instances[name]

    def _build(self, name: str) -> BaseDetector:
        try:
            detector = self._factories[name]()
        except Exception as exc:
            raise DetectorInitializationError(f"Detector '{name}' failed to initialize") from exc
        if not isinstance(detector, BaseDetector) or detector.name != name:
            raise DetectorInitializationError(
                f"Factory for '{name}' did not return a detector with that name"
            )
        return detector
