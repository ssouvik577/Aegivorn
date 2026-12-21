"""Loads a classifier from a local directory with ONNX Runtime.

Optional: needs ``onnxruntime`` and ``tokenizers``. Nothing is downloaded, and no
code from the model repository is run: only a graph and a vocabulary are read.
The files must match the hashes recorded when the model was fetched.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from importlib import import_module
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from aegivorn_engine.classifiers.hybrid import HybridConfig
from aegivorn_engine.classifiers.transformer import (
    ClassifierConfig,
    ModelError,
    TransformerClassifier,
)

MANIFEST = "manifest.json"
MODEL_FILE = "model.onnx"
TOKENIZER_FILE = "tokenizer.json"


def load_classifier(
    config_path: Path, models_dir: Path, *, threads: int = 2, use_gpu: bool = False
) -> TransformerClassifier:
    """Build the classifier that ``config_path`` describes.

    Raises ``ModelError`` if anything is missing or differs from the manifest.
    """
    directory = models_dir / config_path.stem
    manifest = _verified_manifest(directory)
    try:
        settings = yaml.safe_load(config_path.read_text("utf-8"))["classifier"]
        config = ClassifierConfig(**settings, revision=manifest["revision"])
    except (OSError, yaml.YAMLError, KeyError, TypeError, ValidationError) as exc:
        raise ModelError(f"invalid model configuration: {type(exc).__name__}") from exc
    try:
        tokenizer = _FileTokenizer(directory / TOKENIZER_FILE)
        session = _OnnxSession(directory / MODEL_FILE, threads=threads, use_gpu=use_gpu)
    except ImportError as exc:
        raise ModelError(f"missing package: {exc.name}") from exc
    return TransformerClassifier(config, tokenizer, session)


def load_thresholds(config_path: Path) -> HybridConfig:
    """How far to believe this model, from the section ``hybrid`` of its configuration."""
    try:
        values = yaml.safe_load(config_path.read_text("utf-8")).get("hybrid") or {}
        return HybridConfig(**values)
    except (OSError, yaml.YAMLError, AttributeError, TypeError, ValidationError) as exc:
        raise ModelError(f"invalid model configuration: {type(exc).__name__}") from exc


def _verified_manifest(directory: Path) -> dict[str, Any]:
    try:
        manifest: dict[str, Any] = json.loads((directory / MANIFEST).read_text("utf-8"))
        for name in (MODEL_FILE, TOKENIZER_FILE):
            with (directory / name).open("rb") as file:
                actual = hashlib.file_digest(file, "sha256").hexdigest()
            if actual != manifest["sha256"][name]:
                raise ModelError(f"{name} does not match its recorded hash")
    except (OSError, ValueError, KeyError) as exc:
        raise ModelError("model files are missing; see docs/detection-engine.md") from exc
    return manifest


class _FileTokenizer:
    def __init__(self, path: Path) -> None:
        self._tokenizer = import_module("tokenizers").Tokenizer.from_file(str(path))
        # Windows are cut by TransformerClassifier, which must see every token.
        self._tokenizer.no_truncation()
        self._tokenizer.no_padding()

    def encode(self, text: str) -> tuple[Sequence[int], Sequence[tuple[int, int]]]:
        encoding = self._tokenizer.encode(text, add_special_tokens=False)
        return encoding.ids, encoding.offsets


class _OnnxSession:
    def __init__(self, path: Path, *, threads: int, use_gpu: bool) -> None:
        self._numpy = import_module("numpy")
        runtime = import_module("onnxruntime")
        options = runtime.SessionOptions()
        options.intra_op_num_threads = threads
        providers = ["CUDAExecutionProvider"] if use_gpu else []
        self._session = runtime.InferenceSession(
            str(path), options, providers=[*providers, "CPUExecutionProvider"]
        )
        self._inputs = {item.name for item in self._session.get_inputs()}

    def run(
        self, input_ids: list[list[int]], attention_mask: list[list[int]]
    ) -> Sequence[Sequence[float]]:
        ids = self._numpy.asarray(input_ids, dtype=self._numpy.int64)
        feeds = {
            "input_ids": ids,
            "attention_mask": self._numpy.asarray(attention_mask, dtype=self._numpy.int64),
            "token_type_ids": self._numpy.zeros_like(ids),
        }
        outputs = self._session.run(
            None, {name: value for name, value in feeds.items() if name in self._inputs}
        )
        logits: Sequence[Sequence[float]] = outputs[0].tolist()
        return logits
