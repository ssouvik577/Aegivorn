"""Detection rules that organizations add."""

from __future__ import annotations

from typing import ClassVar

from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator, RegexValidator
from django.db import models
from pydantic import ValidationError as PydanticError

from aegivorn_engine import ScanType, Severity, ThreatCategory
from aegivorn_engine.protected import Classification, ProtectedText
from aegivorn_engine.rules.loader import CustomRule
from apps.core.labels import labels
from apps.core.models import BaseModel
from apps.organizations.models import Organization

CATEGORIES = [
    (ThreatCategory.PROMPT_INJECTION.value, "Prompt injection"),
    (ThreatCategory.JAILBREAK.value, "Jailbreak"),
    (ThreatCategory.PII.value, "Personal data"),
    (ThreatCategory.DATA_LEAKAGE.value, "Confidential information"),
    (ThreatCategory.MALICIOUS_CONTENT.value, "Malicious content"),
]
SCAN_TYPES = [
    (ScanType.USER_INPUT.value, "User input"),
    (ScanType.MODEL_OUTPUT.value, "Model output"),
    (ScanType.RAG_CONTEXT.value, "Retrieved context"),
    (ScanType.DOCUMENT.value, "Documents"),
    (ScanType.TOOL_CALL.value, "Tool calls"),
    (ScanType.TOOL_RESPONSE.value, "Tool responses"),
]


class CustomSecurityRule(BaseModel):
    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="custom_rules"
    )
    number = models.PositiveSmallIntegerField(editable=False)
    name = models.CharField(max_length=100)
    finding_type = models.CharField(
        max_length=40,
        validators=[RegexValidator(r"^[A-Z][A-Z0-9_]+$", "Use capital letters, digits and _.")],
        help_text="Shown in reports, for example EMPLOYEE_NUMBER.",
    )
    pattern = models.TextField(
        max_length=2000,
        help_text=(
            "A regular expression. Every repeat needs an upper limit: {1,20} instead of +. "
            "Any run of spaces or line breaks in a text counts as one."
        ),
    )
    case_sensitive = models.BooleanField(default=False)
    category = models.CharField(max_length=30, choices=CATEGORIES)
    severity = models.CharField(
        max_length=10,
        choices=labels(Severity),
        default=Severity.MEDIUM.value,
    )
    confidence = models.FloatField(
        default=0.8,
        validators=[MinValueValidator(0), MaxValueValidator(1)],
        help_text="The default policy blocks from 0.7 and flags from 0.4.",
    )
    scan_types = ArrayField(models.CharField(max_length=20, choices=SCAN_TYPES))
    enabled = models.BooleanField(default=True)
    # Kept, because scan records refer to rules by number.
    deleted_at = models.DateTimeField(null=True, editable=False)

    objects: ClassVar[models.Manager[CustomSecurityRule]] = models.Manager()

    class Meta:
        ordering = ["number"]
        constraints = [
            models.UniqueConstraint(fields=["organization", "number"], name="rules_number_unique")
        ]

    def __str__(self) -> str:
        return f"{self.identifier} {self.name}"

    @property
    def identifier(self) -> str:
        return f"ORG-{self.number or 0:03}"

    def to_engine(self) -> CustomRule:
        """Raises pydantic's ``ValidationError`` for patterns that are invalid or slow."""
        return CustomRule(
            id=self.identifier,
            name=self.name,
            description=self.name,
            type=self.finding_type,
            severity=Severity(self.severity),
            weight=self.confidence,
            pattern=self.pattern,
            enabled=self.enabled,
            scan_types=frozenset(ScanType(value) for value in self.scan_types or ()),
            case_sensitive=self.case_sensitive,
            verbose=False,
            category=ThreatCategory(self.category),
        )

    def clean(self) -> None:
        try:
            self.to_engine()
        except PydanticError as exc:
            # Other problems are reported by the fields themselves.
            for error in exc.errors():
                if not error["loc"]:
                    message = error["msg"].removeprefix(f"Value error, {self.identifier}: ")
                    raise ValidationError({"pattern": message}) from None
        except ValueError:
            return  # a choice that does not exist, also reported by its field


class ProtectedContent(BaseModel):
    """A text that must not leave. Only keyed hashes of it are stored, not the text."""

    organization = models.ForeignKey(
        Organization, on_delete=models.PROTECT, related_name="protected_content"
    )
    name = models.CharField(max_length=100)
    classification = models.CharField(
        max_length=20, choices=labels(Classification), default=Classification.CONFIDENTIAL.value
    )
    scan_types = ArrayField(models.CharField(max_length=20, choices=SCAN_TYPES))
    fingerprints = models.BinaryField(help_text="Hashes of eight bytes each.")
    word_count = models.PositiveIntegerField()

    objects: ClassVar[models.Manager[ProtectedContent]] = models.Manager()

    class Meta:
        verbose_name_plural = "protected content"
        ordering = ["created_at"]

    def __str__(self) -> str:
        return self.name

    def to_engine(self) -> ProtectedText:
        data = bytes(self.fingerprints)
        return ProtectedText(
            name=self.name,
            classification=Classification(self.classification),
            scan_types=frozenset(ScanType(value) for value in self.scan_types),
            fingerprints=frozenset(data[i : i + 8] for i in range(0, len(data), 8)),
        )
