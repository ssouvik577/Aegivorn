"""Creating, versioning and resolving policies."""

from __future__ import annotations

from functools import lru_cache
from uuid import UUID

from django.conf import settings
from django.db import IntegrityError, transaction

from aegivorn_engine.policies.evaluator import DocumentPolicyEvaluator
from aegivorn_engine.policies.schema import PolicyDocument, PolicyError, load_policy
from apps.audit.services import Value, record_event
from apps.organizations.models import Organization
from apps.policies.models import PolicyVersion, SecurityPolicy
from apps.projects.models import Project

DEFAULT_POLICY = "default-security-policy"


class PolicyChangeError(Exception):
    """A change that is not possible. The message is for users."""


@lru_cache(maxsize=1)
def builtin_policies() -> dict[str, DocumentPolicyEvaluator]:
    """Policies shipped with the application, the default first."""
    documents = [
        load_policy(path) for path in sorted(settings.SECURITY_POLICIES_DIR.glob("*.yaml"))
    ]
    documents.sort(key=lambda document: document.name != DEFAULT_POLICY)
    if not documents or documents[0].name != DEFAULT_POLICY:
        raise PolicyError(f"{DEFAULT_POLICY} is missing")
    return {document.name: DocumentPolicyEvaluator(document) for document in documents}


@lru_cache(maxsize=512)
def _evaluator(version_id: UUID) -> DocumentPolicyEvaluator:
    """Safe to cache for the life of the process: a version never changes."""
    return DocumentPolicyEvaluator(PolicyVersion.objects.get(pk=version_id).document)


def evaluator_for(version: PolicyVersion) -> DocumentPolicyEvaluator:
    return _evaluator(version.pk)


def effective_policy(project: Project) -> DocumentPolicyEvaluator:
    """The project's active policy, or the built-in default if none is assigned.

    Raises ``PolicyError`` if the stored policy is unusable. It does not fall back
    to the default then, because that might be less strict.
    """
    if project.policy_id is None:
        return builtin_policies()[DEFAULT_POLICY]
    policy = project.policy
    if policy is None or policy.active_version_id is None:
        raise PolicyError("the project's policy has no active version")
    return _evaluator(policy.active_version_id)


def create_policy(
    *,
    organization: Organization,
    document: PolicyDocument,
    actor_id: UUID | None,
    note: str = "",
    acting_key_id: UUID | None = None,
) -> SecurityPolicy:
    """Create a policy whose first version is active."""
    if document.name in builtin_policies():
        raise PolicyChangeError("This name belongs to a built-in policy. Choose another.")
    try:
        with transaction.atomic():
            policy = SecurityPolicy.objects.create(organization=organization, name=document.name)
            version = _store(policy, document, 1, actor_id, note)
            policy.active_version = version
            policy.save(update_fields=["active_version", "updated_at"])
            _record("policy_created", policy, actor_id, acting_key_id, version=1)
    except IntegrityError:
        raise PolicyChangeError("A policy with this name already exists.") from None
    return policy


@transaction.atomic
def add_version(
    *,
    policy: SecurityPolicy,
    document: PolicyDocument,
    actor_id: UUID | None,
    note: str = "",
    acting_key_id: UUID | None = None,
) -> PolicyVersion:
    """Store changed settings. They take effect only once activated."""
    locked = SecurityPolicy.objects.select_for_update().get(pk=policy.pk)
    latest = locked.versions.first()
    number = latest.number + 1 if latest else 1
    version = _store(locked, document, number, actor_id, note)
    _record("policy_version_created", locked, actor_id, acting_key_id, version=number)
    return version


@transaction.atomic
def activate(
    *,
    policy: SecurityPolicy,
    version: PolicyVersion,
    actor_id: UUID | None,
    acting_key_id: UUID | None = None,
    event: str = "policy_activated",
) -> None:
    locked = SecurityPolicy.objects.select_for_update(of=("self",)).get(pk=policy.pk)
    if version.policy_id != locked.pk:
        raise PolicyChangeError("That version belongs to another policy.")
    try:
        _ = version.document
    except PolicyError as exc:
        raise PolicyChangeError(f"This version is no longer valid: {exc}") from None
    previous = locked.active_version.number if locked.active_version else None
    locked.active_version = version
    locked.save(update_fields=["active_version", "updated_at"])
    _record(event, locked, actor_id, acting_key_id, version=version.number, previous=previous)


def rollback(
    *, policy: SecurityPolicy, actor_id: UUID | None, acting_key_id: UUID | None = None
) -> PolicyVersion:
    """Activate the version before the active one."""
    policy.refresh_from_db()
    if policy.active_version is None:
        raise PolicyChangeError("The policy has no active version.")
    target = policy.versions.filter(number__lt=policy.active_version.number).first()
    if target is None:
        raise PolicyChangeError("There is no earlier version.")
    activate(
        policy=policy,
        version=target,
        actor_id=actor_id,
        acting_key_id=acting_key_id,
        event="policy_rolled_back",
    )
    return target


def _store(
    policy: SecurityPolicy,
    document: PolicyDocument,
    number: int,
    actor_id: UUID | None,
    note: str,
) -> PolicyVersion:
    final = document.model_copy(update={"name": policy.name, "version": number})
    return PolicyVersion.objects.create(
        policy=policy,
        number=number,
        content=final.model_dump(mode="json"),
        note=note,
        created_by_id=actor_id,
    )


def _record(
    event: str,
    policy: SecurityPolicy,
    actor_id: UUID | None,
    acting_key_id: UUID | None,
    **details: Value,
) -> None:
    record_event(
        event,
        actor_id=actor_id,
        organization_id=policy.organization_id,
        acting_key_id=acting_key_id,
        policy_id=policy.pk,
        policy=policy.name,
        **details,
    )
