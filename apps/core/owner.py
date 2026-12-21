"""Whom Aegivorn belongs to. The pages "Owner" and "How and why" show it."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Owner:
    name: str
    roles: tuple[str, ...]
    experience: str
    email: str
    since: int

    @property
    def initials(self) -> str:
        return "".join(part[0] for part in self.name.split())


OWNER = Owner(
    name="Souvik Singha",
    roles=("Full Stack Developer", "Applied AI Engineer"),
    experience="3+ Years of Industry Experience",
    email="singhasouvik58@gmail.com",
    since=2026,
)
