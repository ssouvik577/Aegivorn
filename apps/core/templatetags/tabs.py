"""``{% tab_intro "projects" %}`` explains a page at its top."""

from __future__ import annotations

from typing import Any

from django import template

from apps.core.tabs import BY_KEY

register = template.Library()


@register.inclusion_tag("components/tab_intro.html")
def tab_intro(key: str) -> dict[str, Any]:
    tab = BY_KEY[key]
    return {"icon": tab.icon, "title": tab.title, "text": tab.text, "use": tab.use}
