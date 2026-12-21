"""What each page in the sidebar is for, in one place.

The pages show it at their top, and "How and why" lists all of it.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Tab:
    key: str
    icon: str
    title: str
    text: str
    use: str
    url: str
    # What somebody can do there, for the explanation of all pages.
    points: tuple[str, ...] = ()
    who: str = "Everybody in the organization"


ADMINS = "Organization administrators"

TABS = (
    Tab(
        "overview",
        "layout-dashboard",
        "Overview",
        "How the latest scans of this organization ended: passed, masked or stopped, and which "
        "threats were found.",
        "Choose a period on the right. Open a scan to see why it was stopped.",
        "dashboard:overview",
        (
            "See at a glance whether something unusual is going on",
            "Open the latest scans that found something",
            "See how many incidents are still open",
        ),
    ),
    Tab(
        "projects",
        "folder",
        "Projects",
        "A project stands for one application that you protect. It has its own API keys, model "
        "providers, webhooks and security policy.",
        "Create a project for each application, then open it to make an API key.",
        "projects:list",
        (
            "Create an API key, replace it, or switch it off at once",
            "Connect an AI provider such as OpenAI, Groq, Azure, Anthropic or Ollama",
            "Choose the policy and say how sensitive the application is",
            "Add a webhook, so that another system is told about incidents",
        ),
        "Everybody can look. Developers and administrators change projects and keys, "
        "administrators alone connect providers, add webhooks and delete projects",
    ),
    Tab(
        "documents",
        "file-text",
        "Documents",
        "Files are checked here before an AI reads them: for malware, macros, hidden text, "
        "instructions aimed at AI, personal data and credentials.",
        "Upload a file and wait for the result. Use only files that are approved.",
        "documents:list",
        (
            "Upload PDF, Word, Excel, text, Markdown, CSV, JSON or HTML files",
            "Read what was found and on which page",
            "Scan a file again after a policy or rule has changed",
            "Files are stored encrypted and deleted by themselves after some days",
        ),
        "Everybody can look. Developers, analysts and administrators upload and delete",
    ),
    Tab(
        "events",
        "triangle-alert",
        "Security events",
        "Every scan made through the API, the gateway or an upload, with its decision. The "
        "scanned text itself is not stored.",
        "Filter the list, or open an entry to see what was found. Scans in the playground do not "
        "appear here.",
        "audit:events",
        (
            "Find out why a text was stopped, and where it came from",
            "Search by the number of a request, by project, threat or date",
            "Export the list as CSV or JSON",
        ),
    ),
    Tab(
        "incidents",
        "siren",
        "Incidents",
        "Serious threats that somebody should look at. Repetitions of the same threat in a project "
        "are added to one incident until it is closed.",
        "Open an incident, assign it, note what you found, and close it.",
        "incidents:list",
        (
            "See what was found, in which file, chat or request",
            "Assign an incident to a person and write down the result",
            "Close it as resolved, dismissed or a false alarm. That never changes a rule by itself",
        ),
        "Everybody can look. Analysts and administrators work on them",
    ),
    Tab(
        "analytics",
        "chart-column",
        "Analytics",
        "Decisions, threats and scan times over a longer period, calculated from the stored scan "
        "records.",
        "Choose a period and a project. Records are deleted when the time set in the policy ends, "
        "and then no longer count.",
        "analytics",
        (
            "Compare passed, masked and stopped texts by hour or day",
            "See which threats are the most frequent",
            "Check how long scans and AI providers take",
        ),
    ),
    Tab(
        "policies",
        "shield-check",
        "Security policies",
        "A policy decides what happens when something is found: block, mask, flag or allow. It "
        "also lists the tools that AI agents may use.",
        "Copy a built-in policy and change it, then assign it under Security on a project's page.",
        "policies:list",
        (
            "Start in monitor mode, which only reports, and change to enforcement later",
            "Decide for each kind of finding what happens",
            "Go back to an earlier version with one click. No version is lost",
            "List the tools an agent may use, and which of them need a person's approval",
        ),
        "Everybody can look. Analysts and administrators change them",
    ),
    Tab(
        "rules",
        "list-checks",
        "Detection rules",
        "What Aegivorn looks for. Besides the built-in rules you can add patterns of your own, and "
        "texts that must never leak, such as a system prompt.",
        "New rules apply to all projects at once. What happens on a match is set in each policy.",
        "rules:list",
        (
            "Add a pattern, for example for employee numbers",
            "Protect a text, so that the AI cannot repeat it. Only hashes of it are stored",
            "Read all built-in rules",
        ),
        "Everybody can look. Analysts and administrators change them",
    ),
    Tab(
        "playground",
        "search",
        "Security playground",
        "Try out what Aegivorn does with a text, without writing code. Nothing that you enter is "
        "stored.",
        "Paste a text, choose a policy and press Scan. This is also the way to test a new policy "
        "before you activate it.",
        "playground",
        (
            "See the decision, the reasons and the masked text",
            "Compare policies with the same text",
            "Try a new rule before it matters",
        ),
        "Developers, analysts and administrators",
    ),
    Tab(
        "developers",
        "code-xml",
        "Developers",
        "Everything you need to connect your own application to Aegivorn: from any programming "
        "language, with the Python SDK, or by changing two settings.",
        "New here? Follow the steps under Get started.",
        "developers:start",
        (
            "Follow four steps to the first request",
            "Look up every request, with samples in Python, Node.js, PHP and cURL",
            "Send requests straight from the page",
            "Install the Python SDK and copy complete examples",
        ),
    ),
    Tab(
        "members",
        "users",
        "Members",
        "The people who can open this organization. Their role decides what they may see and "
        "change.",
        "Add a person by email, or change a role. An analyst handles policies and incidents, a "
        "developer projects and keys, an auditor only reads.",
        "organizations:members",
        (
            "Add and remove people",
            "Choose between administrator, security analyst, developer and auditor",
        ),
        f"Everybody can look. {ADMINS} change them",
    ),
    Tab(
        "audit",
        "book-open",
        "Audit log",
        "Who changed what: members, projects, keys, providers, policies, rules and incidents. "
        "Entries cannot be edited or deleted here.",
        "Filter by event or date, and export the result for a review.",
        "audit:log",
        (
            "Find out who changed a policy or created a key, and when",
            "Export the entries for a review",
        ),
        "Analysts, auditors and administrators",
    ),
    Tab(
        "settings",
        "settings",
        "Settings",
        "The name and state of this organization.",
        "Only organization administrators can change these.",
        "organizations:settings",
        ("Change the name of the organization",),
        ADMINS,
    ),
)

ABOUT = Tab(
    "about",
    "lightbulb",
    "How and why",
    "What Aegivorn is for, how it works, what every page does, and under which license you may use "
    "it.",
    "Read this first if you are new, or share it with somebody who asks.",
    "about",
)

OWNER = Tab(
    "owner",
    "user",
    "Owner",
    "Who Aegivorn belongs to, and how to reach them.",
    "Write to this address if you have a question about Aegivorn.",
    "owner",
)

BY_KEY = {tab.key: tab for tab in (*TABS, ABOUT, OWNER)}
