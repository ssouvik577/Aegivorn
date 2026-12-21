# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use **Report a vulnerability** on the **Security** page of this repository on GitHub. The report is then visible to the maintainers only. If that button is missing, open an issue that says only that you would like to report something in private, without any details.

Helpful contents:

- What an attacker can achieve, and what they need for it
- Steps to reproduce it, with the version or commit
- Settings that matter, without real keys or personal data

You can expect a confirmation that the report was read, an assessment, and a note when a fix is available. This is a project without paid staff, so no times are promised. Please allow time for a fix before you publish. If you wish, you are named in the release notes.

## What counts

Please report as a vulnerability:

- Access to data of another organization or project
- Getting around authentication, roles, scopes or limits
- Content, credentials or personal data in logs, records, webhooks or error messages
- Reaching internal systems through provider or webhook addresses
- Breaking out of the isolation in which files are read
- Content that passes although a detector failed or was not run
- Running code through a file, a policy, a rule or a model

**A text that is not recognized as an attack is not a vulnerability.** Detection is incomplete by nature; [docs/model-evaluation.md](docs/model-evaluation.md) says how incomplete. Such examples are welcome as ordinary issues, as long as they contain no real personal data.

## Versions

There is no release yet. Fixes go into the current state of the main branch.

## For operators

[docs/threat-model.md](docs/threat-model.md) lists what is protected and what is not. [docs/deployment.md](docs/deployment.md) describes a safe installation.
