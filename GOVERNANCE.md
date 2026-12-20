# Governance

TiroCrypt is maintained by the repository maintainers at BeyondCommit.
The code owners listed in [.github/CODEOWNERS](.github/CODEOWNERS) triage
issues and review proposed changes. Maintainers grant write access, decide
release timing and resolve disagreements after hearing the affected contributors.

Use issues for proposals and pull requests for implementation. Document alternatives,
compatibility and operating costs for changes to protocols, storage or key handling.
Record the final decision on the proposal. Follow [SECURITY.md](SECURITY.md)
for confidential issues. A maintainer with a conflict should disclose it and
refer the decision to an uninvolved reviewer.

Before publishing, maintainers check the changelog, passing tests and security
jobs, enable private reporting and restrict release tags. A stable version tag
on the reviewed commit starts the release workflow. If publication fails,
inspect registry digests and attestations before retrying. Never move a released tag.
