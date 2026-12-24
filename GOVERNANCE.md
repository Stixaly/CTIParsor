# Governance

CTIParsor has one maintainer. They decide what changes, review and merge pull
requests, and cut releases. There is no committee and no vote.

## Decisions

A significant design decision is written down as an Architecture Decision
Record in [docs/adr/](docs/adr/), so the reasoning outlives the discussion.
Copy an existing ADR and append to it; do not rewrite a decision that is made.

## Proposing a change

Open an issue first for anything larger than a fix, so the approach can be
agreed, then a pull request. [CONTRIBUTING.md](CONTRIBUTING.md) describes how a
change gets in and what it must pass.

## Becoming a regular contributor

There is no automatic path to a standing role. A contributor whose changes are
consistently useful may be asked, and may agree, to take on more; the
maintainer grants any such role explicitly. Nothing here confers a right to
merge, to release, or to administer the repository.

Today a pull request needs the CI checks to pass, not an approval: only the
maintainer can write to the repository. The maintainer decided on 2026-12-24
that one approval becomes mandatory; the rule is turned on with the second
account that can give it
([ADR-0078](docs/adr/0078-repository-security-settings-and-workflow-hardening.md)).
Before anyone else gets write access, the branch rules will require that approval
from a code owner.

## Absence and delegation

If the maintainer is unavailable, see
[Maintenance continuity](docs/maintenance-continuity.md) for what can and
cannot be done and how a release can be delegated.
