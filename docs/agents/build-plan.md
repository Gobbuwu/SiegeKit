# Build plan template

Every piece of work gets a build plan before code. It is short, and it is checked (by the maintainer, or in project threads by the coordinator) before the first commit. Project threads keep it in the project files; otherwise it goes in the pull request description. Copy the sections below; drop a section only when it would be empty.

The spec it builds against is [the definition of done](../definition-of-done-1.0.md). Name its items as `DoD 1.N` for the numbered rows of section 1, and `DoD S: <first words>` for a line of sections 2 to 6 (for example `DoD 5: Self-scan`).

```markdown
# <Work>: build plan

Serves: DoD <items>. Source: <plan, issue or ADR>, read on main at <commit>.

## Clarify
Settle these before the plan is checked: nothing is built on an open question.

Open questions
| # | Question | Recommended answer | Decided by, answer |
| --- | --- | --- | --- |

Assumptions
| # | Assumption | Checked how (test, measurement, source) | Verified, or unverified and accepted by name |
| --- | --- | --- | --- |

## Shape
What changes and where, and what stays identical. Decisions go in an ADR.

## Tasks
Small steps, each one commit or a few, in build order. A task that serves no DoD item is dropped or raised under Clarify.

| # | Task | DoD item | Done when (evidence) |
| --- | --- | --- | --- |

## Verification
The commands and gate jobs that show the change works and nothing regressed, the environment they run in, and the review the merge rules need.
```
