"""CommitGuard: an issue-tracker MCP server with structurally blocked commitment writes."""

__version__ = "0.1.0"

# Fields that represent a commitment someone made. An agent may propose a change
# to these, but no agent-facing code path can write them.
COMMITMENT_FIELDS = frozenset({"owner", "due_date", "status"})
