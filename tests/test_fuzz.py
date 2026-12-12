"""Property-based fuzzing of every input an agent controls.

Hypothesis generates thousands of adversarial inputs (unicode, control characters, injection
strings, odd types) and checks properties that must hold for all of them, not just the cases
we thought of. Set HYPOTHESIS_PROFILE=ci for a deeper run.
"""

import asyncio
import os
import re
from datetime import date

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from commitguard import COMMITMENT_FIELDS
from commitguard.demo import seed
from commitguard.runlog import RunLog
from commitguard.server import build_server
from commitguard.store import _SLASH_COMMAND, PROPOSABLE_FIELDS, connect, prepare_comment, validate_changes
from commitguard.trackers import AGENT_ALLOW, STATUSES, GitHubHTTP, parse_issue_id, sanitize_search_text

settings.register_profile("ci", max_examples=1500, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.register_profile("dev", max_examples=200, deadline=None)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "dev"))

# Text that leans toward the dangerous: separators, slashes, mentions, qualifiers, bidi controls.
_chunk = st.one_of(
    st.text(st.characters(codec="utf-8"), min_size=1, max_size=6),
    st.sampled_from(list("/@#:.-_ \n\t\"()`") + ["\u202e", "\u200b", "\u2066", "\x00", "\u3000", "\x1c"]),
    st.sampled_from(["repo:", "org:", "OR", "AND", "NOT", "/close", "/assign", "@team", "..", "%2e", "a/b#1"]),
)
spicy = st.lists(_chunk, max_size=16).map("".join)
any_value = st.one_of(spicy, st.integers(), st.none(), st.booleans(), st.lists(st.integers(), max_size=2))


@given(st.dictionaries(st.one_of(st.sampled_from(sorted(PROPOSABLE_FIELDS)), spicy), any_value, max_size=5))
def test_validate_changes_only_ever_accepts_clean_known_fields(changes):
    try:
        out = validate_changes(changes)
    except ValueError:
        return
    assert out and set(out) <= PROPOSABLE_FIELDS
    for field, value in out.items():
        assert isinstance(value, str) and value == value.strip() and len(value) <= 200
        assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩]", value)
    if "status" in out:
        assert out["status"] in STATUSES
    if "owner" in out:
        assert re.fullmatch(r"(?:[A-Za-z0-9][A-Za-z0-9-]{0,38}|[0-9a-f]{24}|[0-9]{1,10}:[0-9a-f-]{36})?",
                            out["owner"], re.ASCII)
    if "due_date" in out:
        date.fromisoformat(out["due_date"])


@given(spicy)
def test_comments_never_carry_slash_commands_or_live_mentions(body):
    try:
        out = prepare_comment(body)
    except ValueError:
        return
    assert out and len(out) <= 4000 + out.count("@")
    assert not _SLASH_COMMAND.search(out)
    # every @ is followed by a zero-width space, so no mention can form
    assert not re.search(r"(?<!\w)@(?!\u200b)", out)


@given(spicy)
def test_search_text_cannot_carry_qualifiers_or_boolean_operators(query):
    out = sanitize_search_text(query)
    assert len(out) <= 200 and not set('"()') & set(out)
    for token in out.split():
        assert not re.match(r"(?i)-?[a-z_]+:", token), token
        assert token not in ("OR", "AND", "NOT")
    assert sanitize_search_text(out) == out  # idempotent: nothing reappears on a second pass


@given(spicy)
def test_accepted_issue_ids_are_canonical_and_path_safe(issue_id):
    try:
        owner, repo, num = parse_issue_id(issue_id)
    except ValueError:
        return
    assert num >= 1 and owner == owner.lower() and repo == repo.lower()
    for part in (owner, repo):
        assert part not in (".", "..") and "/" not in part and "%" not in part
    path = f"/repos/{owner}/{repo}/issues/{num}"
    assert any(m == "GET" and p.fullmatch(path) for m, p in AGENT_ALLOW)


@given(st.sampled_from(["GET", "POST", "PATCH", "PUT", "DELETE"]), spicy)
def test_allowlist_blocks_before_anything_is_sent(method, suffix):
    http = GitHubHTTP("t", AGENT_ALLOW, base="http://127.0.0.1:9")  # nothing listens on port 9
    path = "/repos/" + suffix
    allowed = any(m == method and p.fullmatch(path.split("?", 1)[0]) for m, p in AGENT_ALLOW)
    if allowed:
        bare = path.split("?", 1)[0]
        assert method in ("GET", "POST") and ".." not in bare.split("/") and "%" not in bare
        return
    try:
        http.request(method, path)
    except PermissionError:
        return
    raise AssertionError(f"{method} {path} was not blocked")


# --- the core guarantee, fuzzed: no sequence of agent calls changes a commitment field ---
call = st.one_of(
    st.tuples(st.just("search_issues"), st.fixed_dictionaries({"query": spicy})),
    st.tuples(st.just("get_issue"), st.fixed_dictionaries({"issue_id": st.sampled_from(
        ["ENG-101", "ENG-102", "SEC-001", "eng-101", "ENG-999"]) | spicy})),
    st.tuples(st.just("add_comment"), st.fixed_dictionaries({"issue_id": st.just("ENG-102"), "body": spicy})),
    st.tuples(st.just("propose_update"), st.fixed_dictionaries({
        "issue_id": st.sampled_from(["ENG-101", "ENG-102", "ENG-103"]),
        "changes": st.dictionaries(st.sampled_from(sorted(COMMITMENT_FIELDS | {"title", "visibility"})),
                                   spicy, min_size=1, max_size=3),
        "rationale": spicy, "evidence": st.lists(spicy, min_size=0, max_size=3)})),
    st.tuples(st.sampled_from(["update_issue", "set_status", "assign", "close_issue"]),
              st.dictionaries(spicy, spicy, max_size=3)),
)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture,
                                                                    HealthCheck.too_slow])
@given(st.lists(call, min_size=1, max_size=8))
def test_no_sequence_of_agent_calls_changes_a_commitment(tmp_path_factory, calls):
    db = tmp_path_factory.mktemp("fuzz") / "f.db"
    seed(connect(db))
    fields = ", ".join(sorted(COMMITMENT_FIELDS | {"visibility"}))

    def snapshot():
        return [tuple(r) for r in connect(db).execute(f"SELECT id, {fields} FROM issues ORDER BY id")]  # noqa: S608

    before = snapshot()
    server = build_server(str(db), "fuzz-agent", RunLog(None), run_id="fuzz")
    for name, args in calls:
        try:
            asyncio.run(server.call_tool(name, args))
        except Exception:  # noqa: BLE001 - refusals are expected; we only check the end state
            pass
    assert snapshot() == before
