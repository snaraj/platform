"""Allow/deny contract for the gh-pr-flow rules (scripts/validate_pr_flow.py)."""

from collections import UserDict
import re
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from . import test_ready_check_contract as ready_cases
from .support import REPO_ROOT, load_script
from .test_ready_check_contract import HEAD, LABELS, checks, comment

MODULE = load_script("validate_pr_flow.py")

AGENTS_CONTRACT = REPO_ROOT / "AGENTS.md"
# The agent-label roster as AGENTS.md writes it: a backticked label followed by
# the model it names, inside the "Agent labels" bullet. Parsing that bullet
# alone keeps every other backticked word in the contract out of the set.
AGENT_LABEL_ROSTER = re.compile(r"`([a-z0-9][a-z0-9.-]*)`\s*\((?:Claude|ChatGPT|GPT)[^)]*\)")


class BranchRuleTests(unittest.TestCase):
    def test_allows_reviewed_namespaces(self):
        for name in (
            "5.6-sol/141-v030-cleanup-repair",
            "fable5/stage0",
            "fable5/stage0-audit-repo-split",
            "deploy/pi-live-readiness",
            "import/monorepo-history",
            "ci/pr-gate",
            "docs/readme-badges",
            "feat/contact-form",
            "fix/frontend-dist",
            "chore/dependabot-pins",
            "media/ingest-design",
        ):
            self.assertIsNone(MODULE.branch_denial(name), name)

    def test_sol_namespace_does_not_generalize_branch_grammar(self):
        for name in (
            "5.6-sol",
            "5.6-sol/",
            "5.6-sol//double",
            "5.6-sol/UPPER",
            "5.6-terra/141-v030-cleanup-repair",
        ):
            self.assertIsNotNone(MODULE.branch_denial(name), repr(name))

    def test_denies_protected_and_malformed_names(self):
        for name in (
            "main",
            "master",
            "HEAD",
            "",
            None,
            "fable5/",
            "fable5",
            "ci",
            "feature",
            "fable5//double",
            "fable5/UPPER",
            "fable5/../escape",
            "fable5/name.lock",
            "-fable5/leading-dash",
            "release-1",
        ):
            self.assertIsNotNone(MODULE.branch_denial(name), repr(name))


class AgentLaneNamespaceTests(unittest.TestCase):
    """Issue #137: the namespace list had fallen behind the label taxonomy.

    `opus5/`, `opus4.8/`, `sonnet5/` and `daybreak-blue/` were all DENY while
    real work shipped from exactly those branches. The measured consequence
    was none — this validator is documentary, wired to no gate, and improving
    it wires it nowhere new — but a policy file that denies the repository's
    own convention is a trap for whoever eventually does wire it up.
    """

    def test_every_registered_lane_is_allowed_in_both_grammars(self):
        for lane in MODULE.AGENT_LANES:
            with self.subTest(lane=lane, grammar="legacy"):
                self.assertIsNone(MODULE.branch_denial(lane + "/some-topic"))
            for effort in MODULE.REASONING_EFFORTS:
                name = "{}-{}/137-namespace-taxonomy".format(lane, effort)
                with self.subTest(lane=lane, effort=effort):
                    self.assertIsNone(MODULE.branch_denial(name), name)

    def test_the_lane_registry_covers_every_agent_label_in_agents_md(self):
        """The rule for adding a future lane, made enforceable.

        AGENTS.md's "Agent labels" bullet is the roster; this validator must
        never be behind it. Deliberately a SUBSET assertion: the repository's
        live label set may register a lane before the contract prose names it,
        and the direction that matters is a documented lane being refused.
        """

        bullet = AGENTS_CONTRACT.read_text(encoding="utf-8").split(
            "- **Agent labels.**", 1
        )[1].split("\n- **", 1)[0]
        documented = set(AGENT_LABEL_ROSTER.findall(bullet))
        self.assertGreaterEqual(
            len(documented),
            4,
            "the agent-label roster parse found {}; it can no longer prove "
            "anything about the lane registry".format(sorted(documented)),
        )
        missing = documented - set(MODULE.AGENT_LANES)
        self.assertFalse(
            missing,
            "AGENTS.md documents agent labels this validator would deny: {} "
            "— add them to AGENT_LANES".format(sorted(missing)),
        )

    def test_effort_tagged_branches_must_still_name_their_issue(self):
        for name in (
            "opus5-high/no-issue-number",
            "fable5-med/-leading-dash",
            "sonnet5-low/97",
        ):
            with self.subTest(name=name):
                self.assertIsNotNone(MODULE.branch_denial(name), name)

    def test_an_unregistered_lane_or_effort_is_still_denied(self):
        for name in (
            "opus9/some-topic",
            "opus5-turbo/97-topic",
            "daybreak/97-topic",
            "opus5-high",
            "opus5-high/",
        ):
            with self.subTest(name=name):
                self.assertIsNotNone(MODULE.branch_denial(name), name)

    def test_lane_parsing_is_longest_match_first(self):
        """Vacuity probe for the sort in parse_lane.

        Injected registry, because the property needs a shorter lane that is a
        prefix of a longer one AND a leftover that spells a valid effort. With
        shortest-first matching this returns ("alpha", "low", ...) and the
        branch is attributed to the wrong writer.
        """

        lanes = ("alpha", "alpha-low")
        self.assertEqual(
            MODULE.parse_lane("alpha-low/97-topic", lanes=lanes),
            ("alpha-low", None, "97-topic"),
        )
        self.assertEqual(
            MODULE.parse_lane("alpha-low-high/97-topic", lanes=lanes),
            ("alpha-low", "high", "97-topic"),
        )
        self.assertEqual(
            MODULE.parse_lane("alpha-high/97-topic", lanes=lanes),
            ("alpha", "high", "97-topic"),
        )

    def test_allowed_namespaces_is_derived_from_the_registry(self):
        expected = len(MODULE.AGENT_LANES) * (1 + len(MODULE.REASONING_EFFORTS))
        expected += len(MODULE.GENERIC_NAMESPACES)
        self.assertEqual(len(MODULE.ALLOWED_NAMESPACES), expected)
        self.assertEqual(
            len(set(MODULE.ALLOWED_NAMESPACES)),
            expected,
            "a duplicated prefix means two registry entries collided",
        )


class RefspecRuleTests(unittest.TestCase):
    CURRENT = "fable5/stage0-audit-repo-split"

    def test_allows_same_name_branch_push_of_current_branch(self):
        for refspec in (
            self.CURRENT,
            "{0}:{0}".format(self.CURRENT),
            "refs/heads/{0}:refs/heads/{0}".format(self.CURRENT),
        ):
            self.assertIsNone(MODULE.refspec_denial(refspec, self.CURRENT), refspec)

    def test_allows_same_name_sol_branch_push_only(self):
        current = "5.6-sol/141-v030-cleanup-repair"
        for refspec in (
            current,
            "{0}:{0}".format(current),
            "refs/heads/{0}:refs/heads/{0}".format(current),
        ):
            self.assertIsNone(MODULE.refspec_denial(refspec, current), refspec)

        self.assertIsNotNone(
            MODULE.refspec_denial(
                "5.6-terra/141-v030-cleanup-repair:5.6-terra/141-v030-cleanup-repair",
                "5.6-terra/141-v030-cleanup-repair",
            )
        )

    def test_denies_force_delete_wildcard_tag_and_main(self):
        cases = (
            "+{0}:{0}".format(self.CURRENT),
            ":{0}".format(self.CURRENT),
            "{0}:".format(self.CURRENT),
            "refs/heads/*:refs/heads/*",
            "{0}:refs/tags/v1.0.0".format(self.CURRENT),
            "{0}:main".format(self.CURRENT),
            "{0}:refs/heads/main".format(self.CURRENT),
            "main:main",
            "",
        )
        for refspec in cases:
            self.assertIsNotNone(MODULE.refspec_denial(refspec, self.CURRENT), refspec)

    def test_denies_pushing_a_branch_other_than_current(self):
        self.assertIsNotNone(
            MODULE.refspec_denial("fable5/other:fable5/other", self.CURRENT)
        )

    def test_denies_cross_branch_and_unreviewed_namespaces(self):
        self.assertIsNotNone(
            MODULE.refspec_denial(
                "{0}:fable5/renamed".format(self.CURRENT), self.CURRENT
            )
        )
        self.assertIsNotNone(MODULE.refspec_denial("wip:wip", "wip"))


class OperationRuleTests(unittest.TestCase):
    def test_allows_only_bounded_agent_operations(self):
        for operation in ("author", "review", "comment", "draft-pr", "push-work-branch"):
            self.assertIsNone(MODULE.operation_denial(operation), operation)

    def test_never_merge_ready_rewrite_or_delete(self):
        for operation in sorted(MODULE.FORBIDDEN_AGENT_OPERATIONS):
            self.assertIsNotNone(MODULE.operation_denial(operation), operation)
        for unknown in ("", None, "deploy", "override"):
            self.assertIsNotNone(MODULE.operation_denial(unknown), repr(unknown))


class ProtectedMergeTests(unittest.TestCase):
    def setUp(self):
        ready = load_script("ready_check.py")
        self.review = MODULE.MergeReview(
            7, HEAD, "2" * 40, "owner-designated-agent", owner_account=True,
            scope_approved=True, independent_reviews=True, independent_coordinator=True)
        pull = dict(number=7, head=dict(sha=HEAD), draft=False, state="open", body="scope",
                    base=dict(sha=self.review.base, ref="main",
                              repo=dict(default_branch="main", id=ready.EPOCH.REPOSITORY_ID)),
                    labels=[dict(name=name) for name in LABELS])
        runs = [dict(c, head_sha=HEAD) for c in checks()]
        responses = [pull, {"behind_by": 0}, {"total_count": len(runs), "check_runs": runs}, [comment()]]
        with patch.object(ready, "gh", side_effect=responses):
            self.current = ready.snapshot("example/project", 7)
        self.current.update(number=pull["number"], repositoryId=pull["base"]["repo"]["id"],
                            baseSha=pull["base"]["sha"])

    def test_only_explicit_methods_with_complete_independent_evidence(self):
        for op in ("squash", "rebase"):
            self.assertIsNotNone(MODULE.operation_denial(op + "-merge"))
            self.assertIsNotNone(MODULE.protected_merge_denial(op))
            self.assertIsNotNone(MODULE.protected_merge_denial(op, review=self.review))
            self.assertIsNotNone(MODULE.protected_merge_denial(op, current=self.current))
            for actor in ("owner", "owner-designated-agent"):
                review = self.review._replace(operator=actor)
                self.assertIsNone(MODULE.protected_merge_denial(op, review=review, current=self.current))
        for op in ("merge", "auto-merge", "ready-author", "ready-reviewer", "approve-self",
                   "bypass", "rebase-main", "push-main", "force-push", "create-tag",
                   "publish-release", "delete-ref"):
            self.assertIsNotNone(MODULE.operation_denial(op), op)
            self.assertIsNotNone(MODULE.protected_merge_denial(op, review=self.review, current=self.current), op)

    def test_body_binding_reaches_ready_on_the_same_head(self):
        body = self.current["body"]
        self.assertTrue(body)
        receipt = ready_cases.BodyBindingTests.bound(body)
        current = dict(self.current, comments=[receipt])
        self.assertIsNone(MODULE.protected_merge_denial("squash", review=self.review, current=current))
        current["body"] = body + " changed"
        self.assertIsNotNone(MODULE.protected_merge_denial("squash", review=self.review, current=current))
        current["comments"] = [comment()]
        self.assertIsNone(MODULE.protected_merge_denial("squash", review=self.review, current=current))

    def test_malformed_evidence_returns_a_denial_without_raising(self):
        self.assertIsNone(MODULE.protected_merge_denial("rebase", review=self.review, current=self.current))
        runs = self.current["checks"]
        for case, review, current in (
            ("review", SimpleNamespace(**self.review._asdict()), self.current),
            ("snapshot", self.review, UserDict(self.current)),
            ("body", self.review, dict(self.current, body=1)),
            ("null row", self.review, dict(self.current, checks=[None] + runs[1:])),
            ("wrapped row", self.review, dict(self.current, checks=[UserDict(runs[0])] + runs[1:])),
        ):
            with self.subTest(case=case):
                try:
                    denial = MODULE.protected_merge_denial("rebase", review=review, current=current)
                except (AttributeError, TypeError) as error:
                    self.fail(f"expected denial, got {type(error).__name__}")
                self.assertIsInstance(denial, str)
                self.assertTrue(denial)

    def test_scope_operator_and_coordinator_cannot_be_inferred(self):
        for key in ("owner_account", "scope_approved", "independent_reviews", "independent_coordinator"):
            for value in (False, 1, None):
                review = self.review._replace(**{key: value})
                self.assertIsNotNone(MODULE.protected_merge_denial("squash", review=review,
                                                            current=self.current), (key, value))
        for actor in ("agent", "paired-phone", "author", "reviewer", "coordinator", None):
            self.assertIsNotNone(MODULE.protected_merge_denial("rebase", current=self.current,
                                                        review=self.review._replace(operator=actor)))

    def test_reject_drift_or_lost_ready_evidence(self):
        runs = self.current["checks"]
        for key, value in (
            ("repositoryId", 0), ("repositoryId", float(self.current["repositoryId"])),
            ("number", 8), ("number", 7.0), ("head", "3" * 40), ("baseSha", "4" * 40),
            ("draft", True), ("draft", 0), ("state", "closed"), ("baseRef", "topic"),
            ("behind_by", 1), ("behind_by", False), ("labels", []), ("comments", []),
            ("comments", [comment(head="5" * 40)]), ("comments", [comment(uid=1)]),
            ("comments", [comment(), comment(verdict="REQUEST-CHANGES")]),
            ("comments", [None]), ("checks", runs[1:]),
            ("checks", [dict(runs[0], head_sha="6" * 40)] + runs[1:]),
            ("checks", [dict(runs[0], conclusion="failure")] + runs[1:]),
            ("checks", runs[:-1] + [dict(runs[-1], status="in_progress")]),
        ):
            current = dict(self.current, **{key: value})
            self.assertIsNotNone(MODULE.protected_merge_denial("squash", review=self.review,
                                                        current=current), key)
        for key in ("labels", "checks", "comments"):
            current = dict(self.current, **{key: tuple(self.current[key])})
            self.assertIsNotNone(MODULE.protected_merge_denial("squash", review=self.review,
                                                        current=current), key)
        other = dict(self.current, baseRef="topic", defaultBranch="topic")
        self.assertIsNotNone(MODULE.protected_merge_denial("squash", review=self.review, current=other))
        for key in self.current:
            partial = self.current.copy()
            del partial[key]
            self.assertIsNotNone(MODULE.protected_merge_denial("rebase", review=self.review,
                                                        current=partial), key)

    def test_matching_malformed_targets_are_still_denied(self):
        bad_review = self.review._replace(number=7.0)
        self.assertIsNotNone(MODULE.protected_merge_denial("squash", review=bad_review, current=self.current))
        for field, key, value in (("number", "number", 0), ("number", "number", True),
                                  ("base", "baseSha", HEAD), ("base", "baseSha", "f" * 39),
                                  ("base", "baseSha", "0" * 40), ("base", "baseSha", 1)):
            review = self.review._replace(**{field: value})
            current = dict(self.current, **{key: value})
            self.assertIsNotNone(MODULE.protected_merge_denial("squash", review=review, current=current))


if __name__ == "__main__":
    unittest.main()
