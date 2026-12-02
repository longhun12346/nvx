"""Exact-source run selection guards, without GitHub or artifact downloads."""

import unittest

from release_ci_runs import resolve_runs, select_run, validate_run

SHA = "a" * 40


def run(run_id="1", **changes):
    value = dict(databaseId=int(run_id), event="workflow_dispatch", headSha=SHA,
                 status="completed", conclusion="success",
                 createdAt="2026-12-02T08:00:00Z", workflowName="Fork CI")
    value.update(changes)
    return value


class ReleaseCiRunTests(unittest.TestCase):
    def test_pr_run_head_sha_is_not_the_artifact_source_revision(self):
        with self.assertRaisesRegex(ValueError, "synthetic merge"):
            validate_run(run(event="pull_request"), SHA, "Fork CI")

    def test_selects_newest_exact_build_not_a_newer_pr_check(self):
        values = [run("3", event="pull_request", createdAt="2026-12-02T10:00:00Z"),
                  run("1", event="push"), run("2", createdAt="2026-12-02T09:00:00Z")]
        self.assertEqual(select_run(values, SHA, "Fork CI"), "2")

    def test_no_release_build_fails_before_download(self):
        with self.assertRaisesRegex(ValueError, "No successful exact-source"):
            select_run([run(event="pull_request")], SHA, "Fork CI")

    def test_rejects_wrong_revision_workflow_and_run_identity(self):
        for value, expected_id in (
            (run(headSha="b" * 40), None),
            (run(workflowName="nvx coverage"), None),
            (run(), "2"),
            (run(databaseId="1\nGUEST_RUN=2"), None),
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_run(value, SHA, "Fork CI", expected_id)

    def test_failed_pending_and_cancelled_builds_are_not_release_inputs(self):
        for changes in (dict(status="in_progress"), dict(conclusion="failure"),
                        dict(conclusion="cancelled"), dict(event="pull_request_target")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_run(run(**changes), SHA, "Fork CI")

    def test_explicit_ids_bypass_stale_lists_but_each_build_is_verified(self):
        calls = []

        def query(*arguments):
            calls.append(arguments)
            self.assertEqual(arguments[:2], ("run", "view"))
            return run(arguments[2], workflowName=(
                "Fork CI" if arguments[2] == "10" else "Fork guest assets"))

        self.assertEqual(resolve_runs("owner/repo", SHA, "10", "20", query),
                         {"BINARIES_RUN": "10", "GUEST_RUN": "20"})
        self.assertEqual(len(calls), 2)

    def test_selected_list_entry_is_revalidated_from_the_specific_run(self):
        def query(*arguments):
            return [run()] if arguments[1] == "list" else run(conclusion="failure")

        with self.assertRaisesRegex(ValueError, "completed successfully"):
            resolve_runs("owner/repo", SHA, query=query)

    def test_rejects_untrusted_explicit_id_and_short_revision(self):
        for revision, binary in ((SHA, "1;echo unsafe"), ("a" * 8, "1")):
            with self.subTest(binary=binary), self.assertRaises(ValueError):
                resolve_runs("owner/repo", revision, binary, "2",
                             lambda *args: self.fail("Must fail before querying GitHub"))

    def test_rejects_creation_time_missing_from_automatic_selection(self):
        with self.assertRaisesRegex(ValueError, "creation time"):
            select_run([run(createdAt="")], SHA, "Fork CI")


if __name__ == "__main__":
    unittest.main()
