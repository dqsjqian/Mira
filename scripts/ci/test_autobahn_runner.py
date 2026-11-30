#!/usr/bin/env python3
"""Test runner verdicts and process handling without installing or running Autobahn."""

import contextlib
import io
import json
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import run_autobahn as runner


class TemporaryFiles(unittest.TestCase):
    def setUp(self):
        build = Path(__file__).resolve().parents[2] / "build"
        build.mkdir(exist_ok=True)
        directory = tempfile.TemporaryDirectory(prefix="autobahn-runner-test-", dir=build)
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)


class SummaryTests(TemporaryFiles):
    def report(self, rows, expected=("1.1.1",), agent="Mira-server"):
        path = self.directory / "index.json"
        runner.write_json(path, {agent: rows})
        return runner.summarize(path, "Mira-server", expected)

    def test_complete_nonempty_report_passes(self):
        result = self.report({"1.1.1": {"behavior": "OK", "behaviorClose": "OK"}})
        self.assertTrue(result["passed"])
        self.assertTrue(result["strict_passed"])
        self.assertEqual(result["executed_count"], 1)
        self.assertEqual(result["non_strict_count"], 0)

    def test_missing_empty_and_wrong_agent_reports_fail(self):
        missing = runner.summarize(self.directory / "missing.json", "Mira-server", ["1.1.1"])
        for result in (missing, self.report({}), self.report({}, expected=()),
                       self.report({"1.1.1": {"behavior": "OK", "behaviorClose": "OK"}}, agent="other")):
            with self.subTest(result=result):
                self.assertFalse(result["passed"])
                self.assertFalse(result["strict_passed"])
                self.assertEqual(result["executed_count"], 0)

    def test_missing_and_unexpected_cases_fail(self):
        rows = {"1.1.1": {"behavior": "OK", "behaviorClose": "OK"}}
        missing = self.report(rows, expected=("1.1.1", "1.1.2", "1.1.10"))
        self.assertFalse(missing["passed"])
        self.assertEqual(missing["missing"], ["1.1.2", "1.1.10"])
        self.assertEqual(missing["missing_count"], 2)
        unexpected = self.report(rows, expected=())
        self.assertFalse(unexpected["passed"])
        self.assertEqual(unexpected["unexpected"], ["1.1.1"])

    def test_failure_and_unknown_verdicts_are_never_accepted(self):
        for field in ("behavior", "behaviorClose"):
            for verdict in ("FAILED", "WRONG CODE", "UNCLEAN", "unknown", None):
                with self.subTest(field=field, verdict=verdict):
                    row = {"behavior": "OK", "behaviorClose": "OK", "reportfile": "case.json"}
                    row[field] = verdict
                    result = self.report({"1.1.1": row})
                    self.assertFalse(result["passed"])
                    self.assertFalse(result["strict_passed"])
                    self.assertEqual(result["failed_count"], 1)
                    self.assertEqual(result["failed"][0]["reportfile"], "case.json")
        self.assertFalse(self.report({"1.1.1": {}})["passed"])

    def test_non_strict_is_accepted_but_counted_separately(self):
        rows = {"1.1.1": {"behavior": "NON-STRICT", "behaviorClose": "NON-STRICT"},
                "1.1.2": {"behavior": "OK", "behaviorClose": "NON-STRICT"}}
        result = self.report(rows, expected=rows)
        self.assertTrue(result["passed"])
        self.assertFalse(result["strict_passed"])
        self.assertEqual(result["non_strict_count"], 2)
        self.assertEqual(result["behavior_counts"]["NON-STRICT"], 1)
        self.assertEqual(result["close_counts"]["NON-STRICT"], 2)

    def test_informational_is_not_a_strict_pass(self):
        result = self.report({"1.1.1": {"behavior": "INFORMATIONAL", "behaviorClose": "OK"}})
        self.assertTrue(result["passed"])
        self.assertFalse(result["strict_passed"])
        self.assertEqual(result["informational_count"], 1)


class MainTests(TemporaryFiles):
    def run_fixture(self, *, cases=None, catalog=("1.1.1", "1.1.2", "12.1.1", "13.1.1"),
                    verdict="OK", omit_client=False, compression=False, unexpected=None, failed_case=None,
                    fail_non_strict=False):
        output = self.directory / "results"
        binary = self.directory / "harness"
        binary.touch()
        arguments = ["run_autobahn.py", "--server", str(binary), "--client", str(binary),
                     "--output", str(output)]
        if cases is not None:
            arguments += ["--cases", *cases]
        if compression:
            arguments.append("--compression")
        if fail_non_strict:
            arguments.append("--fail-non-strict")
        runtime = mock.Mock(docker=False, image=runner.IMAGE)
        runtime.path.side_effect = str
        runtime.command.side_effect = lambda arguments: arguments

        def write_catalog(command, **kwargs):
            self.assertEqual(command[0], "--catalog")
            runner.write_json(Path(command[1]), {"autobahn": "fixture", "autobahntestsuite": "fixture",
                                                 "case_ids": list(catalog)})

        def write_report(spec_path, agent):
            spec = json.loads(spec_path.read_text(encoding="utf-8"))
            selected = spec["cases"]
            self.assertEqual(spec["exclude-cases"], [] if compression else ["12.*", "13.*"])
            expected = sorted((case for case in catalog
                               if (compression or not case.startswith(("12.", "13."))) and
                               any(runner.fnmatch.fnmatchcase(case, pattern) for pattern in (cases or ["*"]))),
                              key=runner.case_key)
            self.assertEqual(selected, expected)
            if agent == "Mira-client" and omit_client:
                selected = selected[:-1]
            if unexpected:
                selected = [*selected, unexpected]
            reports = Path(spec["outdir"])
            reports.mkdir()
            rows = {case: {"behavior": "FAILED" if case == failed_case else verdict,
                           "behaviorClose": "OK"} for case in selected}
            runner.write_json(reports / "index.json", {agent: rows})

        @contextlib.contextmanager
        def fake_process(command, log_path, *, ready=False):
            child = mock.Mock(returncode=0)
            child.wait.return_value = 0
            lines = queue.Queue()
            if ready:
                lines.put("PORT=12345\n")
            elif log_path.name == "fuzzingclient.log":
                write_report(Path(command[command.index("-s") + 1]), "Mira-server")
            elif log_path.name == "mira-client.log":
                write_report(log_path.parent / "fuzzingserver.json", "Mira-client")
            yield child, lines

        stdout = io.StringIO()
        # main() defaults PYPY_GC_NURSERY; keep that out of the test process environment.
        with mock.patch.object(sys, "argv", arguments), mock.patch.object(runner, "Runtime", return_value=runtime), \
                mock.patch.dict(runner.os.environ), \
                mock.patch.object(runner.subprocess, "run", side_effect=write_catalog), \
                mock.patch.object(runner, "process", side_effect=fake_process), \
                mock.patch.object(runner, "wait_port"), mock.patch.object(runner, "unused_port", return_value=12346), \
                contextlib.redirect_stdout(stdout):
            code = runner.main()
        runtime.close.assert_called_once()
        result = json.loads((output / "summary.json").read_text(encoding="utf-8"))
        saved = json.loads((Path(result["run_directory"]) / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(result, saved)
        return code, result, json.loads(stdout.getvalue())

    def test_full_scope_counts_both_roles_and_explicit_exclusions(self):
        code, summary, printed = self.run_fixture()
        self.assertEqual(code, 0)
        self.assertEqual(summary["status"], "passed")
        self.assertEqual(summary["scope"], "full")
        self.assertEqual(summary["executed_count"], 4)
        self.assertEqual(summary["excluded_count"], 2)
        self.assertEqual(summary["selected"], ["1.1.1", "1.1.2"])
        self.assertEqual(summary["excluded"], ["12.1.1", "13.1.1"])
        self.assertEqual(summary["excluded_patterns"], ["12.*", "13.*"])
        self.assertFalse(summary["compression"])
        self.assertFalse(printed["compression"])
        self.assertTrue(printed["strict_passed"])

    def test_compression_full_scope_includes_every_catalog_case_in_both_roles(self):
        code, summary, printed = self.run_fixture(compression=True)
        self.assertEqual(code, 0)
        self.assertEqual(summary["scope"], "full")
        self.assertEqual(summary["selected"], ["1.1.1", "1.1.2", "12.1.1", "13.1.1"])
        self.assertEqual(summary["executed_count"], 8)
        self.assertEqual(summary["selected_count_per_role"], summary["catalog_count"])
        self.assertEqual(summary["excluded_count"], 0)
        self.assertEqual(summary["excluded_patterns"], [])
        self.assertEqual(summary["excluded"], [])
        self.assertIsNone(summary["excluded_reason"])
        self.assertTrue(summary["compression"])
        self.assertTrue(printed["compression"])
        self.assertTrue(printed["strict_passed"])

    def test_missing_compression_case_fails_the_full_run(self):
        code, summary, printed = self.run_fixture(compression=True, omit_client=True)
        self.assertEqual(code, 1)
        self.assertEqual(summary["client"]["missing"], ["13.1.1"])
        self.assertEqual(summary["client"]["missing_count"], 1)
        self.assertEqual(summary["excluded_count"], 0)
        self.assertFalse(printed["strict_passed"])

    def test_failed_compression_case_is_not_hidden_by_normal_success(self):
        code, summary, printed = self.run_fixture(compression=True, failed_case="12.1.1")
        self.assertEqual(code, 1)
        self.assertEqual(summary["executed_count"], 8)
        self.assertEqual(summary["failed_count"], 2)
        for role in ("server", "client"):
            self.assertEqual(summary[role]["failed"][0]["case"], "12.1.1")
        self.assertFalse(printed["strict_passed"])

    def test_compression_subset_preserves_informational_classification(self):
        code, summary, printed = self.run_fixture(compression=True, cases=["12.*", "13.*"],
                                                  verdict="INFORMATIONAL")
        self.assertEqual(code, 0)
        self.assertEqual(summary["scope"], "partial")
        self.assertEqual(summary["selected"], ["12.1.1", "13.1.1"])
        self.assertEqual(summary["excluded_count"], 0)
        self.assertEqual(summary["informational_count"], 4)
        self.assertFalse(printed["strict_passed"])

    def test_compression_non_strict_pass_remains_distinct_from_strict_pass(self):
        code, summary, printed = self.run_fixture(compression=True, verdict="NON-STRICT")
        self.assertEqual(code, 0)
        self.assertEqual(summary["scope"], "full")
        self.assertEqual(summary["non_strict_count"], 8)
        self.assertEqual(printed["non_strict_count"], 8)
        self.assertEqual(summary["excluded_count"], 0)
        self.assertFalse(printed["strict_passed"])

    def test_non_strict_gate_fails_without_hiding_informational(self):
        code, summary, _ = self.run_fixture(verdict="NON-STRICT", fail_non_strict=True)
        self.assertEqual(code, 1)
        self.assertEqual(summary["status"], "failed")
        self.assertTrue(summary["fail_non_strict"])
        self.assertEqual(summary["non_strict_count"], 4)
        code, summary, _ = self.run_fixture(verdict="INFORMATIONAL", fail_non_strict=True)
        self.assertEqual(code, 0)
        self.assertEqual(summary["informational_count"], 4)

    def test_unexpected_cases_fail_in_both_modes(self):
        for compression in (False, True):
            with self.subTest(compression=compression):
                code, summary, printed = self.run_fixture(compression=compression, unexpected="99.1.1")
                self.assertEqual(code, 1)
                self.assertEqual(summary["server"]["unexpected"], ["99.1.1"])
                self.assertEqual(summary["client"]["unexpected"], ["99.1.1"])
                self.assertFalse(printed["strict_passed"])

    def test_compression_only_selection_requires_explicit_flag(self):
        code, summary, printed = self.run_fixture(cases=["12.*", "13.*"])
        self.assertEqual(code, 1)
        self.assertEqual(summary["selected"], [])
        self.assertEqual(summary["excluded"], ["12.1.1", "13.1.1"])
        self.assertEqual(summary["executed_count"], 0)
        self.assertFalse(printed["strict_passed"])

    def test_failed_verdict_makes_the_run_fail(self):
        code, summary, printed = self.run_fixture(verdict="FAILED")
        self.assertEqual(code, 1)
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["failed_count"], 4)
        self.assertFalse(printed["strict_passed"])

    def test_partial_scope_and_non_strict_counts_are_visible(self):
        code, summary, printed = self.run_fixture(cases=["1.1.1"], verdict="NON-STRICT")
        self.assertEqual(code, 0)
        self.assertEqual(summary["scope"], "partial")
        self.assertEqual(printed["scope"], "partial")
        self.assertEqual(summary["executed_count"], 2)
        self.assertEqual(summary["non_strict_count"], 2)
        self.assertEqual(printed["non_strict_count"], 2)
        self.assertFalse(summary["strict_passed"])
        self.assertFalse(printed["strict_passed"])

    def test_missing_client_case_fails_the_run(self):
        code, summary, printed = self.run_fixture(omit_client=True)
        self.assertEqual(code, 1)
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["client"]["missing"], ["1.1.2"])
        self.assertFalse(printed["strict_passed"])

    def test_empty_selection_fails_without_executing_cases(self):
        code, summary, printed = self.run_fixture(cases=["9.*"])
        self.assertEqual(code, 1)
        self.assertEqual(summary["status"], "failed")
        self.assertEqual(summary["executed_count"], 0)
        self.assertIn("No official cases selected", summary["errors"][0])
        self.assertFalse(printed["strict_passed"])

    def test_unicode_output_path_failure_has_safe_english_diagnostics(self):
        blocker = self.directory / "\u6d4b\u8bd5"
        blocker.touch()
        arguments = ["run_autobahn.py", "--server", "missing", "--client", "missing",
                     "--output", str(blocker / "results")]
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", arguments), contextlib.redirect_stdout(stdout):
            code = runner.main()
        self.assertEqual(code, 1)
        text = stdout.getvalue()
        self.assertTrue(text.isascii())
        result = json.loads(text)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["executed_count"], 0)
        self.assertIn("Autobahn run failed", result["errors"][0])
        self.assertTrue(any("Cannot write Autobahn summary" in error for error in result["errors"]))


    def test_pypy_nursery_is_pinned_unless_overridden(self):
        for override, expected in ((None, runner.PYPY_GC_NURSERY), ("0", "0")):
            with self.subTest(override=override), mock.patch.dict(runner.os.environ):
                runner.os.environ.pop("PYPY_GC_NURSERY", None)
                if override is not None:
                    runner.os.environ["PYPY_GC_NURSERY"] = override
                code, summary, printed = self.run_fixture()
                self.assertEqual(code, 0)
                self.assertEqual(summary["runtime"]["pypy_gc_nursery"], expected)


class RuntimeTests(TemporaryFiles):
    def test_docker_command_forwards_pypy_nursery(self):
        # Without it, Intel Xeon 6 runners give the official PyPy tool a 240 MB nursery and it is OOM-killed.
        args = mock.Mock(image=runner.IMAGE, wstest_python=None, runtime="docker")
        with mock.patch.object(runner.shutil, "which", return_value="docker"), \
                mock.patch.object(runner.platform, "system", return_value="Linux"), \
                mock.patch.object(runner.subprocess, "run"):
            runtime = runner.Runtime(args, self.directory)
        command = runtime.command(["--catalog", runtime.path(self.directory / "catalog.json")])
        option = command.index("-e")
        self.assertEqual(command[option + 1], "PYPY_GC_NURSERY")
        self.assertLess(option, command.index(runner.IMAGE))
        self.assertEqual(command[-2:], ["--catalog", "/work/catalog.json"])


class ProcessTests(TemporaryFiles):
    def test_reader_drains_all_output_before_log_closes(self):
        log_path = self.directory / "\u6d4b\u8bd5.log"
        script = "import sys; sys.stdout.buffer.write(b'PORT=12345\\n' + b'output\\n' * 20000 + b'\\xff\\n')"
        with runner.process([sys.executable, "-c", script], log_path, ready=True) as (child, lines):
            self.assertEqual(runner.read_ready(lines), 12345)
            self.assertEqual(child.wait(timeout=10), 0)
        self.assertTrue(child.stdout.closed)
        text = log_path.read_text(encoding="utf-8")
        self.assertEqual(text.count("output\n"), 20000)
        self.assertTrue(text.endswith("\ufffd\n"))
        while lines.get_nowait() is not None:
            pass
        self.assertTrue(lines.empty())

    def test_reader_reports_eof_when_child_exits_without_port(self):
        with runner.process([sys.executable, "-c", "pass"], self.directory / "empty.log", ready=True) as (_, lines):
            with self.assertRaisesRegex(RuntimeError, "Mira server startup failed"):
                runner.read_ready(lines)

    def test_context_error_reaps_child_and_closes_reader(self):
        script = "import sys; print('PORT=12345', flush=True); sys.stdin.read()"
        # Wait on an owned pipe rather than sleeping; closing the context must terminate the child.
        original = subprocess.Popen
        with mock.patch.object(runner.subprocess, "Popen") as launch:
            launch.side_effect = lambda *args, **kwargs: original(*args, stdin=subprocess.PIPE, **kwargs)
            with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                with runner.process([sys.executable, "-c", script], self.directory / "stopped.log", ready=True) as (child, lines):
                    self.assertEqual(runner.read_ready(lines), 12345)
                    raise RuntimeError("fixture failure")
        child.stdin.close()
        self.assertIsNotNone(child.poll())
        self.assertTrue(child.stdout.closed)

    def test_invalid_port_diagnostics(self):
        for line in ("PORT=abc\n", "PORT=0\n", "PORT=65536\n"):
            with self.subTest(line=line):
                lines = queue.Queue()
                lines.put(line)
                with self.assertRaisesRegex(RuntimeError, "invalid listening port"):
                    runner.read_ready(lines)


if __name__ == "__main__":
    unittest.main()
