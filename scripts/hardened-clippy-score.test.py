#!/usr/bin/env python3
"""Audit regressions: a failed or unrelated build cannot certify a crate."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('hardened-clippy-score.py')

# The names cargo gives the targets of the fixture package. A binary is asked
# for by its name (`bin:tool`); the library and the build script are not.
NAMES = {'lib': 'target', 'bin': 'tool', 'custom-build': 'build-script-build'}

class ScoringTests(unittest.TestCase):
    def run_score(self, records, kinds=('lib',), panics=1, extra=()):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'log.json'
            path.write_text('\n'.join(json.dumps(r) if isinstance(r, dict) else r for r in records))
            command = [sys.executable, str(SCRIPT), '--pkg', 'target', '--panics', str(panics), '--arith', '0', '--other', '0']
            for kind in kinds:
                command += ['--expect-kind', kind]
            done = subprocess.run(command + list(extra) + [str(path)], capture_output=True, text=True)
        # argparse also exits 2. A usage error must never stand in for a
        # verdict of the scorer, or every "void" case below passes unread.
        self.assertNotIn('usage:', done.stderr)
        return done

    def score(self, records, kinds=('lib',)):
        return self.run_score(records, kinds).returncode

    def target(self, kind, name=None):
        return {'kind': [kind], 'name': NAMES.get(kind, kind) if name is None else name}

    def artifact(self, package='target', kind='lib', name=None):
        return {'reason':'compiler-artifact', 'package_id':f'path+file:///workspace#{package}@1.0.0', 'target': self.target(kind, name)}

    def message(self, package='target', code='clippy::unwrap_used', level='error', kind='lib', name=None, line=None):
        spans = [] if line is None else [{'is_primary': True, 'file_name': 'src/engine.rs', 'line_start': line, 'column_start': 9}]
        return {'reason':'compiler-message', 'package_id':f'path+file:///workspace#{package}@1.0.0', 'target': self.target(kind, name), 'message': {'message':'test diagnostic', 'code':{'code':code}, 'level':level, 'spans':spans}}

    def test_real_cargo_path_identity_with_version_only_fragment(self):
        record = {'reason':'compiler-artifact', 'package_id':'path+file:///workspace/crates/target#0.1.0-mainnet', 'target': {'kind': ['lib']}}
        self.assertEqual(self.score([record, {'reason':'build-finished','success':True}]), 0)
        record['package_id'] = 'path+file:///workspace/target/other#0.1.0-mainnet'
        self.assertEqual(self.score([record, {'reason':'build-finished','success':True}]), 2)
        record['package_id'] = 'path+file:///workspace/target#other@0.1.0'
        self.assertEqual(self.score([record, {'reason':'build-finished','success':True}]), 2)

    def test_failed_build_without_diagnostics_is_void(self):
        self.assertEqual(self.score([self.artifact(), {'reason':'build-finished','success':False}]), 2)

    def test_requested_package_must_actually_run(self):
        self.assertEqual(self.score([self.artifact('other'), {'reason':'build-finished','success':True}]), 2)

    def test_dependency_findings_cannot_spend_target_baseline(self):
        self.assertEqual(self.score([self.artifact(), self.message('other'), {'reason':'build-finished','success':False}]), 2)

    def test_dependency_warning_is_not_a_target_finding(self):
        self.assertEqual(self.score([self.artifact(), self.message('other','clippy::arithmetic_side_effects','warning'), {'reason':'build-finished','success':True}]), 0)

    def test_known_target_deny_lint_can_match_accepted_baseline(self):
        self.assertEqual(self.score([self.message(), {'reason':'build-finished','success':False}]), 0)

    def test_clean_target_artifact_is_valid(self):
        self.assertEqual(self.score([self.artifact(), {'reason':'build-finished','success':True}]), 0)

    def test_malformed_diagnostics_are_not_ignored(self):
        self.assertEqual(self.score([self.artifact(), '{malformed', {'reason':'build-finished','success':True}]), 2)

    def test_cargo_failure_cannot_hide_behind_an_accepted_lint(self):
        self.assertEqual(self.score([self.message(), 'error: failed to run custom build command', {'reason':'build-finished','success':False}]), 2)

    # Which targets were linted. A package is a build script, a library and
    # binaries, compiled in that order; a record that names the package is
    # not a record of each of them.

    FINISHED = {'reason':'build-finished','success':True}
    FAILED = {'reason':'build-finished','success':False}

    def test_the_expected_kinds_must_be_named(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'log.json'
            path.write_text(json.dumps(self.artifact()) + '\n' + json.dumps(self.FINISHED))
            done = subprocess.run([sys.executable, str(SCRIPT), '--pkg', 'target', '--panics', '1', '--arith', '0', '--other', '0', str(path)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn('--expect-kind', done.stderr)

    def test_a_build_script_that_does_not_compile_voids_the_run(self):
        # One accepted panic site, baseline one: the count alone is "at baseline".
        done = self.run_score([self.message(kind='custom-build'), 'error: could not compile `target` (build script) due to 1 previous error', self.FAILED], kinds=('lib', 'bin:tool'))
        self.assertEqual(done.returncode, 2)
        self.assertIn("the package's build script did not compile; no target was linted", done.stdout)
        self.assertNotIn('at baseline', done.stdout)

    def test_a_build_script_warning_is_a_finding_and_not_a_linted_target(self):
        records = [self.artifact(kind='custom-build'), self.message(code='clippy::expect_used', level='warning', kind='custom-build')]
        done = self.run_score(records + [self.FINISHED])
        self.assertEqual(done.returncode, 2)
        self.assertIn('target kind(s) not linted: lib', done.stdout)
        done = self.run_score(records + [self.artifact(), self.FINISHED])
        self.assertEqual(done.returncode, 0)
        self.assertIn('OK panics: at baseline (1)', done.stdout)
        # The build script's finding counts: a second one in the library is over the baseline.
        done = self.run_score(records + [self.message(code='clippy::unwrap_used', level='warning'), self.artifact(), self.FINISHED])
        self.assertEqual(done.returncode, 1)

    def test_library_findings_do_not_stand_for_the_binary(self):
        # The library carries the one accepted site at `error` severity, which
        # stops cargo before the binary: the binary was never linted.
        done = self.run_score([self.message(), self.FAILED], kinds=('lib', 'bin:tool'))
        self.assertEqual(done.returncode, 2)
        self.assertIn('target kind(s) not linted: bin', done.stdout)
        self.assertNotIn('at baseline', done.stdout)
        # The same finding as a warning, with both targets built, is a measurement.
        records = [self.message(level='warning'), self.artifact(), self.artifact(kind='bin'), self.FINISHED]
        self.assertEqual(self.score(records, kinds=('lib', 'bin:tool')), 0)

    def test_binary_findings_are_counted_with_the_library_ones(self):
        records = [self.message(level='warning'), self.artifact(), self.message(code='clippy::expect_used', level='warning', kind='bin'), self.artifact(kind='bin'), self.FINISHED]
        done = self.run_score(records, kinds=('lib', 'bin:tool'))
        self.assertEqual(done.returncode, 1)
        self.assertIn('FAIL panics: 2 findings, baseline 1', done.stdout)

    def test_a_warning_without_its_artifact_is_not_a_linted_target(self):
        self.assertEqual(self.score([self.message(level='warning'), self.FINISHED]), 2)

    def test_a_record_without_a_target_is_not_a_linted_target(self):
        record = {'reason':'compiler-artifact', 'package_id':'path+file:///workspace#target@1.0.0'}
        done = self.run_score([record, self.FINISHED])
        self.assertEqual(done.returncode, 2)
        self.assertIn('target kind(s) not linted: lib', done.stdout)

    def test_every_library_crate_type_answers_to_lib(self):
        record = {'reason':'compiler-artifact', 'package_id':'path+file:///workspace#target@1.0.0', 'target': {'kind': ['cdylib', 'rlib']}}
        self.assertEqual(self.score([record, self.FINISHED]), 0)

    def test_the_build_script_is_never_an_expected_kind(self):
        done = self.run_score([self.artifact(kind='custom-build'), self.FINISHED], kinds=('custom-build',))
        self.assertEqual(done.returncode, 2)
        self.assertIn('never a linted target', done.stdout)

    # Every binary, not one of them. A package can hold several, so each is
    # asked for by name.

    def test_one_binary_does_not_stand_for_another(self):
        records = [self.artifact(), self.artifact(kind='bin'), self.FINISHED]
        done = self.run_score(records, kinds=('lib', 'bin:tool', 'bin:other'))
        self.assertEqual(done.returncode, 2)
        self.assertIn('target kind(s) not linted: bin:other', done.stdout)
        self.assertNotIn('at baseline', done.stdout)
        records.insert(2, self.artifact(kind='bin', name='other'))
        self.assertEqual(self.score(records, kinds=('lib', 'bin:tool', 'bin:other')), 0)

    def test_a_binary_in_the_log_that_was_not_named_voids_the_run(self):
        records = [self.artifact(), self.artifact(kind='bin'), self.artifact(kind='bin', name='other'), self.FINISHED]
        done = self.run_score(records, kinds=('lib', 'bin:tool'))
        self.assertEqual(done.returncode, 2)
        self.assertIn('binary target(s) in the log that the gate does not name: other', done.stdout)
        self.assertNotIn('at baseline', done.stdout)
        # A finding is enough to show that the binary was built.
        records = [self.artifact(), self.message(level='warning', kind='bin', name='other'), self.FINISHED]
        done = self.run_score(records)
        self.assertEqual(done.returncode, 2)
        self.assertIn('does not name: other', done.stdout)

    def test_a_binary_must_be_asked_for_by_name(self):
        records = [self.artifact(), self.artifact(kind='bin'), self.FINISHED]
        done = self.run_score(records, kinds=('lib', 'bin'))
        self.assertEqual(done.returncode, 2)
        self.assertIn('does not say which binary', done.stdout)
        done = self.run_score(records, kinds=('lib:target', 'bin:tool'))
        self.assertEqual(done.returncode, 2)
        self.assertIn('only a binary target is asked for by name', done.stdout)

    def test_a_lint_error_in_one_binary_is_not_evidence_for_another(self):
        # The accepted site is in `tool`, at `error` severity; cargo may have
        # stopped before `other`.
        records = [self.artifact(), self.message(kind='bin'), self.FAILED]
        self.assertEqual(self.score(records, kinds=('lib', 'bin:tool')), 0)
        done = self.run_score(records, kinds=('lib', 'bin:tool', 'bin:other'))
        self.assertEqual(done.returncode, 2)
        self.assertIn('target kind(s) not linted: bin:other', done.stdout)

    def test_a_binary_record_without_a_name_matches_no_name(self):
        record = {'reason':'compiler-artifact', 'package_id':'path+file:///workspace#target@1.0.0', 'target': {'kind': ['bin']}}
        done = self.run_score([self.artifact(), record, self.FINISHED], kinds=('lib', 'bin:tool'))
        self.assertEqual(done.returncode, 2)
        self.assertIn('target kind(s) not linted: bin:tool', done.stdout)

    # The panic sites in the job log. The counts cannot show a site that goes
    # while another comes; the list can, if it is complete.

    def sites(self, lines):
        return [self.message(level='warning', line=line) for line in lines] + [self.artifact(), self.FINISHED]

    def listed(self, stdout):
        text = stdout.split('  panic sites', 1)[1]
        return [line.strip() for line in text.splitlines()[1:]]

    def test_every_panic_site_is_printed_whatever_the_limit(self):
        lines = list(range(1000, 1020))
        for extra in ((), ('--show', '3'), ('--show', '0')):
            done = self.run_score(self.sites(lines), panics=20, extra=extra)
            self.assertEqual(done.returncode, 0)
            self.assertIn('panic sites (20, every one listed):', done.stdout)
            self.assertEqual(self.listed(done.stdout), [f'src/engine.rs:{line}:9' for line in lines])
            self.assertNotIn('more not shown', done.stdout)

    def test_a_site_replaced_at_an_equal_count_changes_the_output(self):
        before = list(range(1000, 1020))
        after = before[:14] + [5000] + before[15:]  # the fifteenth of twenty
        first = self.run_score(self.sites(before), panics=20)
        second = self.run_score(self.sites(after), panics=20)
        self.assertEqual((first.returncode, second.returncode), (0, 0))
        for done in (first, second):
            self.assertIn('OK panics: at baseline (20)', done.stdout)
        self.assertNotEqual(first.stdout, second.stdout)
        gone = set(first.stdout.splitlines()) - set(second.stdout.splitlines())
        come = set(second.stdout.splitlines()) - set(first.stdout.splitlines())
        self.assertEqual(({line.strip() for line in gone}, {line.strip() for line in come}),
                         ({'src/engine.rs:1014:9'}, {'src/engine.rs:5000:9'}))

    def test_the_sites_are_printed_in_one_order_whatever_the_order_of_the_log(self):
        lines = list(range(1000, 1020))
        mixed = lines[7:] + lines[:7]
        self.assertEqual(self.run_score(self.sites(lines), panics=20).stdout,
                         self.run_score(self.sites(mixed), panics=20).stdout)
        # Numerically: line 99 is before line 100, and 1000 after both.
        done = self.run_score(self.sites([1000, 100, 99]), panics=3)
        self.assertEqual(self.listed(done.stdout), ['src/engine.rs:99:9', 'src/engine.rs:100:9', 'src/engine.rs:1000:9'])

    def test_a_list_that_is_cut_says_how_many_entries_it_left_out(self):
        done = self.run_score(self.sites(range(1000, 1020)), panics=1, extra=('--show', '3'))
        self.assertEqual(done.returncode, 1)
        self.assertIn('FAIL panics: 20 findings, baseline 1', done.stdout)
        self.assertIn('... and 17 more not shown (--show 3).', done.stdout)
        # The complete list still follows the cut one.
        self.assertEqual(len(self.listed(done.stdout)), 20)
        # A list that fits is not marked.
        done = self.run_score(self.sites(range(1000, 1020)), panics=1, extra=('--show', '20'))
        self.assertNotIn('more not shown', done.stdout)
        # The driver passes no `--show`: the default cuts at twelve, and says so.
        done = self.run_score(self.sites(range(1000, 1020)), panics=1)
        self.assertIn('... and 8 more not shown (--show 12).', done.stdout)

    def test_the_number_in_the_heading_is_the_number_counted(self):
        # Two findings at one location are two lines: the heading and the
        # count above it never disagree.
        records = [self.message(level='warning', line=7), self.message(code='clippy::expect_used', level='warning', line=7), self.artifact(), self.FINISHED]
        done = self.run_score(records, panics=2)
        self.assertIn('OK panics: at baseline (2)', done.stdout)
        self.assertIn('panic sites (2, every one listed):', done.stdout)
        self.assertEqual(self.listed(done.stdout), ['src/engine.rs:7:9', 'src/engine.rs:7:9'])

if __name__ == '__main__':
    unittest.main()
