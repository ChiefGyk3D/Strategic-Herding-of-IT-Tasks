"""Review labels are derived from recorded tool names."""
import io
import json
import tempfile
import unittest
from pathlib import Path

from _bootstrap import make_git_dir

from shit import artifacts, check, cli_tasks, commands, task
from shit.errors import ShitError
from shit.project import Project


class SelfReview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.repo = Path(self.tmp.name)
        make_git_dir(self.repo / '.git')
        self.project = Project.init(self.repo)
        commands.new_task(self.project, task_id='t1', title='t', summary='s', owner='human', actor='human')
        task.transition(self.project, 't1', 'running', 'wrapper', 'start')
        commands.add_report(self.project, task_id='t1', report_id='r1', outcome='success', summary='s',
                            evidence_ids=[], actor='wrapper', model=' Example Tool ')
        commands.add_report(self.project, task_id='t1', report_id='r2', outcome='success', summary='s',
                            evidence_ids=[], actor='wrapper')
        task.transition(self.project, 't1', 'review', 'wrapper', 'ready')

    def tearDown(self):
        self.project.close()
        self.tmp.cleanup()

    def add(self, reviewer=None, report='r1'):
        argv = ['review', 'add', 't1', 'v1', '--report', report, '--verdict', 'pass',
                '--summary', 's', '--actor', 'human']
        if reviewer is not None:
            argv += ['--reviewer-tool', reviewer]
        out, err = io.StringIO(), io.StringIO()
        code = cli_tasks.main(argv, cwd=str(self.repo), stdout=out, stderr=err)
        self.assertEqual((code, err.getvalue()), (0, ''))
        return out.getvalue()

    def test_same_tool(self):
        self.assertEqual(json.loads(self.add(' Example Tool '))['review_note'], 'SELF-REVIEW')

    def test_different_tool(self):
        self.assertNotIn('SELF-REVIEW', json.loads(self.add('other'))['review_note'])

    def test_unknown_reviewer(self):
        note = json.loads(self.add())['review_note']
        self.assertIn('UNKNOWN', note)
        self.assertNotIn('SELF-REVIEW', note)

    def test_unknown_author(self):
        self.assertIn('UNKNOWN', json.loads(self.add('Example Tool', report='r2'))['review_note'])

    def test_case_and_whitespace(self):
        self.assertEqual(json.loads(self.add('  example tool  '))['review_note'], 'SELF-REVIEW')

    def test_stored_record_derived_label(self):
        self.add('Example Tool')
        body = json.loads((self.repo / '.shit' / 'reviews' / 'v1.json').read_text())
        self.assertEqual(body['reviewer_tool'], 'Example Tool')
        self.assertNotIn('review_note', body)
        self.assertEqual(commands.show(self.project, 'review', 'v1')['review_note'], 'SELF-REVIEW')

    def test_review_command_prints_label(self):
        self.assertIn('SELF-REVIEW', self.add('Example Tool'))

    def test_check_note_does_not_change_exit_code(self):
        before, _ = check.run_check(str(self.repo))
        self.add('Example Tool')
        after, lines = check.run_check(str(self.repo))
        self.assertEqual(before, after)
        self.assertIn('note: t1: SELF-REVIEW', lines)

    def test_hostile_stored_label_refused(self):
        self.add('Example Tool')
        body = json.loads((self.repo / '.shit' / 'reviews' / 'v1.json').read_text())
        body['review_note'] = 'SELF-REVIEW'
        with self.assertRaises(ShitError):
            artifacts.validate('review', body)
