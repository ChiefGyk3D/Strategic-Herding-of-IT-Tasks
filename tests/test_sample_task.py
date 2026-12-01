"""Exercise the commands printed in the sample walkthrough."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SampleTaskTest(unittest.TestCase):
    def test_documented_commands(self):
        doc = (ROOT / "docs/sample-task.md").read_text()
        transcript = doc.split("```text\n", 1)[1].split("\n```", 1)[0]
        commands = [line[2:] for line in transcript.splitlines() if line.startswith("$ ")]
        self.assertGreater(len(commands), 10)
        with tempfile.TemporaryDirectory(dir=ROOT) as scratch:
            project = Path(scratch) / "project"
            shutil.copytree(ROOT / "examples/sample-task", project)
            env = dict(os.environ, PYTHONPATH=str(ROOT), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
            for command in commands:
                result = subprocess.run(command, check=False, shell=True, cwd=project, env=env,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                expected = 9 if command == "python3 -m shit check" else 0
                self.assertEqual(result.returncode, expected, (command, result.stdout))
            self.assertIn('make_greeting', (project / 'greeting.py').read_text())
