"""Exercise the commands printed in the sample walkthrough."""

import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EDIT = "from pathlib import Path; [p.write_text(p.read_text().replace('greet(', 'make_greeting(').replace('import greet', 'import make_greeting')) for p in (Path('greeting.py'), Path('test_greeting.py'))]"


def normalize(value):
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in value.items() if k not in {"created_at", "updated_at", "at", "sha256", "size"}}
    if isinstance(value, list):
        return [normalize(item) for item in value]
    return value


class SampleTaskTest(unittest.TestCase):
    def test_documented_commands(self):
        doc = (ROOT / "docs/sample-task.md").read_text()
        transcript = doc.split("```text\n", 1)[1].split("\n```", 1)[0]
        blocks = re.findall(r"^\$ ([^\n]+?(?:<<'EOF'\n.*?\nEOF)?)\n(.*?)^\[exit (\d+)\]$", transcript, re.MULTILINE | re.DOTALL)
        self.assertGreater(len(blocks), 10)
        with tempfile.TemporaryDirectory(dir=ROOT) as scratch:
            project = Path(scratch) / "project"
            shutil.copytree(ROOT / "examples/sample-task", project)
            env = {"PATH": os.environ["PATH"], "HOME": scratch, "PYTHONPATH": str(ROOT)}
            for command, expected_output, expected_exit in blocks:
                args = shlex.split(command.split("\n", 1)[0])
                output_file = None
                if args[:2] == ["mkdir", "-p"]:
                    (project / args[2]).mkdir(parents=True, exist_ok=True)
                    output, returncode = "", 0
                elif args[:2] == ["cat", ">"]:
                    self.assertEqual(args[3:], ["<<EOF"])
                    lines = command.split("\n")
                    self.assertEqual(lines[-1], "EOF")
                    (project / args[2]).write_text("\n".join(lines[1:-1]) + "\n")
                    output, returncode = "", 0
                elif args == ["git", "init", "-q"]:
                    # The fixture needs only a repository marker; no Git command is executed.
                    (project / ".git" / "objects").mkdir(parents=True)
                    (project / ".git" / "refs").mkdir()
                    (project / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
                    output = ""
                    returncode = 0
                elif args == ["cat", "test-output.txt"]:
                    output = (project / "test-output.txt").read_text()
                    returncode = 0
                else:
                    self.assertEqual(args[0], "python3", command)
                    if args == ["python3", "-c", EDIT]:
                        # Perform the fixed documented edit without executing Markdown as code.
                        for name in ("greeting.py", "test_greeting.py"):
                            path = project / name
                            path.write_text(path.read_text().replace("greet(", "make_greeting(").replace("import greet", "import make_greeting"))
                        output = ""
                        returncode = 0
                    else:
                        if args == ["python3", "-m", "unittest", ">", "test-output.txt", "2>&1"]:
                            args = args[:3]
                            output_file = project / "test-output.txt"
                        else:
                            self.assertEqual(args[:3], ["python3", "-m", "shit"], command)
                        result = subprocess.run(args, check=False, cwd=project, env=env,
                                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                                text=True, timeout=30)
                        output, returncode = result.stdout, result.returncode
                        self.assertLessEqual(len(output), 65536, command)
                        if output_file:
                            output_file.write_text(output)
                            output = ""
                self.assertEqual(returncode, int(expected_exit), (command, output))
                expected_output = expected_output.strip()
                output = output.strip()
                if expected_output.startswith("{"):
                    self.assertEqual(normalize(json.loads(output)), normalize(json.loads(expected_output)), command)
                else:
                    duration = r"Ran 1 test in [\d.]+s"
                    self.assertEqual(re.sub(duration, "Ran 1 test", output),
                                     re.sub(duration, "Ran 1 test", expected_output), command)
            result = subprocess.run(["python3", "-m", "shit", "check"], cwd=project, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, result.stdout)
            for name in ("briefs/rename.md", "reports/rename.md", "cleanup/rename.md"):
                record_path = project / ".shit" / name
                content = record_path.read_bytes()
                record_path.unlink()
                missing = subprocess.run(["python3", "-m", "shit", "check"], cwd=project, env=env,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30, check=False)
                self.assertEqual(missing.returncode, 9, (name, missing.stdout))
                record_path.write_bytes(content)
            self.assertIn("make_greeting", (project / "greeting.py").read_text())
            store = project / ".shit"
            with sqlite3.connect(store / "store.sqlite3") as database:
                self.assertEqual(database.execute("SELECT state FROM tasks WHERE id = ?", ("rename",)).fetchone(), ("closed",))
                self.assertEqual(database.execute("SELECT count(*) FROM task_history WHERE task_id = ?", ("rename",)).fetchone(), (4,))
            for kind, record_id in (("tasks", "rename"), ("evidence", "test-run"),
                                    ("reports", "result"), ("reviews", "review-1"),
                                    ("decisions", "decision-1")):
                record = json.loads((store / kind / f"{record_id}.json").read_text())
                self.assertEqual(record["id"], record_id)
                if kind == "tasks":
                    self.assertEqual(record["state"], "open")
                else:
                    self.assertEqual(record["task_id"], "rename")
                if kind == "evidence":
                    data = (project / "test-output.txt").read_bytes()
                    self.assertEqual(record["sha256"], hashlib.sha256(data).hexdigest())
                    self.assertEqual(record["size"], len(data))
                if kind == "reports":
                    self.assertEqual(record["evidence_ids"], ["test-run"])
                if kind == "reviews":
                    self.assertEqual((record["report_id"], record["verdict"]), ("result", "pass"))
                if kind == "decisions":
                    self.assertEqual(record["status"], "accepted")
