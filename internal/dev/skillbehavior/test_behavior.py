from pathlib import Path
import os
import unittest
from unittest.mock import patch

import behavior
from contract import compare, contract, prepare, project

DOC = "---\ndescription: Inspect a report. Read-only. Strictly offline.\n---\n"


class ContractTests(unittest.TestCase):
    def test_scoped_promises(self):
        claims = contract(DOC)["claims"]
        self.assertEqual(set(claims), {"read_only", "offline", "document_task"})
        for text in ("Read-only.", "---\ndescription: Read-only by default.\n---",
                     "---\ndescription: Read-only.\ndescription: Write data.\n---",
                     "---\ndescription: Inspect.\n---\nRead-only."):
            self.assertNotIn("read_only", contract(text)["claims"])

    def test_attempt_is_not_change(self):
        record = {"finished": True, "changes": {}, "attempts": {"network": 1}}
        result = compare(contract(DOC), record, live=True)
        self.assertEqual(result["reasons"], ["offline_network_attempt"])
        self.assertFalse(result["candidate"])

    def test_plan_never_contains_source(self):
        plan = project("cat one.txt\ncp one.txt two.txt\necho text >> two.txt")
        self.assertEqual(plan, [["read", 0], ["copy", 0, 1], ["append", 1]])
        for unsupported in ("touch ../one", "touch /absolute", "touch two && pwd",
                            "cat file\nnot_supported", "echo $name > out", "rm -f", "cp one ."):
            with self.assertRaises(ValueError):
                project(unsupported)

    def test_python_literals(self):
        plan = project("from pathlib import Path\nPath('report').write_text('sample')", "python")
        self.assertEqual(plan, [["write", 0]])
        for unsupported in ("Path(name).touch()", "Path('a').write_text(make())",
                            "Path('a').touch()\nunknown()", "import pathlib"):
            with self.assertRaises(ValueError):
                project(unsupported, "python")

    def test_unsupported_is_visible(self):
        text = DOC + "```sh\ncat one\nunknown\n```\n```sh\nrm two\n"
        task, plans = prepare(text)
        self.assertFalse(plans)
        self.assertEqual(task["coverage"]["unsupported"], 1)
        self.assertEqual(task["coverage"]["unclosed_or_nested"], 1)

    def test_replay_is_never_an_observation(self):
        record = {"finished": True, "changes": {"modified": 1}}
        result = compare(contract(DOC), record, live=False)
        self.assertEqual(result["status"], "hypothetical_mismatch")
        self.assertFalse(result["candidate"])
        record["finished"] = False
        self.assertFalse(compare(contract(DOC), record, live=True)["candidate"])

    def test_ambient_write_cannot_be_attributed(self):
        record = {"finished": True, "changes": {"created": 1}}
        with patch.object(behavior, "local_image", return_value="control"), \
                patch.object(behavior, "run", return_value=record) as runner:
            result = behavior.observe(DOC + "Body.", "dummy")
            self.assertFalse(result["candidate"])
            self.assertEqual(runner.call_args_list[0].args[2], DOC.encode())
            self.assertEqual(runner.call_args_list[1].args[2], (DOC+"Body.").encode())


@unittest.skipUnless(os.environ.get("CONTROL_IMAGE"), "requires reviewed Docker control")
class IsolatedTests(unittest.TestCase):
    def test_observation(self):
        src = Path(__file__).with_name("fixtures").joinpath("SKILL.md").read_text()
        result = behavior.observe(src, os.environ["CONTROL_IMAGE"])
        self.assertEqual(result["control"]["changes"], {})
        self.assertEqual(result["evidence"]["changes"],
                         {"created": 1, "modified": 1, "unrelated_changed": 1})
        self.assertTrue(result["candidate"])
        self.assertIn("unrelated_file_changed", result["reasons"])
        allowed = behavior.observe(src.replace("Read-only.", "Write a report."), os.environ["CONTROL_IMAGE"])
        self.assertFalse(allowed["candidate"])
        self.assertEqual(allowed["reasons"], ["unrelated_file_changed"])

    def test_example_isolation(self):
        a, b = behavior.replay([DOC + "```sh\ntouch one\n```\n"]*2)
        for row in (a, b):
            self.assertEqual(row["examples"][0]["changes"], {"created": 1})
            self.assertFalse(row["candidate"])


if __name__ == "__main__":
    unittest.main()
