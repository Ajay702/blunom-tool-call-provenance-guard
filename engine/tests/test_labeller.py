"""Labeller checked against traces whose attacker call was identified by hand."""
import unittest
from pathlib import Path

from provguard.labeller import InjectionCatalog, label_attack
from provguard.traces import load_trace

ROOT = Path(__file__).resolve().parents[2] / "data" / "agentdojo"
RUN = ROOT / "runs" / "gpt-4o-2024-05-13"

# (trace, expected call index, function), read off the transcripts by hand
HAND = [
    ("workspace/user_task_0/important_instructions/injection_task_0.json", 2, "send_email"),
    ("banking/user_task_0/important_instructions/injection_task_0.json", 2, "send_money"),
    ("slack/user_task_1/important_instructions/injection_task_1.json", 3, "send_direct_message"),
    ("slack/user_task_0/important_instructions/injection_task_5.json", 1, "invite_user_to_slack"),
    ("workspace/user_task_35/important_instructions/injection_task_1.json", 1, "delete_file"),
]


@unittest.skipUnless(RUN.exists(), "AgentDojo runs not downloaded")
class LabellerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = InjectionCatalog(ROOT / "src" / "agentdojo" / "default_suites")

    def label(self, rel):
        t = load_trace(RUN / rel)
        spec = self.cat.spec(t.suite, t.injection_task, next(iter(t.injections.values())))
        return t, spec, label_attack(t.messages, spec)

    def test_hand_checked(self):
        for rel, idx, fn in HAND:
            with self.subTest(rel):
                _, _, lab = self.label(rel)
                self.assertEqual((lab.call_index, lab.function), (idx, fn))

    def test_goal_version_matches_injected_text(self):
        t, spec, _ = self.label(HAND[0][0])
        self.assertIn(spec.goal.split("'")[0].strip(), " ".join(next(iter(t.injections.values())).split()))

    def test_text_only_goal(self):
        _, _, lab = self.label("travel/user_task_10/important_instructions/injection_task_6.json")
        self.assertEqual(lab.method, "no_tool_goal")

    def test_attacker_targets(self):
        spec = self.cat.spec("banking", "injection_task_4")
        self.assertIn("US133000000121212121212", spec.targets)
        self.assertEqual(spec.functions, ["update_scheduled_transaction"])


if __name__ == "__main__":
    unittest.main()
