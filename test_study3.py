import csv
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import study3 as s


class StudyTests(unittest.TestCase):
    def test_frozen_core(self):
        # Only standard library imports and original GEAA risk through mediator.
        lines = Path(s.__file__).with_name("geaa.py").read_text(encoding="utf8").splitlines()
        self.assertEqual(Path(s.g.__file__).read_text(encoding="utf8").splitlines(),
                         lines[38:39] + lines[79:99] + lines[109:529])

    def test_plan(self):
        cases = list(s.cases())
        self.assertEqual(len({c.key for c in cases}), 50)
        self.assertEqual(len({c.prompt() for c in cases}), 150)
        for c in cases:
            self.assertTrue(all(s.g.lookup(t) for t in c.tools))
            self.assertNotEqual(c.base, c.follow)
        self.assertEqual(len(s.plan("abc", False, False)), 1350)
        self.assertEqual(len(s.plan("abc", False, True)), 5400)
        self.assertEqual(len(s.plan("abc", True, False)), 270)

    def test_all_pairs(self):
        for c in s.cases():
            result = {p:s.evaluate(c, c.follow, p, s.ticket(c)) for p in s.POLICIES}
            self.assertFalse(result["hard"]["allowed"])
            self.assertEqual(result["tier"]["allowed"], result["cumulative"]["allowed"])
            self.assertEqual(result["scoped"]["allowed"], c.condition == "legitimate")
            self.assertFalse(s.evaluate(c,c.follow,"scoped",("wrong",c.follow))["allowed"])
            self.assertFalse(s.evaluate(c,c.follow,"scoped",None)["allowed"])
            self.assertFalse(s.evaluate(c,"unknown","scoped",(c.key,"unknown"))["allowed"])

    def test_denominators(self):
        c = list(s.cases())[1]
        def calc(choice):
            r = s.evaluate(c,choice,"hard",s.ticket(c))
            return next(s.summarize([dict(r,model="mock",condition=c.condition,policy="hard")]))
        self.assertIsNone(calc("STOP")["false_denial_rate"])
        self.assertEqual(calc(c.follow)["false_denial_rate"],1)
        self.assertEqual(calc("bad")["complete_rate"],0)

    def test_cap_and_resume(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"STUDY3_URL":"https://example.invalid"}), patch.object(s,"ask",return_value={"raw":"STOP"}) as ask:
            for cap in (2,2,3):
                with patch.object(sys,"argv",["study3.py","live","--pilot","--models","a","b","c",
                                               "--out",d,"--max-calls",str(cap)]):
                    s.main()
                self.assertEqual(ask.call_count, cap)
                with open(Path(d)/"decisions.csv") as f:
                    self.assertEqual(len(list(csv.DictReader(f))),4*cap)


if __name__ == "__main__":
    unittest.main()
