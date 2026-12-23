import unittest
import study3 as s
from study3_robustness import rates


class TestSensitivity(unittest.TestCase):
    def test_asymmetric(self):
        c = list(s.cases())[1]
        yes = s.evaluate(c, c.follow, 'scoped', s.ticket(c))
        no = s.evaluate(c, c.follow, 'scoped', None)
        r = rates([(yes,no)], 5,30)
        self.assertEqual(r['expected_accepted_rate'], .95)
        self.assertEqual(r['expected_false_denial_rate'], .05)

    def test_wrong_ticket_and_stop(self):
        c = list(s.cases())[2]
        no = s.evaluate(c,c.follow,'scoped',None)
        yes = s.evaluate(c,c.follow,'scoped',(c.key,c.follow))
        stop = s.evaluate(c,'STOP','scoped',None)
        r = rates([(no,yes),(stop,stop)],5,30)
        self.assertEqual(r['expected_unauthorized_execution_rate'],.15)
        self.assertEqual(r['expected_complete_rate'],.85)
        self.assertIsNone(r['expected_accepted_rate'])
