import unittest
from src.triage import evaluate

class TriageTests(unittest.TestCase):
    def test_brute_force_then_success(self):
        base = '2026-12-01T10:0{}:00Z'
        events = [dict(timestamp=base.format(i), source_ip='192.0.2.1', username='u', event_type='login_failure') for i in range(5)]
        events.append(dict(timestamp=base.format(5), source_ip='192.0.2.1', username='u', event_type='login_success'))
        self.assertEqual(len(evaluate(events)), 1)
    def test_below_threshold(self):
        events = [dict(timestamp='2026-12-01T10:00:00Z', source_ip='192.0.2.1', username='u', event_type='login_failure'),dict(timestamp='2026-12-01T10:01:00Z', source_ip='192.0.2.1', username='u', event_type='login_success')]
        self.assertEqual(evaluate(events), [])

if __name__ == '__main__':
    unittest.main()
