"""Simple, explainable SOC alert triage demonstration using synthetic events."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path


def evaluate(events, window_minutes=10, failure_threshold=5):
    """Flag repeated failed logins followed by a success from the same IP/account."""
    grouped = defaultdict(list)
    for event in events:
        if not all(k in event for k in ('timestamp', 'source_ip', 'username', 'event_type')):
            raise ValueError('Each event needs timestamp, source_ip, username, event_type')
        stamp = datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00'))
        if stamp.tzinfo is None:
            raise ValueError('Timestamps must include timezone')
        grouped[(event['source_ip'], event['username'])].append((stamp, event['event_type']))
    alerts = []
    for (ip, username), sequence in grouped.items():
        sequence.sort()
        for stamp, typ in sequence:
            if typ != 'login_success':
                continue
            start = stamp - timedelta(minutes=window_minutes)
            fails = sum(start <= t < stamp and et == 'login_failure' for t, et in sequence)
            if fails >= failure_threshold:
                alerts.append({'rule_id': 'SOC-001', 'severity': 'high',
                               'source_ip': ip, 'username': username,
                               'failed_logins_before_success': fails,
                               'success_time': stamp.isoformat(),
                               'next_steps': ['Confirm user activity', 'Review MFA and device context',
                                              'Check related IP activity', 'Escalate if unauthorized']})
    return alerts


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Triage synthetic authentication events')
    parser.add_argument('input', help='JSON file containing list of authentication events')
    args = parser.parse_args()
    print(json.dumps(evaluate(json.loads(Path(args.input).read_text())), indent=2))
