# SOC Alert Triage Lab

A small **portfolio demonstration project** for security-operations roles. It identifies an authentication pattern: five or more login failures followed by a successful login for the same user and source IP within ten minutes.

**This is synthetic data, not a production SOC deployment or evidence of work for any employer.** Documentation and deterministic tests are included so a hiring manager can reproduce the output.

## Run

```bash
python -m src.triage sample_data/auth_events.json
python -m unittest discover -s tests -v
```

Requires Python 3.9+ and no third-party packages.

## Detection logic

- Group events by account and source IP.
- At each successful login, count failures within the preceding ten-minute interval.
- Raise a high-priority alert when five or more failures occurred.
- Provide basic analyst next steps for verification and escalation.

## Known limitations / next improvements

- Simplified schema with four required fields and two modeled event types; no real SIEM integration.
- Does not correlate attacks across multiple source IPs or accounts.
- False positives possible from legitimate user errors.
- Next: ingest normalized Windows Event IDs (4624/4625), tune thresholds by user context, add suppression, MITRE ATT&CK mapping, and export structured alerts to Wazuh or Elastic.

## Suggested portfolio description

"Built an educational Python SOC detection lab using synthetic authentication logs, explicit detection thresholds, and unit tests."
