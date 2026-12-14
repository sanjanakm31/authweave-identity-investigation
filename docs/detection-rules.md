# Detection rule catalogue

All detections are defensive heuristics. They surface evidence for review; none is conclusive on its own.

## AUTH-001 — Password-spraying pattern

- Input: event 4625 or normalized authentication failure.
- Group key: source IP.
- Default window: 10 minutes.
- Default threshold: 5 distinct identities.
- Severity: high.
- ATT&CK: T1110.003.
- Caveats: corporate NAT, shared proxies, identity testing, scanners and misconfigured applications can create multi-account failures.

## AUTH-002 — Repeated failures followed by successful access

- Input: failed and successful authentication events.
- Group key: normalized target/actor identity + source IP.
- Condition: at least 3 failures in the 15 minutes preceding a success.
- Severity: high.
- ATT&CK: T1110.001, T1078.
- Caveats: password typos and password-manager issues can look similar. Review logon type, endpoint, account criticality and session identifiers.

## ID-001 — Security-group membership changed

- Input: Windows events 4728, 4732 or 4756.
- Severity: medium.
- ATT&CK: T1098.
- Caveats: identity provisioning and approved administrative activity commonly produce these events. The finding intentionally says the change occurred, not that it was malicious.

## ID-002 — New account received group membership

- Input: event 4720 followed within one hour by 4728, 4732 or 4756 for the same target identity.
- Severity: high.
- ATT&CK: T1136.001, T1098.
- Caveats: automated onboarding and service-account provisioning can be legitimate.

## ID-003 — Explicit credentials used

- Input: Windows event 4648.
- Severity: low.
- ATT&CK: T1078.
- Caveats: the event is a pivot for investigation, not an alert that proves credential theft.

## Evaluation notes

Before reporting detection quality, evaluate with a labelled dataset and document:

- True positives, false positives, false negatives and true negatives.
- Precision, recall and F1 by rule.
- Time-to-detection and processing throughput under specified hardware and data volume.
- The benign scenarios used for false-positive testing.
- Dataset provenance, coverage and the effect of missing or out-of-order events.
