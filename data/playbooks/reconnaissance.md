# Playbook: Network Reconnaissance / Port Scan
**ID:** PB-005 | **Priority:** P3 — Medium

## Description
A source IP was observed connecting to an unusually large number of distinct internal
hosts or ports in a short time window, consistent with automated network reconnaissance
or port scanning activity.

## Immediate Containment (execute within 60 minutes)
1. Block the scanning source IP at the network perimeter.
2. If the source is internal, isolate the host and investigate for compromise.
3. Alert the network operations team.

## Investigation Steps
1. Determine if the scanning IP is known (asset inventory lookup).
2. Identify which ports and services were probed.
3. Check if any probe succeeded (established TCP connections vs. SYN-only).
4. If internal: check the scanning host for signs of compromise (new processes, malware).
5. Review DNS reverse lookups for the source IP.

## Remediation Steps
1. Update firewall rules to block unsolicited scanning from external ranges.
2. Enable network IDS/IPS signatures for port scan patterns.
3. Segment the internal network to limit lateral blast radius.
4. If an internal host was compromised, follow PB-001.

## Escalation Criteria
- Escalate if scanning is followed by exploitation attempts.
- Escalate if internal host is confirmed compromised.

## Estimated Response Time
- Containment: 30–60 minutes
- Investigation: 1–2 hours
- Remediation: 2–4 hours
