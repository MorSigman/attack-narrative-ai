# Playbook: SSH Brute Force Attack
**ID:** PB-004 | **Priority:** P2 — High

## Description
Multiple failed SSH login attempts were detected from a single source IP within a
short time window, indicating automated credential-stuffing or brute-force scanning.

## Immediate Containment (execute within 30 minutes)
1. Block the attacker's source IP at the firewall (auto-block via fail2ban if configured).
2. If not already enforced, set account lockout: 5 failures → 15-minute lockout.
3. Verify no successful login occurred from this IP.

## Investigation Steps
1. Review the full list of usernames attempted — check against current user directory.
2. Determine if any account was successfully accessed.
3. Check if the attacker IP appears in threat intelligence feeds.
4. Identify the originating ASN/country for the source IP.
5. Review other hosts for similar attack patterns from the same IP.

## Remediation Steps
1. Enforce MFA for all SSH-accessible accounts.
2. Disable SSH password authentication — require key-based auth only.
3. Restrict SSH access to known IP ranges via firewall allowlist.
4. Configure fail2ban with aggressive brute-force blocking rules.
5. Consider moving SSH to a non-standard port (defence in depth).

## Escalation Criteria
- Escalate if a successful login was achieved (→ use PB-001 instead).
- Escalate if the same IP is hitting multiple hosts simultaneously.

## Estimated Response Time
- Containment: 15 minutes (automated)
- Investigation: 30–60 minutes
- Remediation: 1–2 hours
