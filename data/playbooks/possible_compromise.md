# Playbook: Possible System Compromise
**ID:** PB-001 | **Priority:** P1 — Critical

## Description
A full attack sequence has been confirmed: brute-force credential access was followed by
successful authentication, post-login command execution, and potential C2 communication.
This playbook addresses confirmed or highly probable system compromise.

## Immediate Containment (execute within 15 minutes)
1. Isolate the affected host from the network (VLAN quarantine or firewall block).
2. Block the attacker's source IP at the perimeter firewall and WAF.
3. Revoke and invalidate all active sessions and tokens on the affected host.
4. Disable the compromised user account(s) until investigation is complete.
5. Alert the on-call SOC analyst and incident commander immediately.

## Investigation Steps
1. Collect and preserve system logs: `/var/log/auth.log`, `/var/log/syslog`, shell history.
2. Capture a memory image of the compromised host (use LiME or similar).
3. Identify all processes spawned during the attack window.
4. Check for persistence mechanisms: crontabs, `.bashrc`, systemd units, SSH authorized_keys.
5. Search for the downloaded payload and calculate its hash (MD5, SHA-256).
6. Scan internal network for lateral movement from the attacker's IP.
7. Review DNS logs for C2 domain lookups.

## Remediation Steps
1. Terminate all attacker-controlled processes.
2. Remove any dropped files, backdoors, or cron entries.
3. Rotate all credentials on the affected host and any shared services.
4. Patch the authentication vulnerability (enforce MFA, disable password auth for SSH).
5. Rebuild the host from a known-good image if integrity cannot be verified.
6. Update firewall rules to permanently block attacker IP ranges.

## Escalation Criteria
- Escalate to CISO if PII or sensitive data may have been accessed.
- Escalate if lateral movement to other hosts is confirmed.
- Escalate if the incident involves a production database or payment system.

## Estimated Response Time
- Containment: 15 minutes
- Investigation: 2–4 hours
- Remediation: 4–24 hours depending on host rebuild requirements
