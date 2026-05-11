# Playbook: Suspicious Command Execution
**ID:** PB-003 | **Priority:** P2 — High

## Description
A session executed commands associated with attacker post-exploitation activity:
reverse shells (nc, bash -i), base64-decoded payloads, or scripting engine abuse.

## Immediate Containment (execute within 30 minutes)
1. Terminate the suspicious process and its parent if identifiable.
2. Block the source IP at the host firewall (iptables / Windows Firewall).
3. If a reverse shell is active, sever the network connection immediately.

## Investigation Steps
1. Review the full shell history for the session: `cat ~/.bash_history`.
2. Identify files created or modified during the suspicious session.
3. Check for new user accounts or SSH keys added.
4. Review network connections established during the window (netstat, ss, EDR telemetry).
5. Check for privilege escalation (sudo logs, SUID binaries executed).

## Remediation Steps
1. Remove any reverse shell listeners or implants.
2. Reset credentials for the affected account.
3. Audit SUID/SGID binaries for tampering.
4. Apply least-privilege principle — remove unnecessary sudo rights.

## Escalation Criteria
- Escalate if root/SYSTEM was obtained.
- Escalate if data exfiltration is suspected.

## Estimated Response Time
- Containment: 30 minutes
- Investigation: 1–2 hours
- Remediation: 2–4 hours
