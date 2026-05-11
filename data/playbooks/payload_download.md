# Playbook: Malicious Payload Download
**ID:** PB-002 | **Priority:** P1 — Critical

## Description
A process on the affected host downloaded a file from a suspicious external domain,
with a dangerous extension (.sh, .elf, .exe, .py). This indicates active malware staging.

## Immediate Containment (execute within 20 minutes)
1. Block the source domain at the DNS resolver and perimeter firewall.
2. Block outbound HTTP/HTTPS to the malicious host IP.
3. Terminate the process that initiated the download.
4. Prevent execution of the downloaded file (set immutable bit or quarantine).

## Investigation Steps
1. Identify the full download URL, file name, and file hash.
2. Submit the hash to VirusTotal (or internal sandbox) for automated analysis.
3. Determine if the payload was executed (check process tree, file timestamps).
4. Search for the file hash across all endpoints using EDR.
5. Check if the download domain is a known malware distribution point (threat intel).

## Remediation Steps
1. Delete the downloaded payload from all affected systems.
2. Perform a full anti-malware scan on the host.
3. Block the C2 domain in DNS and firewall permanently.
4. Patch or harden the download vector (disable wget/curl for non-admin users).
5. Review and tighten egress filtering rules.

## Escalation Criteria
- Escalate immediately if the payload was confirmed executed.
- Escalate if multiple hosts downloaded the same payload.

## Estimated Response Time
- Containment: 20 minutes
- Investigation: 1–3 hours
- Remediation: 2–8 hours
