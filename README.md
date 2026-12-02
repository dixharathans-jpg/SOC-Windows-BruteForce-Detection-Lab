# SOC Windows Brute-Force Detection Lab

A home SOC lab where I deployed the Wazuh SIEM to monitor a Windows 11 endpoint, simulated an SMB brute-force attack against it, wrote my own detection rules to catch the attack, and then investigated the alert and wrote it up as a Tier 1 incident report.

The goal was to practise the full workflow a SOC analyst actually goes through: build the monitoring, generate real malicious activity, detect it with custom logic, and respond.

## What this project demonstrates

- Standing up a SIEM (Wazuh manager, indexer and dashboard) on Linux
- Onboarding a Windows endpoint with the Wazuh agent and Sysmon
- Understanding Windows security logs (Event IDs 4625, 4624, 4672)
- Writing custom Wazuh detection rules with correlation and thresholds
- Mapping detections to MITRE ATT&CK
- Running a Tier 1 investigation and writing an incident report

## How I built it

1. Deployed Wazuh (manager, indexer, dashboard) on an Ubuntu Server VM.
2. Onboarded the Windows 11 endpoint with the Wazuh agent and installed Sysmon for richer logging.
3. Confirmed Windows logon events (4625 failures, 4624 success) were reaching the dashboard.
4. Simulated an SMB brute force against the `jsmith` account from the host machine.
5. Wrote two custom rules in `local_rules.xml` and tested them with the Ruleset Test tool until they fired correctly.
6. Investigated the resulting alert as a Tier 1 analyst and documented it in an incident report.

## Lab architecture

Everything runs in VirtualBox on a host-only network (`192.168.56.0/24`).

| Machine | Role | IP |
| --- | --- | --- |
| Ubuntu Server 24.04 | Wazuh manager / indexer / dashboard | 192.168.56.x |
| Windows 11 | Monitored endpoint (Wazuh agent + Sysmon) | 192.168.56.20 |
| Host machine | Attacker (source of the brute force) | 192.168.56.1 |

```mermaid
flowchart TD
    A["Attacker<br/>192.168.56.1"]
    B["Windows 11 Endpoint<br/>192.168.56.20<br/>Wazuh agent + Sysmon"]
    C["Wazuh SIEM on Ubuntu<br/>Manager / Indexer / Dashboard"]
    D["Alerts raised<br/>Rules 100100 and 100101 fire"]

    A -->|"SMB brute force against jsmith"| B
    B -->|"forwards logs"| C
    C -->|"detection rules match"| D

    style A fill:#ffdede,stroke:#c0392b,stroke-width:2px,color:#111
    style B fill:#dce9ff,stroke:#2b6cb0,stroke-width:2px,color:#111
    style C fill:#dcffe4,stroke:#2f855a,stroke-width:2px,color:#111
    style D fill:#fff3cd,stroke:#b7791f,stroke-width:2px,color:#111
```

## Tools used

- **Wazuh 4.14** — SIEM (detection, alerting, dashboard)
- **Sysmon** (SwiftOnSecurity config) — richer Windows telemetry
- **Windows Security event logs** — logon success/failure events
- **VirtualBox** — virtualisation
- **MITRE ATT&CK** — technique mapping

## The attack

I ran an SMB brute force from the host against the `jsmith` account on the Windows endpoint. Each failed attempt generates a Windows 4625 event (failed logon); a success generates a 4624. The attack produced a burst of failed logons followed by a successful one, which is the pattern the detection is built to catch.

## Detection engineering

This is the core of the project. The default Wazuh ruleset flags individual failed logons, but it does not, on its own, tell you "this specific IP is brute-forcing and has now succeeded." I wrote two custom rules in `rules/local_rules.xml` to do exactly that.

**Rule 100100 — brute force in progress.** Fires when the same source IP causes 8 or more failed Windows logons within 240 seconds.

```xml
<rule id="100100" level="12" frequency="8" timeframe="240">
  <if_matched_sid>60122</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>Brute-force attack: 8+ failed Windows logons from the same source IP within 240s</description>
  <mitre><id>T1110</id></mitre>
  <group>authentication_failures,</group>
</rule>
```

**Rule 100101 — possible successful brute force.** Fires when a successful logon comes from an IP that just triggered rule 100100. This is the high-severity alert, because it suggests the attacker guessed the password and got in.

```xml
<rule id="100101" level="14">
  <if_sid>92657</if_sid>
  <if_matched_sid>100100</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>Possible successful brute-force: logon success from an IP that just brute-forced (likely compromise)</description>
  <mitre><id>T1110</id></mitre>
  <group>authentication_success,attack,</group>
</rule>
```

The key idea is the `same_field` correlation on `win.eventdata.ipAddress`: both rules only fire for events tied to the *same* source IP, so a success from an unrelated login does not trip the compromise alert.

### Detection pipeline

```
Many 4625 (failed logons)  ->  Rule 100100 fires (level 12)
        |
        v
4624 (successful logon) from the same IP  ->  Rule 100101 fires (level 14)
```

Both rules fired on the live attack, with 100101 confirming the whole chain works end to end.

## Investigation and response

I treated the level-14 alert as a Tier 1 analyst would: confirmed the source IP and targeted account, built a timeline from the event timestamps, checked for activity after the logon, judged the severity, and recommended fixes (account lockout, MFA, removing the firewall rule that exposed SMB, blocking the source IP). The full write-up is in `docs/incident-report.pdf`.

MITRE ATT&CK: **T1110 — Brute Force** (Credential Access).

## Repository structure

```
.
├── README.md
├── rules/
│   └── local_rules.xml        # custom detection rules 100100 and 100101
├── docs/
│   └── incident-report.pdf    # Tier 1 incident report
└── screenshots/               # dashboard and alert evidence
```

## Screenshots

| | |
| --- | --- |
| Architecture | ![architecture](screenshots/architecture.png) |
| Brute-force alerts | ![alerts](screenshots/brute-force-alerts.png) |
| Rule 100101 firing | ![rule fired](screenshots/rule-100101-fired.png) |
| Alert details | ![details](screenshots/alert-details.png) |

## What I took away from it

Detection is only half the job. Writing a rule that fires is satisfying, but the harder and more useful skill was deciding *when* it should fire without drowning an analyst in noise, and then being able to investigate the result and write it up clearly enough that someone else could act on it.
