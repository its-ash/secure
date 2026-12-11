import type { Technique } from "@/types/curriculum";

export const stage8Techniques: Technique[] = [
  {
    id: 98,
    slug: "98-siem-alert-triage-cdr",
    stageId: 8,
    title: "SIEM Log Aggregation, Alert Triage & Cloud Detection and Response (CDR)",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Collects endpoint, identity, network, and cloud control-plane logs into one SIEM. Correlation then detects multi-step attacks, and fixed playbooks keep alert triage consistent.",
    mentalModel:
      "One log line alone has little context. A single failed login or S3 API call looks benign on its own. Correlating identity, endpoint process lineage, and cloud API calls, across one shared schema, exposes attacker intent. Cloud Detection and Response (CDR) extends this correlation to compute, IAM, and storage, where host agents cannot run.",
    instantExamples: {
      small:
        "Correlating `sts:GetCallerIdentity` followed by `cloudtrail:StopLogging` in one `accessKeyId` session -> immediate P1 takeover alert.",
      tricky:
        "Searching `earliest=-5m` on `_time` misses CloudTrail logs arriving 8 minutes late; schedule on `_index_earliest` instead.",
    },
    standards: [
      "NIST SP 800-92",
      "NIST SP 800-61r3",
      "CIS Controls v8.1 (Control 8: Audit Log Management)",
      "MITRE ATT&CK v19 (T1562.002 / T1562.008 Impair Defenses, T1098.001 Additional Cloud Credentials)",
      "OCSF 1.x / Elastic Common Schema (ECS) / Microsoft Sentinel ASIM",
    ],
    subtopics: [
      {
        title: "Schema Normalization (ECS / OCSF)",
        explanation:
          "Maps logs from Windows EVTX, Sysmon, Linux auditd, EDRs, and AWS CloudTrail into one schema, such as `source.ip`, `user.name`, and `process.executable`. EVTX is the Windows event log file format. Splunk uses CIM data models. Sentinel uses ASIM parsers. Elastic uses ECS.",
        keyMechanism:
          "Canonical schemas let one detection rule query multi-vendor logs without rewriting field names. A canonical schema is a standard field set, such as Open Cybersecurity Schema Framework (OCSF), Elastic Common Schema (ECS), Splunk CIM, or Sentinel ASIM (`_Im_ProcessCreate`, `_Im_Authentication`). Parse hot fields at ingest. Keep the raw event, so you can re-parse after a parser bug is found.",
        example:
          "Mapping Windows and Linux logs into `source.ip` and `user.name` lets one ECS or `_Im_Authentication` rule cover both.",
      },
      {
        title: "Structured Alert Triage Playbooks",
        explanation:
          "Gives L1 and L2 SOC analysts fixed enrichment steps: check entity blast radius, check asset criticality, inspect the parent-child process tree, and separate true positives from benign automation.",
        keyMechanism:
          "Time-boxed triage trees pair automated context enrichment (GeoIP, CMDB owner, recent MFA state, prevalence) with documented escalation thresholds. This keeps alert fatigue low.",
        example:
          "Enriching a process alert with `asset.criticality`, `parent.name`, and `mfa.verified` separates benign jobs from active intrusion.",
      },
      {
        title: "Cloud Detection & Response (CDR) Correlation",
        explanation:
          "Watches cloud control-plane audit logs (AWS CloudTrail, Azure Activity Logs, GCP Cloud Audit Logs) plus runtime eBPF and VPC Flow logs to spot credential abuse and persistence.",
        keyMechanism:
          "Session correlation keys on the temporary `userIdentity.accessKeyId` of each STS session (ASIA prefix). It links that key to the `AssumeRole` event whose `responseElements.credentials.accessKeyId` issued it. `sourceIdentity`, set with `sts:SetSourceIdentity`, then follows role chaining to privilege escalation, bucket policy changes, or data staging.",
        example:
          "Keying on temporary `ASIA...` `accessKeyId` values links `AssumeRole` to downstream `PutBucketPolicy` changes across CloudTrail.",
      },
      {
        title: "Telemetry Fidelity & Anti-Tampering",
        explanation:
          "Protects log pipelines against attacker blind-spotting. Examples: clear Windows Event Logs (Event 1102), stop auditd, or call CloudTrail StopLogging.",
        keyMechanism:
          "Forward logs out-of-band into a cross-account, Object Lock protected log archive. Validate CloudTrail log file integrity (`aws cloudtrail validate-logs`), forward Windows events to a hardened collector, and alert at high priority on Event 1102, Sysmon Event 4/16, and `StopLogging`. A per-source heartbeat alert catches the quiet case: an agent simply stops sending.",
        example:
          "Enabling `aws cloudtrail validate-logs` and a `last_seen` heartbeat catches both explicit `StopLogging` calls and silent agent exits.",
      },
      {
        title: "Collection Architecture & Pipeline Filtering",
        explanation:
          "Moves logs from sources to the SIEM. Sources use agents (Splunk UF, Elastic Agent, Azure Monitor Agent, Wazuh agent), Windows Event Forwarding (WEF/WEC), syslog relays for auditd, and native cloud connectors for CloudTrail, Entra ID, and Azure Activity Logs.",
        keyMechanism:
          "A pipeline tier (Cribl, Vector, Logstash, or Data Collection Rules in Azure) drops low-value fields, routes bulk data to cheap object storage, and buffers on disk while the SIEM is down. A 2-hour indexer failure then does not create a 2-hour evidence gap.",
        example:
          "Routing noisy `ALLOW` firewall events to cold storage in `Vector` or `Cribl` with disk buffering prevents indexer-outage gaps.",
      },
    ],
    practicalExample: {
      title: "Correlating Cloud IAM Privilege Abuse vs. Noisy Single-Event Alerts",
      scenario:
        "A SOC receives hundreds of alerts on individual CloudTrail API calls from automation scripts. To isolate actual account takeover without drowning analysts, CDR correlation chains suspicious IAM reconnaissance, persistence creation, and logging evasion within a single principal session.",
      vulnerableOrAttack: {
        language: "spl",
        filename: "naive-single-event-alert.spl",
        code: `index=aws_cloudtrail earliest=-5m
    (eventName="CreateAccessKey" OR eventName="StopLogging"
     OR eventName="GetCallerIdentity" OR eventName="ListBuckets")
| eval actor='userIdentity.arn'
| table _time, actor, sourceIPAddress, eventName, errorCode
| sort - _time`,
        annotation:
          "Fires one alert per event. High-frequency read calls such as `GetCallerIdentity` and routine Terraform `CreateAccessKey` runs flood the queue. There is no session grouping, no automation allowlist, denied and successful calls look the same, and a `-5m` window on `_time` skips CloudTrail events that arrive late.",
      },
      hardenedOrDefense: {
        language: "spl",
        filename: "cdr-session-correlation.spl",
        code: `index=aws_cloudtrail _index_earliest=-20m earliest=-75m
| eval outcome=if(isnull(errorCode), "success", "denied")
| eval principal=coalesce('userIdentity.sessionContext.sessionIssuer.arn', 'userIdentity.arn')
| eval session_key=coalesce('userIdentity.accessKeyId', principal)
| bin _time span=15m
| stats values(eventName) as actions, dc(eventName) as action_count,
        count(eval(outcome="denied")) as denied_calls,
        values(sourceIPAddress) as src_ips, values(userAgent) as agents
        by _time, session_key, principal
| eval tamper=if(isnotnull(mvfind(actions, "^(StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors)$")), 1, 0)
| eval persist=if(isnotnull(mvfind(actions, "^(CreateAccessKey|CreateLoginProfile|UpdateLoginProfile)$"))
        AND isnotnull(mvfind(actions, "^(AttachUserPolicy|PutUserPolicy|AttachRolePolicy|PutRolePolicy)$")), 1, 0)
| eval recon=if(isnotnull(mvfind(actions, "^GetCallerIdentity$")) AND action_count>=4
        AND (isnotnull(mvfind(actions, "^List")) OR denied_calls>=5), 1, 0)
| lookup approved_automation principal OUTPUT owner
| where tamper=1 OR ((persist=1 OR recon=1) AND isnull(owner))`,
        annotation:
          "Groups calls per STS session (`accessKeyId`) in 15-minute buckets. It keeps denied calls as a recon signal instead of dropping them. It alerts on log tampering always, and on persistence or recon chains only when the principal is not registered automation. Selecting on `_index_earliest` catches CloudTrail events that arrive 5 to 15 minutes late.",
      },
      walkthrough: [
        "Schedule the search every 15 minutes on `_index_earliest` (index time). Use a wider `_time` lookback, so late CloudTrail deliveries still run exactly once.",
        "Derive `session_key` from the temporary `accessKeyId` and keep `principal` (role or user ARN) beside it. One role used by 40 CI jobs then stays one tracked principal, not 40 orphaned sessions.",
        "Count denied calls instead of dropping them. A burst of `AccessDenied` after `GetCallerIdentity` is permission enumeration (enumerate-iam, Pacu).",
        "Alert on tampering always. Alert on persistence or recon chains only when the principal is missing from the `approved_automation` lookup owned by the platform team.",
        "Enrich fired alerts with `userAgent`, source IP ASN, and the originating `AssumeRole` event. This separates CI runners from residential or VPN exits, then routes the alert to the cloud triage playbook.",
      ],
    },
    caveats: [
      {
        title: "Clock Skew Breaks Cross-Source Correlation",
        detail:
          "Even a 30-second NTP drift between domain controllers, endpoints, and cloud proxies can invert cause-and-effect timelines during automated alert correlation.",
        example:
          "A 45-second `ntpd` drift makes a child `EventID=1` timestamp look earlier than the `EventID=4624` logon that spawned it.",
      },
      {
        title: "Over-Ingestion Masks Blind Spots",
        detail:
          "Sending unfiltered firewall permits and verbose debug logs to a SIEM exhausts license quotas and increases query latency without improving attack detection.",
        example:
          "Flooding `index=netfw` with debug permits exhausts SIEM quota while high-value `Sysmon` channels remain uncollected.",
      },
      {
        title: "Ingestion Latency Breaks Real-Time Assumptions",
        detail:
          "CloudTrail typically delivers to S3 within about 5 minutes but can take longer, Entra ID sign-in logs can lag several minutes, and agents buffer when offline. Rules that search `earliest=-5m` on event time silently miss these events; schedule on index time and track per-source lag as a metric.",
        example:
          "A `earliest=-5m` event-time query skips CloudTrail files delivered at `lag=8m`; pivot schedules to `_index_earliest`.",
      },
      {
        title: "Alert Fatigue Turns Into Auto-Close Habits",
        detail:
          "When more than roughly half of a rule's alerts are closed as benign, analysts start closing it on sight. Track per-rule true-positive rate and mean time to acknowledge, and tune or retire noisy rules instead of letting the queue train people to ignore them.",
        example:
          "When `benign_close_rate > 0.50` on one rule, analysts mass-close alerts and miss a real `CreateAccessKey` compromise.",
      },
    ],
    edgeCases: [
      {
        title: "CloudTrail Management Events vs. S3 Data-Plane Cost & Gaps",
        scenario:
          "CloudTrail records control-plane events (CreateAccessKey, PutBucketPolicy) by default, while high-volume data events (S3 GetObject, DynamoDB GetItem) are disabled by default. Enabling data events globally on busy buckets can multiply SIEM bills 10x.",
        mitigation:
          "Enable CloudTrail Advanced Event Selectors selectively on crown-jewel PII/secret buckets and exclude trusted backup/CDN service principals while routing high-volume S3 access logs to cheap object storage queried via Athena/DuckDB on demand.",
        example:
          "Default trails log `PutBucketPolicy` but miss bulk `s3:GetObject` exfiltration unless `AdvancedEventSelectors` targets crown-jewel buckets.",
      },
      {
        title: "Sysmon & Windows Event Log Channel Truncation",
        scenario:
          "Default Windows Security and Sysmon log sizes (20 MB / 64 MB) roll over in minutes during a noisy scan or ransomware burst, dropping initial access evidence before SIEM agents forward it.",
        mitigation:
          "Increase Security, PowerShell Operational (4104), and Sysmon channel quotas via GPO to at least 512 MB-1 GB and alert on Event ID 1102 / Sysmon service stop (Event 4).",
        example:
          "A default `20 MB` `Security.evtx` channel wraps during a noisy burst, erasing initial-access logs unless raised to `512 MB`.",
      },
      {
        title: "Role Chaining and Cross-Account Pivots Break the Session Key",
        scenario:
          "An attacker with stolen keys calls `AssumeRole` into a second account. The new session has a different `accessKeyId` and logs in another account's CloudTrail, so per-session correlation sees two harmless half-chains.",
        mitigation:
          "Centralize an organization trail, join each session to its parent through the `AssumeRole` event (`responseElements.credentials.accessKeyId` and `sharedEventID`), and require `sts:SetSourceIdentity` for human federation so `sourceIdentity` persists across every hop.",
        example:
          "Cross-account `AssumeRole` mints a new `accessKeyId`, splitting one session unless `sts:SetSourceIdentity` persists `sourceIdentity` across hops.",
      },
      {
        title: "Linux auditd Backlog Overflow and Silent Event Loss",
        scenario:
          "Broad auditd rules (for example `-a always,exit -S execve` on a busy build host) exceed `backlog_limit`; the kernel drops records and logs `audit: backlog limit exceeded` while the SIEM shows nothing unusual.",
        mitigation:
          "Raise `-b` (for example 8192 or higher), scope rules with `-F auid>=1000 -F auid!=unset`, forward through laurel or auditbeat, and alert on the `lost` counter from `auditctl -s` rising above zero.",
        example:
          "Unscoped `execve` rules overflow `backlog_limit`, incrementing `lost > 0` in `auditctl -s` while SIEM dashboards look healthy.",
      },
    ],
    detection: [
      {
        source: "CloudTrail (organization trail)",
        signal:
          "`StopLogging`, `DeleteTrail`, `UpdateTrail`, or `PutEventSelectors` that removes management or data events, from any principal outside the security account. No benign volume is expected; treat as P1. Common false positive: the security team's own Terraform pipeline, which should run from a known role.",
        example:
          "P1 alert on `eventName IN (StopLogging, DeleteTrail)` from any `userIdentity.arn` outside the security deployment role.",
      },
      {
        source: "SIEM ingestion health metrics (per-source last-seen and volume)",
        signal:
          "A source whose last event is older than 2x its normal interval, or whose 1-hour volume drops more than 70% below its 7-day same-hour baseline. This is the main signal that the SIEM itself is going blind. False positives: planned maintenance windows and decommissioned hosts not removed from the asset list.",
        example:
          "Alert when `now() - last_seen > 2 * expected_interval` or hourly `event_count` drops `> 70%` below 7-day baseline.",
      },
      {
        source: "Windows Security 1102 / System 104 / Sysmon Event 4 and 16",
        signal:
          "Audit log cleared (1102), any other log cleared (104), Sysmon service state changed (4), or Sysmon configuration changed (16) outside an approved change ticket. Correlate with the logged-on account and a preceding admin logon (4624 type 10 or 3).",
        example:
          "Critical alert on `EventID=1102` log clear or `Sysmon` `EventID=16` config change outside an approved change ticket.",
      },
      {
        source: "SOC case management / SOAR metrics",
        signal:
          "Per-rule benign-close rate above 80% over 14 days, or median time to acknowledge above the triage SLA, indicating a rule that needs tuning or an understaffed queue. Also alert when a rule produces zero alerts for 30 days while its data source is still flowing.",
        example:
          "Governance alert when a rule's `benign_close_rate > 80%` over 14d or `alert_count == 0` for 30d despite live logs.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Deploy Wazuh or Elastic Security in Docker alongside a Windows VM with Sysmon (SwiftOnSecurity or Olaf Hartong modular config). For the cloud half, detonate Stratus Red Team techniques in a dedicated, empty sandbox AWS account, or ingest a public CloudTrail dataset such as the flaws.cloud logs if you have no sandbox account.",
      tools: ["Wazuh", "Elastic Security (ELK)", "Sysmon", "Stratus Red Team", "CloudTrail Lake / Athena"],
      verificationSteps: [
        "Verify Windows Event 4624/4625, Sysmon Event 1/3/11, and PowerShell 4104 events arrive in the SIEM within 15 seconds.",
        "Trigger a simulated IAM key creation followed by CloudTrail StopLogging and confirm the multi-event CDR rule fires with session ARN and source IP.",
        "Document a triage runbook for the alert listing three benign-exclusion checks and exact containment actions.",
        "Stop the Sysmon service (or the Wazuh agent) on the lab VM and confirm the silent-source health alert fires within your target window, then confirm Sysmon Event 4 reached the SIEM before the gap.",
      ],
    },
    relatedIds: [69, 71, 78, 99, 100],
  },
  {
    id: 99,
    slug: "99-detection-as-code-sigma-yara",
    stageId: 8,
    title: "Detection Engineering & Detection-as-Code (Sigma & YARA)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Applies software engineering workflows (Git, CI linting, unit tests, and automated deployment) to behavioral log rules (Sigma) and binary/memory signatures (YARA).",
    mentalModel:
      "Click-ops SIEM rules decay silently as log fields drift and analysts tweak exclusions in production. Treating detections as versioned code, compiled through pySigma pipelines and tested against recorded EVTX and malware corpora on every change, makes coverage reproducible, reviewable, and portable across vendors.",
    instantExamples: {
      small:
        "Running `sigma convert -t splunk` compiles one `OriginalFileName: CertUtil.exe` rule into consistent SIEM syntax across backends.",
      tricky:
        "A filter `CommandLine|contains: windowsupdate.com` lets untrusted URLs suppress alerts just by adding `?x=windowsupdate.com`.",
    },
    standards: [
      "MITRE ATT&CK v19",
      "Sigma Specification v2",
      "YARA / YARA-X",
      "CIS Controls v8.1 (Control 8 / 13)",
    ],
    subtopics: [
      {
        title: "Sigma Rule Anatomy & pySigma Pipelines",
        explanation:
          "Authors vendor-agnostic YAML detections (logsource, detection selections, condition, falsepositives, level, tags) and compiles them into Splunk SPL, Elastic ES|QL or Lucene, or Sentinel KQL using `sigma convert` with a pySigma backend and processing pipeline.",
        keyMechanism:
          "Processing pipelines map abstract Sigma fields (`Image`, `CommandLine`) to the environment schema (for example `process.executable` in ECS) and inject index or table names at build time, for example `sigma convert -t splunk -p sysmon -p splunk_windows rules/`.",
        example:
          "A `pySigma` pipeline maps abstract `Image` and `CommandLine` fields to `process.executable` and `process.command_line` at build time.",
      },
      {
        title: "YARA / YARA-X Pattern & Structural Matching",
        explanation:
          "Matches malicious files and live process memory buffers using hexadecimal byte sequences, strings, regular expressions, and PE/ELF structural modules.",
        keyMechanism:
          "YARA extracts short fixed atoms from each string for its Aho-Corasick prefilter, so strings need at least 4 distinctive fixed bytes. A condition such as `uint16(0) == 0x5A4D and filesize < 5MB and pe.imphash() == \"<hash>\" and 2 of ($s*)` checks cheap header facts before expensive string logic. YARA-X (`yr scan`, `yr check`) is the Rust rewrite and is mostly rule-compatible with YARA 4.x.",
        example:
          "Gating a rule with `uint16(0) == 0x5A4D and filesize < 5MB` lets `yr scan` skip non-PE files before string checks.",
      },
      {
        title: "CI/CD Detection Validation & Regression Testing",
        explanation:
          "Runs schema linters, false-positive checks against clean baseline logs, and true-positive replay tests against Atomic Red Team / EVTX-Attack-Samples on every pull request.",
        keyMechanism:
          "Automated replay harnesses catch broken regexes, inverted boolean conditions, and dropped log fields before a silent detection gap reaches production.",
        example:
          "Replaying recorded `.evtx` attack and benign fixtures in CI catches broken `condition:` logic before rules merge to `main`.",
      },
      {
        title: "Rule Lifecycle & Tuning Telemetry",
        explanation:
          "Tracks per-rule precision, analyst override rate, and execution cost so noisy detections are refactored or retired instead of muted globally.",
        keyMechanism:
          "Tagging every deployed rule with unique UUIDs, ATT&CK technique IDs, and Git commit SHAs enables exact attribution between rule changes and alert-volume shifts.",
        example:
          "Stamping every rule with a stable `id:` UUID and `git_sha` ties alert-volume spikes directly to the exact commit.",
      },
    ],
    practicalExample: {
      title: "Hardening a Brittle Sigma Rule Against LOLBin Evasion",
      scenario:
        "Attackers abuse certutil.exe (renamed or executed from non-standard directories) to download secondary payloads. A naive rule matching only the filename and '-urlcache' misses renamed binaries and triggers on benign certificate updates.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: "brittle-certutil-sigma.yml",
        code: `title: Naive Certutil Download
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection`,
        annotation:
          "Misses a copy renamed to `C:\\Users\\Public\\svchost.exe`, misses `/urlcache` and `-verifyctl`, and misses Unicode dash variants (for example U+2013) that certutil's argument parser accepts as a flag prefix. Sigma `contains` is already case-insensitive, so case is not the gap. The rule also has no `id`, tags, or false-positive notes, so it cannot be tracked through its lifecycle.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "hardened-certutil-sigma.yml",
        code: `title: Certutil Remote Download via OriginalFileName and URL Flags
id: 7f8a3c12-4b91-4d2e-9a44-1f0e8c32a901
status: test
description: Detects certutil, including renamed copies, fetching a remote URL with urlcache or verifyctl.
references:
  - https://attack.mitre.org/techniques/T1105/
author: Detection Engineering Team
date: 2026-12-01
tags:
  - attack.command-and-control
  - attack.t1105
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\\certutil.exe'
    - OriginalFileName: 'CertUtil.exe'
  selection_flags:
    CommandLine|contains:
      - 'urlcache'
      - 'verifyctl'
  selection_net:
    CommandLine|contains:
      - 'http://'
      - 'https://'
      - 'ftp://'
  filter_main_pki_job:
    ParentImage: 'C:\\Program Files\\CorpPKI\\crl-sync.exe'
    User|endswith: '\\svc-pki-sync'
  condition: all of selection_* and not 1 of filter_main_*
falsepositives:
  - Internal PKI CRL sync job, excluded by exact parent image and service account
level: high`,
        annotation:
          "Matches `OriginalFileName` from PE version info so renamed copies still hit, matches flag names without their prefix so `-`, `/`, and Unicode dash variants all match, requires a URL scheme, and excludes the one known benign job using fields the attacker does not control (exact parent image and service account) instead of a command-line substring.",
      },
      walkthrough: [
        "Pair `Image|endswith` with `OriginalFileName` from Sysmon Event ID 1 so renaming certutil.exe cannot evade the process match.",
        "Match flag names without a leading `-` or `/` so `/urlcache`, `-URLCache`, and Unicode-dash variants all match; Sigma `contains` is case-insensitive by default.",
        "Intersect with URL scheme indicators and replace the substring exclusion with a filter on exact `ParentImage` and service account, which an attacker cannot satisfy by padding the command line.",
        "Use SigmaHQ v2 conventions: hyphenated ATT&CK tags (`attack.command-and-control`), ISO dates, `status: test` until the rule has survived production, and a stable UUID.",
        "Compile with `sigma convert` using your SIEM's Sysmon pipeline and validate against both benign enterprise logs and Atomic Red Team T1105 telemetry in CI.",
      ],
    },
    caveats: [
      {
        title: "OriginalFileName Spoofing in Custom Binaries",
        detail:
          "PE VersionInfo strings are unsigned metadata; an attacker compiling a custom dropper can fake OriginalFileName, whereas Microsoft-signed LOLBins preserve authentic VersionInfo.",
        example:
          "An unsigned binary can forge `OriginalFileName: PowerShell.EXE` in PE metadata, so pair it with `Signed=true` verification.",
      },
      {
        title: "Weak YARA Atoms Stall Endpoints",
        detail:
          "Regexes and hex strings without at least 4 fixed, distinctive bytes (for example `/[a-z]{5,}\\.php/` or `{ ?? ?? 00 00 }`) give YARA poor atoms, so it verifies at a huge number of offsets. YARA prints `string slows down scanning` warnings; treat those warnings as CI failures before rules ship to EDR memory scanners.",
        example:
          "A wildcard-heavy hex string like `{ ?? ?? 00 00 }` triggers `string slows down scanning` warnings and spikes endpoint CPU.",
      },
      {
        title: "Backend Conversion Is Not Semantically Identical",
        detail:
          "`contains` becomes a leading-wildcard `*value*` search in Splunk (slow on large indexes), Elastic `keyword` and `text` fields match differently, and `|re` regexes are translated to engines with different syntax (Sentinel KQL uses RE2, so no lookarounds or backreferences). Review generated queries per backend and keep backend-specific tests.",
        example:
          "A `|re` lookahead pattern compiles in PCRE backends but fails conversion to Sentinel KQL's `RE2` regex engine.",
      },
    ],
    edgeCases: [
      {
        title: "Sigma Case-Sensitivity & Sysmon Field Mapping Drift",
        scenario:
          "Sigma specifies case-insensitive string matching by default, yet custom SIEM backends (such as raw Splunk regex transforms or Linux Elastic keyword fields) often treat field values as case-sensitive or map CommandLine to process.command_line inconsistently.",
        mitigation:
          "Pin exact pySigma backend versions and custom processing pipelines in CI, and include mixed-case evasion test fixtures (e.g., cErTuTiL /UrLcAcHe) in automated unit tests.",
        example:
          "An Elastic `keyword` field mismatch misses mixed-case `CommandLine` flags unless CI replays mixed-case fixtures via `sigma convert`.",
      },
      {
        title: "YARA False Positives on Packed Commercial Installers",
        scenario:
          "Matching generic API strings like VirtualAlloc and CreateThread triggers mass alerts on legitimate UPX-packed utilities, Electron updaters, and game anti-cheat drivers.",
        mitigation:
          "Require multiple independent code/byte-sequence indicators, enforce PE section bounds or filesize < 5MB constraints, and exclude known valid Authenticode signer hashes in EDR policy.",
        example:
          "Matching generic `VirtualAlloc` strings alone flags benign installers unless paired with `filesize < 5MB` and signer exclusions.",
      },
      {
        title: "Substring Exclusions Become an Evasion Path",
        scenario:
          "A filter such as `CommandLine|contains: 'ctldl.windowsupdate.com'` lets an attacker add that string to a query parameter (`http://lab.example/p.exe?x=ctldl.windowsupdate.com`) and the rule suppresses itself.",
        mitigation:
          "Build exclusions on fields the attacker does not control (exact `ParentImage`, signer, user SID, host group), and add CI fixtures that append every filter string to a known-malicious command line and assert the rule still fires.",
        example:
          "Excluding `CommandLine|contains` strings lets attackers neutralize rules by echoing the string; filter on `ParentImage` and `User` instead.",
      },
      {
        title: "Sigma Modifiers With Surprising Semantics",
        scenario:
          "`|re` is case-sensitive unless you add `|i` or `(?i)`, a list under one field is OR while separate fields in one selection are AND, and `|contains|all` is needed to require several substrings together. A misread modifier silently turns an AND into an OR or misses mixed case.",
        mitigation:
          "Run `sigma check` in CI, keep one true-positive and one true-negative fixture per selection, and review the converted query, not only the YAML, during pull request review.",
        example:
          "Writing `|contains` instead of `|contains|all` on a list turns an intended `AND` into an `OR`, flooding the SOC.",
      },
    ],
    detection: [
      {
        source: "CI pipeline logs (sigma check / sigma convert / yr check)",
        signal:
          "Any conversion error, `sigma check` validator issue, YARA slow-string warning, or replay test where a true-positive fixture no longer matches. Block the merge; a red build here is a detection gap caught before production.",
        example:
          "Block PR merge when `sigma check` or `yr check` exits non-zero or a true-positive `.evtx` fixture stops matching.",
      },
      {
        source: "SIEM scheduler and search audit logs",
        signal:
          "Scheduled detections that are skipped, time out, or have runtime above 50% of their interval (Splunk `index=_internal sourcetype=scheduler status=skipped`, Sentinel `Health` table for analytics rules). A skipped search is a silent blind spot.",
        example:
          "Alert on `index=_internal sourcetype=scheduler status=skipped` or Sentinel `Health` timeouts indicating a blind detection schedule.",
      },
      {
        source: "Field completeness monitor on normalized telemetry",
        signal:
          "Null or empty rate of fields that rules depend on (`CommandLine`, `OriginalFileName`, `ParentImage`) rising above 1% after an agent, parser, or Sysmon config change. False positive: new log sources that legitimately lack the field and should be scoped out by logsource.",
        example:
          "Alert when `null_rate(OriginalFileName) > 0.01` or empty `CommandLine` spikes after an agent or parser release.",
      },
      {
        source: "Git repository vs deployed rule inventory diff",
        signal:
          "Rules enabled, disabled, or edited directly in the SIEM console without a matching commit (rule hash in SIEM differs from the hash built from `main`). This is configuration drift that bypasses review and testing.",
        example:
          "Drift alert when `deployed_rule_hash != main_rule_hash`, exposing console edits that bypassed Git review and CI replay tests.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Set up a Git repository with sigma-cli (pySigma), yamllint, and yara-x; write three Sigma rules and two YARA rules and validate them against EVTX-Attack-Samples in GitHub Actions.",
      tools: ["sigma-cli (pySigma)", "YARA / YARA-X", "EVTX-Attack-Samples", "Chainsaw"],
      verificationSteps: [
        "Convert your Sigma rules to both Splunk SPL and Elastic KQL via sigma-cli and inspect generated field mappings.",
        "Replay a malicious EVTX sample through Chainsaw or a local SIEM and verify true-positive trigger with zero syntax errors.",
        "Run `yara -s` (or `yr scan`) against a benign System32 corpus and confirm zero false-positive matches under 50 ms per file.",
        "Append the old filter string to a malicious command-line fixture and confirm the hardened rule still fires, then invert one condition on purpose and confirm the CI job fails.",
      ],
    },
    relatedIds: [98, 100, 101, 103, 108],
  },
  {
    id: 100,
    slug: "100-structured-threat-hunting",
    stageId: 8,
    title: "Structured Threat Hunting (Hypothesis, Intelligence & Anomaly Stacking)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Proactively searches SIEM, EDR, and network telemetry under an assumed-breach model to uncover stealthy attacker TTPs that bypassed automated alerts.",
    mentalModel:
      "Alerts only catch known bad patterns; threat hunting flips the model by asking what normal looks like across a fleet and surfacing rare statistical outliers, unexpected parent-child process lineages, and periodic C2 beacons. Every successful hunt ends by encoding the validated signal into a permanent automated detection.",
    instantExamples: {
      small:
        "Long-tail stacking `ParentImage -> Image` across 5,000 hosts exposes one `w3wp.exe -> whoami.exe` pair in the bottom `1%`.",
      tricky:
        "Checking `len(set(deltas)) == 1` misses `15%`-jittered callbacks, while `max_fleet_hosts <= 3` breaks when traffic uses shared SaaS APIs.",
    },
    standards: [
      "MITRE ATT&CK v19",
      "PEAK Threat Hunting Framework",
      "TaHiTI Methodology",
      "NIST SP 800-61r3",
    ],
    subtopics: [
      {
        title: "Hypothesis-Driven Hunting Loops",
        explanation:
          "Formulates falsifiable hypotheses from threat intelligence (e.g., adversary X uses WMI lateral movement), data-source anomalies, or crown-jewel attack paths before querying.",
        keyMechanism:
          "Using structured frameworks like PEAK (Prepare, Execute, Act with Knowledge) prevents aimless log browsing and documents negative findings as valuable baseline metrics.",
        example:
          "Documenting a falsifiable `PEAK` Lateral Movement hypothesis scopes queries to exact `EventID` datasets and records negative baselines cleanly.",
      },
      {
        title: "Frequency & Outlier Stacking (Long-Tail Analysis)",
        explanation:
          "Aggregates process command lines, DLL loads, scheduled tasks, or User-Agent strings across thousands of hosts and inspects the least frequent 1%.",
        keyMechanism:
          "Attackers deploying custom tooling or rare LOLBin arguments stand out at the tail of fleet-wide distributions even when single-host heuristics look normal.",
        example:
          "Running `stats count by Image, ParentImage | sort count` surfaces a single unsigned binary executing from `AppData`.",
      },
      {
        title: "Process Lineage & Execution Context Analysis",
        explanation:
          "Examines parent-child process pairs (for example `winword.exe` spawning `powershell.exe`, or `w3wp.exe` spawning `whoami.exe`) and execution paths outside `Program Files` or `System32`.",
        keyMechanism:
          "Mapping expected application trees exposes web shells, macro execution, and interactive shells launched from service accounts.",
        example:
          "Hunting `ParentImage|endswith: winword.exe` spawning a script host isolates abnormal Execution trees outside `System32`.",
      },
      {
        title: "C2 Beacon & Jitter Detection",
        explanation:
          "Analyzes outbound connection timestamps, byte-count symmetry, and destination entropy in Zeek/proxy logs to surface persistent automated callbacks.",
        keyMechanism:
          "Computing inter-arrival time standard deviation, histogram clustering, and JA4 client-fingerprint rarity separates periodic implants (even with 10-30% jitter) from human browsing.",
        example:
          "Scoring `stdev(deltas) / mean(deltas) <= 0.35` with rare `ja4` hashes separates jittered Command and Control callbacks from browsing.",
      },
    ],
    practicalExample: {
      title: "Detecting Periodic Jittered Beacons via Coefficient-of-Variation Stacking",
      scenario:
        "An automated client polls an external HTTPS host roughly every 60 seconds with 15% random jitter. A naive exact-interval hunting script misses jittered callbacks and floods analysts with fleet-wide update agents, whereas coefficient-of-variation (CV) stacking combined with host-prevalence filtering isolates single-host periodic sessions.",
      vulnerableOrAttack: {
        language: "python",
        filename: "naive-exact-interval-hunt.py",
        code: `from collections import defaultdict

def find_exact_beacons(conn_logs, min_conns=20):
    grouped = defaultdict(list)
    for row in conn_logs:
        grouped[(row["src_ip"], row["dst_host"])].append(row["ts"])

    hits = []
    for (src, dst), ts in grouped.items():
        ts.sort()
        deltas = [int(b - a) for a, b in zip(ts, ts[1:]) if b > a]
        if len(deltas) >= min_conns - 1 and len(set(deltas)) == 1:
            hits.append((src, dst, deltas[0]))
    return hits`,
        annotation:
          "Requiring `len(set(deltas)) == 1` fails whenever callbacks add even 1 second of jitter or experience normal TCP network variance, and ignores fleet prevalence so fixed-timer NTP/health checks dominate results.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "beacon_jitter_hunt.py",
        code: `import statistics
from collections import defaultdict

def score_beacons(conn_logs, min_conns=20, max_cv=0.35, max_fleet_hosts=3):
    grouped = defaultdict(list)
    dst_hosts = defaultdict(set)
    for row in conn_logs:
        grouped[(row["src_ip"], row["dst_host"], row["ja4"])].append(row["ts"])
        dst_hosts[row["dst_host"]].add(row["src_ip"])

    findings = []
    for (src_ip, dst_host, ja4), timestamps in grouped.items():
        if len(dst_hosts[dst_host]) > max_fleet_hosts:
            continue
        timestamps.sort()
        if len(timestamps) < min_conns:
            continue
        deltas = [b - a for a, b in zip(timestamps, timestamps[1:]) if b > a]
        if len(deltas) < min_conns - 1:
            continue
        mean_dt = statistics.mean(deltas)
        if mean_dt < 5:
            continue
        cv = statistics.stdev(deltas) / mean_dt
        if cv <= max_cv:
            findings.append({
                "src_ip": src_ip,
                "dst_host": dst_host,
                "ja4": ja4,
                "fleet_hosts": len(dst_hosts[dst_host]),
                "mean_interval_s": round(mean_dt, 2),
                "coeff_variation": round(cv, 3),
            })
    return sorted(findings, key=lambda x: x["coeff_variation"])`,
        annotation:
          "Groups flows by `(src_ip, dst_host, ja4)`, filters out fleet-wide SaaS/update destinations contacted by more than `max_fleet_hosts`, and uses coefficient of variation (`stdev / mean <= 0.35`) to surface jittered periodic beacons.",
      },
      walkthrough: [
        "Extract timestamped outbound flows from Zeek `conn.log`/`ssl.log` or web proxy logs enriched with `ja4` client fingerprints.",
        "Track unique `src_ip` counts per `dst_host` to suppress ubiquitous fleet destinations (OS updates, NTP, enterprise SaaS) before statistical scoring.",
        "Compute inter-arrival deltas and coefficient of variation (`stdev / mean`); human browsing exhibits high variance (`CV > 1.0`), whereas jittered periodic callbacks cluster tightly (`CV <= 0.35`).",
        "Pivot top low-prevalence candidates into endpoint process/ETW telemetry and promote confirmed hunting logic into a scheduled detection rule.",
      ],
    },
    caveats: [
      {
        title: "SaaS Telemetry & NTP Polling Mimic C2 Beacons",
        detail:
          "Update agents, collaboration websockets, and health-check daemons naturally produce low-CV periodic connections; baseline known-good `ja4`/SNI pairs across the fleet first.",
        example:
          "Update agents exhibit `CV < 0.10`, so filtering `fleet_hosts > 3` and baselining known `ja4` + SNI pairs removes noise.",
      },
      {
        title: "Hunting Without Documentation Wastes Cycles",
        detail:
          "Running ad-hoc queries without recording hypotheses, datasets queried, and resulting rule tickets leads teams to re-run identical hunts every quarter.",
        example:
          "Skipping a tracked hunt ticket leaves no `sigma` rule or baseline metric, causing repeated identical queries next quarter.",
      },
      {
        title: "Short Hot-Tier Retention Truncates Dwell-Time Pivots",
        detail:
          "Keeping proxy, DNS, and Zeek logs in hot SIEM storage for only 7-14 days expires initial-access evidence before multi-week threat hunts begin; archive flow telemetry in cold columnar Parquet/Iceberg storage queryable via DuckDB or Athena.",
        example:
          "Expiring `conn.log` after `7d` loses initial-access pivots; archive cold `Parquet` flows queryable on demand with `DuckDB`.",
      },
    ],
    edgeCases: [
      {
        title: "LOLBin Masquerading & Parent-PID (PPID) Spoofing",
        scenario:
          "A child process spawned via Win32 `UpdateProcThreadAttribute` (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) reports `explorer.exe` or `svchost.exe` as its `ParentImage` in standard Sysmon Event 1, blinding parent-child hunting queries.",
        mitigation:
          "Enable ETW `Microsoft-Windows-Kernel-Process` telemetry or EDR kernel callbacks comparing the true creator process ID against the reported `ParentProcessId`, and hunt for mismatched session IDs or integrity levels.",
        example:
          "Spoofing `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` reports `ParentImage=explorer.exe` in `EventID=1`, blinding naive lineage hunts.",
      },
      {
        title: "Long-Sleep Asynchronous Beacons (Multi-Hour Intervals)",
        scenario:
          "Callback intervals of 4-12 hours yield fewer than 6 events per 24-hour window, falling below standard daily minimum-connection thresholds.",
        mitigation:
          "Aggregate Zeek/proxy summaries over 7-14 day rolling windows and pivot on rare `ja4` fingerprints, newly registered domains (NRDs < 30 days), and single-host destinations.",
        example:
          "An `8h` sleep yields only `3` connections per `24h`, falling below `min_conns=20` unless aggregated over `7d-14d` windows.",
      },
      {
        title: "Shared Cloud CDN & SaaS API Egress Blending",
        scenario:
          "Automated traffic routed over major cloud storage or messaging APIs hides behind high fleet-wide destination prevalence, bypassing `max_fleet_hosts` filters.",
        mitigation:
          "Pair host-prevalence checks with per-process network attribution (Sysmon Event 3 / eBPF socket tracing) and rare `ja4` or non-browser user-agent anomalies talking to SaaS endpoints.",
        example:
          "Callbacks over common SaaS domains pass `max_fleet_hosts` filters unless paired with `Sysmon` `EventID=3` process attribution and `ja4` rarity.",
      },
    ],
    detection: [
      {
        source: "Zeek conn.log / ssl.log and web proxy logs",
        signal:
          "Outbound `(src_ip, dst_host, ja4)` flows with >= 20 connections, inter-arrival CV <= 0.35, and destination contacted by <= 3 internal hosts over a rolling 24h-7d window.",
        example:
          "Alert on `(src_ip, dst_host, ja4)` flows with `count >= 20`, `CV <= 0.35`, and `fleet_hosts <= 3` over `7d`.",
      },
      {
        source: "ETW Microsoft-Windows-Kernel-Process / EDR telemetry",
        signal:
          "Creator PID differing from reported `ParentProcessId`, or child processes inheriting unexpected session/integrity-level boundaries from `explorer.exe` or `svchost.exe`.",
        example:
          "Alert when kernel `CreatorProcessId != ParentProcessId` or a child of `svchost.exe` crosses session or integrity boundaries.",
      },
      {
        source: "SIEM process-creation long-tail aggregation",
        signal:
          "Bottom 1% fleet-wide parent-child process pairs or unsigned binaries executing from user-writable paths (`AppData`, `Temp`, `/dev/shm`) combined with outbound network activity.",
        example:
          "Surface bottom `1%` `(ParentImage, Image)` pairs running unsigned binaries from `Temp` or `/dev/shm` with outbound connections.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Generate synthetic Zeek/proxy JSON logs on `localhost` combining normal randomized web requests, a fleet-wide health check, and a single-host 60s +/- 15% jittered HTTP timer to `metrics.lab.example`, then hunt with RITA and `beacon_jitter_hunt.py`.",
      tools: ["RITA", "Zeek", "Velociraptor", "DuckDB / KQL"],
      verificationSteps: [
        "Run `naive-exact-interval-hunt.py` against the 15%-jittered lab log dataset and confirm it reports zero beacon hits (proving the failure mode).",
        "Run `beacon_jitter_hunt.py` on the same dataset and confirm the single-host jittered flow to `metrics.lab.example` ranks first with CV <= 0.35.",
        "Confirm the simulated fleet-wide NTP/update host (contacted by > 3 lab hosts) is automatically excluded by `max_fleet_hosts`.",
        "Document the hunt hypothesis and promote the validated query into a scheduled SIEM/Sigma detection rule, confirming it fires on log replay.",
      ],
    },
    relatedIds: [48, 52, 98, 99, 101],
  },
  {
    id: 101,
    slug: "101-mitre-attack-d3fend-mapping",
    stageId: 8,
    title: "MITRE ATT&CK & MITRE D3FEND Threat-Informed Defense Mapping",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Links adversary Tactics, Techniques, and Procedures (MITRE ATT&CK v19) through concrete digital artifacts to engineered defensive countermeasures across MITRE D3FEND.",
    mentalModel:
      "ATT&CK describes how adversaries behave, while D3FEND catalogs what defenders build; digital artifacts (such as Kerberos TGS tickets, PowerShell script blocks, or outbound DNS queries) form the causal bridge connecting offense to defense. Painting an ATT&CK heatmap green from vendor marketing checklists fails unless every technique maps to verified log telemetry, Sigma rules, or preventive controls.",
    instantExamples: {
      small:
        "Binding `lsass.exe` memory-access protection to `D3-HBPI` isolation and `EventID=10` telemetry replaces a vendor checkbox with verifiable defense.",
      tricky:
        "Marking `Scheduled Task` green for Windows `schtasks.exe` leaves Linux `systemd` timers and Kubernetes `CronJobs` completely blind.",
    },
    standards: [
      "MITRE ATT&CK v19 (April 2026)",
      "MITRE D3FEND (7 Tactics)",
      "CTID Summiting the Pyramid",
      "NIST CSF 2.0",
    ],
    subtopics: [
      {
        title: "ATT&CK v19 Matrices & Sub-Technique Granularity",
        explanation:
          "Models adversary behavior across 15 tactics in ATT&CK v19 (Enterprise, Mobile, ICS) down to sub-techniques and real-world threat-group procedures.",
        keyMechanism:
          "Tracking sub-techniques (e.g., T1059.001 PowerShell vs T1059.003 Windows Cmd) prevents false confidence where a rule catches one variant while leaving sibling paths blind.",
        example:
          "Tracking Execution separately across `powershell.exe` vs `cmd.exe` prevents one narrow rule from hiding unmonitored sibling interpreters.",
      },
      {
        title: "D3FEND Artifact-Centric Countermeasures",
        explanation:
          "Maps defensive engineering across D3FEND's 7 tactics (Model, Harden, Detect, Isolate, Deceive, Evict, Restore) through shared ontology artifacts.",
        keyMechanism:
          "Querying the D3FEND knowledge graph for an attack technique reveals both detection mechanisms (e.g., `D3-PSA` Process Spawn Analysis) and execution/hardware isolation controls (e.g., `D3-EAL` Executable Allowlisting, `D3-HBPI` Hardware-based Process Isolation).",
        example:
          "Querying `d3f:ProcessMemoryAccess` links preventive `D3-PH` hardening and `D3-HBPI` isolation directly to `D3-PSA` detection controls.",
      },
      {
        title: "Telemetry-Verified Coverage Scoring",
        explanation:
          "Scores ATT&CK Navigator layers using four concrete evidence tiers: Data Source Missing, Log Collected, Detection Tested, and Prevention Enforced.",
        keyMechanism:
          "Anchoring heatmap colors to CI test runs and DeTT&CT data-quality scores exposes blind spots before red teams exploit them.",
        example:
          "Scoring Navigator layers in `DeTT&CT` by `Log Collected` vs `Detection Tested` exposes cells with logs but zero rules.",
      },
      {
        title: "Summiting the Pyramid (Robustness Grading)",
        explanation:
          "Evaluates whether a detection relies on brittle atomic observables (hashes/IPs) or durable behavioral invariants near the top of the Pyramid of Pain.",
        keyMechanism:
          "Scoring detections on OS/runtime invariance ensures engineering effort focuses on kernel, protocol, and artifact invariants attackers cannot trivially rename.",
        example:
          "Grading a rule on `EventID=10` handle invariants scores higher than a fragile `SHA-256` hash or filename check.",
      },
    ],
    practicalExample: {
      title: "Artifact-Linked ATT&CK to D3FEND Coverage-as-Code Matrix",
      scenario:
        "A security team marks T1003.001 (LSASS Memory Dumping) as 'covered' because an antivirus signature exists for Mimikatz. Converting the spreadsheet checklist into an artifact-linked DeTT&CT/D3FEND manifest exposes missing credential-guard hardening and kernel-handle telemetry.",
      vulnerableOrAttack: {
        language: "json",
        filename: "naive-coverage-checklist.json",
        code: `{
  "technique": "T1003.001",
  "name": "OS Credential Dumping: LSASS Memory",
  "status": "covered",
  "evidence": "EDR vendor claims Mimikatz signature enabled"
}`,
        annotation:
          "Equating a static signature for one public tool with technique coverage leaves custom MiniDumpWriteDump callers, comsvcs.dll, and direct-syscall dumpers completely undetected.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "attack-d3fend-mapping.yml",
        code: `technique_id: T1003.001
name: OS Credential Dumping - LSASS Memory
digital_artifacts:
  - d3f:ProcessMemoryAccess
  - d3f:SystemCall
telemetry_sources:
  - source: Sysmon EventID 10 (ProcessAccess)
    target_image: "\\\\lsass.exe"
    granted_access_masks: ["0x1010", "0x1410", "0x1438", "0x1fffff"]
    data_quality_score: 4
d3fend_controls:
  harden:
    - id: D3-PH
      name: Platform Hardening (RunAsPPL + WDigest disabled)
      verified_by: gpo-audit-2026-11
  detect:
    - id: D3-SYSC
      name: System Call Analysis (LSASS handle monitoring)
      sigma_rule_id: "5e1a7f2b-9a21-4c40-b21e-44d3fend1003"
      last_purple_test: "2026-11-28"
      result: detected_in_8s
  isolate:
    - id: D3-HBPI
      name: Hardware-based Process Isolation (VBS / Credential Guard)
      status: enforced_tier0_and_workstations`,
        annotation:
          "Binds `T1003.001` to specific `ProcessMemoryAccess` artifacts, required Sysmon Event 10 masks, authentic D3FEND controls (`D3-PH` Platform Hardening, `D3-SYSC` System Call Analysis, `D3-HBPI` Hardware-based Process Isolation), and dated purple-team evidence.",
      },
      walkthrough: [
        "Replace binary 'covered/not covered' flags with exact telemetry source requirements (Sysmon Event 10 targeting `lsass.exe` with read/query masks).",
        "Map authentic D3FEND controls across tactics: Harden (`D3-PH` Platform Hardening), Detect (`D3-SYSC` System Call Analysis), and Isolate (`D3-HBPI` Hardware-based Process Isolation via VBS/Credential Guard).",
        "Attach the specific Sigma rule UUID and the date of the last purple-team validation that verified detection latency.",
        "Export the YAML inventory into ATT&CK Navigator JSON layers to drive quarterly engineering priorities on unverified cells.",
      ],
    },
    caveats: [
      {
        title: "Heatmap Greenwashing",
        detail:
          "Having 400 ATT&CK cells colored green based on vendor documentation does not measure whether the specific log channel is enabled in your GPOs or ingested into your SIEM.",
        example:
          "Coloring a Navigator cell green from vendor docs fails when the required `Sysmon` or `PowerShell` channel is off in GPO.",
      },
      {
        title: "Ignoring Preventive D3FEND Controls",
        detail:
          "Writing ten SIEM alerts for a technique that could be eliminated structurally via D3FEND Harden or Isolate (such as disabling NTLMv1 or enforcing Credential Guard) wastes SOC analyst capacity.",
        example:
          "Writing extra alerts for legacy auth wastes SOC effort when `D3-PH` hardening disables `NTLMv1` structurally.",
      },
      {
        title: "ATT&CK Version & Deprecation Drift",
        detail:
          "Tagging detections with deprecated or revoked ATT&CK IDs across matrix updates causes Navigator layers and coverage dashboards to silently drop active rules unless CI validates against a pinned STIX bundle.",
        example:
          "Rules tagged with revoked matrix IDs disappear from Navigator exports unless CI validates tags against a pinned `STIX` bundle.",
      },
    ],
    edgeCases: [
      {
        title: "Telemetry Cost vs. High-Volume ATT&CK Data Components",
        scenario:
          "Full coverage of Sysmon Event 10 (`ProcessAccess`) or Event 7 (`ImageLoaded`) across 20,000 endpoints overwhelms SIEM ingestion pipelines and causes silent event drops.",
        mitigation:
          "Apply targeted Sysmon inclusion filters (only log `ProcessAccess` where `TargetImage` is `lsass.exe` or sensitive security services) rather than capturing all inter-process handles globally.",
        example:
          "Unfiltered `EventID=10` floods SIEMs at scale; scope Sysmon rules to `TargetImage|endswith: lsass.exe` and security services.",
      },
      {
        title: "Cross-Platform Technique Drift (Windows vs. Linux / Cloud)",
        scenario:
          "A team marks `T1053` (Scheduled Task/Job) green after covering Windows `schtasks.exe`, while Linux `cron`/`systemd` timers and Kubernetes `CronJobs` remain completely unmonitored.",
        mitigation:
          "Track ATT&CK platform scope explicitly per sub-technique (Windows, Linux, macOS, Cloud IaaS, Containers) inside DeTT&CT so cloud/Linux gaps cannot hide under Windows rules.",
        example:
          "A Persistence rule covering Windows `schtasks.exe` hides Linux `cron` and Kubernetes `CronJob` gaps unless `DeTT&CT` tracks platforms separately.",
      },
      {
        title: "Composite Procedures Spanning Multiple Techniques",
        scenario:
          "Scoring isolated ATT&CK cells misses multi-stage procedures where an adversary chains credential access, defense evasion, and lateral movement whose individual steps look benign in isolation.",
        mitigation:
          "Model end-to-end adversary attack flows alongside Navigator cell matrices and verify cross-stage correlation rules against chained purple-team scenarios.",
        example:
          "Green single-cell scores miss chained Discovery, Credential Access, and Lateral Movement flows unless verified with multi-stage `VECTR` tests.",
      },
    ],
    detection: [
      {
        source: "CI coverage-manifest linter (DeTT&CT / STIX validator)",
        signal:
          "Any mapped rule referencing a revoked ATT&CK ID, an unverified D3FEND ID, a missing log source, or a last-tested timestamp older than 90 days.",
        example:
          "Fail CI when a `DeTT&CT` manifest cites a revoked `STIX` ID, missing log source, or `last_tested > 90d`.",
      },
      {
        source: "SIEM telemetry-source coverage monitor",
        signal:
          "Required ATT&CK data components (process creation, cloud audit, auth logs) reporting from fewer than 95% of enrolled hosts in a platform scope.",
        example:
          "Alert when required data components report from `< 95%` of enrolled hosts inside a tracked `platform` scope.",
      },
      {
        source: "VECTR / ATT&CK Navigator regression diff",
        signal:
          "Techniques previously scored as Detected or Prevented downgrading to Logged Only or Blind Spot after OS, agent, or parser updates.",
        example:
          "Alert when a `VECTR` cell downgrades from `Detected` to `Logged Only` or `Blind Spot` after an agent update.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Use DeTT&CT and the official MITRE ATT&CK Navigator alongside `d3fend.mitre.org` to score your top 10 adversary techniques by log source quality, Sigma coverage, and D3FEND hardening.",
      tools: ["MITRE ATT&CK Navigator", "MITRE D3FEND", "DeTT&CT", "VECTR"],
      verificationSteps: [
        "Create a DeTT&CT YAML data-source file reflecting actual enabled Windows/Linux log channels in your lab.",
        "Overlay your Sigma rule directory onto ATT&CK Navigator and identify three techniques with logs present but zero detection rules.",
        "For each gap, map verified D3FEND Harden, Isolate, and Detect controls linked via a shared digital artifact.",
        "Disable one required telemetry channel in your DeTT&CT manifest and confirm the exported Navigator layer downgrades that cell from Detected to Blind Spot even while the Sigma rule remains in Git.",
      ],
    },
    relatedIds: [61, 99, 100, 108, 109],
  },
  {
    id: 102,
    slug: "102-deception-engineering-honeytokens",
    stageId: 8,
    title: "Deception Engineering (Decoy Accounts & Honeytokens)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Plants realistic fake credentials, canary files, decoy Active Directory accounts, and low-interaction network services so any attacker touch yields a zero-false-positive intrusion alert.",
    mentalModel:
      "Traditional detection tries to separate malicious needles from millions of benign haystack events. Deception engineering inverts the signal-to-noise ratio by placing tripwires in places no legitimate workflow ever visits: any access, DNS lookup, or Kerberos request against a honeytoken proves unauthorized exploration.",
    instantExamples: {
      small:
        "A zero-privilege canary `AKIA...` key with `Effect=Deny` pages P1 on the first `sts:GetCallerIdentity` call.",
      tricky:
        "Disabling a honey AD account hides it from `!(userAccountControl:=2)` LDAP filters, so `EventID=4769` never fires.",
    },
    standards: [
      "MITRE D3FEND (Deceive Tactic: D3-DT / D3-DA / D3-HB)",
      "MITRE Engage",
      "NIST SP 800-53 (SC-26 / SI-4)",
      "CIS Controls v8.1 (Control 13)",
    ],
    subtopics: [
      {
        title: "Credential & Secret Honeytokens",
        explanation:
          "Deploys monitored fake AWS IAM access keys, .env files, kubeconfigs, or SSH private keys inside developer workstations, CI logs, or Bastion hosts.",
        keyMechanism:
          "Tokens hold zero real privileges and point to instrumented identity endpoints or CloudTrail alarms so calling GetCallerIdentity or ssh immediately pages the SOC.",
        example:
          "Planting an explicit-deny `AKIA...` key in `.env.bak` triggers a high-confidence CloudTrail alert on the first API probe.",
      },
      {
        title: "Active Directory Honey Accounts & SPNs",
        explanation:
          "Creates enabled, logon-denied decoy AD accounts with attractive SPNs (e.g., `MSSQLSvc/prod-fin-db.internal`), zero privileged group memberships, and 128-character random passwords.",
        keyMechanism:
          "Keeping the account enabled (while blocking interactive/network logon via GPO and `LogonWorkstations`) ensures LDAP enumeration includes it and the KDC logs Event 4769 whenever a TGS ticket is requested for the decoy SPN.",
        example:
          "An enabled, logon-denied account with `MSSQLSvc/prod-fin-db.internal` fires `EventID=4769` the instant any host requests its service ticket.",
      },
      {
        title: "Canary Files & Ransomware Tripwires",
        explanation:
          "Places hidden or alphabetically early decoy documents (.aaa_payroll_2026.xlsx) on file shares and endpoints to trap directory crawlers and ransomware encryption.",
        keyMechanism:
          "File integrity monitoring or SMB audit hooks detect the first rename, read, or write on canary files and can trigger automated host isolation before production shares are encrypted.",
        example:
          "Placing `.aaa_payroll_2026.xlsx` on an SMB share catches automated crawlers or mass encryption on the very first write.",
      },
      {
        title: "Decoy Services & Breadcrumb Placement",
        explanation:
          "Deploys low-interaction RDP, SSH, or internal web admin portals alongside realistic browser bookmarks, RDP MRU entries, or /etc/hosts breadcrumbs.",
        keyMechanism:
          "Aligning breadcrumbs with real attacker discovery habits (BloodHound, net view, browser credential extraction) draws adversaries into instrumented traps without tipping them off.",
        example:
          "Pairing `/etc/hosts` or RDP MRU breadcrumbs with an `OpenCanary` trap steers unauthorized Discovery directly into zero-noise alerts.",
      },
    ],
    practicalExample: {
      title: "Deploying a Zero-Privilege AWS Canary IAM Credential with Instant EventBridge Alerting",
      scenario:
        "To detect stolen developer workstation secrets early, an organization deploys an explicit-deny AWS IAM canary access key inside a non-production config file and wires CloudTrail + EventBridge to alert on any API usage.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "unmonitored-decoy-mistake.sh",
        code: `# Anti-pattern: creating a dummy .env file with a fake random string
# like AKIAIOSFODNN7EXAMPLE (AWS documentation example key)
cat <<'EOF' > /opt/legacy-app/.env.bak
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
EOF
# Attacker recognizes famous example string or uses it with zero telemetry generated`,
        annotation:
          "Using synthetic or unmonitored example strings generates zero telemetry when an attacker tests the credential and lets seasoned adversaries immediately recognize the decoy.",
      },
      hardenedOrDefense: {
        language: "hcl",
        filename: "aws-canary-honeytoken.tf",
        code: `resource "aws_iam_user" "canary_deploy_svc" {
  name = "svc-billing-export-ro"
  path = "/service-accounts/"
}

resource "aws_iam_user_policy" "explicit_deny_all" {
  name = "canary-explicit-deny-all"
  user = aws_iam_user.canary_deploy_svc.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_access_key" "canary_key" {
  user = aws_iam_user.canary_deploy_svc.name
}

# Deploy in us-east-1 (global STS/IAM endpoint) and every active workload region
resource "aws_cloudwatch_event_rule" "canary_triggered" {
  name        = "honeytoken-iam-usage"
  description = "High-severity alert on any AWS service API call by canary IAM user"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      userIdentity = {
        arn = [aws_iam_user.canary_deploy_svc.arn]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "canary_to_soc" {
  rule      = aws_cloudwatch_event_rule.canary_triggered.name
  target_id = "soc-high-priority-sns"
  arn       = aws_sns_topic.soc_p1_alerts.arn
}`,
        annotation:
          "Creates a realistic `AKIA` key with `Effect=Deny Action=*`, omits `source=[\"aws.cloudtrail\"]` so EventBridge matches CloudTrail events across all services (`aws.sts`, `aws.iam`, `aws.s3`), and binds an `aws_cloudwatch_event_target` to page the SOC.",
      },
      walkthrough: [
        "Provision an authentic IAM user with a realistic service-account name so the `AKIA` key passes initial validation checks.",
        "Attach an explicit Deny-all inline policy so the credential can never enumerate or modify any cloud resource even if tested.",
        "Omit `'source': ['aws.cloudtrail']` from the EventBridge pattern (which would restrict matching to CloudTrail control APIs only) and deploy the rule + SNS target in `us-east-1` plus active workload regions.",
        "Distribute the key in targeted bait locations, record exact placement in an asset ledger, and alert on any CloudTrail event (including `AccessDenied`) matching `userIdentity.arn`.",
      ],
    },
    caveats: [
      {
        title: "Vulnerability Scanners & Backup Agents Trigger Canaries",
        detail:
          "Automated secret scanners (TruffleHog, Gitleaks) or backup crawlers touching canary files will fire false alerts unless explicitly documented and constrained.",
        example:
          "An uncoordinated `TruffleHog` or `Gitleaks` job scanning `.env.bak` trips canary alerts unless scanner service accounts are documented.",
      },
      {
        title: "Stale Honeytokens Lose Believability",
        detail:
          "Decoy files dated five years ago or AD accounts with zero description and artificial naming patterns look suspicious to human operators during manual recon.",
        example:
          "A decoy named `honey_admin` with a `2019` timestamp tips off operators during recon; match live naming and recent mtimes.",
      },
      {
        title: "Regional EventBridge Blind Spots for Global Services",
        detail:
          "CloudTrail events for IAM and default STS calls (`sts:GetCallerIdentity`) land in `us-east-1`; deploying EventBridge rules only in non-US workload regions silently misses canary key probes.",
        example:
          "Deploying EventBridge rules only in `eu-west-1` misses global `sts:GetCallerIdentity` canary probes logged exclusively in `us-east-1`.",
      },
    ],
    edgeCases: [
      {
        title: "Attackers Pre-Checking Canary Signatures Before Use",
        scenario:
          "Toolkits check extracted AWS access keys against known public canary prefixes or inspect account IDs offline via `sts:GetAccessKeyInfo` (which logs in the caller's account rather than the victim's).",
        mitigation:
          "Generate honeytokens from your real internal AWS/Azure/AD accounts rather than third-party SaaS canary domains, and pair IAM tokens with DNS/document beacons and realistic internal hostnames.",
        example:
          "Offline checks like `sts:GetAccessKeyInfo` recognize third-party canary accounts silently; mint `AKIA` decoys inside your real internal AWS account.",
      },
      {
        title: "Automated Containment Loops on Shared File Servers",
        scenario:
          "Wiring a canary file directly to an automated host-quarantine script can isolate a multi-user jump host or backup server when an admin runs a recursive grep or indexing job.",
        mitigation:
          "Inspect the accessing process and user account before auto-isolating shared servers, reserving instant quarantine for single-user workstations or confirmed SMB encryption bursts.",
        example:
          "Auto-isolating a host on a `.aaa_payroll` hit can quarantine a shared jump server when an admin runs recursive `grep`.",
      },
      {
        title: "Disabled Honey Accounts Filtered Out by Enumeration",
        scenario:
          "Disabling a decoy AD account causes standard LDAP queries (`!(userAccountControl:1.2.840.113556.1.4.803:=2)`) and the KDC to skip it, preventing Event 4769 tripwires from ever firing.",
        mitigation:
          "Keep honey accounts enabled with a 128-character random password, zero privileged ACLs, a non-existent `LogonWorkstations` restriction, and GPO `Deny` logon rights.",
        example:
          "Setting `Enabled=$false` hides the decoy from LDAP and the KDC; keep it enabled with `LogonWorkstations` locked down.",
      },
    ],
    detection: [
      {
        source: "AWS CloudTrail / EventBridge (us-east-1 + workload regions)",
        signal:
          "Any `AWS API Call via CloudTrail` where `userIdentity.arn` matches a registered canary principal (including `AccessDenied` responses); zero baseline volume expected, escalate immediately as P1.",
        example:
          "P1 EventBridge alert on any `AWS API Call via CloudTrail` matching `userIdentity.arn` of a canary user, including `AccessDenied`.",
      },
      {
        source: "Windows Security Event 4769 / 4625",
        signal:
          "Any Kerberos TGS ticket request (`4769`) targeting a decoy SPN or failed logon (`4625`) against a honey account SID; correlate source `IpAddress` and requesting user for triage.",
        example:
          "Immediate alert on `EventID=4769` targeting a decoy `ServiceName` SPN or `EventID=4625` logon failure against a honey SID.",
      },
      {
        source: "SMB audit logs / EDR File Integrity Monitoring",
        signal:
          "Any read, rename, or write touching deployed canary files outside allowlisted backup/scanner service principals.",
        example:
          "High-confidence FIM alert on any `Read`, `Rename`, or `Write` touching a registered canary path outside backup service accounts.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Deploy self-hosted Thinkst Canarytokens, an enabled logon-denied decoy AD SPN in a local lab domain, and an explicit-deny AWS sandbox canary IAM user wired to EventBridge + SNS.",
      tools: ["Canarytokens", "OpenCanary", "Terraform", "EventBridge / Wazuh"],
      verificationSteps: [
        "Create an enabled, logon-denied decoy AD account with a realistic `MSSQLSvc` SPN and verify Event ID 4769 alerts in under 10 seconds when a lab ticket is requested.",
        "Plant a canary document or URL token in an isolated lab VM and verify source IP and User-Agent capture upon access.",
        "Run `aws sts get-caller-identity` with the sandbox canary key and confirm `AccessDenied` blocks all actions while logging to CloudTrail.",
        "Verify the EventBridge rule in `us-east-1` fires on the `aws.sts` CloudTrail event and delivers the notification to the configured SNS target.",
      ],
    },
    relatedIds: [57, 58, 98, 100, 101],
  },
  {
    id: 103,
    slug: "103-static-malware-analysis",
    stageId: 8,
    title: "Static Malware Analysis & Reverse Engineering",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Dissects suspicious binaries, scripts, and documents without executing them by inspecting headers, entropy, imports, strings, and decompiled control flow.",
    mentalModel:
      "Every compiled or interpreted payload leaves structural footprints on disk: PE/ELF headers reveal compiler toolchains and capabilities via the Import Address Table (IAT), Shannon entropy exposes packing or encrypted payloads, and decompilers reconstruct attacker logic without risking execution or tipping off C2 infrastructure.",
    instantExamples: {
      small:
        "Flagging an unsigned PE with `.text` entropy `> 7.0` and `< 15` imports isolates a packed loader before execution.",
      tricky:
        "Appending `1` overlay byte breaks `SHA-256` denylists completely, yet `pe.get_imphash()` and `get_overlay_data_start_offset()` still match.",
    },
    standards: [
      "MITRE ATT&CK v19 (T1027 / T1140)",
      "MAEC (Malware Attribute Enumeration and Characterization)",
      "TLP (Traffic Light Protocol)",
      "NIST SP 800-83",
    ],
    subtopics: [
      {
        title: "File Format Triage (PE / ELF / Mach-O / Scripts)",
        explanation:
          "Inspects cryptographic hashes (SHA-256, ssdeep/TLSH fuzzy hashes, imphash), compile timestamps, section names (.text, .rdata, .upx0), and digital signatures.",
        keyMechanism:
          "Comparing VirtualSize against SizeOfRawData highlights uninitialized decompression buffers, while imphash clusters malware families sharing identical import tables.",
        example:
          "Flagging `SizeOfRawData == 0` with `Misc_VirtualSize > 0` exposes an unpacker buffer while `imphash` clusters related builds.",
      },
      {
        title: "Entropy, String Extraction & Obfuscation Detection",
        explanation:
          "Calculates per-section Shannon entropy (0-8 bits/byte) and extracts ASCII/UTF-16LE/stack strings using FLOSS to surface hidden URLs, mutexes, and XOR-encoded configs.",
        keyMechanism:
          "High entropy (>7.0) combined with sparse imports (LoadLibraryA + GetProcAddress) indicates a packed or encrypted stage-1 loader awaiting runtime resolution.",
        example:
          "Running `floss` on a section with `entropy > 7.0` recovers decoded stack strings and embedded config markers statically.",
      },
      {
        title: "API Import & Capability Mapping (capa)",
        explanation:
          "Maps imported Win32/POSIX APIs and instruction patterns to high-level capabilities such as process injection, keylogging, anti-debug checks, or cryptography.",
        keyMechanism:
          "Tools like Mandiant capa match control-flow and API combinations (e.g., VirtualAllocEx + WriteProcessMemory + CreateRemoteThread) directly to ATT&CK behaviors.",
        example:
          "Running `capa` maps `VirtualAllocEx` and thread-creation IAT clusters straight to Defense Evasion and Execution capabilities.",
      },
      {
        title: "Disassembly & Decompilation (Ghidra / Binary Ninja / IDA)",
        explanation:
          "Recovers function call graphs, cross-references (XREFs), decryption routines, and C2 protocol structures from machine code.",
        keyMechanism:
          "Locating XOR/RC4/AES decryption loops via constant detection and XREFs allows analysts to extract embedded configs statically without detonating the sample.",
        example:
          "Following `XREFs` to an `XOR` or `RC4` loop in `Ghidra` extracts embedded configuration structs without detonating the file.",
      },
    ],
    practicalExample: {
      title: "Static PE Triage Script Flagging Packed Loaders & Injection Imports",
      scenario:
        "An analyst receives an unknown Windows executable from an email quarantine. Before risking sandbox detonation or spinning up Ghidra, a Python pefile triage script checks section entropy, virtual/raw size anomalies, and suspicious injection APIs.",
      vulnerableOrAttack: {
        language: "c",
        filename: "naive-hash-only-triage.c",
        code: `#include <string.h>

// Anti-pattern: relying purely on file extension and SHA-256 blocklist lookup.
// A 1-byte overlay append or recompiled packer changes SHA-256 completely,
// letting an unverified binary bypass static triage.
int is_known_bad(const char *sha256, const char **denylist, int n) {
    for (int i = 0; i < n; i++) {
        if (strcmp(sha256, denylist[i]) == 0) return 1;
    }
    return 0;
}`,
        annotation:
          "Checking only exact cryptographic hashes fails trivially against polymorphic builds, server-side repacking, or single-byte overlay appends.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "pe_static_triage.py",
        code: `import math
import pefile

INJECTION_APIS = {
    b"VirtualAllocEx", b"WriteProcessMemory",
    b"CreateRemoteThread", b"NtQueueApcThread", b"SetThreadContext"
}

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts if c)

def triage_pe(path: str) -> dict:
    pe = pefile.PE(path, fast_load=False)
    try:
        suspicious_sections = []
        for sec in pe.sections:
            name = sec.Name.rstrip(b"\\x00").decode(errors="replace")
            ent = shannon_entropy(sec.get_data())
            is_exec = bool(sec.Characteristics & 0x20000000)
            expands_empty = sec.SizeOfRawData == 0 and sec.Misc_VirtualSize > 0
            if expands_empty or (ent > 7.0 and (is_exec or sec.Misc_VirtualSize > sec.SizeOfRawData * 2)):
                suspicious_sections.append((name, round(ent, 2), sec.SizeOfRawData, sec.Misc_VirtualSize))

        imports = set()
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        imports.add(imp.name)

        return {
            "imphash": pe.get_imphash(),
            "suspicious_sections": suspicious_sections,
            "has_overlay": pe.get_overlay_data_start_offset() is not None,
            "injection_apis": sorted(a.decode() for a in (imports & INJECTION_APIS)),
            "total_imports": len(imports),
        }
    finally:
        pe.close()`,
        annotation:
          "Extracts `imphash` for family clustering, flags high-entropy executable/expanding sections as well as zero-raw-size unpacker buffers, detects appended PE overlays, enumerates injection IAT entries, and closes the PE handle safely.",
      },
      walkthrough: [
        "Parse PE headers with `pefile` inside a `try/finally` block and compute `imphash` to correlate against known loader/family clusters even when SHA-256 changes.",
        "Measure Shannon entropy per section rather than file-wide, flagging executable sections (`IMAGE_SCN_MEM_EXECUTE`), expanding buffers (`VirtualSize > 2 * SizeOfRawData`), and zero-raw-size unpacker sections.",
        "Inspect `get_overlay_data_start_offset()` for appended payloads and walk the Import Address Table for suspicious API clusters or minimal dynamic-resolution stubs.",
        "Feed high-scoring binaries into `capa`, `FLOSS`, and Ghidra inside an offline analysis VM to recover decrypted strings and configuration structs.",
      ],
    },
    caveats: [
      {
        title: "Dynamic API Resolution & Direct Syscalls Hide Imports",
        detail:
          "Binaries resolving APIs at runtime via PEB walking and API-name hashing leave a sparse Import Address Table; analysts must inspect hash constants and syscall stubs inside Ghidra.",
        example:
          "A loader resolving APIs via `LoadLibraryA` and API hashing leaves a tiny IAT, requiring constant inspection inside `Ghidra`.",
      },
      {
        title: "Go and Rust Binaries Skew Traditional Heuristics",
        detail:
          "Legitimate Go and Rust static binaries ship large symbol tables, embedded runtime schedulers, and hundreds of functions that confuse naive C/C++ entry-point triage.",
        example:
          "Static `Go` and `Rust` binaries embed large `.gopclntab` or runtime metadata that trip naive C/C++ entry-point triage heuristics.",
      },
      {
        title: "Untrusted Parser Exploits in Analysis Tooling",
        detail:
          "Malformed PE/ELF headers, zip bombs, or crafted office macros can crash or exploit static triage parsers and disassemblers; run all triage tools inside isolated, non-networked VMs or containers.",
        example:
          "Parsing malformed PE headers on a corporate host risks exploiting `pefile` or disassemblers; run triage inside offline `REMnux` VMs.",
      },
    ],
    edgeCases: [
      {
        title: "Packed Malware Entropy Thresholds vs. Compressed Installers",
        scenario:
          "Flagging any binary with overall Shannon entropy > 7.0 quarantines legitimate NSIS/InnoSetup installers, Electron apps, and signed `.rsrc` resource bundles containing PNG/ZIP blobs.",
        mitigation:
          "Evaluate entropy per section rather than whole-file, verify Authenticode signatures and certificate chains, and correlate high `.text`/`.upx` entropy with low import counts or RWX section flags.",
        example:
          "Quarantining whole-file `entropy > 7.0` blocks signed `NSIS` installers whose `.rsrc` section holds compressed PNG/ZIP assets.",
      },
      {
        title: "PE Overlay Appended Payloads & Spoofed Timestamps",
        scenario:
          "Attackers append encrypted payloads past the end of the last PE section (overlay) or forge `TimeDateStamp` headers to look like old OS binaries.",
        mitigation:
          "Check overlay offset/size (`pe.get_overlay_data_start_offset()`) separately from sections and cross-check Debug Directory PDB metadata against PE header timestamps.",
        example:
          "Inspect `pe.get_overlay_data_start_offset()` and Debug `PDB` metadata separately to catch appended payloads and forged `TimeDateStamp` values.",
      },
      {
        title: "Authenticode Certificate Padding & Signed-Binary Sideloading",
        scenario:
          "Unsigned payload data appended inside the PE `IMAGE_DIRECTORY_ENTRY_SECURITY` certificate table can pass legacy Authenticode checks unless strict padding enforcement is active, and signed binaries can load unsigned DLLs from writable folders.",
        mitigation:
          "Enable Windows `EnableCertPaddingCheck` policy across endpoints, flag abnormally large certificate tables during PE triage, and correlate signed-binary executions with unsigned DLL loads.",
        example:
          "Enable `EnableCertPaddingCheck` and flag bloated `IMAGE_DIRECTORY_ENTRY_SECURITY` tables or unsigned DLLs loaded beside signed binaries.",
      },
    ],
    detection: [
      {
        source: "Mail gateway / EDR static file-triage pipeline",
        signal:
          "Unsigned or newly observed PE/ELF binaries combining executable section entropy > 7.0 with < 15 imported APIs, `SizeOfRawData == 0` unpacker sections, or oversized PE overlays.",
        example:
          "Quarantine unsigned PEs combining executable `entropy > 7.0`, `total_imports < 15`, `SizeOfRawData == 0`, or large overlays.",
      },
      {
        source: "YARA / YARA-X automated triage scanner",
        signal:
          "Rule matches on structural packer/loader patterns, suspicious certificate-table padding, or `imphash` / TLSH fuzzy-hash clusters linked to tracked families.",
        example:
          "Match `yr scan` rules targeting packer section anomalies, abnormal certificate padding, or tracked `imphash` and `TLSH` fuzzy-hash clusters.",
      },
      {
        source: "EDR image-load telemetry (Sysmon Event 7)",
        signal:
          "Unsigned DLLs loaded from user-writable directories (`AppData`, `Temp`, `Downloads`) by Microsoft-signed or third-party signed executables.",
        example:
          "Alert on `EventID=7` when a signed binary loads an unsigned `ImageLoaded` DLL from `AppData`, `Temp`, or `Downloads`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Compile a benign C test program, pack a copy with UPX, and analyze both inside an offline REMnux VM using Detect It Easy, `pe_static_triage.py`, FLOSS, `capa`, and Ghidra.",
      tools: ["Ghidra", "Mandiant capa", "FLOSS", "Detect It Easy (DIE)"],
      verificationSteps: [
        "Append 1 trailing byte to the test binary and confirm `naive-hash-only-triage.c` misses the altered SHA-256 while `pe_static_triage.py` preserves the same `imphash` and flags `has_overlay: True`.",
        "Run DIE and `pe_static_triage.py` before and after `upx -d` unpacking and compare section entropy plus `SizeOfRawData` vs `Misc_VirtualSize`.",
        "Run `capa` against the unpacked binary and map discovered capabilities to MITRE ATT&CK technique IDs.",
        "Open the binary in Ghidra, locate a benign XOR string-decoding routine in your test program, rename variables, and recover the plaintext string statically.",
      ],
    },
    relatedIds: [45, 99, 104, 105],
  },
  {
    id: 104,
    slug: "104-dynamic-malware-sandbox",
    stageId: 8,
    title: "Dynamic Malware Analysis & Sandbox Detonation",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Executes suspicious binaries inside isolated, snapshotted virtual environments with simulated network services to observe runtime behavior, unpacked payloads, and C2 protocols.",
    mentalModel:
      "Obfuscation, packing, and encrypted configs can stall static reverse engineering for hours, but malware must eventually decrypt itself in RAM and invoke OS APIs to achieve its goals. Dynamic detonation forces the sample to reveal its true behaviors against instrumented hooks, while anti-evasion hardening prevents it from detecting the sandbox.",
    instantExamples: {
      small:
        "Routing a `--nic1 hostonly` VM to `INetSim` captures fake DNS and HTTP callbacks in `detonation.pcap` without live egress.",
      tricky:
        "Calling `VBoxManage modifyvm` before `snapshot restore` lets the restored snapshot silently erase your hardened DMI and NIC settings.",
    },
    standards: [
      "NIST SP 800-83",
      "MITRE ATT&CK v19 (T1497 Virtualization/Sandbox Evasion)",
      "MAEC Behavioral Schema",
    ],
    subtopics: [
      {
        title: "Isolated Lab Architecture & Network Simulation",
        explanation:
          "Runs detonation guests on host-only virtual networks routed to REMnux running INetSim or FakeNet-NG to answer DNS, HTTP, HTTPS, and SMTP requests safely.",
        keyMechanism:
          "Simulating convincing DNS/HTTP responses lets stage-1 droppers advance into stage-2 download and C2 beacon routines without leaking victim identity or contacting live infrastructure.",
        example:
          "Binding `vboxnet0` to `INetSim` answers lab DNS and HTTP requests safely while `tcpdump` records full PCAP telemetry.",
      },
      {
        title: "Behavioral Instrumentation (Procmon, API Hooks, ETW)",
        explanation:
          "Records process creation, registry persistence writes, file drops, mutexes, and Win32/native API calls during execution.",
        keyMechanism:
          "Combining Sysinternals Procmon, Process Hacker, and kernel-mode ETW or CAPE API hooks captures injection targets and memory allocations immediately prior to payload execution.",
        example:
          "Combining `Procmon` with kernel `ETW` or `CAPE` hooks captures dropped files and Persistence writes right before payload execution.",
      },
      {
        title: "Dynamic Unpacking & Memory Dumping",
        explanation:
          "Sets breakpoints on VirtualAlloc, VirtualProtect, and WriteProcessMemory inside x64dbg or Process Dump to capture decrypted PE stages straight from RAM.",
        keyMechanism:
          "Once a stub transitions memory to PAGE_EXECUTE_READWRITE and jumps to the Original Entry Point (OEP), dumping and fixing imports yields a clean binary for Ghidra.",
        example:
          "Breaking on `VirtualProtect` transitions to `PAGE_EXECUTE_READWRITE` in `x64dbg` lets analysts dump the unpacked PE straight from RAM.",
      },
      {
        title: "Countering Anti-VM & Anti-Debug Evasion",
        explanation:
          "Neutralizes malware checks for hypervisor CPUID bits, VMware/VBox MAC OUIs, low RAM/CPU cores, missing user mouse activity, and accelerated sandbox Sleep() calls.",
        keyMechanism:
          "Hardened hypervisor configs, realistic user-activity simulators, and debugger plugins (ScyllaHide) keep evasive families executing inside the analysis window.",
        example:
          "Setting `--cpus 4 --memory 8192`, custom `DmiBIOSVendor` strings, and `ScyllaHide` prevents Defense Evasion checks from aborting early.",
      },
    ],
    practicalExample: {
      title: "Hardening an Isolated Detonation Sandbox Against Evasion & Host Leakage",
      scenario:
        "An analyst detonates an unknown binary in a default 2-vCPU bridged VM with shared folders enabled. The sample exits silently on low-resource/hypervisor checks, risks leaking onto the LAN, and leaves no PCAP. Rebuilding the workflow on a host-only REMnux+INetSim lab with restored snapshots, normalized hardware/DMI profiles, and disabled guest-host bridges yields safe, high-fidelity behavioral telemetry.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "unhardened-sandbox-launch.sh",
        code: `#!/usr/bin/env bash
# Anti-pattern: default VM profile with bridged networking, shared folders,
# and no PCAP capture or snapshot isolation
VBoxManage modifyvm "Win11-Analysis" --cpus 2 --memory 2048
VBoxManage modifyvm "Win11-Analysis" --nic1 bridged --bridgeadapter1 en0
VBoxManage modifyvm "Win11-Analysis" --clipboard-mode bidirectional
VBoxManage sharedfolder add "Win11-Analysis" --name hostshare --hostpath "$HOME/samples"
VBoxManage startvm "Win11-Analysis"`,
        annotation:
          "Exposes the corporate LAN via a bridged NIC, enables bidirectional clipboard and host shared folders (guest-to-host contamination risk), leaves default 2-vCPU/VirtualBox DMI fingerprints that trigger sandbox evasion, and captures no network PCAP.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "remnux-inetsim-detonation.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

HOSTONLY_IF="vboxnet0"
VM_NAME="Win11-Analysis"
CAP_DIR="/cases/sample_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$CAP_DIR"

# 1. Restore clean pre-warmed snapshot FIRST (snapshot restore resets VM hardware config)
VBoxManage snapshot "$VM_NAME" restore "Clean-Hardened-Seeded"

# 2. Enforce host-only isolation, disable guest-host bridges, and normalize hardware/DMI
VBoxManage modifyvm "$VM_NAME" --cpus 4 --memory 8192 \\
  --nic1 hostonly --hostonlyadapter1 "$HOSTONLY_IF" \\
  --clipboard-mode disabled --draganddrop disabled
VBoxManage setextradata "$VM_NAME" "VBoxInternal/Devices/pcbios/0/Config/DmiSystemProduct" "Precision 5570"
VBoxManage setextradata "$VM_NAME" "VBoxInternal/Devices/pcbios/0/Config/DmiBIOSVendor" "Dell Inc."

# 3. Start isolated PCAP capture + INetSim simulated services with guaranteed teardown
tcpdump -i "$HOSTONLY_IF" -w "$CAP_DIR/detonation.pcap" &
TCPDUMP_PID=$!
inetsim --config /etc/inetsim/inetsim.conf --log-dir "$CAP_DIR/inetsim" &
INET_PID=$!
trap 'kill "$TCPDUMP_PID" "$INET_PID" 2>/dev/null || true' EXIT

VBoxManage startvm "$VM_NAME" --type headless
echo "Isolated detonation running; PCAP and INetSim logs writing to $CAP_DIR"`,
        annotation:
          "Restores the clean snapshot before applying `modifyvm`/`setextradata` (preventing snapshot revert from overwriting hardware hardening), enforces host-only networking with clipboard/drag-and-drop disabled, and captures isolated PCAP + INetSim telemetry.",
      },
      walkthrough: [
        "Restore the clean pre-warmed snapshot first so subsequent `VBoxManage modifyvm` and DMI overrides are not reverted by the snapshot metadata.",
        "Enforce a strictly host-only virtual network (`--nic1 hostonly`) and disable bidirectional clipboard, drag-and-drop, and shared folders globally.",
        "Normalize guest resources (`>= 4` vCPUs, `>= 8 GB` RAM) and DMI/BIOS strings, using a baseline snapshot seeded with realistic user files and 15+ minutes of uptime.",
        "Capture full PCAP alongside INetSim logs and guest Procmon/Sysmon output, then revert the snapshot immediately after memory extraction.",
      ],
    },
    caveats: [
      {
        title: "Public Cloud Sandboxes Leak Sensitive Incidents",
        detail:
          "Uploading targeted phishing attachments or internal scripts to public free sandboxes exposes victim domains, embedded credentials, and active investigations to adversaries.",
        example:
          "Uploading an internal `.docm` or `.ps1` sample to a public sandbox leaks victim domains and active IR artifacts externally.",
      },
      {
        title: "Logic-Bomb Triggers & Geofencing",
        detail:
          "Targeted samples may refuse to detonate unless the system locale, Active Directory domain name, or command-line unlock key matches the victim organization.",
        example:
          "A sample checking `USERDNSDOMAIN` or system locale exits silently in a generic lab VM, hiding its real payload branch.",
      },
      {
        title: "Incomplete Code-Path Coverage in Short Detonations",
        detail:
          "Dynamic analysis observes only the execution branch taken under current lab conditions; combine sandbox detonation with static disassembly to uncover dormant commands and fallback handlers.",
        example:
          "A `120s` sandbox run captures only one active branch; pair `CAPE` detonation with `Ghidra` review to inspect dormant handlers.",
      },
    ],
    edgeCases: [
      {
        title: "Sleep-Skipping Hooks Detected via External Time Sources",
        scenario:
          "Sandboxes that blindly accelerate `NtDelayExecution` trigger wall-clock checks when samples query `GetTickCount64`, `RDTSC`, or external NTP/HTTP `Date` headers.",
        mitigation:
          "Synchronize virtualized timing counters consistently inside the hypervisor/monitor (such as CAPE's time-skewing hooks) or allow real 3-5 minute detonation windows for priority samples.",
        example:
          "Accelerating `NtDelayExecution` without syncing `GetTickCount64` or `RDTSC` exposes the sandbox when samples compare elapsed wall-clock time.",
      },
      {
        title: "VM Guest-Escape & Shared-Folder Contamination",
        scenario:
          "Leaving VirtualBox/VMware Shared Folders, clipboard sync, or bridged NICs enabled allows samples or analyst mistakes to cross back onto the host OS.",
        mitigation:
          "Disable bidirectional clipboard, drag-and-drop, and shared folders globally; transfer samples solely via read-only ISO mounts or isolated HTTP staging inside the host-only segment.",
        example:
          "Always set `--clipboard-mode disabled --draganddrop disabled` and stage samples via read-only `.iso` mounts instead of shared folders.",
      },
      {
        title: "Certificate Pinning Breaks TLS Interception in INetSim",
        scenario:
          "Samples that pin expected server leaf certificates or SPKI hashes abort handshakes when INetSim presents a self-signed lab certificate, hiding application-layer payloads.",
        mitigation:
          "Capture SNI and JA4 metadata from raw PCAP and inspect plaintext buffers in RAM using debugger breakpoints on `WinHttpSendRequest`/`SSL_write` or kernel API hooks prior to TLS encryption.",
        example:
          "Pinned clients abort on self-signed `INetSim` certs; capture raw `SNI` + `ja4` in PCAP and inspect plaintext at `SSL_write`.",
      },
    ],
    detection: [
      {
        source: "Host-only detonation PCAP / INetSim service logs",
        signal:
          "Outbound DNS lookups for newly seen or high-entropy domains, synthetic HTTP POST callbacks, or TLS ClientHellos carrying rare JA4 fingerprints.",
        example:
          "Flag high-entropy DNS lookups, synthetic `HTTP POST` callbacks, or rare `ja4` ClientHello fingerprints in `detonation.pcap`.",
      },
      {
        source: "Guest Sysmon / Procmon / ETW behavioral monitor",
        signal:
          "Child interpreter launches, persistence writes to Run keys or Scheduled Tasks, or `VirtualProtect` transitions marking heap/private regions `PAGE_EXECUTE_READWRITE`.",
        example:
          "Alert on unexpected interpreter spawns, Persistence key writes, or `VirtualProtect` marking private memory `PAGE_EXECUTE_READWRITE`.",
      },
      {
        source: "Hypervisor & lab-firewall egress logs",
        signal:
          "Any packet attempting to leave the host-only analysis subnet or guest-to-host RPC/shared-folder access; halt detonation immediately and audit VM isolation.",
        example:
          "Halt detonation immediately on any packet escaping `vboxnet0` or attempting guest-to-host shared-folder RPC access.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Build a two-VM detonation lab with REMnux (INetSim + Wireshark) and a hardened Windows VM (Procmon, Sysmon, x64dbg, Process Dump) on an isolated host-only network.",
      tools: ["REMnux", "INetSim / FakeNet-NG", "CAPE Sandbox", "x64dbg / Procmon"],
      verificationSteps: [
        "Run `VBoxManage showvminfo` and confirm `--nic1` is `hostonly` and both clipboard and drag-and-drop are `disabled`.",
        "Confirm the Windows analysis guest cannot reach external IPs (e.g., `1.1.1.1`) while receiving synthetic DNS and HTTP 200 responses from INetSim for `check.lab.example`.",
        "Detonate a benign UPX-packed test binary under Procmon and x64dbg, break on `VirtualAlloc`/`VirtualProtect`, and dump the unpacked image from memory.",
        "Revert to the clean snapshot and verify zero test artifacts remain on disk while `detonation.pcap` retains the captured host-only traffic.",
      ],
    },
    relatedIds: [47, 103, 105, 108],
  },
  {
    id: 105,
    slug: "105-dfir-memory-disk-timelines",
    stageId: 8,
    title: "Digital Forensics & Incident Response (DFIR - Memory, Disk & Timelines)",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Acquires volatile RAM and persistent disk artifacts without altering evidence, then reconstructs attacker execution, persistence, and lateral movement through memory inspection and super-timelines.",
    mentalModel:
      "Volatile RAM holds the unencrypted truth that never touches disk (injected shellcode, decrypted configs, active sockets, and process trees), while persistent disk structures ($MFT, $UsnJrnl, EVTX, Prefetch, Shimcache, Registry) record historical state even after tools are deleted. Sound DFIR respects order-of-volatility and preserves cryptographic chain-of-custody hashes at every step.",
    instantExamples: {
      small:
        "Capturing RAM first and running `vol -f memdump.raw windows.malfind` exposes unbacked `RWX` code inside `svchost.exe` before reboot.",
      tricky:
        "Explorer shows a backdated `$STANDARD_INFORMATION` (`0x10`) year, yet `$FILE_NAME` (`0x30`) in `$MFT` proves the file dropped today.",
    },
    standards: [
      "NIST SP 800-86",
      "ISO/IEC 27037",
      "RFC 3227 (Order of Volatility)",
      "SWGDE Best Practices",
    ],
    subtopics: [
      {
        title: "Volatile Memory Acquisition & Volatility 3 Analysis",
        explanation:
          "Captures physical RAM first using WinPmem, DumpIt, or LiME/AVML, then inspects processes, DLLs, network sockets, and unbacked RWX memory regions.",
        keyMechanism:
          "Plugins like windows.pslist, windows.pstree, windows.netscan, and windows.malfind expose process hollowing, reflective DLL injection, and hidden DKOM processes.",
        example:
          "Running `windows.pstree`, `windows.netscan`, and `windows.malfind --dump` recovers active sockets and unbacked injected buffers from RAM.",
      },
      {
        title: "Windows Execution & Persistence Disk Artifacts",
        explanation:
          "Parses targeted triage collections (KAPE) spanning Prefetch (.pf), Amcache, AppCompatCache (Shimcache), SRUM, Scheduled Tasks, WMI subscriptions, and Registry hives.",
        keyMechanism:
          "Even if an attacker deletes their binary, Prefetch and Amcache preserve execution timestamps, SHA-1 hashes, and referenced paths.",
        example:
          "Parsing `Prefetch` (`.pf`) and `Amcache` via `KAPE` proves a deleted binary executed and preserves its `SHA-1` and timestamps.",
      },
      {
        title: "Super-Timeline Construction (Plaso / log2timeline)",
        explanation:
          "Normalizes timestamps across filesystem MACE metadata, EVTX logs, browser history, and journal files into a single UTC-aligned chronological timeline.",
        keyMechanism:
          "Filtering a Plaso timeline around a known pivot event reveals every file drop, process launch, and lateral connection within +/- 5 minutes of initial compromise.",
        example:
          "Running `log2timeline.py` then `psort.py -o l2tcsv` aligns MFT, EVTX, and browser events into one UTC pivot timeline.",
      },
      {
        title: "Evidence Integrity & Chain of Custody",
        explanation:
          "Acquires read-only images or targeted KAPE containers, hashes outputs immediately (SHA-256), and performs all parsing on verified copies.",
        keyMechanism:
          "Documenting acquisition tool version, operator, UTC timestamps, and cryptographic hashes keeps forensic findings defensible in legal or regulatory proceedings.",
        example:
          "Generating `sha256sum > evidence.sha256` immediately on read-only copies and checking `sha256sum -c` preserves courtroom-defensible evidence integrity.",
      },
    ],
    practicalExample: {
      title: "Forensically Sound Memory & MFT Timestomping Triage vs. Live Evidence Contamination",
      scenario:
        "During ransomware triage, a suspicious executable in `C:\\Windows\\Temp` shows a backdated OS-install timestamp in Explorer, and memory injection is suspected inside `svchost.exe`. Naive live triage overwrites disk artifacts and trusts `$STANDARD_INFORMATION`, whereas read-only offline analysis with Volatility 3, `$MFT` SI-vs-FN comparison, and Plaso reconstructs the real timeline.",
      vulnerableOrAttack: {
        language: "powershell",
        filename: "naive-live-triage.ps1",
        code: `# Anti-pattern: writing output onto the compromised C: volume,
# skipping RAM acquisition and hashing, and trusting $STANDARD_INFORMATION
New-Item -ItemType Directory -Force -Path "C:\\triage_out" | Out-Null
Get-ChildItem "C:\\Windows\\Temp" -Recurse |
  Where-Object { $_.CreationTimeUtc -gt (Get-Date).AddDays(-7) } |
  Select-Object FullName, CreationTimeUtc, LastWriteTimeUtc |
  Export-Csv "C:\\triage_out\\recent_files.csv" -NoTypeInformation`,
        annotation:
          "Writing to `C:` overwrites unallocated clusters and NTFS journal entries, skipping RAM acquisition loses injected memory regions, and filtering on `CreationTimeUtc` (`$STANDARD_INFORMATION`) completely misses backdated files.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "dfir-vol3-plaso-triage.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

MEM_IMG="/cases/host01/memdump.raw"
MFT_FILE='/cases/host01/$MFT'
OUT="/cases/host01/triage"
mkdir -p "$OUT/malfind_dumps"

# 1. Record SHA-256 chain-of-custody hashes before parsing read-only copies
sha256sum "$MEM_IMG" "$MFT_FILE" > "$OUT/evidence.sha256"

# 2. Volatility 3 memory inspection (global -o before plugin name + --dump)
vol -f "$MEM_IMG" windows.pstree > "$OUT/pstree.txt"
vol -f "$MEM_IMG" windows.netscan > "$OUT/netscan.txt"
vol -f "$MEM_IMG" -o "$OUT/malfind_dumps" windows.malfind --dump > "$OUT/malfind.txt"

# 3. Parse $MFT and flag full-timestamp SI < FN discrepancies (0x10 vs 0x30)
MFTECmd -f "$MFT_FILE" --csv "$OUT" --csvf mft_parsed.csv
python3 - <<'PY'
import csv
with open("/cases/host01/triage/mft_parsed.csv", newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        si, fn = row.get("Created0x10", ""), row.get("Created0x30", "")
        if si and fn and si < fn:
            print("TIMESTOMP_SUSPECT:", row.get("ParentPath"), row.get("FileName"), "SI:", si, "FN:", fn)
PY

# 4. Build UTC Plaso super-timeline scoped to the incident window
log2timeline.py --storage-file "$OUT/timeline.plaso" /cases/host01/kape_vhdx/
psort.py -o l2tcsv -w "$OUT/super_timeline.csv" "$OUT/timeline.plaso" "date > '2026-11-20 00:00:00' AND date < '2026-11-22 00:00:00'"`,
        annotation:
          "Hashes evidence first, uses single quotes so bash preserves `$MFT`, invokes Volatility 3 with the valid `-o <dir> windows.malfind --dump` syntax, compares full `$STANDARD_INFORMATION` (`0x10`) vs `$FILE_NAME` (`0x30`) timestamps, and builds a UTC Plaso timeline.",
      },
      walkthrough: [
        "Compute SHA-256 hashes on acquired RAM and `$MFT` copies on a separate forensic workstation and never write triage outputs to the compromised drive.",
        "Run Volatility 3 `windows.pstree`, `windows.netscan`, and `-o <dir> windows.malfind --dump` to isolate unbacked RWX memory regions inside trusted host processes.",
        "Compare full NTFS `$STANDARD_INFORMATION` (`0x10`) timestamps against kernel-managed `$FILE_NAME` (`0x30`) timestamps so even same-day backdating is surfaced.",
        "Generate a UTC-normalized Plaso super-timeline scoped to the intrusion window to correlate logon events, Prefetch executions, `$UsnJrnl` updates, and file drops.",
      ],
    },
    caveats: [
      {
        title: "Running Volatility 3 Without Matching Symbol Tables",
        detail:
          "Linux and macOS memory dumps require exact kernel DWARF/ISF symbol tables; without matching symbols, Volatility 3 cannot walk task structs.",
        example:
          "Parsing a Linux RAM dump without its exact kernel `ISF` symbol table stops `Volatility 3` from walking process structs.",
      },
      {
        title: "Live Triage Overwrites Volatile Artifacts",
        detail:
          "Installing GUI forensic tools or writing outputs onto the compromised disk overwrites unallocated clusters, Prefetch entries, and RAM caches before acquisition.",
        example:
          "Exporting triage CSVs to `C:\\triage_out` overwrites unallocated clusters and `$UsnJrnl` records; always write to external read-only media.",
      },
      {
        title: "Cloud Ephemeral Storage & Auto-Scaling Evidence Loss",
        detail:
          "Terminating compromised containers or letting auto-scaling recycle instances immediately destroys RAM and local root volumes; automate pre-termination disk snapshots and memory capture in cloud IR playbooks.",
        example:
          "Terminating a compromised pod wipes RAM and root disks instantly; run automated `CreateSnapshot` and `AVML` RAM capture before isolation.",
      },
    ],
    edgeCases: [
      {
        title: "DFIR Timestomping: $STANDARD_INFORMATION vs. $FILE_NAME MACE",
        scenario:
          "Backdating `$STANDARD_INFORMATION` (`0x10`) produces `SI < FN`, yet legitimate file copies into a new directory can also leave `SI Created` earlier than `FN Created`.",
        mitigation:
          "Correlate `SI < FN` hits with `$UsnJrnl` (`USN_REASON_BASIC_INFO_CHANGE`), Prefetch creation time, and `$LogFile` records to separate real timestomping from normal file-copy semantics.",
        example:
          "Normal copies can also show `Created0x10 < Created0x30`, so cross-check `USN_REASON_BASIC_INFO_CHANGE` in `$UsnJrnl` and `Prefetch` times.",
      },
      {
        title: "BitLocker / FileVault Encrypted Disks & Hibernation Drift",
        scenario:
          "Shutting down a compromised laptop with BitLocker before capturing RAM or recovery keys loses unencrypted memory and locks forensic analysts out of the volume.",
        mitigation:
          "Acquire volatile RAM and BitLocker recovery protectors (`manage-bde -protectors -get`) while the system is live before network isolation or power-off.",
        example:
          "Powering off before dumping RAM and running `manage-bde -protectors -get` locks investigators out of encrypted BitLocker volumes.",
      },
      {
        title: "Pagefile, Hibernation File & Memory Compression Blind Spots",
        scenario:
          "Modern Windows compresses idle pages inside `MemCompression` and swaps regions to `pagefile.sys`, so raw physical RAM capture alone can miss paged-out payloads or decrypted configs.",
        mitigation:
          "Collect `pagefile.sys` and `hiberfil.sys` alongside the raw memory dump and cross-reference Volatility 3 findings with disk execution artifacts (Prefetch, Amcache, SRUM).",
        example:
          "Idle payloads swapped into `pagefile.sys` or `MemCompression` disappear from raw RAM dumps unless `hiberfil.sys` and `pagefile.sys` are collected.",
      },
    ],
    detection: [
      {
        source: "Volatility 3 / EDR memory inspection",
        signal:
          "Unbacked `PAGE_EXECUTE_READWRITE` regions or embedded `MZ` headers inside trusted system processes (`svchost.exe`, `explorer.exe`) without corresponding disk-backed VAD entries.",
        example:
          "Flag `windows.malfind` hits showing unbacked `PAGE_EXECUTE_READWRITE` regions or embedded `MZ` headers inside `svchost.exe` or `explorer.exe`.",
      },
      {
        source: "NTFS $MFT & $UsnJrnl forensic triage",
        signal:
          "Executables where `$STANDARD_INFORMATION` (`0x10`) creation time precedes `$FILE_NAME` (`0x30`) creation time combined with `USN_REASON_BASIC_INFO_CHANGE` and later Prefetch timestamps.",
        example:
          "Flag `MFTECmd` rows with `Created0x10 < Created0x30` paired with `USN_REASON_BASIC_INFO_CHANGE` and later `.pf` timestamps.",
      },
      {
        source: "Plaso super-timeline / Windows Event Logs",
        signal:
          "Missing sequential Event Record IDs, Event 1102 log clears, or Prefetch/Amcache execution records for binaries deleted from disk before acquisition.",
        example:
          "Flag gaps in sequential `EventRecordID` values, `EventID=1102` log clears, or `Amcache` execution entries for deleted binaries.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Download a public DFIR memory/disk challenge from CyberDefenders or MemLabs and reconstruct the intrusion timeline inside a dedicated forensic VM using Volatility 3, Eric Zimmerman's `MFTECmd`/`EvtxECmd`, and Plaso.",
      tools: ["Volatility 3", "KAPE / MFTECmd", "Plaso (log2timeline)", "Autopsy"],
      verificationSteps: [
        "Verify SHA-256 hashes of the forensic RAM and `$MFT` copies before and after analysis (`sha256sum -c evidence.sha256`) to confirm read-only integrity.",
        "Run `vol -f memdump.raw -o malfind_dumps windows.malfind --dump` to isolate and extract an injected memory region for YARA/string inspection.",
        "Parse the `$MFT` image with `MFTECmd` and isolate at least one file whose `Created0x10` timestamp is earlier than `Created0x30`.",
        "Export a UTC-filtered 48-hour Plaso CSV super-timeline linking initial access, persistence creation, and lateral movement.",
      ],
    },
    relatedIds: [69, 98, 103, 104, 106],
  },
  {
    id: 106,
    slug: "106-immutable-backup-recovery",
    stageId: 8,
    title: "Immutable 3-2-1-1-0 Backup & Recovery Testing (CIS Control 11)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Protects critical data and infrastructure configurations against ransomware and destructive wipes using isolated, immutable, air-gapped backups paired with automated restoration drills.",
    mentalModel:
      "Modern ransomware operators deliberately hunt backup servers, Domain Admins, and cloud KMS keys before detonating encryption payloads. A backup that shares Active Directory credentials, sits writable over SMB, or has never been test-restored is an illusion: true resilience requires administrative separation, cryptographic WORM immutability, and verified zero-error rebuilds.",
    instantExamples: {
      small:
        "Setting S3 Object Lock `mode = \"COMPLIANCE\"` in an isolated backup account blocks deletion even if production admin keys leak.",
      tricky:
        "Locked S3 ciphertext still becomes unrecoverable if an attacker runs `kms:ScheduleKeyDeletion` on a same-account encryption key.",
    },
    standards: [
      "CIS Controls v8.1 (Control 11: Data Recovery)",
      "NIST SP 800-34",
      "NIST CSF 2.0 (RC.RP)",
      "CISA Ransomware Guide",
    ],
    subtopics: [
      {
        title: "The 3-2-1-1-0 Architecture",
        explanation:
          "Maintains at least 3 data copies across 2 distinct media types, with 1 offsite, 1 offline or immutable (WORM), and 0 unverified errors during scheduled recovery tests.",
        keyMechanism:
          "Eliminates single points of failure across hardware faults, regional outages, and domain-wide cyber extortion simultaneously.",
        example:
          "Maintaining `3` copies, `2` media types, `1` offsite, `1` WORM `COMPLIANCE` copy, and `0` restore errors resists Impact attacks.",
      },
      {
        title: "Cloud Object Lock & Cross-Account Isolation",
        explanation:
          "Enforces S3 Object Lock in Compliance Mode or Azure Immutable Blob Storage inside a dedicated, OU-isolated backup account with separate identity federation.",
        keyMechanism:
          "Even compromised production cloud admins cannot shorten retention periods, delete object versions, or schedule KMS CMK deletion across the backup boundary.",
        example:
          "Enforcing `object_lock_enabled = true` with `COMPLIANCE` mode inside a dedicated backup account stops compromised production roles from purging versions.",
      },
      {
        title: "Credential & Control-Plane Decoupling",
        explanation:
          "Removes backup servers (Veeam, Commvault, Rubrik) from corporate Active Directory and enforces dedicated FIDO2 MFA and jump-host access.",
        keyMechanism:
          "Breaking the Domain Admin -> Backup Admin trust path stops lateral movement from wiping snapshots before encryption begins.",
        example:
          "Keeping `Veeam` or `Rubrik` servers off corporate AD behind dedicated `FIDO2` MFA blocks domain takeover from reaching backups.",
      },
      {
        title: "Automated Recovery Drills & Malware-Free Restores",
        explanation:
          "Runs periodic automated restore pipelines into isolated staging environments, verifying RTO/RPO targets, database integrity, and clean malware scans.",
        keyMechanism:
          "Scanning snapshot volumes before re-attaching to production prevents re-infecting rebuilt servers with dormant persistence implants.",
        example:
          "Automating weekly `pg_restore` and `sha256sum` drills inside an isolated VPC proves target `RTO`/`RPO` and scans snapshots clean.",
      },
    ],
    practicalExample: {
      title: "Enforcing S3 Object Lock Compliance Mode vs. Bypassable Governance Mode",
      scenario:
        "An incident responder discovers attackers compromised a production AWS admin role and deleted backup snapshots because the S3 vault used Governance Mode and a same-account KMS key.",
      vulnerableOrAttack: {
        language: "hcl",
        filename: "bypassable-governance-backup.tf",
        code: `resource "aws_s3_bucket_object_lock_configuration" "weak_vault" {
  bucket = aws_s3_bucket.backups.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = 30
    }
  }
}
# Compromised admin holding s3:BypassGovernanceRetention can still purge versions:
# aws s3api delete-object --bucket backups --key db.sql.enc \\
#   --version-id <id> --bypass-governance-retention`,
        annotation:
          "Governance Mode allows any IAM principal holding `s3:BypassGovernanceRetention` (including compromised Administrators) to delete locked backup versions immediately.",
      },
      hardenedOrDefense: {
        language: "hcl",
        filename: "immutable-compliance-vault.tf",
        code: `resource "aws_s3_bucket" "immutable_vault" {
  bucket              = "corp-backup-vault-immutable"
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "vault_versioning" {
  bucket = aws_s3_bucket.immutable_vault.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "compliance_vault" {
  bucket     = aws_s3_bucket.immutable_vault.id
  depends_on = [aws_s3_bucket_versioning.vault_versioning]
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 35
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "vault_kms" {
  bucket = aws_s3_bucket.immutable_vault.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.dedicated_backup_account_key.arn
    }
  }
}`,
        annotation:
          "Declares `object_lock_enabled = true` on `aws_s3_bucket` and sequences `depends_on` after versioning, enforcing Compliance Mode (unmodifiable even by account root until expiry) paired with a cross-account KMS key.",
      },
      walkthrough: [
        "Provision the backup bucket inside a dedicated AWS account governed by an SCP denying `s3:DeleteObjectVersion`, `kms:ScheduleKeyDeletion`, and backup-vault deletions.",
        "Enable `object_lock_enabled = true` on `aws_s3_bucket`, enable bucket versioning first, and enforce `COMPLIANCE` mode retention (not `GOVERNANCE`).",
        "Encrypt backups using a KMS key residing in the isolated backup account so a production compromise cannot schedule decryption-key deletion.",
        "Schedule weekly automated restore tests into an isolated VPC and assert checksum plus database integrity (0 errors).",
      ],
    },
    caveats: [
      {
        title: "KMS Key Deletion Destroys Immutable Backups",
        detail:
          "Object Lock prevents deleting ciphertext objects, but if an attacker compromises the KMS key policy in the same account and schedules key deletion (or strips key permissions), locked backups become unreadable.",
        example:
          "Object Lock protects `.enc` blobs, yet a same-account `kms:ScheduleKeyDeletion` or stripped key policy makes every locked backup unreadable.",
      },
      {
        title: "Compliance Mode Billing & Retention Traps",
        detail:
          "Because Compliance Mode cannot be overridden by anyone (including cloud support), misconfiguring a 10-year retention on multi-terabyte scratch logs creates permanent storage bills.",
        example:
          "Setting `COMPLIANCE` `days = 3650` on multi-terabyte scratch logs creates permanent storage bills that even cloud support cannot override.",
      },
      {
        title: "Missing Application-Consistent Quiescing Corrupts Restores",
        detail:
          "Crash-consistent volume snapshots captured mid-transaction can leave databases unbootable or inconsistent; use WAL archiving, `pg_basebackup`, or VSS/pre-freeze hooks and verify live service startup during drills.",
        example:
          "Crash-consistent snapshots taken mid-write corrupt database state; use `pg_basebackup`, WAL archiving, or `VSS` pre-freeze hooks and test boot.",
      },
    ],
    edgeCases: [
      {
        title: "Ransomware Encrypting Live Backup Targets via Mapped SMB / AD Trust",
        scenario:
          "On-premises NAS appliances joined to Active Directory or exposed over writable SMB shares get encrypted right alongside production servers during a Domain Admin compromise.",
        mitigation:
          "Keep backup appliances off the corporate AD domain, enforce hardened Linux repositories with single-use immutable XFS/ZFS snapshots, and use pull-based replication from the backup server.",
        example:
          "An AD-joined NAS over writable `SMB` gets encrypted beside servers; use off-domain Linux repos with immutable `XFS`/`ZFS` snapshots.",
      },
      {
        title: "Restoring Persistence Implants from Recent Snapshots",
        scenario:
          "Restoring yesterday's clean-looking VM snapshot reintroduces a web shell or scheduled task planted 14 days earlier during initial access.",
        mitigation:
          "Maintain tiered retention (daily/weekly/monthly), run YARA/EDR disk scans on mounted recovery snapshots in an isolated staging subnet, and rebuild OS/binaries from clean IaC while restoring data only.",
        example:
          "Restoring yesterday's VM image revives a `14d`-old Persistence implant; rebuild OS from clean IaC and restore scanned data only.",
      },
      {
        title: "Object Lock Version Exhaustion & Delete-Marker Flooding",
        scenario:
          "S3 Object Lock protects committed versions, yet a compromised backup writer holding `s3:DeleteObject` or unrestricted `s3:PutObject` can flood delete markers or overwrite keys with garbage versions to inflate costs and slow point-in-time recovery.",
        mitigation:
          "Scope production backup writers to append-only `s3:PutObject` with no `s3:DeleteObject` permission, require cross-account pull or AWS Backup Vault Lock, and alert on sudden delete-marker or version-count spikes.",
        example:
          "Granting writers `s3:DeleteObject` enables delete-marker floods; restrict writers to append-only `s3:PutObject` and monitor version-count spikes.",
      },
    ],
    detection: [
      {
        source: "CloudTrail (dedicated backup & KMS accounts)",
        signal:
          "Any `kms:ScheduleKeyDeletion`, `kms:DisableKey`, `s3:DeleteObjectVersion`, `s3:PutBucketObjectLockConfiguration`, or `backup:DeleteRecoveryPoint` call; page on-call immediately as P1.",
        example:
          "P1 alert on `kms:ScheduleKeyDeletion`, `kms:DisableKey`, `s3:DeleteObjectVersion`, or `backup:DeleteRecoveryPoint` inside the backup account.",
      },
      {
        source: "Backup control-plane & IdP audit logs",
        signal:
          "Console sign-ins outside approved FIDO2 jump hosts, retention-period reductions, new backup-admin role assignments, or sudden spikes in S3 delete markers.",
        example:
          "Alert on backup console logins outside approved `FIDO2` jump hosts, shortened retention rules, or sudden S3 `DeleteMarker` spikes.",
      },
      {
        source: "Automated restore-drill CI pipeline logs",
        signal:
          "Any missed weekly restore test, SHA-256 or database consistency check failure, or measured RTO/RPO exceeding CIS Control 11 targets.",
        example:
          "Fail-loud alert on any missed weekly restore job, `sha256sum` mismatch, or measured `RTO`/`RPO` exceeding CIS Control 11 targets.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure an isolated local MinIO/S3 Object Lock Compliance bucket or `restic` repository, verify admin deletion rejection, and automate a full restore + checksum verification drill.",
      tools: ["MinIO / AWS S3 Object Lock", "restic / BorgBackup", "Terraform", "pg_restore"],
      verificationSteps: [
        "Provision the bucket with `object_lock_enabled = true`, upload a test archive, and verify `COMPLIANCE` retention metadata is attached to the object version.",
        "Attempt to delete the Compliance-locked object version with `--bypass-governance-retention` and confirm the API rejects the request.",
        "Run an automated restore script into a fresh staging directory or container and verify SHA-256 parity with original source files.",
        "Deliberately corrupt a staged test copy and confirm the automated verification drill fails loudly with a checksum mismatch before promotion.",
      ],
    },
    relatedIds: [60, 73, 94, 105],
  },
  {
    id: 107,
    slug: "107-risk-based-vuln-prioritization",
    stageId: 8,
    title: "Risk-Based Vulnerability Prioritization (KEV, EPSS, SSVC & CVSS v4.0 BTE)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Ranks remediation queues using confirmed exploitation (CISA KEV), 30-day exploitation probability (EPSS), stakeholder decision trees (SSVC / CISA BOD 26-04), environmental CVSS v4.0 metrics, and runtime reachability.",
    mentalModel:
      "Treating every CVSS >= 7.0 CVE as an emergency forces engineering teams to patch thousands of unreachable library bugs while missing actively exploited medium-severity edge flaws. Modern vulnerability management separates technical severity from threat likelihood and asset exposure, culminating in CISA BOD 26-04's exposure-driven SLAs.",
    instantExamples: {
      small:
        "An exposed, automatable, total-impact CVE gets a `BOD 26-04 3-day SLA` while an unreachable `vex_verified=True` library bug defers.",
      tricky:
        "On day `0-2` of a zero-day, `EPSS < 0.05` lags real exploitation, so `internet_exposed` + `automatable` rules must fire first.",
    },
    standards: [
      "CISA BOD 26-04 (June 10, 2026)",
      "CISA KEV Catalog",
      "FIRST EPSS v3/v4",
      "CVSS v4.0 (CVSS-BTE) & SSVC",
    ],
    subtopics: [
      {
        title: "CISA BOD 26-04 Risk Table & Accelerated SLAs",
        explanation:
          "Replaces legacy severity-only patching rules with a risk matrix combining public exposure, KEV listing, exploit automatability, and technical impact.",
        keyMechanism:
          "Assigns an aggressive 3-day remediation deadline to internet-exposed, automatable, total-impact flaws even before formal CISA KEV addition.",
        example:
          "Combining `internet_exposed=True`, `automatable=True`, and `total_impact=True` enforces a `3-day SLA` under `BOD 26-04` even pre-KEV.",
      },
      {
        title: "KEV & EPSS Threat-Likelihood Signals",
        explanation:
          "Pairs binary confirmed exploitation evidence (CISA Known Exploited Vulnerabilities) with FIRST Exploit Prediction Scoring System (EPSS) probabilities for the next 30 days.",
        keyMechanism:
          "Less than 5% of published CVEs are ever exploited in the wild; filtering on KEV=true or high EPSS percentiles cuts noise by over 85% while catching real attacks early.",
        example:
          "Filtering on `in_kev=True` or `EPSS >= 0.50` removes over `85%` of backlog noise while catching active wild exploitation.",
      },
      {
        title: "CVSS v4.0 Base-Threat-Environmental (BTE)",
        explanation:
          "Extends Base severity with Threat intelligence (Exploit Maturity: Attacked/POC/Unreported) and Environmental context (Modified metrics + asset Security Requirements).",
        keyMechanism:
          "Scoring CVSS-BTE prevents a Critical base score on an air-gapped dev node with non-exploitable conditions from outranking an internet-exposed RCE.",
        example:
          "Scoring `cvss_bte` with Threat maturity and asset exposure stops an air-gapped dev `9.8` bug from outranking an exposed flaw.",
      },
      {
        title: "SSVC Decision Trees & Runtime Reachability",
        explanation:
          "Applies Stakeholder-Specific Vulnerability Categorization (Exploitation, Automatable, Technical Impact, Mission/Well-being) alongside SCA/VEX reachability proofs.",
        keyMechanism:
          "Confirming via call-graph or eBPF reachability whether vulnerable functions are actually loaded lets teams prioritize Immediate/Out-of-Cycle patches accurately.",
        example:
          "Combining `SSVC` decisions with `eBPF` or call-graph `vex_verified=True` proofs ensures unreachable functions do not stall critical releases.",
      },
    ],
    practicalExample: {
      title: "Automated BOD 26-04 + KEV + EPSS + Exposure Triage Script",
      scenario:
        "An SCA scanner outputs 400 CVEs before a release freeze. A naive CVSS-only gate blocks the build on an unreachable Critical library bug while giving a 30-day SLA to an internet-exposed, automatable RCE (CVSS 8.1) with rising EPSS.",
      vulnerableOrAttack: {
        language: "python",
        filename: "naive-cvss-only-triage.py",
        code: `def legacy_sla_days(cve: dict) -> int:
    # Anti-pattern: ignores exposure, KEV, EPSS, and automatability
    score = cve["cvss_base"]
    if score >= 9.0:
        return 15
    if score >= 7.0:
        return 30
    return 90`,
        annotation:
          "Assigns a 30-day SLA to an internet-exposed CVSS 8.1 wormable flaw and wastes emergency sprints on a CVSS 9.8 bug sitting inside an internal, unreachable test dependency.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "bod2604_triage.py",
        code: `from dataclasses import dataclass

@dataclass
class VulnerabilityRecord:
    cve_id: str
    cvss_bte: float
    internet_exposed: bool
    in_kev: bool
    kev_due_days: int | None
    epss: float
    automatable: bool
    total_impact: bool
    reachable: bool
    vex_verified: bool

def assign_bod2604_sla(v: VulnerabilityRecord) -> dict:
    # Only defer on verified VEX non-reachability when not actively exploited in KEV
    if not v.reachable and v.vex_verified and not v.in_kev:
        return {"cve": v.cve_id, "priority": "Defer/VEX", "sla_days": 180}

    # CISA BOD 26-04: 3-day SLA for internet-exposed, automatable, total-impact flaws
    if v.internet_exposed and v.automatable and v.total_impact:
        return {"cve": v.cve_id, "priority": "Immediate (BOD 26-04)", "sla_days": 3}

    if v.in_kev:
        sla = min(v.kev_due_days or 14, 7 if v.internet_exposed else 14)
        return {"cve": v.cve_id, "priority": "Act (KEV)", "sla_days": sla}

    if v.internet_exposed and (v.epss >= 0.50 or (v.cvss_bte >= 7.0 and v.epss >= 0.15)):
        return {"cve": v.cve_id, "priority": "Out-of-Cycle", "sla_days": 7}

    if v.cvss_bte >= 7.0 or v.epss >= 0.10:
        return {"cve": v.cve_id, "priority": "Scheduled", "sla_days": 30}

    return {"cve": v.cve_id, "priority": "Track", "sla_days": 90}`,
        annotation:
          "Uses CVSS v4.0 BTE (`cvss_bte`), requires `vex_verified=True` and `in_kev=False` before deferring unreachable CVEs, enforces CISA BOD 26-04's 3-day SLA for internet-exposed automatable total-impact flaws even pre-KEV, and escalates KEV/high-EPSS exposures.",
      },
      walkthrough: [
        "Defer non-reachable vulnerabilities only when backed by a verified VEX attestation (`vex_verified=True`) and not listed in CISA KEV, preventing silent misses from static call-graph blind spots.",
        "Evaluate CISA BOD 26-04 immediate criteria first: public internet exposure + automatable exploitation + total technical impact triggers a strict 3-day SLA even prior to KEV listing.",
        "Enforce CISA KEV deadlines (tightened when internet-exposed) and elevate high-EPSS exposed vulnerabilities using CVSS v4.0 BTE (`cvss_bte`) into 7-day out-of-cycle sprints.",
        "Schedule remaining internal high-severity items into standard 30-day patch cycles with full audit trails.",
      ],
    },
    caveats: [
      {
        title: "EPSS Lags Zero-Day & Newly Disclosed PoCs",
        detail:
          "On day 0-2 of a major disclosure, EPSS scores may still sit below 0.05 before telemetry catches up; exposure + automatability rules (BOD 26-04) prevent waiting blindly on EPSS.",
        example:
          "Waiting for `EPSS >= 0.50` misses the first `48h` of edge disclosures; trigger `BOD 26-04` exposure rules immediately.",
      },
      {
        title: "False Negatives in Static Reachability",
        detail:
          "Reflection, dynamic imports, and plugin loaders can invoke functions missed by static call graphs; pair static reachability with runtime SBOM/eBPF loaded-library verification.",
        example:
          "Dynamic imports or reflection can call code missed by static graphs; confirm loaded libraries with runtime `eBPF` SBOM telemetry.",
      },
      {
        title: "Stale CMDB Exposure Metadata Invalidates Risk Scoring",
        detail:
          "If asset inventories lag behind newly provisioned load balancers or public ingress rules, BOD 26-04 automation misclassifies exposed services as internal; reconcile exposure continuously from cloud APIs and external ASM scans.",
        example:
          "A stale CMDB marking a public ALB as `internet_exposed=False` drops an urgent edge CVE into a `90-day` internal queue.",
      },
    ],
    edgeCases: [
      {
        title: "BOD 26-04 3-Day SLA for Internet-Exposed Automatable CVEs Pre-KEV",
        scenario:
          "A newly disclosed edge-appliance or API-gateway vulnerability is unauthenticated and wormable (automatable + total impact), but CISA has not yet added it to the KEV catalog.",
        mitigation:
          "Do not wait for KEV inclusion: classify internet-facing assets in your CMDB and trigger automated 3-day emergency patching or virtual-patching WAF/egress blocks whenever SSVC `Automatable=Yes` and `Impact=Total`.",
        example:
          "When `in_kev=False` but SSVC sets `Automatable=Yes` and `Impact=Total` on an edge asset, enforce a `3-day` SLA immediately.",
      },
      {
        title: "Chained Low/Medium CVEs Forming a High-Risk Attack Path",
        scenario:
          "An internal SSRF (CVSS 6.5) sits next to an unauthenticated internal admin endpoint (CVSS 5.3); individual triage puts both in 90-day queues.",
        mitigation:
          "Feed vulnerability findings into CNAPP / attack-path graphs to promote chained low-to-medium flaws that bridge an external entry point to crown-jewel data.",
        example:
          "A `CVSS 6.5` SSRF paired with an internal `CVSS 5.3` admin route creates a critical `CNAPP` attack path missed individually.",
      },
      {
        title: "Compensating Controls & Virtual Patching Drift",
        scenario:
          "Downgrading a CVE SLA because a WAF rule or network ACL blocks access creates hidden exposure when a later ingress migration or route refactor removes the compensating rule.",
        mitigation:
          "Bind every compensating-control exception to a short expiration window (<= 30 days) and automated synthetic checks verifying the blocking control remains active until the underlying patch ships.",
        example:
          "A temporary `WAF` virtual patch becomes live exposure after an ingress refactor unless bound to `<= 30d` expiry and synthetic checks.",
      },
    ],
    detection: [
      {
        source: "Vulnerability management / CMDB + ASM pipeline",
        signal:
          "Any CVE matching BOD 26-04 immediate criteria or newly added to CISA KEV lacking an assigned remediation ticket within 4 hours or breaching its 3-day/KEV SLA.",
        example:
          "Alert when any `in_kev=True` or `BOD 26-04` immediate CVE lacks an owner ticket within `4h` or breaches its `3-day` SLA.",
      },
      {
        source: "FIRST EPSS daily score-delta monitor",
        signal:
          "Unpatched internet-exposed CVE whose EPSS probability rises by >= 0.20 or enters the top 5% percentile within 48 hours, signaling emerging exploitation pre-KEV.",
        example:
          "Alert when an unpatched exposed CVE records `delta_epss >= 0.20` or enters the top `5%` percentile within `48h`.",
      },
      {
        source: "Cloud posture / Ingress change audit logs",
        signal:
          "Public ingress or load-balancer exposure enabled on a workload carrying deferred internal-only or VEX-suppressed CVEs, triggering automated re-triage.",
        example:
          "Trigger re-triage whenever a public `Ingress` or `LoadBalancer` exposes a workload carrying `Defer/VEX` or internal-only CVEs.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Pull live JSON feeds from CISA KEV and FIRST EPSS APIs, join them against a local Trivy JSON scan of a test container image, and classify every CVE using `bod2604_triage.py`.",
      tools: ["CISA KEV JSON Feed", "FIRST EPSS API", "Trivy", "Dependency-Track"],
      verificationSteps: [
        "Run Trivy against a pinned older container image in your local lab and export JSON findings with CVSS scores.",
        "Enrich the findings with live EPSS probabilities and KEV membership via Python and compare against `legacy_sla_days`.",
        "Toggle `internet_exposed=True`, `automatable=True`, and `total_impact=True` on one non-KEV CVE and verify its assigned SLA drops to 3 days under BOD 26-04 logic.",
        "Test a KEV CVE with `reachable=False, vex_verified=False` and confirm `assign_bod2604_sla` refuses to defer it to 180 days, while a non-KEV `vex_verified=True` unreachable CVE properly defers.",
      ],
    },
    relatedIds: [71, 72, 85, 88, 101],
  },
  {
    id: 108,
    slug: "108-adversary-emulation-purple-team",
    stageId: 8,
    title: "Adversary Emulation, Purple Teaming & BAS",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Executes mapped threat-actor TTPs and Living-off-the-Land binaries safely across endpoints and cloud accounts so red and blue teams jointly measure and close detection gaps.",
    mentalModel:
      "Annual black-box penetration tests measure whether one team found a path once; purple teaming and Breach and Attack Simulation (BAS) establish continuous feedback loops between offensive execution and defensive telemetry. Every emulated technique tests four concrete outcomes: Prevented, Alerted, Logged Only, or Blind Spot.",
    instantExamples: {
      small:
        "Running `stratus detonate` with a `90s` SIEM API query and `trap 'stratus cleanup' EXIT` verifies cloud alerts with zero stray keys.",
      tricky:
        "When EDR blocks step `1` of an emulated chain, defenders assume downstream Lateral Movement rules work even though they never ran.",
    },
    standards: [
      "MITRE ATT&CK v19",
      "Atomic Red Team",
      "Purple Team Exercise Framework (PTEF)",
      "NIST SP 800-115",
    ],
    subtopics: [
      {
        title: "Atomic Testing vs. Full Scenario Emulation",
        explanation:
          "Runs single-technique micro-tests (Atomic Red Team) to unit-test individual Sigma rules, alongside multi-step autonomous adversary plans (MITRE CALDERA) to test chained correlation.",
        keyMechanism:
          "Atomic tests isolate specific telemetry prerequisites quickly, while end-to-end plans validate whether alerts survive lateral movement, cleanup, and realistic operator dwell times.",
        example:
          "Running `Invoke-AtomicTest` unit-tests one Sigma rule fast, while `CALDERA` plans verify multi-step correlation across dwell time.",
      },
      {
        title: "Cloud & Kubernetes Adversary Emulation",
        explanation:
          "Safely simulates AWS/Azure/GCP/Kubernetes attacker actions (IAM key creation, EC2 IMDS abuse, EKS pod escape) using Stratus Red Team and Leonidas.",
        keyMechanism:
          "Automating cloud attack detonation and Terraform-based teardown tests CloudTrail/CDR latency without leaving persistent insecure IAM roles behind.",
        example:
          "Executing `stratus warmup` and `stratus detonate` in a sandbox measures CloudTrail alert latency and tears down IAM roles cleanly.",
      },
      {
        title: "Purple Team Scoring & VECTR Telemetry Tracking",
        explanation:
          "Documents every executed technique in VECTR alongside exact command lines, UTC timestamps, expected data sources, detection latency, and SOC triage outcome.",
        keyMechanism:
          "Tracking longitudinal shifts from Blind Spot -> Logged -> Alerted -> Prevented turns ad-hoc exercises into measurable security engineering progress.",
        example:
          "Logging `START_UTC` and alert latency in `VECTR` tracks measurable shifts from `Blind Spot` to `Alerted` or `Prevented`.",
      },
      {
        title: "LOLBin Variants & Evasion Regression",
        explanation:
          "Re-tests validated detections using realistic variations: renamed binaries, alternate LOLBins (mshta, regsvr32, rundll32), and obfuscated command arguments.",
        keyMechanism:
          "Challenging each new Sigma rule with 3-5 offensive variants during the purple exercise eliminates brittle string-matching before attackers exploit them.",
        example:
          "Re-testing rules with `Register-ScheduledTask`, `mshta`, or renamed binaries catches brittle `CommandLine` string checks during purple exercises.",
      },
    ],
    practicalExample: {
      title: "Running a Cloud & Endpoint Purple-Team Validation Loop",
      scenario:
        "A team believes their EDR and CDR catch credential dumping and AWS IAM backdooring. Running an uncoordinated, undocumented test leaves no reproducible logs, whereas a structured Atomic + Stratus Red Team purple-team run measures exact SIEM latency and closes blind spots.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "ad-hoc-untracked-pentest.sh",
        code: `#!/usr/bin/env bash
# Anti-pattern: running ad-hoc cloud tests without UTC correlation IDs,
# ATT&CK mapping, SIEM alert verification, or cleanup traps
aws sts get-caller-identity
aws iam create-access-key --user-name staging-ci-bot
echo "Manual test done - check SIEM later"
# Leaves orphan access key active if operator forgets manual deletion`,
        annotation:
          "Uncoordinated tests without cleanup traps, correlation IDs, or programmatic SIEM verification leave orphan IAM credentials behind and never prove whether alerts actually fired.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "purple-team-stratus-atomic.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

EXERCISE_ID="PT-2026-Q4-01"
TECHNIQUE="aws.persistence.iam-backdoor-user"
START_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "[$EXERCISE_ID] Start UTC: $START_UTC ($TECHNIQUE / T1098.001)"

# Guarantee cleanup even if detonation or SIEM API query exits non-zero
trap 'stratus cleanup "$TECHNIQUE" || true' EXIT

# 1. Warmup and detonate mapped AWS T1098.001 (Create IAM Access Key) in sandbox
stratus warmup "$TECHNIQUE"
stratus detonate "$TECHNIQUE"

# 2. Wait for SIEM/CDR ingestion window (90s) and verify alert arrival
sleep 90
HITS=$(curl -sS -H "Authorization: Bearer $SIEM_TOKEN" \\
  "https://siem.internal/api/v1/alerts?after=$START_UTC&tag=T1098.001" | jq '.hits | length')
echo "[$EXERCISE_ID] SIEM alert hits for T1098.001: $HITS (record outcome in VECTR)"`,
        annotation:
          "Maps Stratus Red Team `aws.persistence.iam-backdoor-user` accurately to `T1098.001` (`CreateAccessKey`), registers an `EXIT` trap so `stratus cleanup` always executes even on API failure, and queries the SIEM within a UTC-scoped window before logging the outcome in VECTR.",
      },
      walkthrough: [
        "Define scope, target staging/sandbox accounts, and exact ATT&CK technique IDs in VECTR before executing any emulation.",
        "Register an `EXIT` cleanup trap before warmup/detonation so transient IAM users, keys, or tasks are always torn down even if the script aborts.",
        "Match the emulation module (`aws.persistence.iam-backdoor-user`) accurately to the tested technique (`T1098.001`) and capture exact UTC timestamps.",
        "Query the SIEM API after the ingestion SLA (e.g., 90 seconds) to score Prevented/Alerted/Logged/Missed outcomes, tune blind spots, and re-run to confirm.",
      ],
    },
    caveats: [
      {
        title: "BAS Agents Can Create Production Risk or Alert Fatigue",
        detail:
          "Deploying persistent BAS agents with administrative privileges introduces an additional attack surface; isolate simulation runners to non-production or tightly scoped canary hosts.",
        example:
          "Running privileged `BAS` agents across production widens attack surface; restrict continuous runners to staging or dedicated canary hosts.",
      },
      {
        title: "Testing Only Default Atomic Commands",
        detail:
          "Vendors often pre-tune signatures specifically for default `Invoke-AtomicTest` commands; mutating paths, flags, and file names reveals true rule resilience.",
        example:
          "Testing only stock `Invoke-AtomicTest` syntax produces false passes when vendor signatures match default atomic command paths.",
      },
      {
        title: "Staging-to-Production Telemetry Parity Drift",
        detail:
          "Passing purple-team tests in a lightly loaded staging environment creates false confidence if production runs stricter log filtering, different Sysmon configs, or alert-throttling caps; validate periodically on production canary hosts.",
        example:
          "Passing in quiet staging creates blind spots when production runs stricter `Sysmon` filters or alert caps; verify on production canaries.",
      },
    ],
    edgeCases: [
      {
        title: "Detonation Cleanup Failure Leaving Backdoors Behind",
        scenario:
          "Abruptly killing an Atomic Red Team or Stratus Red Team process mid-run (or failing on a downstream API call under `set -e`) can leave temporary registry Run keys, scheduled tasks, or IAM access keys active.",
        mitigation:
          "Wrap every automated run in `EXIT` cleanup traps, tag all ephemeral cloud resources with exercise TTL metadata, and verify state parity via post-exercise Terraform/Sysmon diffs.",
        example:
          "Killing a run mid-script under `set -e` leaves orphan IAM keys unless `trap 'stratus cleanup' EXIT` and TTL tags run.",
      },
      {
        title: "SOC Disabling Real Alerts During Unannounced BAS Runs",
        scenario:
          "Running continuous unannounced BAS traffic in production trains analysts to auto-close recurring alerts as 'probably the BAS tool', masking a real intrusion using the same TTP.",
        mitigation:
          "Tag BAS hosts/accounts explicitly in an exercise ledger or run high-frequency regression checks against isolated staging twins while keeping production purple tests scheduled and formally closed.",
        example:
          "Unannounced `BAS` traffic trains analysts to auto-close recurring alerts; tag exercise accounts explicitly and schedule production purple windows.",
      },
      {
        title: "EDR Prevention Blocking Downstream Detection Verification",
        scenario:
          "When EDR blocks step 1 of an emulated chain, defenders assume downstream lateral-movement and persistence detections also work even though those later stages never executed.",
        mitigation:
          "Run both 'shields-up' prevention tests and isolated 'shields-down' telemetry tests on dedicated lab hosts so every downstream SIEM rule is verified independently.",
        example:
          "Run both `shields-up` prevention checks and isolated `shields-down` lab runs so every downstream SIEM rule executes and fires independently.",
      },
    ],
    detection: [
      {
        source: "SIEM / EDR scheduled exercise verification API",
        signal:
          "Expected detection alert firing within defined ingestion SLA (<= 90s) with accurate host, principal, and ATT&CK tag metadata during the exercise window.",
        example:
          "Query `/api/v1/alerts?after=$START_UTC` after `90s` and assert `hits >= 1` with expected host, principal, and tactic metadata.",
      },
      {
        source: "CloudTrail / IaC drift monitor",
        signal:
          "Ephemeral purple-team resources tagged `stratus-red-team` or `ExerciseId` persisting past their exercise TTL, alerting on failed teardown.",
        example:
          "Alert on any cloud resource tagged `stratus-red-team` or `ExerciseId` surviving past its TTL after a failed cleanup.",
      },
      {
        source: "VECTR longitudinal scorecard metrics",
        signal:
          "Techniques remaining in Blind Spot or Logged Only across consecutive cycles, or previously Alerted techniques regressing after agent or SIEM upgrades.",
        example:
          "Flag techniques stuck in `Blind Spot` across cycles or regressing from `Alerted` to `Logged Only` after agent upgrades.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run three Atomic Red Team tests (`T1059.001`, `T1003.001`, `T1053.005`) against an isolated Windows/Sysmon lab VM and track detection status across iterations in VECTR.",
      tools: ["Atomic Red Team", "MITRE CALDERA", "Stratus Red Team", "VECTR"],
      verificationSteps: [
        "Execute `Invoke-AtomicTest` for `T1053.005` (Scheduled Task) in the lab VM and confirm Sysmon Event 1 and Security Event 4698 reach the SIEM within 90 seconds.",
        "Mutate the invocation (e.g., PowerShell `Register-ScheduledTask` instead of `schtasks.exe`) and verify whether your Sigma rule still triggers.",
        "Simulate a mid-script failure in `purple-team-stratus-atomic.sh` (e.g., unreachable `siem.internal`) and confirm the `EXIT` trap still invokes `stratus cleanup`.",
        "Run `Invoke-AtomicTest -Cleanup` on the lab VM and confirm zero residual scheduled tasks or test artifacts remain.",
      ],
    },
    relatedIds: [56, 74, 99, 101, 102],
  },
];
