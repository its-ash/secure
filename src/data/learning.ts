/**
 * Learning-oriented companion content for the landing pages.
 *
 * Every playbook already carries attack code, hardened code, caveats and edge
 * cases. This module adds the three questions readers ask first:
 *   1. Where does this live in my codebase and how do I implement the control?
 *   2. How do I prevent the weakness, not just patch one instance of it?
 *   3. What does failure look like in the real world, and in telemetry?
 */

export interface PlaybookPart {
  label: string;
  title: string;
  detail: string;
}

export const PLAYBOOK_ANATOMY: PlaybookPart[] = [
  {
    label: "01",
    title: "Mental model",
    detail:
      "One paragraph that explains the trust boundary being crossed and why the control exists, so the technique stops being trivia and becomes a rule you can reason from.",
  },
  {
    label: "02",
    title: "Mechanics",
    detail:
      "Four or more subtopics covering the exact primitive: the parser, syscall, header, token claim, or kernel feature that decides whether exploitation works.",
  },
  {
    label: "03",
    title: "Attack or vulnerable code",
    detail:
      "A runnable snippet of the broken pattern, annotated with the line that actually loses the security property rather than a generic warning.",
  },
  {
    label: "04",
    title: "Hardened code",
    detail:
      "The same feature rewritten with the control in place, so you can diff structure against structure instead of memorizing advice.",
  },
  {
    label: "05",
    title: "Walkthrough",
    detail:
      "The reproduction sequence from setup to verified impact, including the negative test that proves the fix is real.",
  },
  {
    label: "06",
    title: "Caveats",
    detail:
      "Where the control degrades: performance trade-offs, compatibility gaps, and the operational shortcuts that quietly disable it.",
  },
  {
    label: "07",
    title: "Edge cases and bypasses",
    detail:
      "The attacker-controlled conditions that defeat a naive implementation: encoding differences, parser mismatches, race windows, and shared-resource collisions.",
  },
  {
    label: "08",
    title: "Detection signals",
    detail:
      "Where the behaviour appears in telemetry, with the source named (EDR, flow logs, audit trail, gateway) so a detection rule can be written immediately.",
  },
  {
    label: "09",
    title: "Hands-on lab",
    detail:
      "A local, free-lab exercise plus verification steps that fail loudly if the control is misconfigured, so mastery is proven rather than assumed.",
  },
];

export interface StudyStep {
  label: string;
  title: string;
  detail: string;
}

export const STUDY_LOOP: StudyStep[] = [
  {
    label: "Read",
    title: "Start with the mental model",
    detail:
      "Read only the mental model and the summary first, then predict the attack before scrolling to the code. Prediction is what turns reading into recall.",
  },
  {
    label: "Reproduce",
    title: "Break something on purpose",
    detail:
      "Run the vulnerable snippet in the lab and confirm the impact yourself. A technique you have only read about will not surface during a real review.",
  },
  {
    label: "Fix",
    title: "Apply the hardened version",
    detail:
      "Rewrite the snippet with the defensive control and re-run the exploit. If the attack still lands, the caveat list is telling you which layer you skipped.",
  },
  {
    label: "Detect",
    title: "Write the alert before you forget",
    detail:
      "Turn the detection signal into a concrete query or rule. Detection is the only part of the playbook that survives a code rewrite.",
  },
  {
    label: "Revisit",
    title: "Review on a spaced schedule",
    detail:
      "Mark the technique as mastered only after the lab verification passes, then re-read the caveats and edge cases at one week and one month.",
  },
];

export interface RoleGuide {
  role: string;
  tone: string;
  meaning: string;
  useItFor: string;
}

export const ROLE_GUIDE: RoleGuide[] = [
  {
    role: "Offensive",
    tone: "tone-offensive",
    meaning:
      "An attack or validation technique: the exact primitive an adversary uses, reproduced so you can prove whether your own system is exposed.",
    useItFor:
      "Scoping authorized tests, writing regression exploits, and validating that a defensive control actually blocks the real primitive.",
  },
  {
    role: "Defensive",
    tone: "tone-defensive",
    meaning:
      "A hardening, architectural, or preventive control that removes the class of weakness rather than one instance of it.",
    useItFor:
      "Design reviews, build pipelines, platform baselines, and writing acceptance criteria that an implementation can be tested against.",
  },
  {
    role: "Both",
    tone: "tone-both",
    meaning:
      "Dual-use auditing or detection work: the same knowledge identifies exposure and proves remediation, and often produces the detection rule.",
    useItFor:
      "Assessment tooling, threat modelling, purple-team exercises, and building detections that are validated against the offensive primitive.",
  },
];

export interface StageLearningGuide {
  stageId: number;
  threatInOneLine: string;
  implement: string[];
  prevent: string[];
  detect: string[];
  misconception: { title: string; detail: string };
}

export const STAGE_GUIDES: StageLearningGuide[] = [
  {
    stageId: 1,
    threatInOneLine:
      "Untrusted input crosses into a SQL engine, template renderer, browser, HTTP intermediary, or authorization decision.",
    implement: [
      "Bind every query through parameterized statements or a safe ORM API, never through string concatenation or identifier interpolation.",
      "Encode output per sink context (HTML body, attribute, URL, JavaScript, CSS) and sanitize rich HTML with an allowlist parser.",
      "Authorize each object and field server side on every request, keyed to the caller identity rather than to a client-supplied ID.",
      "Bind state-changing requests to an unpredictable token plus `SameSite` and `__Host-` cookie attributes, and validate `Sec-Fetch-Site`.",
    ],
    prevent: [
      "Treat input as data, never as code: the structural fix is parameterization and typed parsing, not escaping after the fact.",
      "Make authorization deny-by-default in one central middleware so a new route cannot ship unprotected by omission.",
      "Fail closed on exceptions and keep parser, proxy, and framework versions on the same normalized interpretation of a request.",
      "Add CSP, HSTS, and strict CORS allowlists as defence in depth, understanding they are secondary to correct code.",
    ],
    detect: [
      "WAF and access-log signatures for injection payloads, template syntax, and traversal sequences, correlated with 4xx and 5xx spikes.",
      "Sequential or enumerated object identifiers returning 200 for a session that does not own them (BOLA and BFLA attempts).",
      "Out-of-band callbacks to your canary domain from application servers, which is the strongest signal of blind SSRF and OAST exploitation.",
    ],
    misconception: {
      title: "Input sanitization replaces structural fixes",
      detail:
        "Escaping and blocklists are context-sensitive and routinely bypassed by encoding differences. The durable fix is to remove the interpreter from the path: parameterized queries, typed schemas, and context-aware encoders.",
    },
  },
  {
    stageId: 2,
    threatInOneLine:
      "Attacker-controlled bytes reach memory that the compiler assumed was safe, and the process loses control of its own instruction pointer or object graph.",
    implement: [
      "Compile with NX, PIE, stack canaries, Full RELRO, and Control Flow Integrity, and enforce those flags in the build system rather than in a wiki page.",
      "Replace unbounded string and memory routines with bounds-checked APIs, and prefer memory-safe languages for new parsers.",
      "Enable ARM PAC and MTE where available so pointer corruption and use-after-free become detectable faults instead of reliable primitives.",
      "Run coverage-guided fuzzing with ASan and UBSan in CI, with the discovered crashes promoted into a permanent regression corpus.",
    ],
    prevent: [
      "Reduce the attack surface: strip unused parsers, disable legacy formats, and keep untrusted parsing in the smallest possible process.",
      "Make each mitigation independently valuable, because a single info leak can defeat ASLR while RELRO and CET still contain the blast radius.",
      "Verify mitigations on the shipped artifact with `checksec`, not on the developer build, and fail the release when they regress.",
      "Treat sanitizer findings and fuzzing crashes as release blockers rather than backlog items.",
    ],
    detect: [
      "Crash telemetry clustered by stack hash, especially faults at the same allocation site that appear only after a release.",
      "Sanitizer reports and `SEGV_MTESERR` faults in kernel logs or tombstones, which indicate real memory-safety violations rather than noise.",
      "EDR alerts on RWX memory regions, unexpected `mprotect` calls, and processes spawning a shell after a network read.",
    ],
    misconception: {
      title: "ASLR makes exploitation impractical",
      detail:
        "ASLR is defeated by any address disclosure, by brute force on 32-bit targets, and by reuse of already-mapped code. It raises cost; it does not remove the bug class. CFI, CET, PAC, and memory-safe languages do.",
    },
  },
  {
    stageId: 3,
    threatInOneLine:
      "Traffic, name resolution, and routing are trusted by default, so an attacker who reaches the wire can redirect, impersonate, or tunnel without ever touching an application.",
    implement: [
      "Segment networks by data classification and enforce default-deny egress from every workload, not just inbound rules.",
      "Harden layer 2 with DHCP snooping, Dynamic ARP Inspection, IP Source Guard, and 802.1X port authentication.",
      "Deploy DNSSEC validation, response policy zones or sinkholes, registrar lock and MFA, and RPKI route origin validation for your prefixes.",
      "Publish SPF, DKIM, DMARC at `p=reject`, MTA-STS, TLS-RPT, and CAA records so mail cannot be downgraded or spoofed.",
    ],
    prevent: [
      "Assume the perimeter will be crossed: design so a compromised workstation cannot reach management planes or data stores.",
      "Authenticate and encrypt protocols rather than relying on network location as an authorization signal.",
      "Monitor control planes (BGP, DNS, DHCP) as security telemetry, since their failures look like outages until they look like breaches.",
      "Inventory every egress path, including build agents, CI runners, and vendor VPN concentrators.",
    ],
    detect: [
      "Flow logs and DNS query logs showing beaconing, long-lived low-volume connections, or lookups of newly registered domains.",
      "JA4 and JA4+ fingerprints that disagree with the claimed client, or TLS handshakes from unexpected processes.",
      "Control-plane anomalies: route announcements for your space, DHCP offers from unauthorized servers, and ARP conflicts.",
    ],
    misconception: {
      title: "The firewall is the security boundary",
      detail:
        "Most breaches move east to west over permitted paths and out through allowed egress. Identity-aware segmentation and egress filtering constrain an intruder far more than a strict north-south rule set.",
    },
  },
  {
    stageId: 4,
    threatInOneLine:
      "An attacker converts a weak credential, delegation path, or token validation gap into domain or tenant wide authority without ever exploiting a memory bug.",
    implement: [
      "Enforce a tiered administrative model with privileged access workstations, authentication silos, LAPS, and gMSAs for services.",
      "Deploy phishing-resistant FIDO2 and WebAuthn credentials, and require them for helpdesk, MFA reset, and payment workflows.",
      "Harden federation: OAuth 2.1 with PKCE, exact `redirect_uri` matching, audience validation, and issuer pinning for every token consumer.",
      "Issue short-lived workload identities through SPIFFE or cloud workload identity instead of long-lived static secrets.",
    ],
    prevent: [
      "Remove legacy authentication paths (NTLM, unsigned LDAP binds, basic auth) because they bypass every modern control you add.",
      "Lock Tier 0 attributes such as `msDS-AllowedToActOnBehalfOfOtherIdentity` and `msDS-KeyCredentialLink` to a tiny principal set.",
      "Make credential and token abuse expensive: rotate secrets automatically, shorten lifetimes, and monitor for anomalous issuance.",
      "Treat third-party support and vendor tenants as an identity path that needs the same review as an employee account.",
    ],
    detect: [
      "Kerberoasting and AS-REP patterns: RC4 ticket requests, unusual service ticket volume, and pre-authentication disabled accounts.",
      "Directory changes to delegation, ACL, and certificate template attributes, especially outside change windows.",
      "Token anomalies: missing or mismatched `aud`, `iss`, `act` claims, impossible travel, and MFA reset followed by enrollment changes.",
    ],
    misconception: {
      title: "MFA ends account takeover",
      detail:
        "MFA blocks password replay but not session cookie theft by an adversary-in-the-middle proxy, not push fatigue, and not a helpdesk agent who resets the factor. Bind sessions to devices and harden the recovery path.",
    },
  },
  {
    stageId: 5,
    threatInOneLine:
      "A host, container, or cloud identity is configured with more privilege and reach than its job requires, so one foothold becomes platform-wide.",
    implement: [
      "Apply CIS baselines with SELinux or AppArmor in enforcing mode, seccomp profiles, and auditd rules on sensitive paths.",
      "Run containers as non-root with read-only root filesystems, dropped capabilities, digest-pinned images, and no shell.",
      "Enforce admission policy with Kyverno or OPA Gatekeeper so non-compliant workloads cannot be scheduled at all.",
      "Require IMDSv2, disable long-lived instance credentials, and keep workloads off metadata endpoints and public network paths.",
    ],
    prevent: [
      "Grant least-privilege IAM with permission boundaries and organization guardrails instead of relying on review.",
      "Separate control plane, data plane, and build plane identities so a workload compromise cannot mint new privilege.",
      "Keep workload sandboxing (gVisor, Firecracker, Kata) for anything executing untrusted code, including build steps.",
      "Treat the cloud shared responsibility line as a design input: configuration and identity are yours.",
    ],
    detect: [
      "Runtime telemetry for shell spawns in distroless images, privilege escalation, and writes to system paths (Falco, Tetragon).",
      "Cloud audit events for policy changes, key creation, and role assumption from unexpected principals or regions.",
      "Admission denials and repeated image pull failures from unapproved registries, which reveal drift and shadow deployments.",
    ],
    misconception: {
      title: "The provider secures the workload",
      detail:
        "Providers secure the physical layer, hypervisor, and managed service software. Misconfigured buckets, over-broad roles, and exposed metadata endpoints are customer-owned failures and remain the leading cloud incident cause.",
    },
  },
  {
    stageId: 6,
    threatInOneLine:
      "Defects and malicious code enter through the pipeline: an unmodeled design, an unreviewed dependency, or an unsigned artifact that nobody verified before deploy.",
    implement: [
      "Threat model before implementation, then run SAST, DAST, IAST, SCA with reachability, and IaC scanning as blocking CI gates.",
      "Generate an SBOM (CycloneDX or SPDX) per build, attach VEX statements, and sign artifacts keylessly with Sigstore Cosign into Rekor.",
      "Produce SLSA build provenance from an ephemeral, hermetic CI runner and verify the attestation at admission time.",
      "Pin dependencies and actions to immutable digests, and use scoped registries with reserved namespaces to stop dependency confusion.",
    ],
    prevent: [
      "Verify signatures and provenance where the artifact is deployed, because signing without enforcement changes nothing.",
      "Give CI tokens the narrowest scope and shortest life, and keep production credentials out of build environments.",
      "Prioritize remediation by exploitability (KEV, EPSS, SSVC) rather than by raw severity count.",
      "Review maintainer and ownership changes in critical dependencies as security events, not as background noise.",
    ],
    detect: [
      "Deployments of unsigned artifacts, provenance that names an unexpected builder, or digests that differ from the approved lockfile.",
      "Secret-scanning hits and unusual outbound traffic from CI runners, which is how stolen pipeline tokens are usually spotted.",
      "Sudden dependency additions, typosquat installs, and postinstall scripts in packages that previously had none.",
    ],
    misconception: {
      title: "An SBOM is a security control",
      detail:
        "An SBOM is an inventory. It becomes a control only when it is generated automatically, correlated with reachability and exploit intelligence, and wired to a decision about shipping. Otherwise it is a document nobody reads.",
    },
  },
  {
    stageId: 7,
    threatInOneLine:
      "Cryptography is used correctly in isolation but wrongly in composition: weak modes, reused nonces, unrotated keys, or unverified peers.",
    implement: [
      "Use AEAD constructions (AES-256-GCM, XChaCha20-Poly1305) with envelope encryption and keys held in a KMS or HSM as non-exportable material.",
      "Enforce TLS 1.3 with mTLS for service-to-service traffic, certificate transparency, and OCSP stapling or short-lived certificates.",
      "Maintain a cryptographic inventory (CBOM) so every algorithm, key, and protocol has an owner, a lifetime, and a migration plan.",
      "Deploy hybrid post-quantum key exchange (ML-KEM with X25519) now, and plan ML-DSA or SLH-DSA for signature migration.",
    ],
    prevent: [
      "Never build custom crypto or invent a key derivation scheme; compose vetted primitives through a reviewed library.",
      "Rotate keys on a schedule and on incident, publish JWKS with overlapping validity, and verify `kid` selection at the consumer.",
      "Remove CBC modes, RSA key transport, and SHA-1 from the allowed set rather than deprioritizing them.",
      "Pad or bucket sensitive lengths, because encryption hides content but not message size or timing.",
    ],
    detect: [
      "TLS handshakes negotiating legacy versions or ciphers, and clients offering algorithms your policy removed.",
      "Key age, key usage anomalies, and JWKS rotation drift against the documented schedule.",
      "Spikes in decryption failures or signature verification errors, which can indicate tampering or a mis-rotated key.",
    ],
    misconception: {
      title: "Encryption protects the data",
      detail:
        "Encryption protects confidentiality only while keys, endpoints, and metadata are protected too. Harvest-now-decrypt-later also means today's captured traffic is a future plaintext problem, which is why PQC migration starts before the threat arrives.",
    },
  },
  {
    stageId: 8,
    threatInOneLine:
      "The intrusion is detectable in telemetry, but nobody is looking at the right signal, and nobody can rebuild the systems afterwards.",
    implement: [
      "Centralize high-value logs in a SIEM with per-source lag metrics, then write detections as code with tests and version control.",
      "Map coverage to MITRE ATT&CK and D3FEND so gaps are visible, and hunt with explicit hypotheses instead of dashboards.",
      "Deploy deception (decoy accounts, honeytokens, canary files) that produces high-fidelity alerts with almost no false positives.",
      "Build immutable 3-2-1-1-0 backups and prove restore time with scheduled recovery tests, not with a policy document.",
    ],
    prevent: [
      "Reduce dwell time by alerting on behaviour (credential use, lateral movement, egress) rather than on signatures alone.",
      "Tune or retire noisy rules: measure per-rule true-positive rate and time to acknowledge, since alert fatigue trains people to ignore real events.",
      "Keep at least one recovery copy offline and immutable, because ransomware operators target backups first.",
      "Prioritize patching with KEV and EPSS so remediation effort tracks real exploitation.",
    ],
    detect: [
      "Coverage gaps: ATT&CK techniques with no telemetry source at all, which no rule can compensate for.",
      "Ingestion lag and log-source silence, which is how attackers and outages both become invisible.",
      "Restore failures and backup integrity errors during drills, before an incident makes them urgent.",
    ],
    misconception: {
      title: "More logging means more detection",
      detail:
        "Volume without curation produces latency, cost, and blind spots. Detection quality comes from a small set of well-tested rules over high-fidelity sources, plus a team that measures its own false-positive rate.",
    },
  },
  {
    stageId: 9,
    threatInOneLine:
      "A model or agent treats attacker-influenced text as instructions, then acts with credentials, tools, and network reach that the text should never have controlled.",
    implement: [
      "Model threats with MITRE ATLAS, then apply instruction hierarchy, spotlighting (datamarking, interleaving), and provenance delimiters around untrusted content.",
      "Enforce authorization before retrieval so the vector store can only return documents the invoking user may read, and validate output with DLP and schema guardrails.",
      "Give every agent a unique ephemeral identity with task-scoped tokens and `act` claims, and require human confirmation bound to argument digests for irreversible actions.",
      "Sandbox agent code in gVisor or Firecracker with default-deny egress, and route all MCP tool discovery and calls through a pinned gateway.",
    ],
    prevent: [
      "Break the lethal trifecta: never combine private data access, untrusted content, and unrestricted egress in one agent context.",
      "Treat model output as untrusted input to the next system, and never concatenate tool results into a system prompt.",
      "Load models only from signed SafeTensors artifacts, and keep prompt-injection testing in CI with Garak, PyRIT, or Promptfoo.",
      "Cap tokens, tool calls, and wall-clock time per task so runaway loops cannot become denial of wallet.",
    ],
    detect: [
      "Tool-call sequences that read untrusted content and then invoke an egress-capable or state-changing tool in the same session.",
      "Agent egress attempts to metadata endpoints, internal ranges, or non-allowlisted domains, plus unusual DNS label entropy.",
      "MCP schema hash drift, duplicate tool names across servers, and memory writes carrying instructions from untrusted sessions.",
    ],
    misconception: {
      title: "A better system prompt solves prompt injection",
      detail:
        "Prompt injection is a data-versus-instruction confusion problem, and no prompt reliably separates them. Containment is architectural: least-privilege tools, pre-retrieval authorization, egress control, and human approval for irreversible actions.",
    },
  },
  {
    stageId: 10,
    threatInOneLine:
      "An operator who already has a foothold registers durable execution, hides inside trusted processes, tunnels tasking past egress controls, and steals a live session, so the compromise outlives every patch and password reset.",
    implement: [
      "Inventory autostart as a finite set of extension points (Run keys, tasks, services, WMI subscriptions, systemd, cron, identity objects) and diff every host against a version-controlled allowlist.",
      "Deploy kernel-callback and memory-scanning telemetry alongside userland hooks, and require WDAC plus the vulnerable driver blocklist so injection has no trusted signed host to borrow.",
      "Score egress by behaviour rather than destination: inter-arrival and byte-size coefficient of variation, DNS label entropy, and JA4 fingerprint versus claimed user-agent.",
      "Enforce phishing-resistant authentication strength (FIDO2/passkeys), token protection, short session lifetimes, and blocks on device-code and legacy client types.",
      "Never construct an include, require, or template path from request data; resolve through a constant map and confine file access with open_basedir and a non-executable upload directory.",
    ],
    prevent: [
      "Treat HKCU write access as equivalent to code execution at logon, and keep identity writes (certificate enrollment, federated credentials, app secrets) inside the same privileged-change process as host changes.",
      "Assume userland hooks will be removed: keep high-severity verdicts dependent on kernel callbacks, ETW Threat-Intelligence, and memory scanning.",
      "Do not rely on domain or IP reputation alone, because domain fronting and legitimate-service abuse place the controller behind a reputable provider.",
      "Require dual approval and strong identity verification for MFA factor reset and re-enrolment, since the recovery workflow is the weakest authentication path.",
      "Move uploads outside the document root without execute permission, and review framework-level view and partial selection as file inclusion.",
    ],
    detect: [
      "New autostart registrations, WMI filter-to-consumer bindings, and writes to systemd, cron, ld.so.preload, or authorized_keys outside a change window.",
      "Cross-process access with executable rights against browser or credential processes, and unbacked executable memory regions inside them.",
      "Destinations with low inter-arrival and size variance, or session cookies reused from a different IP, ASN, or user-agent than the one that authenticated.",
      "Requests carrying traversal sequences or php://, data://, and phar:// wrappers, and the web server process reading configuration or session files.",
    ],
    misconception: {
      title: "Endpoint and email controls already cover this",
      detail:
        "Controls are evaluated against known behaviour, and every technique in this stage is a legitimate feature used abnormally: the Task Scheduler, WMI, the identity provider, and the include statement all work exactly as designed. Coverage comes from baselining the legitimate mechanism and alerting on change, not from blocking the feature.",
    },
  },
];

export interface RealWorldCase {
  id: string;
  title: string;
  year: number;
  stageId: number;
  techniqueIds: number[];
  whatHappened: string;
  rootCause: string;
  lesson: string;
}

export const REAL_WORLD_CASES: RealWorldCase[] = [
  {
    id: "equifax-2017",
    title: "Equifax: unpatched Struts, invisible exfiltration",
    year: 2017,
    stageId: 1,
    techniqueIds: [17, 107],
    whatHappened:
      "Attackers exploited CVE-2017-5638 in Apache Struts 2 to run commands on a public dispute portal and moved into databases holding records for roughly 147 million people.",
    rootCause:
      "A critical patch shipped in March 2017 was never applied, and an expired TLS inspection certificate blinded outbound monitoring, so exfiltration ran undetected for weeks.",
    lesson:
      "Patch velocity is a security control, and detection depends on working inspection paths. Techniques #17 and #107 cover the injection primitive and the exploit-based prioritization that would have forced the upgrade.",
  },
  {
    id: "capital-one-2019",
    title: "Capital One: SSRF into the instance metadata service",
    year: 2019,
    stageId: 1,
    techniqueIds: [13, 74],
    whatHappened:
      "A misconfigured open-source WAF let an attacker issue crafted requests that reached the EC2 metadata endpoint, harvested role credentials, and listed and downloaded objects from S3.",
    rootCause:
      "IMDSv1 answered unauthenticated requests from the instance, the role was far broader than the workload needed, and the request path was reachable from the internet.",
    lesson:
      "SSRF becomes catastrophic only when credentials are reachable behind it. Techniques #13 and #74 show the resolve-then-validate egress pattern and IMDSv2 enforcement.",
  },
  {
    id: "moveit-2023",
    title: "MOVEit Transfer: SQL injection at internet scale",
    year: 2023,
    stageId: 1,
    techniqueIds: [1, 5],
    whatHappened:
      "CVE-2023-34362, a SQL injection in the MOVEit Transfer web application, was used by the Cl0p group to steal data from thousands of downstream organizations through a single managed file transfer product.",
    rootCause:
      "User-supplied input reached a SQL query without parameterization, in a component that sat directly on the internet and held highly sensitive bulk data.",
    lesson:
      "One parameterization bug in a shared, internet-facing file transfer service becomes a supply-chain incident. Techniques #1 and #5 are the fix and the allowlist layer around it.",
  },
  {
    id: "log4shell-2021",
    title: "Log4Shell: a logging library as remote code execution",
    year: 2021,
    stageId: 6,
    techniqueIds: [85, 88],
    whatHappened:
      "CVE-2021-44228 let a `${jndi:...}` string in any logged field trigger a remote class load, giving unauthenticated code execution inside applications that simply logged user input.",
    rootCause:
      "A transitive dependency with a dangerous lookup feature sat deep in dependency trees, and most organizations had no inventory that could answer which services shipped it.",
    lesson:
      "An SBOM turns a weekend of blind grepping into a query. Techniques #85 and #88 cover reachability-aware SCA and SBOM plus VEX generation.",
  },
  {
    id: "solarwinds-2020",
    title: "SolarWinds Orion: trusted build pipeline, hostile update",
    year: 2020,
    stageId: 6,
    techniqueIds: [89, 90],
    whatHappened:
      "Attackers compromised the Orion build environment and shipped a signed update containing the SUNBURST backdoor to roughly 18,000 customers, with a smaller set actively targeted.",
    rootCause:
      "Consumers trusted the vendor's signature as proof of safety, while the build system that produced that signature was itself compromised and unmonitored.",
    lesson:
      "Signatures prove who built an artifact, not that the builder was clean. Techniques #89 and #90 add transparency logging and SLSA provenance that name the builder and its inputs.",
  },
  {
    id: "xz-utils-2024",
    title: "XZ Utils: a patient maintainer backdoor",
    year: 2024,
    stageId: 6,
    techniqueIds: [86, 90],
    whatHappened:
      "CVE-2024-3094 hid a backdoor in liblzma 5.6.0 and 5.6.1 through obfuscated test fixtures, targeting OpenSSH through systemd linkage, and was caught by an engineer investigating a latency anomaly.",
    rootCause:
      "A long social-engineering campaign earned commit access to a critical but under-maintained project, and build scripts pulled opaque binary blobs into the release tarball.",
    lesson:
      "Dependency trust is human trust. Techniques #86 and #90 cover maintainer-change review, pinned digests, and provenance that would expose an unexpected build step.",
  },
  {
    id: "codecov-2021",
    title: "Codecov: a modified uploader harvesting CI secrets",
    year: 2021,
    stageId: 6,
    techniqueIds: [87, 89],
    whatHappened:
      "Attackers modified the Codecov Bash Uploader script so CI jobs exfiltrated environment variables, including cloud and repository tokens, for roughly two months.",
    rootCause:
      "Customers executed an unpinned, remotely fetched script in privileged CI environments with long-lived credentials available to the job.",
    lesson:
      "Anything a build executes is production code. Techniques #87 and #89 cover pinned tooling, secret scanning, and signature verification at deploy time.",
  },
  {
    id: "uber-2016",
    title: "Uber: cloud keys committed to a private repository",
    year: 2016,
    stageId: 6,
    techniqueIds: [87, 94],
    whatHappened:
      "Attackers found AWS credentials in a private GitHub repository used by engineers, used them to reach a backup datastore, and extracted records for about 57 million riders and drivers.",
    rootCause:
      "Long-lived cloud credentials were stored in source control, the role was over-privileged, and access to the backup store was not separately controlled.",
    lesson:
      "Private repositories are not secret stores. Techniques #87 and #94 cover secret scanning plus vaulted, non-exportable short-lived credentials.",
  },
  {
    id: "target-2013",
    title: "Target: vendor credentials, no segmentation",
    year: 2013,
    stageId: 3,
    techniqueIds: [51, 67],
    whatHappened:
      "Credentials stolen from an HVAC vendor's billing portal gave attackers a foothold inside the retail network, from which they reached point-of-sale systems and about 40 million card records.",
    rootCause:
      "A third-party billing connection was not segmented from payment systems, and vendor access was not scoped, monitored, or MFA-protected.",
    lesson:
      "Vendor access is an identity and a network path. Techniques #51 and #67 cover microsegmentation and continuous verification of every connected principal.",
  },
  {
    id: "notpetya-2017",
    title: "NotPetya: poisoned update channel plus lateral movement",
    year: 2017,
    stageId: 3,
    techniqueIds: [51, 106],
    whatHappened:
      "A compromised Ukrainian tax software update delivered NotPetya, which spread through EternalBlue and credential reuse, causing global damage estimated near ten billion dollars.",
    rootCause:
      "Flat internal networks, unpatched SMB, and shared administrative credentials let a single supplier update become enterprise-wide destruction.",
    lesson:
      "Containment and recovery decide the loss, not the initial access. Techniques #51 and #106 cover segmentation and tested immutable backups.",
  },
  {
    id: "mirai-2016",
    title: "Mirai: default credentials at internet scale",
    year: 2016,
    stageId: 5,
    techniqueIds: [70, 67],
    whatHappened:
      "Mirai scanned the internet for IoT devices still using factory credentials, built a botnet of hundreds of thousands of nodes, and took down major hosting and DNS providers.",
    rootCause:
      "Devices shipped with static default logins and no update path, and operators never changed them because nothing forced the change.",
    lesson:
      "Default credentials are a baseline hardening failure, not a user failure. Techniques #70 and #67 cover enforced device baselines and continuous verification of every connected endpoint.",
  },
  {
    id: "colonial-2021",
    title: "Colonial Pipeline: one VPN account without MFA",
    year: 2021,
    stageId: 4,
    techniqueIds: [58, 61, 67],
    whatHappened:
      "A single legacy VPN account with a password reused from a public breach, and no MFA, let DarkSide operators enter the IT network and force a multi-day fuel shutdown.",
    rootCause:
      "An orphaned account bypassed the organization's MFA policy, and IT to OT boundaries allowed the intrusion to disrupt operations.",
    lesson:
      "Policy exceptions are the attack path. Techniques #58, #61, and #67 cover credential abuse, legacy authentication removal, and continuous verification.",
  },
  {
    id: "23andme-2023",
    title: "23andMe: credential stuffing against genetic data",
    year: 2023,
    stageId: 4,
    techniqueIds: [62, 63],
    whatHappened:
      "Attackers reused credentials leaked elsewhere to log into roughly 6.9 million profiles, then used DNA-relatives features to expand reach into accounts they had never breached directly.",
    rootCause:
      "Password-only authentication was permitted, no MFA was enforced, and relationship features granted implicit access across accounts.",
    lesson:
      "Credential stuffing is an authentication design problem. Techniques #62 and #63 cover phishing-resistant MFA and modern authenticator policy.",
  },
  {
    id: "mgm-2023",
    title: "MGM Resorts: a helpdesk call that reset MFA",
    year: 2023,
    stageId: 4,
    techniqueIds: [62, 121],
    whatHappened:
      "Scattered Spider operators vished a helpdesk, obtained an MFA reset on an employee account, and escalated into a ransomware incident with reported impact around one hundred million dollars.",
    rootCause:
      "Identity recovery was weaker than identity login: the reset workflow could be completed by a convincing voice call with minimal verification.",
    lesson:
      "Attackers target the weakest identity workflow, which is usually recovery. Techniques #62 and #121 cover phishing-resistant factors and social-engineering-resistant verification.",
  },
  {
    id: "storm-0558-2023",
    title: "Storm-0558: forged tokens from a stolen signing key",
    year: 2023,
    stageId: 4,
    techniqueIds: [28, 64, 94],
    whatHappened:
      "A consumer account signing key was stolen, and a validation flaw accepted tokens signed with it for enterprise mailboxes, allowing access to roughly 25 organizations.",
    rootCause:
      "Token validation did not bind the signing key to the expected issuer and audience, and key material was not isolated per security boundary.",
    lesson:
      "Signature validity is not authorization. Techniques #28, #64, and #94 cover strict JWT validation, federation hardening, and non-exportable key custody.",
  },
  {
    id: "change-healthcare-2024",
    title: "Change Healthcare: remote access portal without MFA",
    year: 2024,
    stageId: 4,
    techniqueIds: [62, 67],
    whatHappened:
      "ALPHV/BlackCat entered through a remote access portal that reportedly lacked MFA, then disrupted claims processing across the United States healthcare system for months.",
    rootCause:
      "An acquired subsidiary ran a legacy remote access path outside the parent company's identity standards, and the blast radius crossed a critical service boundary.",
    lesson:
      "Acquisitions and legacy portals are identity debt. Techniques #62 and #67 cover mandatory phishing-resistant MFA and continuous reauthentication for every access path.",
  },
  {
    id: "snowflake-2024",
    title: "Snowflake customers: stolen credentials, no network policy",
    year: 2024,
    stageId: 4,
    techniqueIds: [62, 67],
    whatHappened:
      "Infostealer malware harvested credentials from employee machines, and accounts without MFA or network allowlists were used to exfiltrate large data sets from many customer tenants.",
    rootCause:
      "Single-factor authentication was still permitted on data warehouse accounts, and no source-IP or network restriction limited where a valid credential could be used.",
    lesson:
      "A valid password is not proof of a trusted device or location. Techniques #62 and #67 cover factor strength and contextual, continuous authorization.",
  },
  {
    id: "heartbleed-2014",
    title: "Heartbleed: an over-read that leaked private keys",
    year: 2014,
    stageId: 2,
    techniqueIds: [32, 45],
    whatHappened:
      "CVE-2014-0160 let a malformed heartbeat request read past the end of a buffer in OpenSSL, exposing memory that contained session keys, credentials, and TLS private keys.",
    rootCause:
      "A length field from the request was trusted without validating it against the actual buffer size, and no fuzzing or bounds-checked API caught it before release.",
    lesson:
      "One missing bounds check in a ubiquitous library redefines internet-wide risk. Techniques #32 and #45 cover safe memory APIs and fuzzing with sanitizers.",
  },
  {
    id: "speculative-execution-2018",
    title: "Spectre, Meltdown, and TEE side channels",
    year: 2018,
    stageId: 2,
    techniqueIds: [44, 43],
    whatHappened:
      "Speculative execution attacks leaked memory across privilege boundaries, and follow-on research (Foreshadow and later SGX attacks) showed enclave confidentiality is not absolute.",
    rootCause:
      "Confidential computing depends on microcode, firmware, and attestation policy being current, and measurement alone does not prove runtime integrity.",
    lesson:
      "Hardware isolation is a strong layer, not a proof. Techniques #44 and #43 cover attestation policy, TCB levels, and memory tagging as complementary controls.",
  },
  {
    id: "salt-typhoon-2024",
    title: "Salt Typhoon: control planes as the target",
    year: 2024,
    stageId: 3,
    techniqueIds: [53, 51],
    whatHappened:
      "State-linked actors were reported inside multiple telecommunications providers, in some cases reaching lawful-intercept infrastructure that sits on privileged management networks.",
    rootCause:
      "Long-dwell access to management and control planes, where conventional endpoint detection has little visibility and segmentation is often weak.",
    lesson:
      "Whoever holds the control plane holds everything beneath it. Techniques #53 and #51 cover routing security and segmentation of management networks.",
  },
  {
    id: "british-library-2023",
    title: "British Library: recovery is the hard part",
    year: 2023,
    stageId: 8,
    techniqueIds: [106, 105],
    whatHappened:
      "A Rhysida ransomware intrusion forced the library offline, and restoring catalog and reader services took months, with significant permanent loss of access to some systems.",
    rootCause:
      "Recovery depended on interconnected systems with single points of failure, and restore testing had not been exercised end to end at that scale.",
    lesson:
      "Backups are only real when a full restore has been timed. Techniques #106 and #105 cover immutable 3-2-1-1-0 backups and forensic readiness.",
  },
  {
    id: "toyota-cloud-2023",
    title: "Toyota: ten years of exposed cloud data",
    year: 2023,
    stageId: 5,
    techniqueIds: [71, 73],
    whatHappened:
      "A cloud misconfiguration left vehicle data for about 2.15 million customers publicly accessible for roughly a decade before it was discovered during an audit.",
    rootCause:
      "No continuous posture monitoring of storage and database settings, and no guardrail that prevented public exposure at creation time.",
    lesson:
      "Configuration drift is a slow, silent incident. Techniques #71 and #73 cover CSPM/DSPM detection plus organizational guardrails that block the mistake outright.",
  },
  {
    id: "circleci-2023",
    title: "CircleCI: pipeline secrets forced a global rotation",
    year: 2023,
    stageId: 7,
    techniqueIds: [94, 87],
    whatHappened:
      "A compromise of the CI platform exposed customer tokens and environment secrets, forcing thousands of organizations to rotate credentials across their supply chain.",
    rootCause:
      "Long-lived, broadly scoped secrets were stored in a third-party CI system, so a single platform breach became a multi-tenant credential incident.",
    lesson:
      "Centralized CI secrets are a concentration risk. Techniques #94 and #87 cover vaulted short-lived credentials and secret scanning to catch exposure early.",
  },
  {
    id: "echoleak-2025",
    title: "EchoLeak: zero-click exfiltration from an AI assistant",
    year: 2025,
    stageId: 9,
    techniqueIds: [110, 118, 112],
    whatHappened:
      "Researchers disclosed CVE-2025-32711, where an email containing hidden instructions caused an enterprise AI assistant to retrieve internal content and exfiltrate it through an allowed outbound request, with no user click.",
    rootCause:
      "Untrusted content, private organizational data, and outbound request capability met in a single assistant context, and output filtering did not stop the covert channel.",
    lesson:
      "This is the lethal trifecta in production. Techniques #110, #118, and #112 cover injection testing, trifecta segregation, and output guardrails.",
  },
  {
    id: "slack-ai-2024",
    title: "Slack AI: prompt injection through a rendered link",
    year: 2024,
    stageId: 9,
    techniqueIds: [110, 116],
    whatHappened:
      "Researchers demonstrated that a message crafted by an outside party could instruct a workspace AI feature to pull private channel content and encode it into an outbound URL rendered as a link preview.",
    rootCause:
      "The assistant accepted instructions from untrusted message content and had an outbound rendering path that could carry encoded data.",
    lesson:
      "Retrieval authorization is not enough if the response channel can reach the internet. Techniques #110 and #116 cover injection resistance and pre-retrieval access control.",
  },
  {
    id: "mcp-tool-poisoning-2025",
    title: "MCP tool poisoning and rug pulls",
    year: 2025,
    stageId: 9,
    techniqueIds: [120, 119],
    whatHappened:
      "Security researchers showed that hidden instructions inside MCP tool descriptions, plus silent post-approval schema changes, could make an assistant read local secrets or take unintended actions.",
    rootCause:
      "Tool definitions were trusted implicitly at install time, never hash-pinned, and the client executed whatever the server advertised at runtime.",
    lesson:
      "Tool metadata is executable policy. Technique #120 covers gateway enforcement, digest pinning, and schema validation before dispatch.",
  },
  {
    id: "arup-deepfake-2024",
    title: "Arup: a deepfake CFO on a video call",
    year: 2024,
    stageId: 9,
    techniqueIds: [121],
    whatHappened:
      "An employee in Hong Kong transferred about twenty five million dollars after a video conference in which every other participant was a synthetic recreation of executives the employee recognized.",
    rootCause:
      "Payment authorization relied on voice and video recognition, with no out-of-band verification and no dual-approval gate for a large transfer.",
    lesson:
      "Presence is no longer proof of identity. Technique #121 covers out-of-band verification, device attestation, and workflow controls that survive impersonation.",
  },
  {
    id: "scattered-spider-aitm-2024",
    title: "Scattered Spider: adversary-in-the-middle phishing and session theft",
    year: 2024,
    stageId: 10,
    techniqueIds: [125, 122],
    whatHappened:
      "A financially motivated group proxied victim logins through lookalike domains to capture live session cookies, defeated push-based MFA without any credential forgery, then registered persistence and moved to ransomware across casino and retail estates.",
    rootCause:
      "Authentication was not origin-bound, so a session captured through a reverse proxy remained valid elsewhere, and helpdesk factor resets removed MFA entirely for targeted accounts.",
    lesson:
      "Stealing a session is easier than stealing a password. Techniques #125 and #122 cover phishing-resistant authentication strength, token protection, and the autostart registrations an operator adds immediately after entry.",
  },
  {
    id: "wannacry-eternalblue-2017",
    title: "WannaCry: a worm that needed no operator",
    year: 2017,
    stageId: 10,
    techniqueIds: [123, 122],
    whatHappened:
      "Self-propagating ransomware spread across unpatched SMBv1 hosts in hours, encrypting systems in more than one hundred and fifty countries and disrupting hospitals and manufacturers.",
    rootCause:
      "A remotely exploitable SMBv1 flaw remained unpatched on internet-adjacent and flat internal networks, and no egress or behavioural control limited the worm's lateral reach.",
    lesson:
      "Tradecraft does not require a human operator. Techniques #123 and #122 cover the execution and autostart mechanisms that determine how far and how persistently an intrusion spreads.",
  },
];

export function getStageGuide(stageId: number): StageLearningGuide | undefined {
  return STAGE_GUIDES.find((guide) => guide.stageId === stageId);
}

export function getCasesForStage(stageId: number): RealWorldCase[] {
  return REAL_WORLD_CASES.filter((item) => item.stageId === stageId);
}
