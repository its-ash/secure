import type { Technique } from "@/types/curriculum";

export const stage6Techniques: Technique[] = [
  {
    id: 80,
    slug: "80-threat-modeling-dfd",
    stageId: 6,
    title: "Threat Modeling & Data Flow Diagrams (STRIDE, PASTA, DREAD)",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Mapping system components, data stores, and trust boundaries before writing code to enumerate Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege threats.",
    mentalModel:
      "Automated scanners only inspect code that already exists and cannot tell whether a feature violates business intent. Threat modeling shifts security left to the architecture layer by tracing where untrusted inputs cross trust boundaries into privileged processes or data stores. Treat every trust boundary crossing on a Data Flow Diagram (DFD) as an explicit contract that must enforce authentication, authorization, input validation, and audit logging.",
    standards: [
      "OWASP ASVS 5.0 V15.1 (Secure Coding and Architecture Documentation)",
      "OWASP Threat Modeling Manifesto",
      "NIST SSDF (SP 800-218) PW.1",
      "OWASP Top 10:2025 A06 (Insecure Design)",
      "CWE-657 (Violation of Secure Design Principles) / CWE-1053 (Missing Documentation for Design)",
    ],
    subtopics: [
      {
        title: "Data Flow Diagrams & Trust Boundaries",
        explanation:
          "DFDs decompose an architecture into external entities, processes, data stores, and data flows, then overlay trust boundaries wherever privilege levels, network zones, or tenant ownership change.",
        keyMechanism:
          "Every data flow crossing a trust boundary requires explicit threat enumeration rather than assuming upstream callers already sanitized or authorized the request.",
      },
      {
        title: "STRIDE Per-Element vs. Per-Interaction Enumeration",
        explanation:
          "STRIDE categorizes threats into Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege. Each category is the negation of one property: authentication, integrity, non-repudiation, confidentiality, availability, and authorization.",
        keyMechanism:
          "Per-element mapping: external entities get S and R; processes get all six; data stores get T, R (if they hold logs), I, and D; data flows get T, I, and D. Per-interaction (origin -> flow -> destination across a trust boundary) cuts duplicate findings compared with scoring every box in isolation.",
      },
      {
        title: "PASTA Risk-Centric Modeling & DREAD Calibration",
        explanation:
          "PASTA (Process for Attack Simulation and Threat Analysis) runs seven stages: define business objectives, define technical scope, decompose the application, analyze threats, analyze vulnerabilities, model attacks (attack trees), and analyze risk and impact. DREAD scores Damage, Reproducibility, Exploitability, Affected Users, and Discoverability.",
        keyMechanism:
          "Microsoft stopped using DREAD internally because scores vary widely across reviewers. Use PASTA attack trees with explicit preconditions, then rank with qualitative tiers, CVSS v4 for concrete bugs, or SSVC decision trees.",
      },
      {
        title: "Threat-Modeling-as-Code in Git",
        explanation:
          "Storing machine-readable threat models (YAML/JSON or Python pytm definitions) next to application code enables pull-request diff reviews whenever new endpoints, queues, or external integrations are introduced.",
        keyMechanism:
          "CI checks require an updated threat model delta when sensitive paths (auth, payments, IAM Terraform) change, preventing design documentation from rotting.",
      },
    ],
    practicalExample: {
      title: "Threat-Modeling-as-Code for a Webhook & Billing Service",
      scenario:
        "A SaaS platform adds an asynchronous Stripe/partner webhook worker that updates tenant subscription tiers. An undocumented prototype diagram hides trust boundaries, whereas a versioned threat model in Git surfaces missing signature verification, replay protection, and tenant isolation.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: "architecture-naive.yaml",
        code: `service: billing-webhook-handler
components:
  - webhook-endpoint
  - queue
  - billing-worker
  - postgres-db
notes: "Partner sends JSON event, worker updates tenant_plan table."
security_review: "Uses HTTPS so traffic is encrypted."`,
        annotation:
          "Omits trust boundaries, external entity identity, replay/tampering assumptions, and tenant authorization checks; relies solely on transport encryption.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "threat-model.yaml",
        code: `version: "1.0"
service: billing-webhook-handler
trust_boundaries:
  - id: tb-internet-ingress
    from: external-payment-provider
    to: webhook-api
  - id: tb-worker-db
    from: async-worker
    to: billing-postgres
threats:
  - id: TM-BILL-01
    stride: Spoofing
    boundary: tb-internet-ingress
    description: "Attacker forges webhook payload to upgrade tenant plan without payment."
    mitigation: "Verify HMAC-SHA256 signature header with constant-time compare and 300s timestamp window."
    verification_test: "tests/security/webhook-sig.test.ts"
  - id: TM-BILL-02
    stride: Tampering
    boundary: tb-worker-db
    description: "Replayed event IDs trigger duplicate credit grants or out-of-order state rollback."
    mitigation: "Idempotency table keyed on provider event_id with UNIQUE constraint and monotonic event_timestamp check."
    verification_test: "tests/security/webhook-replay.test.ts"
  - id: TM-BILL-03
    stride: Elevation of Privilege
    boundary: tb-worker-db
    description: "Cross-tenant plan mutation if tenant_id is trusted solely from unverified metadata."
    mitigation: "Resolve internal tenant_id exclusively from verified provider customer_id mapping in DB."
    verification_test: "tests/security/webhook-tenant-isolation.test.ts"
  - id: TM-BILL-04
    stride: Repudiation
    boundary: tb-internet-ingress
    description: "Partner disputes a plan change and no record proves which signed event caused it."
    mitigation: "Store event_id, signature digest, received_at and resulting state change in an append-only audit table."
    verification_test: "tests/security/webhook-audit-trail.test.ts"
  - id: TM-BILL-05
    stride: Denial of Service
    boundary: tb-internet-ingress
    description: "Flood of unsigned or oversized payloads starves the queue and delays real billing events."
    mitigation: "Reject unsigned bodies before enqueue, cap body at 64 KB, rate limit per source IP, dead-letter after 5 retries."
    verification_test: "tests/security/webhook-flood.test.ts"`,
        annotation:
          "Explicitly models trust boundaries, maps concrete STRIDE abuse scenarios (forgery, replay, cross-tenant mutation, repudiation, flooding) to architectural controls, and links each mitigation to an automated regression test so the model fails CI when a control disappears.",
      },
      walkthrough: [
        "Draw the DFD flows from the external webhook sender through the API gateway, message queue, and worker into PostgreSQL.",
        "Mark trust boundaries at the internet ingress and between the unprivileged parser and privileged billing database.",
        "Enumerate STRIDE threats at each boundary: Spoofing (forged webhooks), Tampering (replayed/reordered events), and Elevation of Privilege (cross-tenant metadata injection).",
        "Bind every threat mitigation to an executable security test in CI so architectural guarantees are continuously verified.",
      ],
    },
    caveats: [
      {
        title: "DREAD Scoring Subjectivity and False Precision",
        detail:
          "Averaging arbitrary 1-10 DREAD ratings often masks catastrophic single-dimension risks (for example, low discoverability hiding a trivial 10/10 RCE). Prefer qualitative risk tiers paired with concrete exploitability preconditions or SSVC decision trees.",
      },
      {
        title: "Stale Diagrams After Rapid Sprints",
        detail:
          "One-off whiteboard threat models become obsolete the moment a developer adds a new Redis cache, S3 presigned URL, or third-party MCP/API integration. Embed lightweight delta threat checks into RFC and PR templates.",
      },
      {
        title: "Checklist Fatigue on Low-Risk CRUD Flows",
        detail:
          "Running full 7-stage PASTA workshops for every minor UI endpoint wastes engineering goodwill. Reserve deep PASTA sessions for Tier-0 auth, billing, PII, and multi-tenant boundaries, and use focused 20-minute STRIDE deltas for feature PRs.",
      },
    ],
    edgeCases: [
      {
        title: "STRIDE Business Logic Blind Spots",
        scenario:
          "STRIDE focuses cleanly on technical boundary violations (spoofing, tampering) but can overlook multi-step economic or state-machine abuse such as stacking referral coupons, negative-quantity refunds, or race-condition double spends.",
        mitigation:
          "Pair STRIDE with explicit abuser-story brainstorming and state-transition invariants (for example, balance >= 0 and single-use coupon atomic state locks) during design review.",
      },
      {
        title: "Implicit Trust Across Internal Message Buses",
        scenario:
          "Teams often omit a trust boundary between an internal Kafka/SQS queue and downstream consumers, allowing a compromised upstream microservice or poison-pill message to escalate privileges across tenants.",
        mitigation:
          "Place an explicit trust boundary before every async worker, validate JSON schemas on consumption, and sign or propagate scoped caller assertions rather than trusting raw tenant IDs in queue payloads.",
      },
      {
        title: "AI and Third-Party Data Ingestion Flows",
        scenario:
          "Classic DFDs assume data stores hold passive text, missing indirect prompt injection when retrieved emails or documents enter an LLM tool-calling loop.",
        mitigation:
          "Mark external RAG stores and web scrapers as untrusted external entities on the DFD and bridge into Stage 9 MITRE ATLAS threat modeling.",
      },
    ],
    detection: [
      {
        source: "CI pipeline logs / PR metadata",
        signal:
          "PR changes files under `auth/`, `billing/`, `infra/iam/` or adds a new external integration, but `threat-model.yaml` has no diff. Fail or flag the check. Common false positive: pure refactors and dependency bumps; allow an explicit `threat-model: no-change` label with reviewer sign-off.",
      },
      {
        source: "Threat-model-as-code linter (pytm / Threagile) in CI",
        signal:
          "Count threats with `risk: high` that have no `verification_test`, or whose linked test file was deleted. Alert when the count rises or when an open high threat passes its remediation SLA.",
      },
      {
        source: "Service mesh / eBPF flow logs (Istio telemetry, Cilium Hubble)",
        signal:
          "New service-to-service or egress edges that do not exist in the DFD (for example `billing-worker -> api.thirdparty.example`). This is model drift. False positive: short-lived canary or migration jobs; tag them in the model.",
      },
      {
        source: "Application security logs mapped to threat IDs",
        signal:
          "Emit threat IDs in log events (for example `threat=TM-BILL-01 reason=bad_signature`). More than 20 signature failures per minute from one source, or any replayed `event_id`, indicates active probing of the modeled boundary.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Model a multi-tenant file-sharing service (presigned S3 uploads, async ClamAV/PDF worker, webhook notifications) in OWASP Threat Dragon or pytm, identify 6 trust-boundary threats, and commit the YAML model plus mitigation tests.",
      tools: [
        "OWASP Threat Dragon",
        "pytm (Python Threat Modeling)",
        "Threagile",
        "Microsoft Threat Modeling Tool",
      ],
      verificationSteps: [
        "Confirm every external entity, process, and data store has at least one incoming or outgoing flow and explicit trust boundary.",
        "Verify every high-risk STRIDE finding maps to a concrete control and a verifiable test case or Jira ticket.",
        "Confirm business-logic invariants (state transitions, idempotency, rate bounds) are documented alongside technical STRIDE threats.",
        "Send a forged webhook (wrong HMAC) and a replayed valid event to the lab service before and after the fixes: both must succeed before and both must be rejected after, with the linked tests turning green.",
      ],
    },
    relatedIds: [24, 26, 81, 83, 109],
  },
  {
    id: 81,
    slug: "81-sast-secure-code-review",
    stageId: 6,
    title: "Static Application Security Testing (SAST) & Secure Code Review",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Analyzing source code, abstract syntax trees, and data-flow graphs at commit time using Semgrep, CodeQL, or SonarQube alongside targeted human code review.",
    mentalModel:
      "SAST answers a reachability question at rest: can untrusted data from a source (HTTP parameter, header, file upload) flow to a dangerous sink (SQL exec, shell spawn, HTML render, path open) without passing through an approved sanitizer? Pattern-only regex grep fails on variable aliasing and multi-function hops, whereas taint-tracking AST/IR engines model propagation while human reviewers catch authorization and logic omissions that scanners cannot express.",
    standards: [
      "OWASP ASVS 5.0 V15 (Secure Coding and Architecture)",
      "NIST SSDF (SP 800-218) PW.7 / PW.8",
      "CWE-89 / CWE-78 / CWE-79 (Taint Sinks), CWE-502 (Deserialization), CWE-798 (Hard-coded Credentials)",
      "SARIF 2.1.0 Reporting Standard",
    ],
    subtopics: [
      {
        title: "Pattern Matching vs. Taint & Data-Flow Analysis",
        explanation:
          "Syntax-tree pattern rules flag dangerous APIs regardless of input origin, while taint analysis tracks untrusted variables from sources through assignments and sanitizers to sinks.",
        keyMechanism:
          "Taint tracking eliminates false positives on hardcoded constants while catching multi-line variable propagation.",
      },
      {
        title: "Custom Rule Authoring (Semgrep & CodeQL)",
        explanation:
          "Out-of-the-box rulesets miss internal frameworks, custom ORM wrappers, and organization-specific auth decorators; custom rules encode your exact architectural invariants.",
        keyMechanism:
          "A taint rule needs three parts: `pattern-sources` (for example `($REQ: Request).query`), `pattern-sanitizers` (your real validator, such as `validateAllowedColumn(...)`), and `pattern-sinks` (`db.raw($Q, ...)`). Twenty lines of rule turn a one-off review finding into a permanent CI guardrail across every repository.",
      },
      {
        title: "PR-Diff Gating vs. Full-Repo Baseline Scans",
        explanation:
          "Blocking pull requests on newly introduced high-confidence rules preserves developer velocity, while scheduled full-repo CodeQL builds uncover deep cross-file flows.",
        keyMechanism:
          "Separate fast differential PR feedback (under 2 minutes) from deep whole-program inter-procedural analysis running nightly or on release branches.",
      },
      {
        title: "Human Secure Code Review Heuristics",
        explanation:
          "Manual review focuses on what is missing rather than what is present: missing tenant ownership checks, missing transaction rollbacks, race windows, and overly broad deserialization allowlists.",
        keyMechanism:
          "Use SAST to clear mechanical sink bugs so senior reviewers spend time auditing trust boundaries, authZ middleware, and state machines.",
      },
      {
        title: "Deserialization, Hard-coded Secrets & Bytecode Targets",
        explanation:
          "Beyond injection, SAST must flag unsafe deserialization sinks (`ObjectInputStream.readObject`, `pickle.loads`, `yaml.load` without `SafeLoader`, .NET `BinaryFormatter`, `node-serialize`) and credentials embedded in source. Some engines scan compiled bytecode or binaries instead of source (SpotBugs with FindSecBugs on JVM `.class` files, Checkmarx and Veracode binary scans).",
        keyMechanism:
          "Enable CodeQL `java/unsafe-deserialization` and `py/unsafe-deserialization`, Semgrep `python.lang.security.deserialization` rules, and a dedicated secrets scanner (Gitleaks, Semgrep Secrets) on every PR. Bytecode scanners need the exact build output, so run them after `mvn package` or `gradle build`, not on raw sources.",
      },
    ],
    practicalExample: {
      title: "Finding and Fixing a Helper-Hidden ORDER BY Injection with Semgrep Taint Mode",
      scenario:
        "A naive pattern rule flags every `db.raw()` call, flooding engineers with noise while missing a real SQL injection hidden one hop away inside a helper. A taint-mode rule (sources: Express request; sanitizer: `validateAllowedColumn`; sink: `db.raw`) finds the real bug. The fix routes the sort key through that allowlist and binds the identifier with Knex `??` so no request text ever reaches SQL.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "report-service.ts",
        code: `import type { Request, Response } from "express";
import { db } from "./db";

function buildSortClause(sortCol: string): string {
  // Helper hides raw string interpolation one hop away from Express req
  return \`ORDER BY \${sortCol} DESC\`;
}

export async function exportAuditLogs(req: Request, res: Response) {
  const sortBy = String(req.query.sort ?? "created_at");
  const clause = buildSortClause(sortBy);
  // Pattern-only SAST misses req.query -> buildSortClause -> db.raw
  const rows = await db.raw(\`SELECT id, action FROM audit_logs \${clause}\`);
  res.json(rows);
}`,
        annotation:
          "Untrusted `req.query.sort` crosses a helper function (`buildSortClause`) before reaching `db.raw()`, defeating simple single-line pattern checks.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "report-service.ts",
        code: `import type { Request, Response } from "express";
import { db } from "./db";

// Public sort keys map to trusted SQL identifiers. Nothing else is accepted.
const SORT_COLUMNS = {
  created: "created_at",
  action: "action",
  actor: "actor_id",
} as const;
type SortKey = keyof typeof SORT_COLUMNS;

// Registered as the Semgrep pattern-sanitizer for the db.raw taint rule.
export function validateAllowedColumn(raw: unknown): string {
  const key = String(raw ?? "created");
  if (!Object.hasOwn(SORT_COLUMNS, key)) {
    throw new RangeError("unsupported sort column");
  }
  return SORT_COLUMNS[key as SortKey];
}

export async function exportAuditLogs(req: Request, res: Response) {
  let column: string;
  try {
    column = validateAllowedColumn(req.query.sort);
  } catch {
    return res.status(400).json({ error: "Invalid sort parameter" });
  }
  // Knex ?? binds a quoted identifier, ? binds a value. No string interpolation.
  const rows = await db.raw(
    "SELECT id, action FROM audit_logs ORDER BY ?? DESC LIMIT ?",
    [column, 1000]
  );
  return res.json(rows);
}`,
        annotation:
          "The helper that interpolated `sortCol` is gone. The request value only selects a key in a fixed map, the output is a trusted identifier, and Knex `??` identifier binding plus a `LIMIT ?` value binding keep the query structure constant. The same `validateAllowedColumn` function is the sanitizer in the Semgrep taint rule, so the rule stays quiet on this code and fires on any new path that skips it.",
      },
      walkthrough: [
        "Reproduce in the lab: `GET /export?sort=(CASE WHEN (SELECT 1)=1 THEN created_at ELSE id END)` changes row order, proving boolean-based ORDER BY injection through `buildSortClause`.",
        "Write `.semgrep/sql-taint.yaml` with `mode: taint`, sources `($REQ: Request).query|body|params`, sanitizer `validateAllowedColumn(...)`, and sink `db.raw($Q, ...)`; tag it `cwe: CWE-89`.",
        "Add fixture files annotated with `// ruleid: express-sqli-taint-db-raw` (vulnerable) and `// ok: express-sqli-taint-db-raw` (hardened) and run `semgrep --test .semgrep/` so the rule itself is regression-tested.",
        "Replace `buildSortClause` with the allowlist map and `??` binding, rerun the exploit (now `400`), and gate PRs with diff-aware `semgrep ci --sarif` uploaded to code scanning.",
      ],
    },
    caveats: [
      {
        title: "Alert Fatigue Kills Adoption",
        detail:
          "Enabling every low-confidence or style rule as a blocking PR check teaches developers to bypass CI or ignore security alerts. Gate PRs strictly on high-confidence, low-noise taint rules and triage experimental rules asynchronously.",
      },
      {
        title: "Missing Framework & Custom Wrapper Modeling",
        detail:
          "If your team wraps `fetch`, `knex`, or `child_process` inside internal utility packages, default SAST rule packs often lose track of both sources and sinks until you annotate those internal APIs.",
      },
      {
        title: "SAST Cannot Validate Runtime Configuration or Auth Logic",
        detail:
          "Static analysis rarely proves whether an endpoint enforces `tenantId === req.user.tenantId` across complex middleware chains or whether production TLS and CORS headers are configured properly.",
      },
    ],
    edgeCases: [
      {
        title: "SAST Inter-Procedural Taint Limits",
        scenario:
          "Taint engines frequently lose data-flow continuity across asynchronous event buses (Kafka/SQS), dependency-injection containers, reflection (`obj[methodName]()`), serialized database round-trips (second-order SQLi), or cross-language FFI boundaries.",
        mitigation:
          "Model cross-boundary storage and queue consumers as secondary taint sources in SAST rules, pair SAST with IAST/DAST for runtime validation, and conduct manual code reviews on async workers.",
      },
      {
        title: "Macro, Codegen, and Pre-Compilation Blind Spots",
        scenario:
          "Scanning raw templates before GraphQL/OpenAPI/Protobuf code generation or failing to build compiled targets (Java/C#/Go/Rust) causes CodeQL and bytecode analyzers to skip generated or macro-expanded sinks.",
        mitigation:
          "Run compiled-language SAST (such as CodeQL) inside the full build step after codegen completes, rather than pointing lightweight scanners at unbuilt source folders.",
      },
      {
        title: "Sanitizer Bypass via Partial Validation",
        scenario:
          "Registering a generic function like `sanitizeInput()` as a global SAST sanitizer silences legitimate alerts even when that function only escapes HTML quotes and fails to protect SQL identifiers or shell arguments.",
        mitigation:
          "Bind SAST sanitizers strictly to context-specific sink rules (HTML sanitizer only clears XSS sinks, SQL enum allowlist only clears SQL sinks).",
      },
    ],
    detection: [
      {
        source: "CI pipeline logs / SARIF in code scanning",
        signal:
          "New high-confidence findings on a PR (CWE-89, CWE-78, CWE-502, CWE-798) that are merged without a fix or a reviewed dismissal. Track mean time to remediate and alert when a critical finding stays open past SLA.",
      },
      {
        source: "Source repository diffs (suppression comments)",
        signal:
          "Rising count of `nosemgrep`, `// lgtm`, `@SuppressFBWarnings`, or `.semgrepignore` path additions per month, or suppressions added by the same author who introduced the finding. This shows the control is being bypassed rather than satisfied.",
      },
      {
        source: "CI job metadata / branch protection settings",
        signal:
          "SAST job duration drops to near zero, scans report 0 files analyzed, CodeQL build mode falls back to `none` for a compiled language, or the required status check is removed from branch protection. All mean the scanner silently stopped covering code.",
      },
      {
        source: "Runtime database / WAF logs correlated with SAST findings",
        signal:
          "SQL syntax errors or WAF SQLi hits on an endpoint that SAST marked clean (for example `ORDER BY` errors on `/export`) point to a taint gap, often a missing source or sink model for an internal wrapper.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Clone an intentionally vulnerable TypeScript or Python API (such as OWASP Juice Shop or dvna), write two custom Semgrep taint rules for an internal helper sink, and emit SARIF output into GitHub Code Scanning.",
      tools: [
        "Semgrep",
        "GitHub CodeQL",
        "SonarQube",
        "Checkmarx One / Snyk Code",
        "SpotBugs + FindSecBugs (JVM bytecode)",
      ],
      verificationSteps: [
        "Confirm custom Semgrep taint rules trigger on multi-function variable assignments and clear when an allowlist sanitizer is added.",
        "Run `semgrep --test .semgrep/` against positive (`// ruleid:`) and negative (`// ok:`) fixtures and confirm zero mismatches.",
        "Send the ORDER BY payload to the vulnerable lab build (row order changes) and to the hardened build (`400 Invalid sort parameter`).",
        "Verify SARIF results upload cleanly with CWE tags and accurate file/line spans.",
      ],
    },
    relatedIds: [2, 18, 80, 83, 87],
  },
  {
    id: 82,
    slug: "82-dast-oast-testing",
    stageId: 6,
    title: "Dynamic (DAST) & Out-of-Band Testing (OAST)",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Probing live running applications from the outside with OWASP ZAP, Nuclei, and Burp Collaborator/Interactsh to uncover runtime auth flaws, header misconfigurations, and blind out-of-band SSRF/XXE.",
    mentalModel:
      "SAST inspects blueprints; DAST attacks the built house in its live runtime environment. Because DAST operates over HTTP/WebSocket without needing source code, it catches configuration errors, reverse-proxy parsing bugs, missing security headers, and live server behavior. Pairing DAST with Out-of-Band Application Security Testing (OAST) solves blind vulnerabilities where the server never reflects an error or response body, forcing the vulnerable backend to trigger a verifiable DNS or HTTP callback to an attacker-controlled listener.",
    standards: [
      "OWASP Top 10:2025 A01 (Broken Access Control, incl. SSRF) & A02 (Security Misconfiguration)",
      "OWASP ASVS 5.0 V4 (API and Web Service) & V13 (Configuration)",
      "OWASP Testing Guide (WSTG v4.2)",
      "CWE-918 (SSRF) / CWE-611 (XXE)",
    ],
    subtopics: [
      {
        title: "API-First & Authenticated DAST Crawling",
        explanation:
          "Modern SPAs and microservices expose routes dynamically via OpenAPI/Swagger, GraphQL introspection, or Postman collections rather than static HTML anchor links.",
        keyMechanism:
          "Seed DAST scanners with OpenAPI specs plus automated OAuth/session-refresh scripts so active probes reach authenticated business endpoints instead of bouncing off login pages.",
      },
      {
        title: "Out-of-Band Application Security Testing (OAST)",
        explanation:
          "Blind SSRF, blind XXE, asynchronous command injection, and stored XSS in admin panels produce identical HTTP 200 responses regardless of payload success.",
        keyMechanism:
          "Inject unique subdomain payloads (`<corr-id>.oast.example`) and monitor authoritative DNS/HTTP/SMTP callback logs to prove execution asynchronously.",
      },
      {
        title: "Template-Driven Vulnerability Scanning (Nuclei)",
        explanation:
          "Declarative YAML templates enable rapid regression testing for known CVEs, exposed `.git`/actuator endpoints, and organization-specific misconfigurations across staging environments.",
        keyMechanism:
          "Codifying resolved pentest findings as Nuclei templates prevents old misconfigurations from recurring on new services.",
      },
      {
        title: "Staging Isolation & Safe Active Probing",
        explanation:
          "Active DAST payloads can trigger password lockouts, send thousands of transactional emails, or wipe records if pointed at production or unstubbed third-party integrations.",
        keyMechanism:
          "Run active DAST exclusively against ephemeral staging environments with mocked email/payment sinks and rate-controlled scanner profiles.",
      },
    ],
    practicalExample: {
      title: "Authenticated ZAP API Scan + Nuclei OAST Blind SSRF Verification",
      scenario:
        "An unauthenticated baseline scan only crawls the marketing homepage and returns zero findings, missing an authenticated PDF invoice generator vulnerable to blind SSRF via an internal webhook URL parameter.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "naive-dast.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail
TARGET="https://staging.example"

# Naive baseline scan: no OpenAPI schema, no auth token, no OAST listener
docker run --rm ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \\
  -t "\${TARGET}" \\
  -r zap-baseline-report.html

# Result: Crawls only public marketing HTML; skips /api/v2/invoices/render
# and reports 0 High/Critical findings despite blind SSRF.`,
        annotation:
          "Without OpenAPI/GraphQL discovery, valid bearer auth, and OAST callback correlation, DAST scanners miss authenticated API endpoints and blind out-of-band bugs.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "nuclei-blind-ssrf-oast.yaml",
        code: `id: custom-invoice-blind-ssrf-oast
info:
  name: Invoice Renderer Blind SSRF (OAST)
  author: appsec-team
  severity: high
  classification:
    cwe-id: cwe-918

http:
  - raw:
      - |
        POST /api/v2/invoices/render HTTP/1.1
        Host: {{Hostname}}
        Authorization: Bearer {{auth_token}}
        Content-Type: application/json

        {"templateUrl":"https://{{interactsh-url}}/invoice-probe"}

    matchers-condition: and
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "dns"
          - "http"
      - type: status
        status:
          - 200
          - 202`,
        annotation:
          "Uses Nuclei's `{{interactsh-url}}` OAST correlator with an authenticated session token (`-V auth_token=...`) to detect blind SSRF even when the API immediately returns `202 Accepted`.",
      },
      walkthrough: [
        "Export the staging OpenAPI 3.1 specification and obtain a short-lived test user JWT in the CI pipeline.",
        "Run OWASP ZAP Automation Framework (`zap.sh -cmd -autorun zap-af.yaml` or `zap-api-scan.py`) seeded with the OpenAPI spec and bearer token header.",
        "Execute targeted Nuclei OAST templates (`nuclei -t nuclei-blind-ssrf-oast.yaml -u https://staging.example -V auth_token=\"$TOKEN\"`) injecting unique `{{interactsh-url}}` callbacks into URL, XML, and webhook fields.",
        "Correlate DNS/HTTP hits on the Interactsh server back to the exact request ID to verify blind SSRF or XXE, then confirm zero callbacks after applying outbound domain allowlisting.",
      ],
    },
    caveats: [
      {
        title: "Destructive State Mutations During Active Scans",
        detail:
          "Active DAST fuzzing of `DELETE`, `POST /users/invite`, or billing endpoints can lock test accounts, corrupt staging databases, or spam external SaaS webhooks. Exclude destructive paths or reset ephemeral DB snapshots per run.",
      },
      {
        title: "CI Pipeline Latency",
        detail:
          "Full active DAST crawls can take 20-90 minutes, making them unsuitable for blocking developer PRs. Run fast passive/smoke DAST on preview deploys and full active scans nightly against staging.",
      },
      {
        title: "Session Expiration Mid-Scan",
        detail:
          "If a short-lived JWT expires 10 minutes into a 40-minute DAST crawl, every subsequent request fails with 401 and produces false clean reports. Configure authentication hooks that refresh tokens on 401.",
      },
    ],
    edgeCases: [
      {
        title: "Strict Egress Firewalls Masking Blind OAST Callbacks",
        scenario:
          "If the staging VPC blocks outbound internet DNS and HTTP from application pods, a blind SSRF or RCE vulnerability against internal `169.254.169.254` or internal microservices will fail to reach a public Interactsh server, causing a false negative.",
        mitigation:
          "Deploy an internal OAST listener inside an adjacent staging subnet or inspect application/VPC egress deny logs during DAST runs to spot attempted callbacks.",
      },
      {
        title: "Multi-Step Workflow and GraphQL Batching Blind Spots",
        scenario:
          "Scanners testing each endpoint independently cannot complete stateful checkout flows (create cart -> apply discount -> pay) or construct valid nested GraphQL mutations.",
        mitigation:
          "Record Playwright/HAR end-to-end user journeys as DAST crawl seeds and use specialized GraphQL security plugins or SemAST tools for workflow abuse.",
      },
      {
        title: "Anti-CSRF and One-Time Nonce Rejection",
        scenario:
          "Endpoints protected by single-use anti-CSRF tokens reject replayed fuzzer payloads with 403, silently skipping parameter injection tests.",
        mitigation:
          "Configure ZAP anti-CSRF token handlers or macro replay rules to fetch a fresh token before each mutated request.",
      },
    ],
    detection: [
      {
        source: "Reverse proxy / WAF access logs",
        signal:
          "High-rate probing across API routes with malformed URL parameters, XML DOCTYPE strings, or known OAST callback domains (such as `oast.live`, `interact.sh`, `burpcollaborator.net`) outside scheduled staging scan windows.",
      },
      {
        source: "VPC DNS resolver & egress firewall logs",
        signal:
          "Unexpected outbound DNS lookups or HTTP connections from application worker pods to high-entropy subdomains or non-allowlisted external hosts, indicating active blind SSRF/XXE or OAST callback execution.",
      },
      {
        source: "CI DAST job telemetry & scan summaries",
        signal:
          "Authenticated DAST runs reporting >20% `401`/`403` responses or fewer scanned endpoints than the OpenAPI route count, signaling expired scan tokens or broken crawler coverage.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Spin up OWASP Juice Shop or a local vulnerable SSRF API (`http://localhost:3000`) alongside a self-hosted Interactsh server, then run ZAP Automation Framework and a custom Nuclei OAST template to detect both reflected XSS and blind SSRF.",
      tools: [
        "OWASP ZAP",
        "ProjectDiscovery Nuclei",
        "Interactsh",
        "Burp Suite Collaborator",
      ],
      verificationSteps: [
        "Run the naive unauthenticated `zap-baseline.py` scan against the local lab target and confirm it misses the authenticated `/api/v2/invoices/render` endpoint.",
        "Seed ZAP Automation Framework with the OpenAPI spec and bearer token, confirming authenticated API routes appear in the site tree with zero `401` token-expiry storms.",
        "Run the Nuclei OAST template against the vulnerable build and confirm the self-hosted Interactsh listener logs both DNS and HTTP callbacks.",
        "Apply outbound domain allowlisting and private-IP blocking on the renderer, rerun the Nuclei template, and confirm the request is rejected (`400`) with zero OAST callbacks.",
      ],
    },
    relatedIds: [13, 14, 15, 30, 83],
  },
  {
    id: 83,
    slug: "83-iast-semantic-appsec",
    stageId: 6,
    title: "Interactive (IAST) & Semantic AppSec Testing (SemAST)",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Instrumenting running applications with internal bytecode/runtime sensors during QA tests (IAST) and applying LLM/semantic workflow engines (SemAST) to uncover reachable data-flow flaws and multi-tenant BOLA/IDOR bugs.",
    mentalModel:
      "SAST sees code without runtime context; DAST sees HTTP without internal execution paths. IAST bridges both by placing lightweight instrumentation inside the application runtime (JVM, CLR, Node, Python) during integration tests, observing exact tainted inputs reaching real sinks with near-zero false positives. SemAST extends testing beyond syntax into application semantics, chaining multi-step API calls as distinct user personas to discover broken object-level authorization (BOLA) and business-logic flaws.",
    standards: [
      "OWASP API Security Top 10:2023 API1 (BOLA) & API5 (BFLA)",
      "OWASP ASVS 5.0 V8 (Authorization) & V4 (API and Web Service)",
      "OWASP Top 10:2025 A01 (Broken Access Control)",
      "NIST SP 800-53 SA-11 / CWE-639 (Authorization Bypass Through User-Controlled Key)",
    ],
    subtopics: [
      {
        title: "Passive Runtime Instrumentation (IAST Agents)",
        explanation:
          "IAST hooks framework routers, ORM drivers, and crypto APIs at runtime to monitor HTTP requests alongside internal function calls and SQL/command executions.",
        keyMechanism:
          "Because the sensor observes both the incoming request and the executed sink inside the same call stack, it confirms exploitability without sending destructive fuzz payloads.",
      },
      {
        title: "Semantic AppSec Testing (SemAST) for Authorization",
        explanation:
          "Traditional scanners cannot tell whether `/api/orders/1042` belongs to Alice or Bob. SemAST ingests OpenAPI specs, code annotations, and multi-user tokens to infer ownership semantics.",
        keyMechanism:
          "Automated cross-tenant replay creates resources as User A, swaps credentials to User B, and flags any 2xx response or leaked field as BOLA/BOPLA.",
      },
      {
        title: "Coverage Telemetry & QA Integration",
        explanation:
          "IAST only evaluates code paths actually exercised by Playwright, Cypress, Postman, or manual QA test suites.",
        keyMechanism:
          "Pair IAST reports with route-coverage metrics so security teams know which sensitive endpoints were never hit during integration testing.",
      },
      {
        title: "Separating IAST (Pre-Prod) from RASP (Prod)",
        explanation:
          "IAST runs in QA/staging with deep stack-trace capture and zero inline blocking, whereas production runtime controls focus on low-overhead blocking.",
        keyMechanism:
          "Disable verbose IAST telemetry exporters before shipping production images to prevent PII leakage and memory overhead.",
      },
    ],
    practicalExample: {
      title: "Automated Cross-Tenant Semantic BOLA Check in Integration Tests",
      scenario:
        "SAST and standard DAST both pass an API because the SQL query is parameterized (`WHERE id = $1`) and returns valid JSON. A semantic multi-persona test harness exercises the workflow across two tenant tokens and exposes missing tenant scoping on the download endpoint.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "invoice-controller.ts",
        code: `import type { Request, Response } from "express";
import { db } from "./db";

// SAST passes: parameterized query ($1) has no SQL injection.
// DAST passes: returns 200 OK for valid authenticated token.
export async function getInvoice(req: Request, res: Response) {
  const invoiceId = req.params.id;
  const row = await db.oneOrNone(
    "SELECT id, tenant_id, amount_cents, pdf_key FROM invoices WHERE id = $1",
    [invoiceId]
  );
  if (!row) return res.status(404).json({ error: "Not found" });
  return res.json(row);
}`,
        annotation:
          "The query is safe against SQL injection, and the route requires authentication, yet it fails to verify `row.tenant_id === req.auth.tenantId` (BOLA / API1).",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "invoice-hardened-and-semast.test.ts",
        code: `import type { Request, Response } from "express";
import { describe, it, expect } from "vitest";
import { db } from "./db";
import { apiAs } from "./test-helpers";

// Hardened controller: scopes every lookup by verified auth.tenantId
export async function getInvoice(req: Request, res: Response) {
  const row = await db.oneOrNone(
    "SELECT id, tenant_id, amount_cents, pdf_key FROM invoices WHERE id = $1 AND tenant_id = $2",
    [req.params.id, req.auth.tenantId]
  );
  if (!row) return res.status(404).json({ error: "Not found" });
  return res.json(row);
}

describe("SemAST Cross-Tenant BOLA Suite", () => {
  it("blocks Tenant B from reading Tenant A invoice", async () => {
    const created = await apiAs("tenantA").post("/api/invoices", {
      amountCents: 4900,
    });
    expect(created.status).toBe(201);

    // Semantic cross-persona replay using Tenant B token must fail closed
    const crossRead = await apiAs("tenantB").get(
      \`/api/invoices/\${created.body.id}\`
    );
    expect([403, 404]).toContain(crossRead.status);
  });
});`,
        annotation:
          "Closes the BOLA flaw by scoping the SQL query with `AND tenant_id = $2` from the verified token context, and locks in the fix with a multi-persona SemAST differential test replaying Tenant A's resource ID as Tenant B.",
      },
      walkthrough: [
        "Instrument the staging service with an IAST agent (or OpenTelemetry security hooks) while running the integration suite.",
        "Observe that SQL queries are parameterized, clearing mechanical injection checks.",
        "Run the multi-persona SemAST harness that provisions two isolated tenants and replays every resource ID across tenant boundaries.",
        "Enforce `WHERE id = $1 AND tenant_id = $2` in the repository layer and re-run the test to confirm a 404/403 response.",
      ],
    },
    caveats: [
      {
        title: "Zero Coverage Equals Zero Findings",
        detail:
          "Unlike SAST, IAST is completely blind to dead routes, admin endpoints, or error branches that QA automation never executes. Always measure API route coverage alongside IAST results.",
      },
      {
        title: "Memory Overhead and GC Pressure in Staging",
        detail:
          "Bytecode instrumentation tracking string taint propagation across large payloads can raise latency by 10-30% and spike heap usage in load tests. Keep performance benchmarking separate from IAST runs.",
      },
      {
        title: "PII Exposure in IAST Telemetry Dashboards",
        detail:
          "Because IAST captures full HTTP headers, query parameters, and SQL values to prove taint flow, running it against copied production snapshots risks leaking customer PII into AppSec consoles.",
      },
    ],
    edgeCases: [
      {
        title: "Native C/C++ Extensions and Microservice Hops",
        scenario:
          "A Node.js or Python IAST sensor loses taint metadata when data passes through native C++ bindings, subprocesses, or across gRPC/Kafka boundaries to a second service.",
        mitigation:
          "Instrument all downstream microservices in the same staging cluster and propagate synthetic trace/taint correlation headers across service boundaries.",
      },
      {
        title: "SemAST False Negatives on Asynchronous Background Jobs",
        scenario:
          "A cross-tenant SemAST API test receives `202 Accepted` on a batch export endpoint and passes, even though the background job later emails Tenant A's CSV export to Tenant B.",
        mitigation:
          "Assert downstream side effects (queued job outputs, storage bucket keys, and mock email inboxes) in semantic tests rather than checking HTTP status codes alone.",
      },
      {
        title: "GraphQL Field-Level Authorization Gaps",
        scenario:
          "An endpoint enforces tenant ownership on the root `Order` query, yet a nested GraphQL resolver (`order.customer.internalNotes`) exposes admin-only fields.",
        mitigation:
          "Generate SemAST queries across all GraphQL fields per role (anonymous, member, admin) and assert field-level null/denial responses.",
      },
    ],
    detection: [
      {
        source: "IAST staging telemetry & route-coverage reports",
        signal:
          "Drop in exercised API route coverage below target (for example <80% of OpenAPI endpoints hit during QA) or confirmed tainted-sink stack traces on newly deployed staging builds.",
      },
      {
        source: "CI SemAST multi-persona test suite logs",
        signal:
          "Any cross-tenant replay (`tenantB` reading or mutating a `tenantA` resource ID) returning `2xx` instead of `403`/`404`, or an unreviewed skip/disable of BOLA matrix specs.",
      },
      {
        source: "Production API gateway & authorization audit logs",
        signal:
          "Sustained `403`/`404` object-enumeration bursts across sequential or UUID resource IDs from a single authenticated principal, or unexpected IAST agent headers/packages detected in production container inventories.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Attach an open-source or trial IAST agent (or custom Express/FastAPI middleware tracer) to a local multi-tenant API (`http://localhost:4000`), pair it with a two-user Playwright/Vitest BOLA matrix, and compare findings against raw SAST output.",
      tools: [
        "Contrast Assess (IAST)",
        "Burp Autorize",
        "Schemathesis",
        "Vitest / Playwright",
      ],
      verificationSteps: [
        "Run the SemAST cross-tenant test against the vulnerable controller (where SAST passes) and confirm Tenant B receives `200 OK` with Tenant A's invoice data.",
        "Add `AND tenant_id = $2` scoping, rerun the cross-tenant matrix across `GET`, `PATCH`, and `DELETE` routes, and confirm all cross-tenant requests return `403` or `404`.",
        "Verify IAST route-coverage telemetry confirms all targeted invoice endpoints were exercised and filters out unreachable SAST noise.",
        "Inspect the production Dockerfile and final image packages to verify IAST instrumentation agents and verbose telemetry flags are excluded from production builds.",
      ],
    },
    relatedIds: [24, 25, 81, 82, 84],
  },
  {
    id: 84,
    slug: "84-rasp-waf-tuning",
    stageId: 6,
    title: "Runtime Application Self-Protection (RASP) & WAF Tuning",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Inspecting and blocking live exploitation attempts at the HTTP edge (WAF) and inside the application runtime (RASP) as an emergency compensating control and zero-day safety net.",
    mentalModel:
      "A Web Application Firewall sits outside the app and guesses intent from raw HTTP bytes; RASP sits inside the application runtime and sees the parsed payload right as it hits a dangerous sink (SQL query, filesystem open, deserialization). Neither replaces fixing vulnerable code, because parser differentials let attackers smuggle payloads past an outer WAF while RASP adds defense-in-depth precisely at the sink where the app already finished parsing.",
    standards: [
      "OWASP ModSecurity Core Rule Set (CRS v4)",
      "OWASP ASVS 5.0 V4.2 (HTTP Message Structure Validation) & V13 (Configuration)",
      "PCI DSS v4.0.1 Requirement 6.4.2",
      "NIST SP 800-53 SI-7 / SC-7",
    ],
    subtopics: [
      {
        title: "WAF Anomaly Scoring & Paranoia Levels",
        explanation:
          "Modern WAFs such as Coraza and ModSecurity CRS v4 accumulate anomaly scores across matched rules and tune false-positive sensitivity via Paranoia Levels (PL1 through PL4).",
        keyMechanism:
          "Start new rulesets in detection-only mode (`SecRuleEngine DetectionOnly`), analyze baseline false positives per route, and promote to blocking with scoped exclusions rather than disabling entire rule categories globally.",
      },
      {
        title: "Virtual Patching for Emergency Zero-Day Windows",
        explanation:
          "When a critical framework CVE (such as React/Next/Spring/Struts RCE) drops faster than teams can rebuild and deploy, targeted WAF or RASP rules block the exploit vector in minutes.",
        keyMechanism:
          "Every virtual patch carries an explicit expiration date and tracking ticket so temporary edge rules do not become permanent technical debt.",
      },
      {
        title: "In-App RASP Sink Interception",
        explanation:
          "RASP hooks database drivers, `fs`, `child_process`, or XML/deserialization parsers inside the process to block payloads whose parsed AST structure alters query syntax or escapes allowed directories.",
        keyMechanism:
          "Because RASP inspects post-parse behavior inside the app, encoding tricks (UTF-16, double URL-encoding, JSON `\\u0027`) that fool perimeter WAFs are already decoded when RASP evaluates the call.",
      },
      {
        title: "Parser Parity Between Edge WAF and Backend",
        explanation:
          "If the WAF parses bodies as form-urlencoded or stops inspecting after 128 KB while the backend parses JSON or 10 MB payloads, attackers bypass the WAF completely.",
        keyMechanism:
          "Enforce strict `Content-Type` validation, reject oversized or chunked-ambiguous bodies at the edge, and match WAF body-size limits to backend limits.",
      },
    ],
    practicalExample: {
      title: "Eliminating WAF Parser Bypass & Adding Scoped Virtual Patching",
      scenario:
        "A permissive WAF only inspects `application/x-www-form-urlencoded` bodies up to 64 KB and uses a global regex exclusion that disables SQLi checks on `/api/*`, allowing attackers to smuggle SQLi or path traversal inside JSON or oversized bodies.",
      vulnerableOrAttack: {
        language: "plaintext",
        filename: "coraza-permissive.conf",
        code: `# Vulnerable Coraza/ModSecurity SecLang policy: log-only mode in prod,
# 64 KB ProcessPartial cap (padding bypass), and blanket SQLi disable on /api/
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit 65536
SecRequestBodyNoFilesLimit 65536
SecRequestBodyLimitAction ProcessPartial
SecRule REQUEST_URI "@beginsWith /api/" \\
  "id:1001,phase:1,nolog,pass,ctl:ruleRemoveById=942000-942999"`,
        annotation:
          "Leaves `SecRuleEngine` in `DetectionOnly`, uses `ProcessPartial` at 64 KB (allowing attackers to pad payloads past the inspection window), and removes the entire CRS SQLi rule group (`942000-942999`) across `/api/`.",
      },
      hardenedOrDefense: {
        language: "plaintext",
        filename: "coraza-hardened.conf",
        code: `# Hardened Coraza + OWASP CRS v4 SecLang config: blocking mode, strict 1 MB
# body rejection, JSON parser activation, scoped exclusion, and expiring virtual patch
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyNoFilesLimit 1048576
SecRequestBodyLimitAction Reject
SecAction "id:900000,phase:1,nolog,pass,t:none,setvar:tx.blocking_paranoia_level=2"
SecAction "id:900110,phase:1,nolog,pass,t:none,setvar:tx.inbound_anomaly_score_threshold=5"
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/(?:[a-z0-9.+-]+\\+)?json" \\
  "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
# Narrow exclusion: only exempt one rich-text field on one route
SecRule REQUEST_URI "@streq /api/v1/articles" \\
  "id:10010,phase:1,nolog,pass,ctl:ruleRemoveTargetById=942100;ARGS:json.bodyMarkdown"
# Temporary virtual patch tracked with explicit expiration tag
SecRule REQUEST_URI "@streq /api/v1/legacy/import" \\
  "id:10020,phase:2,deny,status:403,log,tag:'VP-2026-0041-expires-2026-12-31',chain"
  SecRule REQUEST_BODY "@rx (?:java\\.lang\\.Runtime|ProcessBuilder|__proto__)" "t:none"`,
        annotation:
          "Enforces `SecRuleEngine On` with `SecRequestBodyLimitAction Reject` (blocking padding bypasses), enables CRS v4 PL2 and JSON parsing (`ctl:requestBodyProcessor=JSON`), narrows exclusions via `ctl:ruleRemoveTargetById`, and tags the virtual patch with an expiry date.",
      },
      walkthrough: [
        "Set `SecRequestBodyLimitAction Reject` and align `SecRequestBodyLimit` to the backend's 1 MB ceiling so attackers cannot pad JSON payloads past the WAF inspection window.",
        "Activate `ctl:requestBodyProcessor=JSON` so OWASP CRS v4 rules inspect nested JSON keys instead of bypassing `application/json` requests.",
        "Replace blanket `ctl:ruleRemoveById=942000-942999` exclusions with narrow per-route, per-field `ctl:ruleRemoveTargetById` overrides.",
        "Pair the tuned WAF with an in-app RASP/ORM sink guard so post-parse anomalies are still blocked if an edge parser differential occurs.",
      ],
    },
    caveats: [
      {
        title: "RASP Breakage in Serverless and Native-Compiled Runtimes",
        detail:
          "Agent-based RASP hooks often fail in GraalVM native images, Go static binaries, Rust services, or cold-start-sensitive AWS Lambda functions, where edge WAFs or eBPF runtime controls are more practical.",
      },
      {
        title: "False Positives During Marketing Campaigns or Rich Inputs",
        detail:
          "Over-aggressive SQLi/XSS WAF rules frequently block legitimate user inputs containing SQL keywords (`SELECT`, `UNION`, apostrophes in names, or code snippets in developer forums). Always soak new paranoia levels in `DetectionOnly` against real traffic for 7-14 days.",
      },
      {
        title: "WAF Bypass via Origin IP Direct Access",
        detail:
          "If backend load balancers remain reachable directly by IPv4/IPv6 without mutual TLS or cloud security-group allowlisting restricted to the WAF/CDN ranges, attackers skip the WAF entirely.",
      },
    ],
    edgeCases: [
      {
        title: "JSON / Unicode Normalization Differentials",
        scenario:
          "A WAF checks raw HTTP text for `' OR 1=1`, while the attacker sends Unicode escape sequences (`\\u0027 OR 1=1`) or duplicate JSON keys that the backend JSON parser decodes differently than the WAF.",
        mitigation:
          "Reject duplicate JSON keys and malformed UTF-8 at the API gateway, enforce strict JSON schema validation, and rely on parameterized queries + RASP post-parse hooks.",
      },
      {
        title: "ReDoS Against Custom WAF Regexes",
        scenario:
          "Writing a poorly anchored regex virtual patch with nested quantifiers allows an attacker to spike WAF proxy CPU to 100% with a single crafted header.",
        mitigation:
          "Use RE2/linear-time regex engines (such as Coraza's Go regexp) and enforce strict PCRE backtracking limits.",
      },
      {
        title: "Chunked Transfer-Encoding and HTTP/2 Header Smuggling",
        scenario:
          "Ambiguous `Content-Length` + `Transfer-Encoding` headers or HTTP/2 downgrade mismatches cause the WAF and backend server to disagree on request boundaries.",
        mitigation:
          "Normalize HTTP/2 end-to-end or reject malformed ambiguous framing at the edge proxy before requests enter the WAF inspection pipeline.",
      },
    ],
    detection: [
      {
        source: "WAF audit logs (Coraza / ModSecurity / Cloudflare)",
        signal:
          "Sudden spikes in `403`/`413` anomaly blocks on a specific route after a ruleset bump (false-positive regression) or expired `VP-*` virtual patch tags still matching production traffic.",
      },
      {
        source: "Origin load balancer & VPC flow logs",
        signal:
          "Inbound HTTP/HTTPS connections reaching origin backends from source IPs outside the WAF/CDN egress ranges, indicating direct-to-origin WAF bypass attempts.",
      },
      {
        source: "In-app RASP / runtime security telemetry",
        signal:
          "Sink-level SQLi, path-traversal, or deserialization blocks firing inside the application runtime on requests that passed the edge WAF, pinpointing an active WAF parser differential.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Deploy Coraza WAF (or ModSecurity with OWASP CRS v4) via Docker Compose in front of a local vulnerable app (`http://localhost:8080`), test padding and JSON bypass payloads under the permissive config, then apply the hardened SecLang config.",
      tools: [
        "Coraza WAF",
        "OWASP ModSecurity CRS v4",
        "Cloudflare / AWS WAF",
        "GoTestWAF",
      ],
      verificationSteps: [
        "Send a 70 KB padded JSON SQLi payload under `coraza-permissive.conf` and confirm it reaches the backend (`200 OK`) due to `DetectionOnly` and `ProcessPartial`.",
        "Switch to `coraza-hardened.conf`, resend the padded payload (>1 MB) and a normal JSON SQLi payload, and confirm both are rejected (`413`/`403`) while benign markdown on `/api/v1/articles` succeeds.",
        "Run `gotestwaf` against the tuned local WAF and verify high true-positive block rates on SQLi/XSS/SSRF with minimal false positives on benign payloads.",
        "Attempt direct HTTP access to the backend container port from outside the WAF network and confirm firewall/network rules reject origin bypass.",
      ],
    },
    relatedIds: [20, 27, 78, 83],
  },
  {
    id: 85,
    slug: "85-sca-reachability-analysis",
    stageId: 6,
    title: "Software Composition Analysis (SCA) & Reachability Analysis",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Inventorying open-source dependencies across lockfiles and containers (via Trivy, Grype, Snyk, Dependency-Track), prioritizing actively exploited or reachable CVEs, and filtering unreachable transitive noise.",
    mentalModel:
      "Modern applications inherit 80-95% of their code from transitive dependencies, creating thousands of raw CVE alerts every quarter. A naive SCA gate that blocks builds on every High/Critical CVE grinds engineering to a halt because most vulnerable functions inside third-party packages are never imported or called by your application. Reachability analysis constructs a call graph from your application entrypoints into dependency symbols so teams fix the 5-10% of flaws that are actually reachable and exploited first.",
    standards: [
      "OWASP Top 10:2025 A03 (Software Supply Chain Failures)",
      "OWASP SCVS (Software Component Verification Standard)",
      "CISA BOD 26-04 / KEV Prioritization",
      "EPSS (Exploit Prediction Scoring System)",
    ],
    subtopics: [
      {
        title: "Direct vs. Transitive Dependency Graphs",
        explanation:
          "Lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `go.sum`, `Cargo.lock`) pin exact resolved versions across the full dependency tree, revealing hidden transitive risk.",
        keyMechanism:
          "Always scan resolved lockfiles and built artifacts rather than top-level `package.json` or `requirements.txt` manifests, which omit nested packages.",
      },
      {
        title: "Call-Graph Reachability Analysis",
        explanation:
          "Static reachability builds an inter-procedural call graph from application routes to vulnerable dependency functions to classify CVEs as Reachable, Unreachable, or Indeterminate.",
        keyMechanism:
          "Pairing reachability with CISA KEV and EPSS cuts urgent developer remediation queues by over 70% without sacrificing real risk reduction.",
      },
      {
        title: "Malicious Package & Maintainer Takeover Detection",
        explanation:
          "Traditional CVE databases lag behind active supply-chain malware campaigns (account takeovers, protestware, crypto-stealers) pushed directly to npm or PyPI.",
        keyMechanism:
          "Integrate OpenSSF Scorecard, Socket/GuardDog behavioral checks (detecting install hooks, obfuscated network calls, and sudden maintainer changes) alongside CVE feeds.",
      },
      {
        title: "License Compliance & Abandoned Package Risk",
        explanation:
          "SCA also identifies copyleft license conflicts (GPL/AGPL in proprietary SaaS distributions) and unmaintained packages lacking security patches.",
        keyMechanism:
          "Evaluate repository health (recent commits, signed releases, bus factor) before adopting new dependencies.",
      },
    ],
    practicalExample: {
      title: "Filtering Unreachable Transitive Noise & Enforcing KEV/Reachable Gates",
      scenario:
        "A team's CI fails daily because `trivy` reports 40+ High/Critical CVEs inside OS packages and unused transitive test utilities. Replacing raw severity gates with lockfile scanning, `.trivyignore` + VEX/KEV filtering, and reachability focus unblocks delivery while keeping real exploits blocked.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "naive-sca-gate.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

# Anti-pattern: Blocks every PR on ANY High/Critical CVE including dev-only
# packages, unfixable upstream issues, and unreachable transitive functions.
trivy fs \\
  --include-dev-deps \\
  --severity HIGH,CRITICAL \\
  --exit-code 1 \\
  .`,
        annotation:
          "Fails builds on unfixable upstream CVEs, `devDependencies`, and unreachable transitive functions, leading developers to bypass security gates.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "ci-sca-policy.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

VEX_FILE="./security/vex-statements.openvex.json"

# 1. Scan production lockfile libraries, skip unfixed PR noise, apply OpenVEX, emit SARIF
trivy fs \\
  --scanners vuln,secret \\
  --pkg-types library \\
  --ignore-unfixed \\
  --severity HIGH,CRITICAL \\
  --vex "\${VEX_FILE}" \\
  --format sarif --output sca-results.sarif \\
  .

# 2. Enforce hard fail on non-VEX matches that are in CISA KEV or fixed with EPSS >= 0.1
grype dir:. --only-fixed --vex "\${VEX_FILE}" -o json > grype.json
jq -e '
  [.matches[] | select(
    ((.vulnerability.knownExploited // []) | length) > 0
    or (.vulnerability.fix.state == "fixed" and (.vulnerability.epss[0].epss // 0) >= 0.1)
  )] | length == 0
' grype.json`,
        annotation:
          "Applies the same OpenVEX reachability file to both Trivy and Grype, excludes unfixable PR noise, emits SARIF for tracking, and fails hard on CISA KEV entries or fixed high-EPSS vulnerabilities.",
      },
      walkthrough: [
        "Scan lockfiles (`pnpm-lock.yaml`, `uv.lock`, `go.sum`) with `--pkg-types library` and exclude dev-only test harnesses from production gates.",
        "Run reachability analysis (e.g., Snyk, Endor Labs, or Go `govulncheck`) to verify whether vulnerable symbols are actually invoked.",
        "Document confirmed unreachable transitive CVEs in an OpenVEX file rather than blindly deleting alerts.",
        "Combine fix-available status with CISA KEV and EPSS >= 0.1 thresholds to enforce strict blocking on actively exploited packages.",
      ],
    },
    caveats: [
      {
        title: "Dynamic Dispatch Defeats Static Reachability",
        detail:
          "Java reflection, Python `importlib`, JavaScript `eval`/prototype lookups, or Spring component scanning can invoke library methods without an explicit static call edge, causing reachability tools to mark a truly exploitable CVE as unreachable.",
      },
      {
        title: "Missing Lockfiles or `latest` Tag Drift",
        detail:
          "Scanning `requirements.txt` without hashes or running `npm install` without a lockfile means CI evaluates a different dependency tree on Tuesday than it did on Monday.",
      },
      {
        title: "Unfixable Zero-Days Still Need Compensating Controls",
        detail:
          "Using `--ignore-unfixed` reduces PR blockage, but a critical zero-day with no vendor patch yet still demands immediate WAF/RASP/egress containment tracked outside the PR gate.",
      },
    ],
    edgeCases: [
      {
        title: "SCA Transitive Dependency Reachability False Positives & Distro Backports",
        scenario:
          "Scanners frequently flag a Critical CVE in a Linux distro package (Debian/Alpine OpenSSL) or a transitive library solely by upstream version string, missing that the distro vendor backported the security fix or that the vulnerable parser path is disabled at compile time.",
        mitigation:
          "Use OS-aware vulnerability databases (Trivy/Grype distro OVAL feeds) and Go `govulncheck`-style symbol reachability, plus OpenVEX attestations for verified backports.",
      },
      {
        title: "Vendored C/C++ Libraries Outside Package Managers",
        scenario:
          "Developers copy `sqlite3.c`, `zlib`, or `stb_image.h` directly into `vendor/` or statically compile them into a binary without any `package.json`, `Cargo.toml`, or `conanfile` entry.",
        mitigation:
          "Register vendored third-party directories in a manual SBOM manifest, scan binaries with ELF/DWARF symbol extractors (Syft/Binary Analysis), and track upstream releases.",
      },
      {
        title: "Runtime-Downloaded Plugins and Model Weights",
        scenario:
          "Containers appear clean at build time, then execute `pip install` or pull untrusted plugins/binaries at container startup.",
        mitigation:
          "Mount container root filesystems read-only, block runtime package-manager egress, and bundle all dependencies into the immutable signed build.",
      },
    ],
    detection: [
      {
        source: "CI SCA & reachability gate logs",
        signal:
          "New reachable or CISA KEV / high-EPSS (`>= 0.1`) vulnerabilities introduced on a PR, or unreviewed additions to `.trivyignore` / VEX files without linked reachability evidence.",
      },
      {
        source: "Continuous SBOM / SCA platform (Dependency-Track / CNAPP)",
        signal:
          "Newly disclosed CISA KEV or EPSS spike matching an already-deployed production artifact digest, triggering CISA BOD 26-04 remediation SLA alerts without waiting for the next CI run.",
      },
      {
        source: "Package-registry & behavioral supply-chain monitors (Socket / GuardDog)",
        signal:
          "Dependency PR adding a package with new `postinstall` shell scripts, obfuscated network calls, sudden maintainer transfer, or low OpenSSF Scorecard score.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run `govulncheck` (or Trivy + Grype + OpenVEX) on a local Go/Node test repository containing a vulnerable transitive dependency whose vulnerable function is unused, then add a call to that function and watch reachability change.",
      tools: [
        "Trivy",
        "Anchore Grype",
        "govulncheck",
        "OWASP Dependency-Track",
      ],
      verificationSteps: [
        "Run `naive-sca-gate.sh` against the test repo and confirm it exits non-zero on the unused transitive or dev-only dependency.",
        "Run `govulncheck ./...` (or call-graph reachability) before calling the vulnerable symbol and confirm the vulnerability is reported as present in the module graph but not called.",
        "Add a call to the vulnerable function and rerun `govulncheck ./...`, confirming it now flags a reachable call stack.",
        "Author an OpenVEX statement for the confirmed-unreachable dependency and confirm `ci-sca-policy.sh` suppresses only that CVE while still failing on fixed KEV or high-EPSS (`>= 0.1`) findings.",
      ],
    },
    relatedIds: [86, 88, 90, 107],
  },
  {
    id: 86,
    slug: "86-dependency-confusion-ci-pinning",
    stageId: 6,
    title: "Dependency Confusion, Typosquatting & CI Pinning Controls",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Preventing supply-chain code execution via private namespace reservation, lockfile integrity, immutable 40-char commit-SHA pinning for CI actions, and safe pull-request workflow isolation.",
    mentalModel:
      "Package managers and CI runners execute arbitrary code by default whenever they resolve an unpinned name or checkout untrusted code in a privileged context. An attacker does not need to breach your Git repo if they can register a higher-version public package matching your internal name (dependency confusion), trick a developer with a 1-character typo (typosquatting), mutate a `@v4` GitHub Action tag, or trigger a `pull_request_target` workflow carrying repository secrets.",
    standards: [
      "OWASP Top 10:2025 A03 (Software Supply Chain Failures)",
      "OWASP CI/CD Security Risks (CICD-SEC-3, CICD-SEC-4, CICD-SEC-8)",
      "OpenSSF Source & CI/CD Hardening Guidelines",
      "CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)",
    ],
    subtopics: [
      {
        title: "Dependency Confusion & Scoped Registry Proxies",
        explanation:
          "When package clients search both internal and public registries and pick the highest semver, claiming `@internal/auth-utils` or `corp-logger` on npm/PyPI steals build execution.",
        keyMechanism:
          "Claim internal namespaces on public registries as placeholders, route all installs through a private proxy (Artifactory/Verdaccio) with scope pinning, and disallow fallback to public registries for internal prefixes.",
      },
      {
        title: "Typosquatting, Slopsquatting & Lifecycle Script Lockdown",
        explanation:
          "Typosquatting (`reqeusts`, `lodahs`) and AI-hallucinated package names ('slopsquatting') exploit `preinstall`/`postinstall` hooks or Python `setup.py` to steal `.env` and SSH keys immediately on `npm install`.",
        keyMechanism:
          "Enforce frozen lockfiles (`npm ci`, `pnpm install --frozen-lockfile`, `uv sync --locked`) and disable lifecycle install scripts globally (`ignore-scripts=true`) except for explicitly audited packages.",
      },
      {
        title: "Immutable 40-Char SHA Pinning for CI/CD Actions",
        explanation:
          "Git tags such as `actions/checkout@v4` are mutable pointers; if a third-party action maintainer's account is compromised, an attacker can repoint `@v4` to a malicious commit stealing CI secrets.",
        keyMechanism:
          "Pin every third-party GitHub Action, reusable workflow, and base container image to its full 40-character Git commit SHA (or SHA-256 digest) with a human-readable version comment, automated via Renovate/Dependabot.",
      },
      {
        title: "Safe `pull_request_target` & Token Scoping",
        explanation:
          "Running `pull_request_target` executes in the base repository's context with write tokens and repository secrets; checking out the fork's PR head inside that workflow hands CI secrets to any external contributor.",
        keyMechanism:
          "Default `GITHUB_TOKEN` to `permissions: read-all` (or `{}`), set `persist-credentials: false` on checkout, and split untrusted PR builds from privileged artifact commenting using `workflow_run`.",
      },
    ],
    practicalExample: {
      title: "Hardening a Vulnerable GitHub Actions Workflow & npm Registry Config",
      scenario:
        "A repository's CI workflow uses `pull_request_target`, mutable `@v4` tags, default read-write `GITHUB_TOKEN`, and unpinned `npm install`, letting an external fork PR steal deployment secrets or allowing an upstream action compromise to inject backdoors.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: ".github/workflows/pr-check-vulnerable.yml",
        code: `on:
  pull_request_target: # Runs with secrets + write token in base repo context!

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 # Mutable tag; persists GITHUB_TOKEN in .git/config
        with:
          ref: \${{ github.event.pull_request.head.sha }} # Checks out attacker PR code!
      - uses: third-party/pr-linter@v2
      - run: npm install # Mutates lockfile, runs untrusted postinstall scripts
        env:
          DEPLOY_KEY: \${{ secrets.PROD_DEPLOY_KEY }}`,
        annotation:
          "Critical 'pwn request' flaw: checks out untrusted PR head inside `pull_request_target` with secrets exposed, uses mutable tags, and runs `npm install` without frozen lockfiles.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: ".github/workflows/pr-check-hardened.yml",
        code: `on:
  pull_request: # Untrusted fork PRs run isolated with read-only token & no secrets

permissions: {} # Top-level least privilege

jobs:
  test:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af # v4.1.0
        with:
          node-version: "22"
          cache: "npm"
      - run: npm ci --ignore-scripts
      - run: npm test`,
        annotation:
          "Uses unprivileged `pull_request`, drops default token permissions, pins every action to an immutable 40-char commit SHA, clears persisted git credentials, and runs `npm ci --ignore-scripts`.",
      },
      walkthrough: [
        "Switch the trigger from `pull_request_target` to `pull_request` so fork PRs cannot access repository secrets or write permissions.",
        "Set top-level `permissions: {}` and grant only `contents: read` at the job level.",
        "Pin all actions (`actions/checkout`, `actions/setup-node`) to full 40-char commit SHAs and set `persist-credentials: false`.",
        "Enforce `npm ci --ignore-scripts` (paired with `.npmrc` scoped registry pinning) so lockfiles cannot drift and install scripts cannot run.",
      ],
    },
    caveats: [
      {
        title: "SHA Pinning Must Extend to Nested Composite Actions",
        detail:
          "Pinning a top-level reusable workflow by commit SHA does not automatically pin sub-actions called inside that workflow if the upstream workflow still uses mutable `@v3` tags.",
      },
      {
        title: "Legitimate Native Addons Breaking Under `--ignore-scripts`",
        detail:
          "Packages such as `sharp`, `esbuild`, or `sqlite3` may require prebuilt binary selection or native compilation. Use pnpm v10+ `onlyBuiltDependencies` allowlists or pre-built private caches instead of enabling scripts globally.",
      },
      {
        title: "Script Injection via GitHub Expression Interpolation",
        detail:
          "Even on safe `pull_request` workflows, interpolating `${{ github.event.pull_request.title }}` or branch names directly inside `run:` shell blocks lets attackers execute shell commands. Always bind untrusted metadata through `env:` variables.",
      },
    ],
    edgeCases: [
      {
        title: "Tag Mutation vs. 40-Char SHA Pinning + `pull_request_target` Abuse",
        scenario:
          "An org enforces SHA pinning in its workflows, yet keeps a `pull_request_target` auto-labeler that runs `npm test` or executes a Makefile from the checked-out PR branch, exposing write tokens and cloud OIDC federation to external forks.",
        mitigation:
          "Never checkout `pull_request.head` inside `pull_request_target`. If fork PRs require status comments or artifact uploads, run the untrusted build under `pull_request`, upload results as an artifact, and process it safely in a separate `workflow_run` job.",
      },
      {
        title: "Slopsquatting in AI-Assisted Coding",
        scenario:
          "LLMs frequently hallucinate plausible-sounding Python or npm package names (e.g., `huggingface-cli-helper`). Attackers monitor common hallucinations and register malicious packages under those exact names.",
        mitigation:
          "Block unapproved new dependencies via PR review bots, route installs through vetted internal registry proxies with minimum release-age policies (e.g., 7-day quarantine), and verify package provenance before adding to lockfiles.",
      },
      {
        title: "PyPI `--extra-index-url` Priority Hijacking",
        scenario:
          "Using `pip install --extra-index-url https://internal.pypi/simple` still queries public PyPI in parallel and picks whichever registry holds a higher version number, re-enabling dependency confusion.",
        mitigation:
          "Use `--index-url` pointing solely to your private proxy configured with explicit package-prefix routing, never `--extra-index-url`.",
      },
    ],
    detection: [
      {
        source: "CI workflow SAST & repository audit logs (zizmor / GitHub audit log)",
        signal:
          "Pull requests modifying `.github/workflows/*.yml` to add `pull_request_target`, unpinned `@v*` action tags, missing `permissions:` blocks, or direct `${{ github.event.* }}` interpolation inside `run:` scripts.",
      },
      {
        source: "CI runner egress & process telemetry (StepSecurity Harden-Runner)",
        signal:
          "Outbound HTTP/DNS requests from a build job to unallowlisted external hosts or credential-file reads (`.git/config`, `~/.npmrc`) during `npm install` or test steps.",
      },
      {
        source: "Private package registry proxy logs (Artifactory / Verdaccio)",
        signal:
          "Upstream fallback attempts for internal package prefixes (`@internal/*`, `corp-*`) or resolution of brand-new public packages published within the quarantine window (<7 days old).",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit a local test repository containing both vulnerable and hardened GitHub Actions workflows with `zizmor` and `scorecard`, plus a local Verdaccio proxy enforcing scoped `@internal` routing and `--ignore-scripts`.",
      tools: [
        "zizmor (GitHub Actions SAST)",
        "OpenSSF Scorecard",
        "StepSecurity Harden-Runner",
        "Socket / GuardDog",
      ],
      verificationSteps: [
        "Run `zizmor` against `pr-check-vulnerable.yml` and confirm it flags `dangerous-triggers` (`pull_request_target` + head checkout), `unpinned-uses`, and `excessive-permissions`.",
        "Run `zizmor` against `pr-check-hardened.yml` and confirm zero high/critical findings for unpinned tags, expression injection, or unsafe triggers.",
        "Verify `.npmrc` routes `@internal` scopes solely to the local Verdaccio proxy (`http://localhost:4873`) without falling back to public npm.",
        "Confirm `npm ci --ignore-scripts` blocks a test package's `postinstall` script while installing locked dependencies cleanly without mutating `package-lock.json`.",
      ],
    },
    relatedIds: [85, 87, 89, 90],
  },
  {
    id: 87,
    slug: "87-iac-secrets-scanning",
    stageId: 6,
    title: "Infrastructure-as-Code (IaC) & Secrets Scanning",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Scanning Terraform, Kubernetes, and Dockerfile definitions (Checkov, Trivy, KICS) alongside Git history and pre-commit hooks (Gitleaks, TruffleHog) to block misconfigurations and credential leaks before merge.",
    mentalModel:
      "In cloud-native stacks, a single misconfigured Terraform file or leaked IAM key can compromise an entire AWS/GCP account faster than any application-layer exploit. IaC and secrets scanners enforce preventative guardrails at the developer workstation and PR boundary, catching unencrypted buckets, wildcard IAM policies, and committed tokens before infrastructure ever provisions.",
    standards: [
      "OWASP Top 10:2025 A02 (Security Misconfiguration)",
      "CIS Benchmarks (Terraform / Kubernetes / Docker)",
      "NIST SP 800-53 CM-2 & IA-5",
      "CWE-798 (Use of Hard-coded Credentials)",
    ],
    subtopics: [
      {
        title: "Policy-as-Code IaC Linting (Terraform, K8s, Helm)",
        explanation:
          "Static IaC analyzers parse HCL, YAML, and rendered Helm charts to verify encryption at rest, private networking, IMDSv2 enforcement, and non-root container specs.",
        keyMechanism:
          "Render Helm templates (`helm template`) and Terraform plan JSON (`terraform show -json`) before scanning so dynamic variables and loops are resolved accurately.",
      },
      {
        title: "Multi-Layer Secrets Detection (Pre-Commit, PR, Full History)",
        explanation:
          "Secrets scanners combine provider-specific token prefixes (`ghp_`, `AKIA`, `sk_live_`) with Shannon entropy checks and live API validity verification (TruffleHog).",
        keyMechanism:
          "Detecting a secret after it reaches a public remote or shared Git history means the secret is already compromised and must be rotated immediately, not merely deleted in a follow-up commit.",
      },
      {
        title: "Custom Organization Guardrails (OPA / Checkov YAML)",
        explanation:
          "Default CIS checks catch generic issues like `0.0.0.0/0` SSH, while custom Rego or Checkov YAML policies enforce company-specific tagging, approved KMS keys, and VPC endpoints.",
        keyMechanism:
          "Write custom Rego/Checkov rules once and fail CI across all infrastructure repositories uniformly.",
      },
      {
        title: "GitHub Push Protection & Secret Revocation Playbooks",
        explanation:
          "Platform-level push protection rejects commits containing recognized provider tokens before they ever land on the remote branch.",
        keyMechanism:
          "Pair automated push rejection with an automated alert-to-revocation workflow because committed keys may still exist in developer clones or CI caches.",
      },
    ],
    practicalExample: {
      title: "Blocking Public S3 / Wildcard IAM in Terraform & Hardcoded Secrets in Git",
      scenario:
        "An engineer opens a PR containing an S3 bucket without public-access blocks and leaves a temporary AWS access key inside a debug script later removed in a second commit of the same PR.",
      vulnerableOrAttack: {
        language: "hcl",
        filename: "infra/storage.tf",
        code: `resource "aws_s3_bucket" "exports" {
  bucket = "prod-customer-exports"
  # Missing aws_s3_bucket_public_access_block and KMS encryption
}

resource "aws_iam_policy" "worker_policy" {
  name = "export-worker"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*"] # Overly broad wildcard permission
      Resource = "*"
    }]
  })
}`,
        annotation:
          "Provisions an S3 bucket lacking public-access blocks and KMS encryption alongside a wildcard `s3:*` on `*` IAM policy.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "ci-iac-secrets-check.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

# 1. Scan full Git commit range in the PR (catches secrets removed in later PR commits)
gitleaks git --verbose --redact --log-opts="\${BASE_SHA}..\${HEAD_SHA}"

# 2. Generate resolved Terraform plan JSON using a read-only OIDC role, then scan with Trivy & Checkov
terraform init -input=false
terraform plan -lock=false -input=false -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

trivy config --severity HIGH,CRITICAL --exit-code 1 tfplan.json
checkov -f tfplan.json --check CKV_AWS_19,CKV_AWS_145,CKV2_AWS_6,CKV_AWS_289`,
        annotation:
          "Scans the entire PR commit diff with Gitleaks (`BASE_SHA..HEAD_SHA`) so reverted secrets cannot hide, generates a read-only Terraform plan JSON, and evaluates resolved resources with Trivy and Checkov (including graph check `CKV2_AWS_6` for missing S3 Public Access Blocks).",
      },
      walkthrough: [
        "Run Gitleaks across the full commit range (`BASE_SHA..HEAD_SHA`) rather than only the working tree HEAD, catching secrets deleted in follow-up commits.",
        "Generate `tfplan.json` before running Trivy and Checkov so variables, `for_each` blocks, and module defaults resolve accurately.",
        "Remediate the Terraform module by adding `aws_s3_bucket_public_access_block`, SSE-KMS encryption, and bucket-ARN-scoped least-privilege IAM actions.",
        "If any live credential was ever pushed to a remote branch, rotate/revoke it immediately before scrubbing Git history.",
      ],
    },
    caveats: [
      {
        title: "Deleting a Secret in a New Commit Does Not Remediate It",
        detail:
          "Git retains the exposed token inside previous commit objects, reflogs, and GitHub PR caches. Treat every pushed secret as permanently leaked and revoke it at the identity provider.",
      },
      {
        title: "HCL-Only Scanning Misses Module & Variable Indirection",
        detail:
          "Scanning raw `.tf` files often skips checks when `cidr_blocks = var.allowed_cidrs` or `for_each` constructs are evaluated dynamically. Scanning `tfplan.json` exposes the true resolved values.",
      },
      {
        title: "Test Fixture Credentials Triggering Noise",
        detail:
          "Unit tests for JWT parsers or OAuth mocks often contain dummy private keys that fail Gitleaks unless explicitly labeled via `.gitleaksignore` fingerprints or dedicated fake-fixture markers.",
      },
    ],
    edgeCases: [
      {
        title: "Obfuscated or Split Secrets Evading Regex Scanners",
        scenario:
          "Developers construct credentials by concatenating substrings, base64-encoding JSON service accounts, or storing `.env` files inside unparsed Terraform `file()` blobs.",
        mitigation:
          "Combine regex + entropy scanning (Gitleaks/TruffleHog), block `.env` and `*.pem`/`*.p12` extensions via `.gitignore` and pre-commit hooks, and replace static keys entirely with cloud OIDC workload federation.",
      },
      {
        title: "Terraform State File (`terraform.tfstate`) Exposure",
        scenario:
          "Even when `.tf` files contain zero hardcoded secrets, `terraform.tfstate` stores generated RDS passwords, TLS private keys, and API tokens in plaintext JSON.",
        mitigation:
          "Never commit `*.tfstate*` to Git, store remote state in encrypted S3/GCS buckets with strict IAM + bucket policies, and use ephemeral/write-only attributes (`ephemeral` blocks in modern Terraform) where supported.",
      },
      {
        title: "Cross-Resource Toxic Combinations Missed by Single-Check Linters",
        scenario:
          "Each resource passes isolated rules (VM has valid tags, IAM role is separate), yet together they attach an admin instance profile to an internet-facing subnet.",
        mitigation:
          "Evaluate graph-based policies across `tfplan.json` (OPA Rego / Checkov graph checks) and pair pre-deploy IaC checks with runtime CSPM/CNAPP attack-path analysis.",
      },
    ],
    detection: [
      {
        source: "Git platform push protection & secret scanning logs",
        signal:
          "Blocked push attempts containing recognized credential prefixes (`AKIA`, `ghp_`, `sk_live_`), bypass approvals on push protection, or verified live secrets detected in newly pushed commits.",
      },
      {
        source: "CI pipeline IaC & secrets gate telemetry",
        signal:
          "PRs introducing high/critical `trivy config` or Checkov failures, or unapproved additions to `.gitleaksignore` and inline `# checkov:skip=` comments.",
      },
      {
        source: "Cloud audit logs (CloudTrail / GCP Audit) & CSPM drift alerts",
        signal:
          "Out-of-band console modifications disabling S3 Public Access Blocks or KMS encryption outside Terraform CI roles, or API calls using an access key flagged by secret scanning.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure `pre-commit` with Gitleaks and Checkov on a local Terraform + Kubernetes lab repo (using LocalStack or synthetic `tfplan.json`), intentionally introduce `infra/storage.tf` and a reverted commit containing a fake AWS token pattern, then harden both.",
      tools: [
        "Gitleaks",
        "TruffleHog",
        "Checkov",
        "Trivy Config",
      ],
      verificationSteps: [
        "Commit a synthetic test secret, delete it in a second commit, and confirm `gitleaks git --log-opts=\"HEAD~2..HEAD\"` still catches the leaked credential in history.",
        "Run `trivy config` and `checkov` against `infra/storage.tf` (or its rendered `tfplan.json`) and confirm they fail on missing SSE-KMS (`CKV_AWS_145`), missing Public Access Block (`CKV2_AWS_6`), and wildcard IAM (`CKV_AWS_289`).",
        "Add `aws_s3_bucket_public_access_block`, `aws_s3_bucket_server_side_encryption_configuration` (`aws:kms`), and bucket-ARN-scoped IAM actions, then confirm Trivy and Checkov pass with exit code `0`.",
        "Confirm `.gitleaks.toml` allowlists only verified fake unit-test fixtures by exact commit and fingerprint, never whole directories.",
      ],
    },
    relatedIds: [71, 73, 86, 94],
  },
  {
    id: 88,
    slug: "88-sbom-vex-attestations",
    stageId: 6,
    title: "SBOM Generation (CycloneDX / SPDX) & VEX Attestations",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Producing machine-readable Software Bills of Materials (CycloneDX, SPDX) at build time for rapid zero-day asset triage, paired with VEX statements declaring whether a CVE actually affects the product.",
    mentalModel:
      "When the next Log4Shell or XZ-level supply-chain crisis hits, organizations without SBOMs spend days manually grepping repos to learn whether they ship the affected library. An SBOM acts as the software ingredient label; VEX (Vulnerability Exploitability eXchange) acts as the medical chart explaining whether an ingredient present in the label is actually exploitable in your shipped artifact. Generating both during CI turns chaotic emergency audits into instant database queries.",
    standards: [
      "CycloneDX 1.6 (ECMA-424) / SPDX 3.0.1 (ISO/IEC 5962 lineage)",
      "OpenVEX v0.2.0 / CSAF 2.0 VEX Profiles",
      "NTIA Minimum Elements for an SBOM",
      "US Executive Order 14028 / CISA SBOM Guidance",
    ],
    subtopics: [
      {
        title: "CycloneDX vs. SPDX Formats & Package URLs (PURL)",
        explanation:
          "CycloneDX excels at security/AppSec metadata (vulnerabilities, VEX, CBOM, ML-BOM), while SPDX emphasizes licensing and ISO supply-chain provenance; both rely on canonical Package URLs (`pkg:npm/...`, `pkg:oci/...`).",
        keyMechanism:
          "Standardized PURLs and component SHA-256 hashes allow tools like OWASP Dependency-Track to match new CVEs deterministically without ambiguity.",
      },
      {
        title: "Build-Time vs. Container-Layer SBOM Capture",
        explanation:
          "Scanning only a final distroless container image misses build tools or statically linked C/Go symbols stripped during compilation unless captured during the build itself.",
        keyMechanism:
          "Generate language SBOMs from resolved lockfiles during build, merge OS-layer metadata from the final container image, and attach the combined SBOM as an OCI attestation.",
      },
      {
        title: "VEX (Vulnerability Exploitability eXchange)",
        explanation:
          "VEX lets maintainers and vendors publish machine-readable verdicts (`not_affected`, `affected`, `fixed`, `under_investigation`) with standardized justifications (`vulnerable_code_not_present`, `inline_mitigations_already_exist`).",
        keyMechanism:
          "Consuming VEX inside Trivy, Grype, or Dependency-Track suppresses confirmed non-exploitable CVEs automatically across downstream customers and security dashboards.",
      },
      {
        title: "Continuous SBOM Ingestion & Zero-Day Triage",
        explanation:
          "Static SBOM files sitting in Git releases are useless during an incident unless indexed into a searchable inventory linked to production deployments.",
        keyMechanism:
          "Push every release SBOM into Dependency-Track or a CNAPP inventory so querying `pkg:golang/golang.org/x/crypto` returns every affected service in seconds.",
      },
    ],
    practicalExample: {
      title: "Generating a CycloneDX SBOM & OpenVEX Attestation for a Container Release",
      scenario:
        "A security scanner flags a critical CVE in an upstream library inside a service's SBOM, causing enterprise customers to block deployment. The engineering team generates a complete CycloneDX SBOM with Syft and publishes a signed OpenVEX statement proving the vulnerable code path is never compiled or executed.",
      vulnerableOrAttack: {
        language: "json",
        filename: "incomplete-sbom.json",
        code: `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "components": [
    {
      "name": "parser-lib",
      "version": "2.1.0"
    }
  ]
}`,
        annotation:
          "Fails NTIA minimum elements for `billing-api`: omits supplier, component SHA-256 hashes, canonical `purl`, dependency relationship graph, and any VEX exploitability verdict for `parser-lib`.",
      },
      hardenedOrDefense: {
        language: "json",
        filename: "release.openvex.json",
        code: `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://security.example/vex/2026-0091",
  "author": "Product Security <security@security.example>",
  "timestamp": "2026-10-14T18:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {
        "name": "CVE-2026-31337"
      },
      "products": [
        {
          "@id": "pkg:oci/billing-api@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
          "subcomponents": [
            {
              "@id": "pkg:npm/parser-lib@2.1.0"
            }
          ]
        }
      ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "billing-api embeds transitive parser-lib v2.1.0 solely for schema validation; the affected XML DTD module is disabled at build time and unreachable."
    }
  ]
}`,
        annotation:
          "Pairs a digest-pinned `pkg:oci/billing-api@sha256:...` product reference and exact `subcomponents` PURL (`pkg:npm/parser-lib@2.1.0`) with a standards-compliant OpenVEX v0.2.0 `not_affected` verdict and machine-readable justification.",
      },
      walkthrough: [
        "Generate a full CycloneDX 1.6 SBOM from the built container digest using `syft oci-dir:... -o cyclonedx-json=sbom.cdx.json` so PURLs, hashes, and relationships are captured.",
        "Upload `sbom.cdx.json` to OWASP Dependency-Track (or attach it to the OCI registry via `cosign attest --type cyclonedx`).",
        "Investigate flagged CVEs via reachability analysis; if confirmed unreachable, issue an OpenVEX statement bound to the exact artifact SHA-256 digest.",
        "Sign the OpenVEX document and pass `--vex release.openvex.json` into Trivy/Grype to suppress false-positive noise deterministically.",
      ],
    },
    caveats: [
      {
        title: "Stale VEX Statements Outliving Code Changes",
        detail:
          "If a VEX document is bound to a mutable tag (`:latest`) or reused across releases, a future developer might call the previously unused function while the VEX file still falsely claims `not_affected`. Always bind VEX statements to immutable SHA-256 digests and re-verify on every release.",
      },
      {
        title: "Build-Time vs. Runtime Image Drift",
        detail:
          "Generating an SBOM from source code before `Dockerfile` assembly misses OS packages (`libc`, `ca-certificates`, `curl`), whereas scanning only a stripped Go/Rust binary misses build-time dependencies unless build metadata is retained.",
      },
      {
        title: "Self-Attested VEX Trust Limits",
        detail:
          "Downstream consumers must verify that a VEX statement is cryptographically signed by an authorized security/release identity and evaluate whether the justification matches independent reachability evidence.",
      },
    ],
    edgeCases: [
      {
        title: "Stripped Static Binaries and Vendored C Code",
        scenario:
          "A multi-stage Dockerfile compiles a C++ or Go binary with `-s -w` symbol stripping and copies only the static binary into `FROM scratch`, causing post-build SBOM scanners to miss embedded C libraries.",
        mitigation:
          "Generate the source/dependency SBOM during the builder stage before stripping symbols, merge it with the runtime base-layer SBOM, and preserve Go buildinfo (`debug.BuildInfo`).",
      },
      {
        title: "SBOM Bloat from Unpruned Dev and Build Dependencies",
        scenario:
          "Including `devDependencies`, Jest, Storybook, or compiler toolchains inside the shipped SBOM causes vulnerability dashboards to alert on hundreds of packages never deployed to production.",
        mitigation:
          "Annotate component `scope` (`required` vs `excluded`/`optional`) or generate production-only SBOMs from the pruned deployment artifact.",
      },
      {
        title: "PURL Naming Mismatches Across Ecosystems",
        scenario:
          "Subtle differences between CPEs, PyPI underscores vs hyphens (`my_pkg` vs `my-pkg`), or Go module subpaths cause vulnerability matchers to miss CVEs in valid SBOMs.",
        mitigation:
          "Use canonical PURL normalization tools (Syft/cdxgen) and validate matching against Dependency-Track or OSV.dev feeds.",
      },
    ],
    detection: [
      {
        source: "SBOM inventory & Dependency-Track alert webhooks",
        signal:
          "Newly published high/critical CVEs matching active production PURLs, or release artifacts ingested with missing `purl`, missing SHA-256 hashes, or zero `dependencies` graph entries.",
      },
      {
        source: "OCI registry & Kubernetes admission logs",
        signal:
          "Production container deployments lacking a signed CycloneDX/SPDX SBOM attestation (`cosign attest --type cyclonedx`) attached to the deployed `@sha256:` digest.",
      },
      {
        source: "CI VEX validation & drift checks",
        signal:
          "OpenVEX `not_affected` statements referencing mutable image tags (`:latest`) or expired release digests, or unsigned VEX files modified without AppSec CODEOWNERS approval.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Use `syft` to generate a CycloneDX JSON SBOM for a locally built multi-stage container image, ingest it into a local OWASP Dependency-Track instance (or scan with `grype`), and author an OpenVEX statement suppressing one verified-unreachable CVE.",
      tools: [
        "Anchore Syft",
        "cdxgen (CycloneDX Generator)",
        "OWASP Dependency-Track",
        "vexctl / OpenVEX",
      ],
      verificationSteps: [
        "Validate `incomplete-sbom.json` with `cyclonedx validate` and `grype sbom:./incomplete-sbom.json`, confirming missing `purl`/metadata degrades accurate vulnerability matching.",
        "Generate a full CycloneDX 1.6 SBOM via `syft` on the built OCI image, run `cyclonedx validate --input-file sbom.cdx.json`, and verify components include valid `purl` and hash fields.",
        "Run `grype sbom:./sbom.cdx.json` and confirm expected CVEs appear in `matches`.",
        "Rerun `grype sbom:./sbom.cdx.json --vex release.openvex.json -o json` and confirm only the targeted CVE on the exact digest + subcomponent moves into `ignoredMatches`.",
      ],
    },
    relatedIds: [75, 85, 89, 95],
  },
  {
    id: 89,
    slug: "89-sigstore-keyless-signing",
    stageId: 6,
    title: "Keyless Artifact Signing & Transparency Logs (Sigstore Cosign, Fulcio, Rekor)",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Signing container images, binaries, and attestations by immutable digest using short-lived OIDC-issued Fulcio certificates and tamper-evident Rekor transparency logs, enforced by strict deploy-time verification.",
    mentalModel:
      "Traditional GPG/RSA artifact signing fails in CI/CD because long-lived private signing keys stored in CI secrets eventually leak, expire awkwardly, or lack binding to which workflow actually produced the build. Sigstore eliminates persistent signing keys: the CI runner exchanges its short-lived OIDC token (from GitHub/GitLab/GCP) at Fulcio for a 10-minute ephemeral X.509 certificate, signs the artifact's SHA-256 digest, and records the timestamped event in the public/private Rekor transparency log. Deploy-time verification proves both WHO signed it (exact OIDC subject + issuer) and WHEN (within the certificate's 10-minute validity window via Rekor inclusion proof).",
    standards: [
      "Sigstore Architecture (Cosign, Fulcio, Rekor)",
      "NIST SP 800-204D (CI/CD Supply Chain Security)",
      "SLSA v1.0 Artifact Integrity",
      "CWE-347 (Improper Verification of Cryptographic Signature)",
    ],
    subtopics: [
      {
        title: "Ephemeral Keys & Fulcio OIDC Certificates",
        explanation:
          "Cosign generates an ephemeral ECDSA keypair in memory, proves CI workload identity using an OIDC JWT (`token.actions.githubusercontent.com`), receives a short-lived Fulcio certificate embedding workflow claims, and discards the private key immediately after signing.",
        keyMechanism:
          "Zero long-lived signing secrets exist in CI variables or KMS for attackers to exfiltrate.",
      },
      {
        title: "Rekor Transparency Log & Signed Entry Timestamps",
        explanation:
          "Because Fulcio certificates expire in ~10 minutes, verifiers need cryptographic proof that the signature was created while that ephemeral certificate was still valid.",
        keyMechanism:
          "Rekor's append-only Merkle tree issues a Signed Entry Timestamp (SET) / inclusion proof, providing non-repudiation and public auditability of every signed release.",
      },
      {
        title: "Digest-Pinned Signing & In-Toto Attestations",
        explanation:
          "Signing a mutable `:v1.2` tag lets an attacker swap the underlying manifest; signing the immutable `@sha256:...` digest binds the signature and attached SBOM/SLSA attestations to exact image bytes.",
        keyMechanism:
          "Always capture the push digest (`DIGEST=$(docker buildx build ...)`), sign `@$DIGEST`, and admit only `@sha256:` digests in Kubernetes.",
      },
      {
        title: "Strict Identity & Issuer Policy Verification",
        explanation:
          "A valid Sigstore signature only proves *someone* with an OIDC account signed the image unless the verifier pins both the expected identity SAN and the OIDC issuer.",
        keyMechanism:
          "Admission controllers (Kyverno/Policy Controller) must assert exact `--certificate-identity` (or tight `--certificate-identity-regexp`) AND `--certificate-oidc-issuer`.",
      },
    ],
    practicalExample: {
      title: "Keyless Signing in CI & Preventing OIDC Issuer Spoofing at Verification",
      scenario:
        "A team adopts `cosign sign` in GitHub Actions, but their deployment script runs `cosign verify` with a loose identity regex or omits `--certificate-oidc-issuer`. An attacker signs a trojanized image using their own GitHub fork or a spoofed custom OIDC issuer and passes verification.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "verify-weak.sh",
        code: `#!/usr/bin/env bash
# VULNERABLE:
# 1. Verifies mutable tag ':latest' instead of @sha256 digest (TOCTOU swap)
# 2. Wildcard OIDC issuer + unanchored identity regex lets ANY fork/issuer pass!
cosign verify \\
  --certificate-oidc-issuer-regexp=".*" \\
  --certificate-identity-regexp=".*acme-app.*" \\
  ghcr.io/acme/billing-api:latest`,
        annotation:
          "Defeats Cosign v2+ issuer enforcement with `--certificate-oidc-issuer-regexp=\".*\"`, uses an unanchored substring regex (`.*acme-app.*`) that matches attacker forks like `evil/acme-app`, and verifies a mutable `:latest` tag.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "sign-and-verify-strict.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

IMAGE_DIGEST="ghcr.io/acme/billing-api@sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
WORKFLOW_ID="https://github.com/acme/billing-api/.github/workflows/release.yml@refs/tags/v2.4.1"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

# In GitHub Actions (requires id-token: write): keyless sign + attach SBOM attestation
cosign sign --yes "\${IMAGE_DIGEST}"
cosign attest --yes --predicate sbom.cdx.json --type cyclonedx "\${IMAGE_DIGEST}"

# At deploy/admission time: pin exact workflow identity, exact OIDC issuer, and digest
cosign verify \\
  --certificate-identity="\${WORKFLOW_ID}" \\
  --certificate-oidc-issuer="\${OIDC_ISSUER}" \\
  "\${IMAGE_DIGEST}"
cosign verify-attestation --type cyclonedx \\
  --certificate-identity="\${WORKFLOW_ID}" \\
  --certificate-oidc-issuer="\${OIDC_ISSUER}" \\
  "\${IMAGE_DIGEST}" > /dev/null`,
        annotation:
          "Signs and verifies both the container image and its CycloneDX SBOM attestation by immutable `@sha256` digest, pinning exact `--certificate-identity` and `--certificate-oidc-issuer` values.",
      },
      walkthrough: [
        "Grant `id-token: write` only to the dedicated release job so it can request a GitHub OIDC token for Fulcio.",
        "Sign the exact `@sha256:` image digest produced by the registry push rather than a mutable tag.",
        "Attach signed CycloneDX SBOM and SLSA attestations with `cosign attest` to the same digest.",
        "Enforce both `--certificate-identity` (anchored to org/repo/workflow/ref) and `--certificate-oidc-issuer` in CI deploy gates and Kubernetes admission policies.",
      ],
    },
    caveats: [
      {
        title: "Public Rekor Metadata Visibility",
        detail:
          "Signing against the public `rekor.sigstore.dev` instance publishes your signer email/workflow URI, repository path, and release timestamps in a public transparency log. Private enterprises should deploy a private Sigstore stack or scrub sensitive internal repo names.",
      },
      {
        title: "Tag-to-Digest TOCTOU During Deployment",
        detail:
          "Running `cosign verify repo:v1.0` and then running `kubectl apply` with `image: repo:v1.0` leaves a race window where an attacker with registry push rights swaps `:v1.0` between verification and kubelet pull. Mutate or require `@sha256:` digests at admission.",
      },
      {
        title: "OIDC Subject Claims Differ Across CI Providers",
        detail:
          "GitHub Actions, GitLab CI, and Google Cloud Build structure Fulcio certificate extensions (branch ref, workflow ref, repository visibility) differently; verify exact Fulcio OID extensions when migrating pipelines.",
      },
    ],
    edgeCases: [
      {
        title: "Cosign Keyless OIDC Identity Issuer Spoofing Without Exact Issuer Pinning",
        scenario:
          "Legacy Cosign v1 verifiers omitting `--certificate-oidc-issuer` or Cosign v2+ pipelines using `--certificate-oidc-issuer-regexp=\".*\"` with loose SAN patterns let an attacker sign an artifact from an arbitrary OIDC issuer or forked repo matching the substring.",
        mitigation:
          "Always enforce an exact `--certificate-oidc-issuer` URL (for example `https://token.actions.githubusercontent.com`), anchor any identity regex with `^` and `$`, and verify Fulcio extensions such as `github_workflow_ref` in Kyverno/Policy Controller.",
      },
      {
        title: "Renamed or Deleted GitHub Org Namespace Takeover",
        scenario:
          "If an organization renames or deletes `github.com/old-org`, an attacker can claim `old-org` and sign malicious artifacts with a valid GitHub OIDC identity matching historical admission policies.",
        mitigation:
          "Verify immutable GitHub `repository_owner_id` / `repository_id` numeric claims inside Fulcio certificate extensions alongside the human-readable URL.",
      },
      {
        title: "Air-Gapped Verification Unable to Reach Public Rekor/TUF",
        scenario:
          "Deploying verified containers inside air-gapped or strict-egress clusters fails if Cosign attempts live online TUF root refreshes or Rekor lookups.",
        mitigation:
          "Embed offline Sigstore bundles (`--bundle` / OCI artifact bundles with inclusion proofs) and mirror the TUF root inside the isolated cluster.",
      },
    ],
    detection: [
      {
        source: "Rekor transparency log monitor (`rekor-monitor`)",
        signal:
          "New Rekor entries matching your organization's domain, GitHub org URI, or `repository_owner_id` signed outside approved release workflows or release windows, exposing unauthorized CI OIDC token use.",
      },
      {
        source: "Kubernetes admission controller logs (Kyverno / Sigstore Policy Controller)",
        signal:
          "Denied pod creations due to missing signatures, mutable tag references without `@sha256:`, mismatched `--certificate-oidc-issuer`, or policy exceptions applied to production namespaces.",
      },
      {
        source: "CI/CD & OCI registry audit logs",
        signal:
          "Non-release workflow runs requesting `id-token: write`, or container digests pushed to production registries without matching `.sig` / OCI 1.1 referrer signature artifacts.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Use a local kind Kubernetes cluster with Kyverno `verifyImages` and a test GitHub Actions workflow using `sigstore/cosign-installer` (`id-token: write`) to keyless-sign a container digest, inspect its Fulcio X.509 extensions in Rekor, and test wildcard vs strict verification.",
      tools: [
        "Sigstore Cosign",
        "Rekor CLI (`rekor-cli`)",
        "Kyverno / Sigstore Policy Controller",
        "GitHub Actions OIDC",
      ],
      verificationSteps: [
        "Sign a test image digest from a secondary branch/workflow and confirm the weak wildcard `verify-weak.sh` command erroneously accepts it.",
        "Run `sign-and-verify-strict.sh` against the same secondary-branch digest and confirm `cosign verify` rejects it due to `--certificate-identity` mismatch.",
        "Inspect the Fulcio certificate extensions from the official tagged release build via `cosign verify` and confirm both exact workflow identity and OIDC issuer match.",
        "Apply the Kyverno `verifyImages` policy to the local kind cluster and confirm Kubernetes blocks any unsigned or tag-only container reference while admitting the signed `@sha256:` digest.",
      ],
    },
    relatedIds: [75, 77, 88, 90, 115],
  },
  {
    id: 90,
    slug: "90-slsa-build-provenance",
    stageId: 6,
    title: "SLSA Build Provenance (Levels 1-3) & Hardened Ephemeral CI",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Executing builds on isolated, ephemeral, parameterless CI runners that emit cryptographically verifiable, non-falsifiable SLSA v1.0 provenance attestations proving an artifact originated from an audited source commit with zero long-lived runner secrets.",
    mentalModel:
      "Keyless signing proves *who* pushed a binary, but does not prove *how* it was built; if a developer laptop or compromised build script swapped the binary before `cosign sign`, the signature would faithfully bless malware. SLSA (Supply-chain Levels for Software Artifacts) separates the untrusted build logic from a trusted, isolated control plane (Level 3) that records the exact source repository, commit SHA, build definition, and resulting artifact digest inside an unforgeable signed in-toto provenance attestation.",
    standards: [
      "SLSA v1.0 Specification (Build Track Levels 1-3)",
      "In-Toto Attestation Framework v1.0",
      "OWASP Top 10:2025 A03 (Software Supply Chain Failures)",
      "CISA / NIST SP 800-204D Secure Build Pipelines",
    ],
    subtopics: [
      {
        title: "SLSA v1.0 Build Track Progression (L1, L2, L3)",
        explanation:
          "SLSA Build L1 requires documented provenance; L2 requires hosted builds generating signed provenance; L3 hardens the build platform against tampering so user build scripts cannot forge provenance or access signing keys.",
        keyMechanism:
          "At SLSA L3, the build control plane (not user-controlled `run:` steps) generates, hashes, and signs the provenance attestation in an isolated job.",
      },
      {
        title: "Ephemeral, Parameterless Runners & Zero Long-Lived Keys",
        explanation:
          "Persistent self-hosted runners allow one compromised build to poison subsequent jobs via cached toolchains, `.git` hooks, or `/tmp` state; ephemeral VMs reset cleanly per job.",
        keyMechanism:
          "Combine single-use ephemeral runners with short-lived OIDC federation (AWS/GCP/Azure) and StepSecurity egress filtering so runners hold zero static secrets.",
      },
      {
        title: "Reusable Trusted Builders (`slsa-github-generator` / GitHub Attestations)",
        explanation:
          "Instead of passing raw secrets into user-defined YAML steps, workflows delegate artifact build and provenance generation to isolated reusable builders whose OIDC token identity proves builder integrity.",
        keyMechanism:
          "Separating build execution from provenance signing prevents a compromised `Makefile` or `package.json` script from minting fake provenance for an arbitrary binary.",
      },
      {
        title: "Consumer Verification with `slsa-verifier`",
        explanation:
          "Generating provenance achieves nothing unless downstream deployment gates verify the provenance signature, trusted builder ID, exact source repo URI, and protected release branch/tag.",
        keyMechanism:
          "Verify provenance against pinned builder IDs and source constraints (`--source-uri`, `--source-tag`) before promoting artifacts to production.",
      },
    ],
    practicalExample: {
      title: "Upgrading Inline Self-Signed Provenance to Isolated SLSA Level 3 Generation & Verification",
      scenario:
        "A pipeline generates a JSON provenance file inside the same bash job that runs `npm run build` on a persistent runner. Because the build step shares memory, disk, and the signing context with the provenance step, a malicious dependency can swap the output binary and sign forged provenance for it.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: ".github/workflows/release-slsa-l1.yml",
        code: `jobs:
  build-and-attest:
    runs-on: self-hosted-shared-vm # Persistent VM shared across builds!
    permissions:
      id-token: write
      contents: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: |
          make build # Untrusted deps run in same job that holds id-token: write
          # Malicious dependency here can overwrite ./dist/app AND mint provenance!
          ./scripts/generate-provenance.sh ./dist/app > provenance.intoto.jsonl
          cosign sign-blob --yes --bundle provenance.sigstore ./dist/app`,
        annotation:
          "Fails SLSA L3 isolation: runs on a persistent shared runner and grants `id-token: write` inside the same job executing untrusted build scripts, allowing artifact substitution and forged provenance.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: ".github/workflows/release-slsa-l3.yml",
        code: `permissions: {}

jobs:
  build:
    runs-on: ubuntu-latest # Ephemeral single-use runner; NO id-token: write here
    permissions:
      contents: read
    outputs:
      hashes: \${{ steps.hash.outputs.hashes }}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - run: make build
      - id: hash
        run: echo "hashes=$(sha256sum dist/app | base64 -w0)" >> "$GITHUB_OUTPUT"
      - uses: actions/upload-artifact@b4b15b8c7c6ac21ea08fcf65892d2ee8f75cf882 # v4.4.3
        with:
          name: app-dist
          path: dist/app

  provenance:
    needs: [build]
    permissions:
      actions: read
      id-token: write # Isolated exclusively in the trusted SLSA generator job
      contents: write
    # Exception: slsa-github-generator requires an exact semver tag (@v2.1.0), not a commit SHA
    uses: slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v2.1.0
    with:
      base64-subjects: \${{ needs.build.outputs.hashes }}
      upload-assets: true`,
        annotation:
          "Isolates the ephemeral build job (zero signing permissions, actions pinned to 40-char SHAs) from the reusable SLSA L3 generator job (`slsa-github-generator`), which explicitly requires an exact semver tag (`@v2.1.0`) so `job_workflow_ref` matches `@refs/tags/vX.Y.Z` during `slsa-verifier` checks.",
      },
      walkthrough: [
        "Replace persistent self-hosted runners with single-use ephemeral runners (`ubuntu-latest` or isolated autoscaled Firecracker/KVM runners).",
        "Remove `id-token: write` from the job executing `make build` or third-party package installs so untrusted build dependencies cannot mint Fulcio certificates.",
        "Delegate provenance generation and signing to an isolated reusable SLSA Level 3 builder (`slsa-github-generator` or `actions/attest-build-provenance`).",
        "Verify downloaded artifacts before deploy with `slsa-verifier verify-artifact dist/app --provenance-path multiple.intoto.jsonl --source-uri github.com/acme/billing-api --source-tag v2.4.1`.",
      ],
    },
    caveats: [
      {
        title: "SLSA Build Provenance Does Not Prove Source Security",
        detail:
          "SLSA Level 3 proves the artifact was faithfully compiled from commit `abc123` on the official CI platform; it does not prevent an attacker with a stolen maintainer account or unreviewed merge from committing malicious code into `abc123` itself (which requires branch protection, signed commits, and 2-person code review).",
      },
      {
        title: "Shared GitHub Actions Caches Crossing Isolation Boundaries",
        detail:
          "Poisoning a shared cache key from a feature branch or PR can inject tampered dependencies into the release build job unless caches are strictly scoped per ref and disabled on release builds.",
      },
      {
        title: "Egress Exfiltration During Untrusted Build Steps",
        detail:
          "Even without signing keys, an untrusted dependency running inside the `build` job can exfiltrate proprietary source code unless outbound CI network traffic is filtered via an egress proxy (such as StepSecurity Harden-Runner).",
      },
    ],
    edgeCases: [
      {
        title: "SLSA L3 Non-Falsifiable Provenance vs. Artifact Substitution",
        scenario:
          "In a generic subject-hash workflow (`generator_generic_slsa3.yml`), if a build script modifies `dist/app` *before* calculating `sha256sum` or if an attacker swaps the uploaded artifact between the build job and release asset upload, the provenance faithfully signs the malicious hash or fails verification.",
        mitigation:
          "Prefer language-native isolated SLSA builders (such as Go/container SLSA builders that run the build inside the trusted builder itself) and enforce `slsa-verifier` hash matching on the final published release asset at deploy time.",
      },
      {
        title: "Parameter Injection Into Reusable Builders",
        scenario:
          "Passing arbitrary `build-args`, custom `DOCKER_HOST`, or unvalidated environment flags into a reusable SLSA builder lets a caller alter build output without modifying the committed source.",
        mitigation:
          "Inspect `externalParameters` inside the verified SLSA provenance or restrict release workflows to read build definitions solely from the checked-out protected tag.",
      },
      {
        title: "Persistent Self-Hosted Runner Lateral Persistence",
        scenario:
          "Teams running SLSA workflows on non-ephemeral self-hosted runners inside AWS/K8s allow a PR build to install a rootkit or `.bashrc` shim that hijacks subsequent release builds.",
        mitigation:
          "Provision ephemeral single-use VM/microVM runners (ARC with Kata/Firecracker or cloud-hosted ephemeral VMs) destroyed immediately after every job.",
      },
    ],
    detection: [
      {
        source: "CI/CD workflow policy & runner inventory logs",
        signal:
          "Release workflows targeting persistent `self-hosted` runner labels, granting `id-token: write` inside untrusted build jobs, or enabling cross-branch cache reads during tagged releases.",
      },
      {
        source: "Deployment gate & provenance verifier logs (`slsa-verifier` / `gh attestation verify`)",
        signal:
          "Artifact promotion attempts failing builder-ID pinning, `--source-uri` / `--source-tag` constraints, or SHA-256 subject digest verification against the signed `.intoto.jsonl` bundle.",
      },
      {
        source: "CI runner egress & syscall telemetry (StepSecurity Harden-Runner / eBPF)",
        signal:
          "Unexpected outbound network connections or file tampering under `dist/` by third-party build scripts during release compilation.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure a sandbox GitHub repository with both an inline self-signed workflow and an isolated `slsa-framework/slsa-github-generator` (or `actions/attest-build-provenance`) workflow, trigger a tagged release, and verify the binary and `.intoto.jsonl` provenance locally using `slsa-verifier`.",
      tools: [
        "slsa-framework/slsa-github-generator",
        "slsa-verifier",
        "GitHub Artifact Attestations (`gh attestation verify`)",
        "StepSecurity Harden-Runner",
      ],
      verificationSteps: [
        "Run `slsa-verifier verify-artifact` against an artifact produced by the inline `release-slsa-l1.yml` job and confirm verification fails because the builder identity is not an isolated SLSA L3 builder.",
        "Run `slsa-verifier verify-artifact` against the isolated `release-slsa-l3.yml` release artifact with `--source-uri` and `--source-tag`, confirming exit code `0` and `PASSED: Verified SLSA provenance`.",
        "Modify a single byte of the downloaded release binary and rerun `slsa-verifier`, confirming the tampered artifact is rejected.",
        "Inspect `release-slsa-l3.yml` (and run `zizmor`) to confirm the `build` job holds zero `id-token: write` or deployment credentials.",
      ],
    },
    relatedIds: [79, 86, 88, 89],
  },
];
