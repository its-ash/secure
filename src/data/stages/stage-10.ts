import type { Technique } from "@/types/curriculum";

export const stage10Techniques: Technique[] = [
  {
    id: 122,
    slug: "122-host-persistence-scheduled-tasks-wmi",
    stageId: 10,
    title: "Host Persistence: Run Keys, Scheduled Tasks, Services & WMI Subscriptions",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Establishing durable host and account persistence across Run keys, scheduled tasks, services, WMI event subscriptions, Linux systemd units, and cloud identity footholds, then detecting each mechanism from the artifact it must write.",
    mentalModel:
      "Persistence is not a payload problem, it is a registration problem: every durable mechanism is a legitimate operating-system extension point that the attacker must write to once. Because each extension point leaves a distinct, durable artifact (a registry value, a task XML file, a service ImagePath, a WMI filter-to-consumer binding, a unit file, an added credential), the defender who enumerates extension points and their write history has a complete and finite detection surface. The attacker's advantage is that only one of dozens of extension points needs to remain unmonitored.",
    standards: [
      "MITRE ATT&CK: TA0003 Persistence (T1547.001, T1053.005, T1543.003, T1546.003, T1543.002)",
      "MITRE D3FEND: D3-SICA (System Configuration Analysis)",
      "NIST SP 800-123: Server Security",
    ],
    subtopics: [
      {
        title: "Registry Autostart Extension Points",
        explanation:
          "Run, RunOnce, and RunServices keys exist per-user (HKCU) and per-machine (HKLM), and the same autostart class continues in services, drivers, Winlogon shell and userinit values, AppInit_DLLs, IFEO debugger hijacks, and screensaver and print-monitor keys. HKCU write access requires only the logged-on user's token, so a low-privilege foothold is enough.",
        keyMechanism:
          "The loader (userinit, winlogon, smss, or explorer) reads the registration value at logon or boot and executes the referenced path with the privileges of that loader, with no signature requirement on the value's data.",
      },
      {
        title: "Scheduled Tasks, Services and WMI Subscriptions",
        explanation:
          "Task Scheduler XML definitions support logon, boot, idle, and event-triggered execution plus hidden settings, and task files persist in System32\\Tasks. Service creation requires elevation but yields SYSTEM execution, and WMI permanent event subscriptions pair an event filter with a consumer to run code on a recurring or event-driven trigger.",
        keyMechanism:
          "The trigger is the persistence: schtasks, the SCM, and the WMI repository all survive reboot and reload their registration from disk, so the payload is re-executed without any attacker interaction.",
      },
      {
        title: "Linux and Container Persistence",
        explanation:
          "On Linux, systemd unit files, timers, cron and at jobs, LD_PRELOAD in /etc/ld.so.preload, shell profile and rc files, authorized_keys additions, and PAM modules provide equivalent autostart classes. Containers add sidecar mutation, admission-webhook backdoors, and malicious init-container or postStart lifecycle hooks.",
        keyMechanism:
          "Any file read by an init system, a login shell, or the dynamic linker becomes an execution trigger, which is why file-integrity monitoring of those paths matters more than process monitoring.",
      },
      {
        title: "Identity and Account Persistence",
        explanation:
          "Non-host persistence lives in the directory and the identity provider: added users and group memberships, AD CS certificate enrollment for a controlled principal, added federated identity credentials, new OAuth applications with mail or file scopes, added service principals, and registered devices. This class survives host rebuilds entirely.",
        keyMechanism:
          "The credential itself is the implant: a certificate, refresh token, or app secret grants re-entry after every password reset and every reimage of the compromised endpoint.",
      },
    ],
    practicalExample: {
      title: "Auditing Autostart Extension Points vs. Enforcing Registration Allowlists",
      scenario:
        "A workstation fleet and a Linux server fleet both permit arbitrary user-level autostart registration. An auditor must inventory every live registration and compare it against an approved baseline before an attacker uses one of the unmonitored classes.",
      vulnerableOrAttack: {
        language: "powershell",
        filename: "enumerate-autostart-surface.ps1",
        code: `# Inventory the autostart classes an attacker can register against
$runKeys = @(
  "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
)
foreach ($key in $runKeys) {
  Get-ItemProperty -Path $key -ErrorAction SilentlyContinue |
    Select-Object -Property * -ExcludeProperty PS* |
    ForEach-Object { $_.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } }
}
Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch "^\\\\Microsoft\\\\" } |
  Select-Object TaskName, TaskPath, State
Get-CimInstance Win32_Service | Where-Object { $_.PathName -notmatch "System32" } |
  Select-Object Name, PathName, StartMode
Get-CimInstance -Namespace root\\subscription -ClassName __EventConsumer |
  Select-Object Name, __CLASS`,
        annotation:
          "Enumerates the registration classes rather than searching for known malware names: user and machine Run keys, non-Microsoft scheduled tasks, services with non-system binaries, and WMI permanent event consumers.",
      },
      hardenedOrDefense: {
        language: "powershell",
        filename: "Invoke-AutostartBaseline.ps1",
        code: `# Fail closed on unapproved autostart registrations
$approved = Get-Content -Raw -Path .\\approved-autostart.json | ConvertFrom-Json

function Get-AutostartInventory {
  $entries = @()
  foreach ($key in @(
    "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
  )) {
    $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    if ($props) {
      $props.PSObject.Properties |
        Where-Object { $_.Name -notmatch "^PS" } |
        ForEach-Object { $entries += [pscustomobject]@{ Source = $key; Name = $_.Name; Path = $_.Value } }
    }
  }
  Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch "^\\\\Microsoft\\\\" } | ForEach-Object {
    $action = $_.Actions | Select-Object -First 1
    $entries += [pscustomobject]@{ Source = "TaskScheduler"; Name = $_.TaskName; Path = $action.Execute }
  }
  return $entries
}

$drift = Get-AutostartInventory | Where-Object {
  $approved.paths -notcontains $_.Path
}
if ($drift.Count -gt 0) {
  $drift | ConvertTo-Json | Out-File -FilePath .\\autostart-drift.json
  throw "Autostart drift detected: $($drift.Count) unapproved registrations"
}`,
        annotation:
          "Treats autostart as a declarative allowlist: any registration whose executable path is absent from the approved baseline fails the run and produces a drift report, so new persistence cannot pass a routine compliance check.",
      },
      walkthrough: [
        "Enumerate all autostart classes on a lab host: Run keys, non-Microsoft scheduled tasks, services, WMI consumers, systemd units, and cron.",
        "Record the executable path and signing status of every registration and write the approved set to a version-controlled baseline file.",
        "Create a benign test registration in each class and confirm the baseline check fails with a drift report naming the new entry.",
        "Add the test registration to the baseline and confirm the check passes, then remove the test artifact and confirm the run is clean.",
      ],
    },
    caveats: [
      {
        title: "Run Key Alone Misses Most Modern Persistence",
        detail:
          "Monitoring only HKCU and HKLM Run keys detects a shrinking minority of persistence. Scheduled tasks, WMI subscriptions, service ImagePath edits, COM hijacks, and cloud identity additions all survive the same reboot without touching a Run key, so an allowlist that covers only Run keys is a false sense of coverage.",
      },
      {
        title: "Task Scheduler Hidden Flag and Deleted Task Files",
        detail:
          "A scheduled task can be created with the hidden setting so it does not appear in the Task Scheduler GUI, and deleting the XML file under System32\\Tasks leaves an orphaned registration in the registry that the service still executes. Compare registry task cache entries against task files rather than trusting one source.",
      },
      {
        title: "Legitimate Software Registers in the Same Classes",
        detail:
          "Updaters, VPN clients, input-method editors, and vendor agents legitimately create per-user Run values and scheduled tasks, so raw enumeration produces heavy noise. Baseline the fleet before alerting, and alert on new registrations and on path or signer changes rather than on existence.",
      },
    ],
    edgeCases: [
      {
        title: "Persistence Surviving Reimage via Identity Objects",
        scenario:
          "A host is wiped and rebuilt, but the attacker previously added a certificate to an account for AD CS enrollment, a federated identity credential on an app registration, or a device object, so re-entry needs no host artifact at all.",
        mitigation:
          "Audit directory and identity-provider writes with the same rigour as host autostart: alert on new certificate enrollments for privileged principals, new federated credentials, new app secrets, and new device registrations.",
      },
      {
        title: "WMI Subscription Consumer Without a File on Disk",
        scenario:
          "A permanent WMI event subscription stores its consumer command inside the WMI repository, so a file-based scanner finds nothing on disk while the consumer re-executes after reboot.",
        mitigation:
          "Query root\\subscription for __EventFilter, __FilterToConsumerBinding, and all __EventConsumer subclasses, and alert on any new binding outside an approved set.",
      },
      {
        title: "ComDlg32 and StartupApproved Blunting Cleanup",
        scenario:
          "After removing a Run value, the StartupApproved\\Run keys and the MUICache and ComDlg32\\LastVisited entries retain evidence of the previous path, so cleanup looks complete while forensic artifacts and sometimes re-creation logic remain.",
        mitigation:
          "Include StartupApproved, UserAssist, and MUICache in the investigation scope, and verify removal by re-running the inventory instead of assuming the delete succeeded.",
      },
    ],
    detection: [
      {
        source: "Windows Registry and Task Scheduler Auditing",
        signal:
          "New values under Run, RunOnce, or Winlogon keys, new non-Microsoft task XML files with logon or boot triggers, and service ImagePath changes pointing outside System32 or Program Files.",
      },
      {
        source: "WMI Repository and PowerShell Operational Logs",
        signal:
          "Creation of __FilterToConsumerBinding objects in root\\subscription, and script-block content containing Register-WmiEvent, Set-WmiInstance, or schtasks with a /sc onlogon trigger.",
      },
      {
        source: "Linux File Integrity Monitoring",
        signal:
          "Writes to /etc/systemd/system, /etc/cron.d, /etc/ld.so.preload, /etc/pam.d, or user authorized_keys and profile files outside a change window.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Build an isolated Windows and Linux lab VM, register one benign persistence artifact per class, and prove that a declarative autostart allowlist plus file-integrity monitoring detects every one.",
      tools: ["Autoruns", "Sysinternals Sysmon", "PowerShell ScheduledTasks", "auditd", "Wazuh"],
      verificationSteps: [
        "Create a benign HKCU Run value and confirm the baseline check reports it as drift.",
        "Create a hidden scheduled task with an onlogon trigger and confirm it appears in the inventory output.",
        "Register a WMI permanent event consumer and confirm the root\\subscription query surfaces it.",
        "Add a systemd unit on the Linux VM and confirm file-integrity monitoring flags the new file.",
      ],
    },
    relatedIds: [57, 58, 102, 108],
  },
  {
    id: 123,
    slug: "123-process-injection-edr-evasion",
    stageId: 10,
    title: "Process Injection, Shellcode Staging & EDR Telemetry Evasion",
    type: "Both",
    difficulty: "Advanced",
    summary:
      "Understanding remote thread creation, APC and section-based injection, process hollowing, and the userland hook, AMSI, and ETW bypasses used to run payloads inside trusted processes, together with the kernel telemetry and memory-scanning controls that survive userland unhooking.",
    mentalModel:
      "Endpoint detection depends on interception points that live in the same address space as the attacker: userland API hooks, the AMSI provider loaded into the process, and the ETW session the sensor consumes. Any capability that can write to its own process memory can therefore also disable those interception points, so the durable detection surface is not the hook but the kernel callback, the process and image lineage, and the memory region itself. Injection is the mechanism that converts code execution into execution with a better reputation.",
    standards: [
      "MITRE ATT&CK: T1055 Process Injection (T1055.002, T1055.004, T1055.012), T1562.001, T1027",
      "MITRE D3FEND: D3-PSA (Process Spawn Analysis), D3-EAL (Executable Allowlisting)",
      "CWE-693: Protection Mechanism Failure",
    ],
    subtopics: [
      {
        title: "Remote Allocation and Thread Injection",
        explanation:
          "Classic injection opens a handle to a target process, allocates memory, writes a payload, and starts a thread inside it. Variants use APCs, thread-context hijacking, or section mapping to avoid the allocate-write-create-thread triad that behavioural rules key on.",
        keyMechanism:
          "Execution inherits the target process's identity and token, so a payload running inside a signed system binary is attributed to that binary by process-lineage detection and by most allowlists.",
      },
      {
        title: "Hollowing, Doppelganging and Module Stomping",
        explanation:
          "Process hollowing creates a suspended legitimate process and replaces its image before resuming. Process doppelganging uses transactional NTFS file replacement, and module stomping loads a legitimate DLL then overwrites its mapped section with payload code.",
        keyMechanism:
          "The on-disk image and the loaded image diverge, so a hash check of the executable passes while the running memory contains different code.",
      },
      {
        title: "AMSI, ETW and Userland Hook Bypass",
        explanation:
          "AMSI scans script and in-memory content through a provider loaded into the process, and ETW feeds .NET and PowerShell telemetry to the sensor. Patching the provider entry point, unhooking ntdll by remapping a clean copy, or using direct and indirect syscalls avoids the hooked stub entirely.",
        keyMechanism:
          "All three interception layers are userland, writable by the process they instrument, so bypass is a matter of locating the in-memory patch target rather than defeating a security boundary.",
      },
      {
        title: "Kernel-Level Controls and Memory Telemetry",
        explanation:
          "HVCI and kernel-mode code integrity block unsigned kernel code and many vulnerable-driver primitives, protected process light shields LSASS, and ETW Threat-Intelligence providers, kernel callbacks, and periodic memory scanning observe behaviour below the userland layer.",
        keyMechanism:
          "Kernel callbacks and memory scanning do not depend on the target process's cooperation, so they remain reliable exactly where userland hooks do not.",
      },
    ],
    practicalExample: {
      title: "Detecting Self-Modifying Interception Bypass vs. Hardening the Sensor Path",
      scenario:
        "A lab endpoint has a userland-hooking EDR sensor. A red-team exercise must show whether a bypass is detectable, and a blue-team exercise must add a detection that does not rely on the hook that gets removed.",
      vulnerableOrAttack: {
        language: "csharp",
        filename: "BypassSurfaceCheck.cs",
        code: `// Lab-only: locate the interception points a userland bypass would target
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

class BypassSurfaceCheck
{
    [DllImport("kernel32", CharSet = CharSet.Ansi, SetLastError = true)]
    static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    [DllImport("kernel32", CharSet = CharSet.Ansi, SetLastError = true)]
    static extern IntPtr GetModuleHandle(string moduleName);

    [DllImport("kernel32", SetLastError = true)]
    static extern bool ReadProcessMemory(
        IntPtr hProcess, IntPtr baseAddress, byte[] buffer, int size, out int read);

    static void Main()
    {
        var ntdll = GetModuleHandle("ntdll.dll");
        var amsi = GetModuleHandle("amsi.dll");
        var etw = GetModuleHandle("ntdll.dll");

        Console.WriteLine($"ntdll at 0x{ntdll.ToInt64():X}");
        Console.WriteLine($"AmsiScanBuffer stub at 0x{GetProcAddress(amsi, "AmsiScanBuffer").ToInt64():X}");
        Console.WriteLine($"EtwEventWrite stub at 0x{GetProcAddress(etw, "EtwEventWrite").ToInt64():X}");

        // Compare the in-memory stub prologue with the on-disk image to spot hooks
        var self = Process.GetCurrentProcess().Handle;
        var stub = GetProcAddress(amsi, "AmsiScanBuffer");
        var prologue = new byte[8];
        ReadProcessMemory(self, stub, prologue, prologue.Length, out _);
        Console.WriteLine("AmsiScanBuffer prologue: " + BitConverter.ToString(prologue));
    }
}`,
        annotation:
          "Resolves the AMSI and ETW entry points and reads the in-memory prologue so a defender can see which interception stubs are patched by the sensor and whether a bypass would leave an observable difference from the on-disk image.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "sigma-memory-region-anomaly.yml",
        code: `title: Writable Executable Memory Region With Private Backing
id: 3f7c1e42-5b9d-4a1c-8e2f-6d0a9b4c7e15
status: experimental
description: Detects private executable memory regions that are not backed by an image on disk
logsource:
  category: process_creation
  product: windows
detection:
  selection_alloc:
    EventID: 10
    CallTrace|contains: 'UNKNOWN'
    GrantedAccess|contains:
      - '0x40'
      - '0x1F0FFF'
  selection_target:
    TargetImage|endswith:
      - '\\\\explorer.exe'
      - '\\\\svchost.exe'
      - '\\\\lsass.exe'
      - '\\\\spoolsv.exe'
  filter_signed:
    SourceImage|startswith: 'C:\\\\Program Files\\\\'
  condition: selection_alloc and selection_target and not filter_signed
fields:
  - SourceImage
  - TargetImage
  - GrantedAccess
falsepositives:
  - Just-in-time debuggers and accessibility tooling
level: high`,
        annotation:
          "Detects the memory operation rather than the API name, using cross-process access with executable rights against high-value targets plus an unbacked call trace, so renaming or unhooking the injection API does not evade it.",
      },
      walkthrough: [
        "Enable Sysmon with process access, image load, and memory-related events plus ETW Threat-Intelligence providers on a lab VM.",
        "Run the harmless entry-point inspection program and confirm the sensor logs the cross-process access and the module load.",
        "Deploy the Sigma rule and confirm it fires on a lab injection of a benign calculator payload into a target process.",
        "Enable HVCI and protected process light for LSASS and confirm the same injection path now fails or produces a blocked-operation event.",
      ],
    },
    caveats: [
      {
        title: "Userland-Only Sensors Are Structurally Bypassable",
        detail:
          "An EDR whose entire detection logic lives in userland hooks can be evaded by any operator who remaps a clean ntdll or issues direct syscalls. Treat hook-based alerts as partial coverage and require kernel callbacks, ETW TI, or memory scanning for high-severity claims.",
      },
      {
        title: "Kernel Driver Blocklists Lag Behind Abuse",
        detail:
          "Bring-your-own-vulnerable-driver attacks depend on signed drivers that are already on the blocklist only after disclosure. Enforce the Microsoft vulnerable driver blocklist in update mode, and combine it with WDAC rather than relying on either alone.",
      },
      {
        title: "Memory Scans Produce Benign Detections",
        detail:
          "Just-in-time compilers, protected browsers, and some accessibility tools legitimately create executable private memory. Scanning without allowlisting known-good producers produces so many findings that the alert stream is retired.",
      },
    ],
    edgeCases: [
      {
        title: "Injection Into a Protected Process",
        scenario:
          "A target runs as a protected process light, so cross-process allocation fails with access denied and the operator pivots to a weaker target such as a browser child process.",
        mitigation:
          "Do not treat the blocked attempt as the only signal: alert on the failed cross-process access itself, since the denial is evidence of an injection attempt.",
      },
      {
        title: "ETW Session Tampering Rather Than Provider Patching",
        scenario:
          "Instead of patching EtwEventWrite, an operator stops or reconfigures the ETW session or removes the provider registration, which silently reduces telemetry without touching code.",
        mitigation:
          "Monitor ETW session state and provider enablement as configuration, and alert when security-relevant providers are disabled outside a change window.",
      },
      {
        title: "Legitimate Debuggers and Accessibility Tools",
        scenario:
          "A developer attaches a debugger to a production service, or a screen reader injects into application processes, producing the same access patterns as injection.",
        mitigation:
          "Allowlist by signer and by approved change window rather than suppressing the target process entirely, so real injection into that process is still detectable.",
      },
    ],
    detection: [
      {
        source: "EDR Process Access and Memory Telemetry",
        signal:
          "Cross-process access requesting executable rights against browser, credential, or system processes, followed by an unbacked executable memory region in the target.",
      },
      {
        source: "Windows Defender and AMSI Operational Logs",
        signal:
          "AMSI provider load failures or scan results returning an unexpected error code, and script blocks that resolve AmsiScanBuffer or EtwEventWrite addresses.",
      },
      {
        source: "Kernel Callback and Image Load Telemetry",
        signal:
          "Image loads of unsigned or path-mismatched modules into high-value processes, and thread creation in a remote process where the start address is not backed by a mapped image.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a local Windows VM with Sysmon, enable ETW Threat-Intelligence, and compare detection results for a benign payload injected with and without userland unhooking to measure what each telemetry layer actually catches.",
      tools: ["Sysmon", "Process Hacker", "HollowsHunter", "Moneta", "Sigma"],
      verificationSteps: [
        "Confirm Sysmon Event ID 10 records cross-process access with executable rights during the lab injection.",
        "Confirm the Sigma rule fires on the injection and stays quiet for a signed debugger attaching to the same process.",
        "Confirm HVCI blocks an unsigned driver load attempt and produces a code-integrity event.",
        "Confirm protected process light denies access to the protected target and logs the failed access.",
      ],
    },
    relatedIds: [103, 104, 108, 122],
  },
  {
    id: 124,
    slug: "124-command-and-control-infrastructure",
    stageId: 10,
    title: "Command and Control Infrastructure & Covert Channel Design",
    type: "Offensive",
    difficulty: "Advanced",
    summary:
      "Designing and detecting resilient C2 channels: beacon jitter and sleep, HTTPS malleable profiles, domain fronting, DNS tunnelling, legitimate-service abuse, and redirector topology, evaluated through the network metadata that survives encryption.",
    mentalModel:
      "Encrypted C2 payloads are effectively opaque, so detection must operate on the shape of the traffic rather than its content: connection periodicity, jitter distribution, packet and request size regularity, TLS fingerprint, domain age and reputation, destination ASN, and the ratio of upstream to downstream bytes. The operator's constraint is that a channel must be both reliable enough to task and quiet enough to blend, and every mechanism that improves reliability (fixed intervals, consistent sizes, stable infrastructure) also creates the statistical regularity a defender can measure.",
    standards: [
      "MITRE ATT&CK: TA0011 Command and Control (T1071.001, T1071.004, T1090, T1090.004, T1572, T1568.002)",
      "MITRE D3FEND: D3-NTA (Network Traffic Analysis), D3-DNSDL (DNS Denylisting)",
      "NIST SP 800-137: Information Security Continuous Monitoring",
    ],
    subtopics: [
      {
        title: "Beacon Semantics: Sleep, Jitter and Tasking",
        explanation:
          "Implants poll a controller at a configured interval with a jitter percentage, then pull queued tasks. Long sleeps reduce detection probability but increase operator latency, so real intrusions often use a fast check-in early and slow down after establishing access.",
        keyMechanism:
          "The beacon is a periodic client-initiated connection, which means the server never needs inbound reachability and the channel survives NAT, egress filtering, and changing victim IP addresses.",
      },
      {
        title: "Protocol Selection and Malleable Profiles",
        explanation:
          "C2 rides HTTPS, WebSockets, DNS, SMB named pipes, or a legitimate third-party API. Malleable profiles define URI paths, headers, user-agent strings, and body encodings so the request resembles the traffic of a real application in that environment.",
        keyMechanism:
          "Indistinguishability is contextual: a profile that blends in a marketing team's laptop fleet looks anomalous on a database subnet, so defenders baseline per segment rather than globally.",
      },
      {
        title: "Redirectors, Domain Fronting and CDN Abuse",
        explanation:
          "A redirector is a cheap, disposable hop that filters unwanted traffic (scanners, sandboxes, defenders) before forwarding to the real team server. Domain fronting and CDN-fronted workers place the controller behind a large shared edge so the visible destination is a reputable provider.",
        keyMechanism:
          "The defender sees a connection to a high-reputation CDN or cloud ASN, so domain and IP reputation signals are neutralized while the actual controller stays hidden one hop behind.",
      },
      {
        title: "Covert Channels and Legitimate-Service Abuse",
        explanation:
          "DNS tunnelling encodes data in query labels, and legitimate-service abuse hides tasking in cloud storage, paste sites, code repositories, or messaging APIs, so the destination is an approved SaaS provider.",
        keyMechanism:
          "Allowlisting by destination breaks down when the destination is a service the business genuinely uses, which pushes detection back to volume, entropy, and behavioural ratios.",
      },
    ],
    practicalExample: {
      title: "Measuring Beacon Regularity vs. Detecting It From Flow Metadata",
      scenario:
        "A lab implant beacons over HTTPS to a redirector with jitter. The blue team must detect the channel without decrypting it, using only flow records and TLS metadata.",
      vulnerableOrAttack: {
        language: "python",
        filename: "lab_beacon.py",
        code: `import random
import time
import urllib.request

TEAM_SERVER = "https://redirector.lab.example"
SLEEP_SECONDS = 60
JITTER_PERCENT = 20


def check_in(session_id: str) -> None:
    """Lab implant: jittered HTTPS check-in that pulls queued tasks."""
    jitter = SLEEP_SECONDS * (JITTER_PERCENT / 100.0)
    delay = SLEEP_SECONDS + random.uniform(-jitter, jitter)

    request = urllib.request.Request(
        f"{TEAM_SERVER}/api/v2/assets/{session_id}/status",
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        task = response.read()
        if task:
            print(f"task received: {len(task)} bytes")
    time.sleep(delay)


if __name__ == "__main__":
    while True:
        check_in("a41f9c2e")
        break`,
        annotation:
          "Shows the two properties a defender can measure without decryption: a narrow inter-connection interval distribution around a fixed base, and a request size and path pattern that repeats far more consistently than human browsing.",
      },
      hardenedOrDefense: {
        language: "sql",
        filename: "beacon-periodicity-detection.sql",
        code: `-- Score outbound flows by periodicity and size regularity per destination
WITH sessions AS (
  SELECT
    src_ip,
    dst_host,
    COUNT(*) AS conn_count,
    COUNT(DISTINCT DATE_TRUNC('minute', ts)) AS active_minutes,
    AVG(bytes_out) AS avg_bytes_out,
    STDDEV(bytes_out) AS sd_bytes_out,
    AVG(EXTRACT(EPOCH FROM ts - LAG(ts) OVER (
      PARTITION BY src_ip, dst_host ORDER BY ts))) AS avg_gap_seconds,
    STDDEV(EXTRACT(EPOCH FROM ts - LAG(ts) OVER (
      PARTITION BY src_ip, dst_host ORDER BY ts))) AS sd_gap_seconds
  FROM proxy_flows
  WHERE ts > NOW() - INTERVAL '24 hours'
  GROUP BY src_ip, dst_host
)
SELECT
  src_ip,
  dst_host,
  conn_count,
  ROUND(avg_gap_seconds, 1) AS avg_gap_seconds,
  ROUND(COALESCE(sd_gap_seconds, 0) / NULLIF(avg_gap_seconds, 0), 3) AS gap_cv,
  ROUND(COALESCE(sd_bytes_out, 0) / NULLIF(avg_bytes_out, 0), 3) AS size_cv
FROM sessions
WHERE conn_count >= 20
  AND active_minutes >= 10
  AND COALESCE(sd_gap_seconds, 0) / NULLIF(avg_gap_seconds, 0) < 0.35
  AND COALESCE(sd_bytes_out, 0) / NULLIF(avg_bytes_out, 0) < 0.30
ORDER BY conn_count DESC;`,
        annotation:
          "Flags destinations whose inter-arrival and outbound-size distributions are too regular for human-driven traffic, using coefficients of variation instead of raw thresholds so the rule transfers across environments.",
      },
      walkthrough: [
        "Run the lab beacon against a local redirector and capture the resulting proxy or firewall flow records.",
        "Compute the inter-arrival coefficient of variation for the beacon destination and compare it with a normal browsing destination.",
        "Tune the rule thresholds until the beacon is flagged and ordinary SaaS polling traffic is not, documenting both false positives.",
        "Add a second lab channel over DNS and confirm the DNS volume and entropy signals catch it independently of the HTTPS rule.",
      ],
    },
    caveats: [
      {
        title: "Legitimate Software Beacons Constantly",
        detail:
          "Endpoint agents, updaters, chat clients, and telemetry SDKs check in on fixed intervals, so periodicity alone is one of the highest-volume false positives in network detection. Combine periodicity with destination reputation, domain age, and per-segment baselining before alerting.",
      },
      {
        title: "Jitter and Sleep Are Not a Detection Boundary",
        detail:
          "Increasing jitter reduces the strength of the periodicity signal but does not remove it, because a channel must remain predictable enough for an operator to task. Detection based only on perfectly fixed intervals is easy to evade; use distribution shape, not exact equality.",
      },
      {
        title: "TLS 1.3 and ECH Reduce Metadata Further",
        detail:
          "Encrypted Client Hello and pinned TLS 1.3 remove SNI visibility, leaving only destination IP, ASN, timing, and volume. Plan detection around flow metadata and JA4-class fingerprints rather than relying on SNI or certificate fields.",
      },
    ],
    edgeCases: [
      {
        title: "C2 Through an Approved SaaS Provider",
        scenario:
          "Tasking is delivered through a cloud storage bucket or messaging API the organisation already allows, so destination allowlisting and domain reputation both return benign.",
        mitigation:
          "Alert on the behavioural side instead: an internal server subnet querying a consumer SaaS API, or a volume and timing profile inconsistent with that provider's normal use.",
      },
      {
        title: "Redirector Filtering Defensive Probes",
        scenario:
          "The redirector serves benign content to sandbox or scanner user-agents and only forwards traffic that matches the operator's expected profile, so automated analysis finds nothing.",
        mitigation:
          "Do not treat a clean sandbox result as a clean verdict. Correlate internal flow records with threat-intel sightings of the redirector IP and with endpoint behaviour on the same host.",
      },
      {
        title: "Fallback Channels After Blocking",
        scenario:
          "Blocking the primary HTTPS destination causes the implant to fail over to a DNS or cloud-API channel, so the original detection appears to have resolved the incident.",
        mitigation:
          "Expect failover: after blocking, watch for new first-seen destinations from the same host and keep the endpoint isolated until the implant is confirmed removed.",
      },
    ],
    detection: [
      {
        source: "Proxy, Firewall and NetFlow Telemetry",
        signal:
          "Destinations with low inter-arrival and size variance over many connections, especially from server subnets to consumer SaaS or newly registered domains.",
      },
      {
        source: "DNS Resolver Logs",
        signal:
          "High-volume queries with long, high-entropy labels to one parent domain, or query volume per host far above its baseline.",
      },
      {
        source: "TLS Fingerprinting",
        signal:
          "JA4 or JA3S fingerprints that do not match the claimed client, such as a browser user-agent presenting a non-browser TLS stack or an unusual extension order.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Stand up a local redirector and a benign lab implant in an isolated network, capture proxy flows and DNS logs, and tune periodicity and entropy detections against known-good SaaS polling traffic.",
      tools: ["Sliver", "Wireshark", "Zeek", "RITA", "JA4+ tooling"],
      verificationSteps: [
        "Confirm the lab beacon destination is flagged by the periodicity query while a browser session to the same host is not.",
        "Confirm Zeek records the connection with the expected byte-ratio and duration profile.",
        "Confirm the DNS channel is flagged by label entropy or per-host volume independently.",
        "Confirm the JA4 fingerprint of the lab implant does not match its claimed browser user-agent.",
      ],
    },
    relatedIds: [52, 54, 98, 99],
  },
  {
    id: 125,
    slug: "125-phishing-aitm-token-theft",
    stageId: 10,
    title: "Phishing, Adversary-in-the-Middle Proxies & Session Token Theft",
    type: "Offensive",
    difficulty: "Advanced",
    summary:
      "Executing and defeating modern credential phishing: reverse-proxy adversary-in-the-middle kits that capture session cookies and bypass MFA, device-code and consent phishing, MFA fatigue, and helpdesk-driven recovery abuse, alongside phishing-resistant authentication and token-binding controls.",
    mentalModel:
      "Authentication proves a fact at one moment, while a session is a bearer object valid until it expires. Any phishing design that places the attacker between the user and the real identity provider obtains a valid session after the user completes genuine MFA, so the stolen artifact is the cookie or refresh token rather than the password. The durable fix is not a better password prompt but binding the credential to the origin and the device, so a session captured from a proxy domain is unusable anywhere else.",
    standards: [
      "MITRE ATT&CK: T1566 Phishing (T1566.002), T1557 AiTM, T1539 Steal Web Session Cookie, T1621 MFA Request Generation",
      "NIST SP 800-63B-4: Authenticator Assurance Levels",
      "CISA Phishing-Resistant MFA Guidance",
    ],
    subtopics: [
      {
        title: "Reverse-Proxy Adversary-in-the-Middle Kits",
        explanation:
          "A phishing kit hosts a lookalike domain and proxies every request to the real identity provider, so the victim sees the genuine login page and the real MFA prompt. The kit relays the challenge, receives the real session cookie, and replays it from its own infrastructure.",
        keyMechanism:
          "Because the victim authenticates to the real provider through the proxy, no credential or OTP is forged; the attacker simply copies the resulting session state, so any factor that is not origin-bound is defeated.",
      },
      {
        title: "Device-Code, Consent and Registration Phishing",
        explanation:
          "Device-code phishing convinces a user to enter an attacker-supplied code at the provider's genuine device-login page, granting the attacker a token without any phishing domain. Consent phishing registers an application the user approves, and MFA registration phishing enrols an attacker-controlled authenticator on the victim account.",
        keyMechanism:
          "The user performs a legitimate action on a legitimate page, so the compromise leaves no malicious URL and no credential theft, only an authorisation or registration event.",
      },
      {
        title: "MFA Fatigue and Helpdesk Recovery Abuse",
        explanation:
          "Push bombing sends repeated approval prompts until the user accepts one, and vishing a service desk to reset an enrolled factor removes MFA entirely. Both convert a human process weakness into an authentication bypass.",
        keyMechanism:
          "The attack targets the recovery and enrolment workflow rather than the login flow, and those workflows are typically weaker than the front door they protect.",
      },
      {
        title: "Phishing-Resistant Authentication and Token Binding",
        explanation:
          "FIDO2 and passkeys bind the credential to the origin via the WebAuthn RP ID, so a proxied domain cannot complete the ceremony. Token binding via DPoP, sender-constrained cookies, Conditional Access token protection, and short session lifetimes limit the value of any captured session.",
        keyMechanism:
          "Origin binding makes a stolen session unusable outside the legitimate origin, converting AiTM from a full account takeover into a failed authentication.",
      },
    ],
    practicalExample: {
      title: "Reproducing AiTM Session Theft vs. Enforcing Origin-Bound Sessions",
      scenario:
        "A lab tenant has password plus push MFA. The red team demonstrates that a proxied login yields a replayable cookie, and the blue team must show which controls make the captured session worthless.",
      vulnerableOrAttack: {
        language: "javascript",
        filename: "aitm-session-replay.mjs",
        code: `// Lab-only: replay a captured session cookie against the identity provider
const capturedCookie = process.env.CAPTURED_SESSION_COOKIE;
const tenantHost = "https://login.lab-tenant.example";

async function replaySession() {
  const response = await fetch(tenantHost + "/api/me/messages", {
    headers: {
      // The captured cookie is a bearer credential: no proof of possession
      cookie: capturedCookie,
      "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    },
  });

  console.log("status:", response.status);
  const body = await response.text();
  console.log("first 200 chars:", body.slice(0, 200));
  return response.status;
}

replaySession().catch((error) => {
  console.error("replay failed:", error.message);
});`,
        annotation:
          "Demonstrates the core AiTM property: a session cookie captured through a proxy is a bearer token, so replay from an unrelated IP and device succeeds until the session expires or is revoked.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "verify-phishing-resistant-baseline.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

# Verify that authentication is origin-bound and sessions cannot be replayed
echo "== Conditional Access: phishing-resistant strength =="
az rest --method get \\
  --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" \\
  --query "value[].{name:displayName,state:state,grant:grantControls.builtInControls}" \\
  --output table

echo "== Authentication strengths requiring FIDO2 =="
az rest --method get \\
  --uri "https://graph.microsoft.com/v1.0/policies/authenticationStrengthPolicies" \\
  --query "value[?contains(allowedCombinations[0], 'Fido2')].{name:displayName,id:id}" \\
  --output table

echo "== Token protection and session lifetime =="
az rest --method get \\
  --uri "https://graph.microsoft.com/v1.0/policies/tokenIssuancePolicies" \\
  --query "value[].{id:id,definition:definition}" \\
  --output table

echo "== Legacy auth and device code flow blocks =="
az rest --method get \\
  --uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" \\
  --query "value[?conditions.clientAppTypes[?contains(@,'exchangeActiveSync')]].displayName" \\
  --output json`,
        annotation:
          "Verifies the controls that actually defeat AiTM: an authentication strength that requires FIDO2, token protection bound to the device, and blocks on legacy and device-code client types.",
      },
      walkthrough: [
        "In a lab tenant, demonstrate that a proxied login produces a cookie that can be replayed from a different IP and user-agent.",
        "Enable an authentication strength requiring FIDO2 for privileged roles and repeat the proxy attempt, confirming the ceremony cannot complete on the lookalike origin.",
        "Enable token protection and reduce session lifetime, then confirm the previously replayable cookie now fails.",
        "Block device-code and legacy authentication client types and confirm the device-code phishing path returns an error.",
      ],
    },
    caveats: [
      {
        title: "Push MFA Is Not Phishing-Resistant",
        detail:
          "Any factor the user can be induced to approve on a proxied page, including push, OTP, and SMS, is defeated by AiTM by construction. Only origin-bound credentials such as FIDO2 and passkeys break the proxy model; treating push MFA as sufficient is the central misconception in this class.",
      },
      {
        title: "Session Revocation Is Incomplete Without Token Protection",
        detail:
          "Revoking sessions helps, but a stolen refresh token can obtain new access tokens until the refresh token itself is invalidated. Revoke refresh tokens explicitly and enable token protection rather than relying on sign-out alone.",
      },
      {
        title: "Conditional Access Gaps in Break-Glass and Guest Paths",
        detail:
          "Excluded break-glass accounts, guest and B2B identities, and service principals often bypass the policies that protect normal users, and they are exactly the identities an operator pivots to after the front door is closed.",
      },
    ],
    edgeCases: [
      {
        title: "Passkey Downgrade via Alternative Login Links",
        scenario:
          "The provider still offers a password or OTP path on a secondary URL, so the phishing kit proxies that path and the FIDO2-only policy is bypassed for users who follow it.",
        mitigation:
          "Enforce the phishing-resistant strength at the policy level for all client app types and remove or restrict alternative authentication methods for privileged users.",
      },
      {
        title: "On-Premises or Hybrid Identity Bypass",
        scenario:
          "A hybrid deployment still accepts legacy on-premises authentication for some applications, so the cloud policy is bypassed through a path that never reaches the identity provider.",
        mitigation:
          "Inventory and block legacy and on-premises authentication paths, and treat hybrid connectors as Tier 0 infrastructure with the same monitoring as domain controllers.",
      },
      {
        title: "Helpdesk Reset After Policy Enforcement",
        scenario:
          "MFA is strong at login, but a convincing service-desk call re-enrols an attacker-controlled factor and the enforcement is undone through the recovery process.",
        mitigation:
          "Apply identity-verification requirements and dual approval to factor reset and re-enrolment, and alert on MFA method changes for privileged accounts as a high-severity event.",
      },
    ],
    detection: [
      {
        source: "Identity Provider Sign-In Logs",
        signal:
          "Successful sign-ins where the session cookie was issued to one IP or ASN and reused from another, or where the user-agent and TLS fingerprint change mid-session.",
      },
      {
        source: "Authentication Method and Consent Auditing",
        signal:
          "New MFA method registrations, device-code authentication grants, and OAuth application consents from users or tenants with no prior history.",
      },
      {
        source: "Proxy and DNS Telemetry",
        signal:
          "Internal users resolving lookalike domains that proxy to the real identity provider, and TLS certificates issued for those domains within the last 30 days.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run an isolated lab tenant with a local proxy kit, demonstrate cookie replay, then enable FIDO2 authentication strength, token protection, and device-code blocking and measure what each control changes.",
      tools: ["Evilginx", "Microsoft Entra ID", "Azure CLI", "mitmproxy", "FIDO2 security key"],
      verificationSteps: [
        "Confirm the captured cookie replays successfully before any control is enabled.",
        "Confirm the WebAuthn ceremony fails on the lookalike origin once FIDO2 strength is enforced.",
        "Confirm token protection causes the replayed session to be rejected.",
        "Confirm a device-code flow attempt is blocked by client app type policy.",
      ],
    },
    relatedIds: [9, 10, 62, 64, 121],
  },
  {
    id: 126,
    slug: "126-lfi-rfi-file-inclusion-abuse",
    stageId: 10,
    title: "Local and Remote File Inclusion, Wrapper Abuse & Log Poisoning",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Exploiting include-style file resolution to read arbitrary files, execute attacker-controlled content through PHP wrappers, filter chains, session and log poisoning, and upload-to-include chaining, then closing the class with constant file maps and strict open_basedir containment.",
    mentalModel:
      "File inclusion is a path-construction flaw that becomes remote code execution because the include mechanism will happily evaluate any file whose contents happen to be valid code. The distinguishing property is that the attacker rarely needs to upload a webshell: logs, session files, temporary uploads, and mail spools are already writable by the application, so the attack converts a read primitive into execution using files that already exist. The fix is to stop constructing paths from input at all.",
    standards: [
      "OWASP Top 10:2025 A01 Broken Access Control and A05 Injection",
      "CWE-98: Improper Control of Filename for Include",
      "CWE-22: Path Traversal",
    ],
    subtopics: [
      {
        title: "Path Traversal and Null-Byte Era Bypasses",
        explanation:
          "Inclusion of a user-supplied path allows traversal with ../ sequences to read or execute arbitrary files. Length limits, null-byte truncation in older runtimes, and double-encoding were historically used to defeat extension-appending filters.",
        keyMechanism:
          "The filesystem resolves the path after the application's filter runs, so any mismatch between what the filter validates and what the runtime opens becomes a bypass.",
      },
      {
        title: "PHP Wrapper Abuse and Filter Chains",
        explanation:
          "The php://filter wrapper can base64-encode a target file for disclosure, and chained convert filters can synthesize arbitrary content from an existing file, turning a read-only primitive into code execution without any upload.",
        keyMechanism:
          "Wrappers change how the runtime interprets a path, so a defence that only blocks ../ but permits wrapper schemes leaves the include primitive fully intact.",
      },
      {
        title: "Log, Session and Upload Poisoning",
        explanation:
          "When an attacker can write code into a file the application later includes, the include target itself is benign: access logs contain the user-agent string, session files contain serialized input, and upload directories contain attacker files.",
        keyMechanism:
          "The poisoning write and the include read are separate requests, often through different components, so a filter on one endpoint does not stop the chain.",
      },
      {
        title: "Containment: Constant Maps and open_basedir",
        explanation:
          "The durable fix is to never build an include path from input: resolve a key through a constant map, or better, autoload by class name. Add open_basedir, disable remote includes, restrict wrapper schemes, and place uploads outside the document root without execute permission.",
        keyMechanism:
          "If the set of includable paths is a fixed, code-defined list, the attacker's input can only select among safe values, which eliminates the primitive rather than filtering it.",
      },
    ],
    practicalExample: {
      title: "Exploiting a Language-Selector Include vs. Mapping It to Constants",
      scenario:
        "A PHP application loads a language pack by concatenating a request parameter into an include path, and the upload directory sits inside the document root with execute permission.",
      vulnerableOrAttack: {
        language: "php",
        filename: "lang.vulnerable.php",
        code: `<?php
// Vulnerable: request input becomes part of the include path
$lang = $_GET['lang'] ?? 'en';

// Attacker payloads:
//   ?lang=../../../../etc/passwd
//   ?lang=php://filter/convert.base64-encode/resource=../config/database.php
//   ?lang=../../uploads/avatar.php   (poisoned upload)
include __DIR__ . "/lang/" . $lang . ".php";

echo greeting();`,
        annotation:
          "Three distinct primitives from one line: traversal to read files, the php://filter wrapper to disclose source without executing it, and inclusion of an attacker-uploaded file for code execution.",
      },
      hardenedOrDefense: {
        language: "php",
        filename: "lang.hardened.php",
        code: `<?php
declare(strict_types=1);

// Fixed map: input selects a key, never a path
const LANG_MAP = [
    'en' => __DIR__ . '/lang/en.php',
    'pt' => __DIR__ . '/lang/pt.php',
    'es' => __DIR__ . '/lang/es.php',
];

$requested = $_GET['lang'] ?? 'en';
$lang = is_string($requested) && isset(LANG_MAP[$requested]) ? $requested : 'en';

$path = LANG_MAP[$lang];
$real = realpath($path);
$base = realpath(__DIR__ . '/lang');

if ($real === false || $base === false || !str_starts_with($real, $base . DIRECTORY_SEPARATOR)) {
    http_response_code(400);
    exit('invalid language');
}

require $real;

echo greeting();`,
        annotation:
          "Eliminates the primitive instead of filtering it: the parameter can only select a key from a code-defined map, the resolved path is re-validated against the base directory, and no wrapper scheme can reach require.",
      },
      walkthrough: [
        "Reproduce traversal disclosure against the vulnerable lab page and confirm the returned file content.",
        "Reproduce source disclosure with a php://filter chain and confirm the runtime never executes the target file.",
        "Upload a benign marker file and include it to confirm the poisoning chain reaches code execution.",
        "Apply the constant-map fix, set open_basedir, disable remote includes, and confirm all three payloads now return an error.",
      ],
    },
    caveats: [
      {
        title: "Blocking ../ Does Not Close the Class",
        detail:
          "Wrapper schemes, absolute paths, and encoded traversal all bypass a naive ../ filter, and log or session poisoning never uses traversal at all. Only removing attacker control of the path closes the class.",
      },
      {
        title: "open_basedir Is a Guardrail, Not a Boundary",
        detail:
          "open_basedir restricts PHP's file functions but does not cover every extension or subprocess path, and a misconfigured value can still include uploaded content. Pair it with a constant map and a non-executable upload directory.",
      },
      {
        title: "Framework Template Resolution Reintroduces the Pattern",
        detail:
          "Template engines that accept a user-controlled view or partial name can recreate inclusion even when application code never calls include directly, so review framework-level template selection as part of the same class.",
      },
    ],
    edgeCases: [
      {
        title: "Null-Byte Truncation on Legacy Runtimes",
        scenario:
          "An older runtime truncates the path at a null byte, so a payload ending in %00 defeats an appended .php extension and includes an unintended file.",
        mitigation:
          "Treat any runtime old enough to truncate at null bytes as a finding in itself, and validate that rejected paths never reach the include statement.",
      },
      {
        title: "Session File Inclusion After Authentication",
        scenario:
          "The include target is a session file whose contents are influenced by an earlier request, so the poisoning write requires only a normal authenticated action.",
        mitigation:
          "Store sessions outside the include root and never allow session identifiers or session-derived values to reach a path used by include or require.",
      },
      {
        title: "Upload Directory Inside Document Root",
        scenario:
          "Even with a constant map for the language selector, a second endpoint includes a user-supplied upload name, so the original fix does not cover the sibling path.",
        mitigation:
          "Move uploads outside the document root, strip execute permission, and audit every include and require in the codebase for input-derived paths.",
      },
    ],
    detection: [
      {
        source: "Web Application Firewall and Access Logs",
        signal:
          "Requests containing ../ sequences, php:// or data:// wrapper schemes, or encoded traversal in parameters that select templates, languages, or views.",
      },
      {
        source: "File Access and Process Telemetry",
        signal:
          "The web server process reading /etc/passwd, application configuration, or session files, and include or require of files under an upload directory.",
      },
      {
        source: "Static Analysis and Code Review",
        signal:
          "Include, require, and template-selection calls whose argument concatenates request data, flagged by Semgrep or CodeQL path-construction rules.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a local PHP lab page with an input-driven include, exercise traversal, wrapper disclosure, and upload poisoning, then apply the constant-map fix and verify each payload is rejected.",
      tools: ["PHP built-in server", "Burp Suite", "Semgrep", "DVWA"],
      verificationSteps: [
        "Confirm the traversal payload returns file content before the fix and an error after it.",
        "Confirm the php://filter payload discloses source before the fix and is rejected after it.",
        "Confirm the poisoned upload executes before the fix and fails after uploads are moved outside the include root.",
        "Confirm a Semgrep rule flags the vulnerable include and passes the constant-map version.",
      ],
    },
    relatedIds: [15, 16, 81, 84],
  },
];
