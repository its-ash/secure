import type { Technique } from "@/types/curriculum";

export const stage2Techniques: Technique[] = [
  {
    id: 31,
    slug: "31-stack-buffer-overflow",
    stageId: 2,
    title: "Stack Buffer Overflow (Stack Smashing)",
    type: "Offensive",
    difficulty: "Foundation",
    summary:
      "Find code that writes past fixed-size stack buffers. Show how the extra bytes corrupt local variables and return addresses.",
    mentalModel:
      "On x86-64 and ARM64, the call stack keeps control data (return addresses, frame pointers) next to program data (local buffers), all in one memory region. The stack grows down. Writes go up. When a copy routine has no bound that matches the buffer size, untrusted input passes the end of the buffer and overwrites the return address that the epilogue loads.",
    instantExamples: {
      small:
        "Copying 80 bytes into `char username[64]` via unchecked `memcpy` runs past the array end into saved `RBP` and the saved return address.",
      tricky:
        "Passing `int len = -1` passes `if (len < sizeof(buf))` in signed comparison, then wraps to a huge `size_t` count inside `memcpy`.",
    },
    standards: [
      "CWE-121: Stack-based Buffer Overflow",
      "CWE-787: Out-of-bounds Write",
      "OWASP ASVS 5.0 V1.4 (Memory, String, and Unmanaged Code)",
    ],
    subtopics: [
      {
        title: "Stack Frame Layout and Epilogue Control",
        explanation:
          "On x86-64, `CALL` pushes the return address onto the stack and the prologue optionally pushes the caller frame pointer (`RBP`) before subtracting `RSP` for locals (on ARM64, `BL` saves the return address in `x30` and non-leaf prologues spill `x29`/`x30` to the stack). An unbounded write past a local array reaches saved frame metadata and the return address sequentially.",
        keyMechanism:
          "Epilogue `RET` loads the saved return address from the stack into the instruction pointer without verifying whether it was modified after the prologue.",
        example:
          "If a 64-byte local buffer sits at `rbp-0x40`, writing 72+ bytes reaches saved `RBP` (`rbp+0x0`) and saved `RIP` (`rbp+0x8`), causing `ret` to jump to an invalid address.",
      },
      {
        title: "Adjacent Local Variable Corruption",
        explanation:
          "Even when stack canaries protect the saved return address, overflowing a buffer can silently overwrite adjacent stack variables placed at higher addresses (such as an `is_authenticated` flag or length integer) before any canary check runs.",
        keyMechanism:
          "Compiler stack-slot reordering mitigates some cases, but structs and arrays in the same frame remain adjacent.",
        example:
          "In a struct containing `char buf[64]` followed by `int is_admin`, writing 65 bytes flips `is_admin` from `0` to non-zero without touching the stack canary.",
      },
      {
        title: "Off-by-One Frame Pointer Overwrite",
        explanation:
          "Writing a single NUL byte past a buffer directly adjacent to the saved RBP alters the least significant byte of the caller frame pointer. When the caller executes `leave; ret`, RSP shifts into attacker-controlled stack data.",
        keyMechanism:
          "A 1-byte overflow corrupts the LSB of saved RBP, redirecting the caller epilogue stack frame.",
        example:
          "A loop writing `buf[64] = '\\0'` changes saved `RBP` from `0x7fffffffe180` to `0x7fffffffe100`, shifting the caller stack frame downward on `leave; ret`.",
      },
      {
        title: "Stack Clash and Guard-Page Skipping",
        explanation:
          "Allocating large stack frames or variable-length buffers (`alloca` / VLAs) can decrement `RSP` past the OS stack guard page in a single subtraction, colliding the stack directly with adjacent memory regions such as the heap or shared mappings.",
        keyMechanism:
          "Compiler `-fstack-clash-protection` probes every 4 KB page increment during stack growth so the guard page always traps before collision.",
        example:
          "Subtracting `0x20000` from `RSP` in one instruction jumps straight over a 4 KB guard page, whereas `-fstack-clash-protection` inserts a probe every `0x1000` bytes.",
      },
    ],
    practicalExample: {
      title: "Identifying and Fixing an Unbounded Stack Copy in a Packet Parser",
      scenario:
        "A legacy C network daemon parses a length-prefixed header field into a 64-byte stack buffer without validating the incoming `uint16_t` length against `sizeof(username)` or `sizeof(pkt->data)`.",
      vulnerableOrAttack: {
        language: "c",
        filename: "vulnerable_parser.c",
        code: `#include <string.h>
#include <stdint.h>

typedef struct {
    uint16_t len;
    char data[512];
} packet_t;

int parse_username(const packet_t *pkt) {
    int authenticated = 0;
    char username[64];

    /* BUG: uint16_t len can reach 65535, overflowing username[64] and over-reading pkt->data[512] */
    memcpy(username, pkt->data, pkt->len);
    username[63] = '\\0';

    if (strncmp(username, "admin", 5) == 0) {
        return authenticated;
    }
    return 0;
}`,
        annotation:
          "Trusting caller-supplied `pkt->len` (up to 65535 bytes for `uint16_t`) inside `memcpy` overflows `username[64]` and over-reads `pkt->data[512]`, corrupting `authenticated`, saved RBP, and the return address.",
      },
      hardenedOrDefense: {
        language: "c",
        filename: "hardened_parser.c",
        code: `#include <string.h>
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint16_t len;
    char data[512];
} packet_t;

int parse_username(const packet_t *pkt, char *out, size_t out_cap) {
    char username[64];
    if (pkt == NULL || out == NULL || out_cap < sizeof(username)) {
        return -1;
    }
    if (pkt->len >= sizeof(username) || pkt->len > sizeof(pkt->data)) {
        return -1;
    }

    memcpy(username, pkt->data, pkt->len);
    username[pkt->len] = '\\0';
    memcpy(out, username, pkt->len + 1);
    return 0;
}`,
        annotation:
          "Rejecting `pkt->len >= sizeof(username)` and `pkt->len > sizeof(pkt->data)` before `memcpy` prevents both stack overflow and source over-read while guaranteeing space for the NUL terminator.",
      },
      walkthrough: [
        "Inspect the destination buffer size (`sizeof(username) == 64`) and source buffer size (`sizeof(pkt->data) == 512`), tracing every copy length back to untrusted input.",
        "Verify in a debugger (`gdb` / `pwndbg`) whether an oversized test packet triggers a SIGSEGV on `ret` or alters adjacent stack variables.",
        "Enforce explicit upper-bound checks strictly smaller than `sizeof(username)` and within `sizeof(pkt->data)` so NUL termination cannot cause an off-by-one write.",
        "Compile with `-fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=3 -O2` to add defense-in-depth checks.",
      ],
    },
    caveats: [
      {
        title: "Signed-to-Unsigned Integer Truncation",
        detail:
          "Checking `if (len < sizeof(buf))` on a signed `int len` allows negative values to pass and wrap into huge `size_t` counts inside `memcpy`.",
        example:
          "With `int len = -5` and `sizeof(buf) == 64`, `len < (int)sizeof(buf)` evaluates true, then `memcpy(buf, src, len)` converts `-5` to `SIZE_MAX - 4`.",
      },
      {
        title: "Compiler Frame Reordering Varies by Optimization Level",
        detail:
          "Under `-O0`, locals may sit in declaration order, whereas `-O2` with stack protector places buffers closer to the canary; vulnerability triage must test release-build binaries.",
        example:
          "An overflow past `username[64]` overwrites `authenticated` in `-O0` debug builds, while `-O2 -fstack-protector-strong` moves `username` next to the canary.",
      },
      {
        title: "Debug Builds Disable Fortification and Mask Layout Bugs",
        detail:
          "`_FORTIFY_SOURCE` checks are inactive at `-O0`, and extra debug frame padding can absorb small overflows that become exploitable under `-O2` release flags.",
        example:
          "Compiling with `-O0 -D_FORTIFY_SOURCE=3` emits unfortified `memcpy` and extra alignment padding, hiding a 4-byte overrun that only surfaces under `-O2`.",
      },
    ],
    edgeCases: [
      {
        title: "Off-by-One Frame Pointer Overwrite",
        scenario:
          "A loop writes `i <= 64` instead of `i < 64` into `buf[64]`, overwriting only the lowest byte of saved RBP with `0x00`.",
        mitigation:
          "Compile with `-fsanitize=address` during CI testing to catch 1-byte redzone violations immediately, and enforce strict `< sizeof(buf)` loop bounds.",
        example:
          "Running `for (int i = 0; i <= 64; i++) buf[i] = 0;` writes 1 byte into the redzone, triggering ASan `WRITE of size 1 at ... located 0 bytes after 64-byte region`.",
      },
      {
        title: "Variable-Length Arrays (VLAs) and alloca()",
        scenario:
          "Allocating `char buf[user_len]` on the stack with `alloca()` or a C99 VLA lets a large `user_len` jump across the stack guard page straight into adjacent mappings (Stack Clash).",
        mitigation:
          "Ban `alloca()` and VLAs via `-Wvla -Werror=vla`, compile with `-fstack-clash-protection`, and use bounded heap allocations.",
        example:
          "Calling `char scratch[hdr.len];` with `hdr.len = 262144` skips past a 4 KB guard page in one `sub rsp, rax` instruction unless `-fstack-clash-protection` probes each page.",
      },
      {
        title: "Struct Alignment Padding Absorbing Small Overflows",
        scenario:
          "A 2-byte overrun past an odd-sized stack buffer writes only into compiler alignment padding in one build, hiding the bug until a toolchain upgrade or struct layout change shifts a pointer into that slot.",
        mitigation:
          "Run CI tests with `-fsanitize=address` and `-fsanitize=bounds` so redzones detect every out-of-bounds byte regardless of alignment padding.",
        example:
          "Writing 12 bytes into `char tag[10]` inside `struct { char tag[10]; uint32_t flags; }` only hits 2 hidden padding bytes until another `uint16_t` field is inserted after `tag`.",
      },
    ],
    detection: [
      {
        source: "Linux systemd-coredump / kernel dmesg",
        signal:
          "Process terminations with `SIGSEGV` at non-canonical or unmapped instruction pointers, or `SIGABRT` carrying `*** stack smashing detected ***` from `__stack_chk_fail` on exposed parser daemons.",
        example:
          "`kernel: parserd[4192]: segfault at 414141414141 ip 00000000004012a4 sp 00007ffe2c10 error 4` or `*** stack smashing detected ***: terminated` in `journalctl`.",
      },
      {
        source: "EDR / host crash telemetry",
        signal:
          "Repeated worker restarts or crash bursts (`SEGV_MAPERR`) from a network-facing service within a short window, indicating stack overflow probing or brute-force attempts.",
        example:
          "EDR alert: `worker_pid` exited with `SIGSEGV (SEGV_MAPERR)` 14 times in 60s under systemd `Restart=always` while reading packets on port `8443`.",
      },
      {
        source: "CI sanitizer & SAST pipeline logs",
        signal:
          "AddressSanitizer `ERROR: AddressSanitizer: stack-buffer-overflow` reports or Semgrep/CodeQL findings for unchecked `memcpy`/`strcpy` length arguments.",
        example:
          "`ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffc8b10 at pc 0x55a1 WRITE of size 128 in parse_username vulnerable_parser.c:14`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Build a test C parser in a local container, inspect its stack frame layout in `pwndbg` using a cyclic pattern (`cyclic 128`), and measure the exact offset to saved RBP and RIP before patching the length check.",
      tools: ["gcc / clang", "gdb with pwndbg", "AddressSanitizer (-fsanitize=address)", "checksec"],
      verificationSteps: [
        "Run the unpatched binary with a 128-byte cyclic input and confirm `pwndbg` reports a crash at `ret` with overwritten saved RIP.",
        "Recompile with `-fsanitize=address` and verify ASan pinpoints the exact line and byte offset of the stack-buffer-overflow.",
        "Apply the bounds check, re-run the same oversized input, and confirm clean error handling (`return -1`) with zero sanitizer alerts.",
        "Inspect `dmesg` or `coredumpctl list` in the local lab to confirm the unhardened crash logs a fault while the hardened build produces zero crash events.",
      ],
    },
    relatedIds: [32, 37, 38, 39],
  },
  {
    id: 32,
    slug: "32-bounds-checked-safe-apis",
    stageId: 2,
    title: "Bounds-Checked Safe String/Memory APIs",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Replace unsafe C string calls with bounds-checked APIs. Pass the destination size to every copy so the code cannot overflow.",
    mentalModel:
      "Classic C functions (`gets`, `strcpy`, `strcat`, `sprintf`) take only a destination pointer. They trust the caller to check space. Safe memory APIs take the destination capacity as a parameter. They truncate extra input or return an error, so the API enforces the bound, not the caller.",
    instantExamples: {
      small:
        "Replacing `sprintf(out, \"%s.conf\", name)` with `snprintf(out, cap, \"%s.conf\", name)` caps writes at `cap - 1` bytes plus a guaranteed `\\0`.",
      tricky:
        "Calling `snprintf(dst, sizeof(dst), \"%s\", src)` inside a helper where `dst` is `char *dst` caps at 8 bytes (`sizeof(char *)`), silently truncating strings.",
    },
    standards: [
      "CWE-120: Buffer Copy without Checking Size of Input",
      "CWE-242: Use of Inherently Dangerous Function",
      "CERT C Coding Standard STR31-C / STR32-C",
      "OWASP ASVS 5.0 V1.4 (Memory, String, and Unmanaged Code)",
    ],
    subtopics: [
      {
        title: "Pitfalls of Legacy Bounded Functions (strncpy / strncat)",
        explanation:
          "`strncpy` does not guarantee NUL termination when the source meets or exceeds `n`, and it zero-pads the entire remaining buffer, hurting performance. `strncat` treats `n` as source bytes rather than total destination capacity.",
        keyMechanism:
          "Always verify whether the size parameter denotes total buffer size (`snprintf`, `strlcpy`) or remaining space (`strncat`).",
        example:
          "`strncpy(dst, \"1234\", 4)` leaves `dst` missing a trailing `'\\0'`, and `strncat(dst, src, sizeof(dst))` overflows when `dst` already holds data because `n` means remaining space.",
      },
      {
        title: "Truncation-Aware APIs (snprintf, strlcpy, memcpy_s)",
        explanation:
          "`snprintf(dst, sizeof(dst), ...)` always NUL-terminates when size > 0 and returns the would-be length, enabling callers to detect silent truncation. `strlcpy` (POSIX.1-2024 / BSD / glibc 2.38+) similarly enforces NUL termination, while C11 Annex K `memcpy_s` is Windows/MSVC-oriented and unimplemented in glibc/musl.",
        keyMechanism:
          "Checking `ret < 0 || (size_t)ret >= sizeof(dst)` turns silent truncation into an explicit validation failure.",
        example:
          "`int n = snprintf(buf, 8, \"/etc/shadow\");` writes `\"/etc/sh\"` and returns `11`, so `n >= 8` immediately flags truncation before opening the shortened path.",
      },
      {
        title: "Compile-Time Object Size Checking (_FORTIFY_SOURCE=3)",
        explanation:
          "Modern glibc with `-D_FORTIFY_SOURCE=3` and `-O2` replaces `memcpy`, `strcpy`, and `snprintf` calls with `__builtin_dynamic_object_size`-checked variants that abort immediately if a runtime copy exceeds the compiler-known allocation size.",
        keyMechanism:
          "`_FORTIFY_SOURCE=3` tracks dynamic allocations (`malloc(n)`) in addition to static stack buffers.",
        example:
          "With `-O2 -D_FORTIFY_SOURCE=3`, `char *p = malloc(n); memcpy(p, src, n + 4);` resolves to `__memcpy_chk` and aborts instead of overflowing the heap chunk.",
      },
      {
        title: "Length-Tracked Slice Abstractions and Allocation Overflow Guards",
        explanation:
          "Pairing every pointer with an explicit `(ptr, len, cap)` slice struct (or C++ `std::span` / `std::string_view`) eliminates implicit NUL-scan assumptions, while `calloc`/`reallocarray` or `__builtin_mul_overflow` prevents integer wraparound in allocation sizing prior to copying.",
        keyMechanism:
          "Carrying explicit capacity metadata alongside every buffer prevents pointer-decay size loss across function boundaries.",
        example:
          "Replacing `malloc(count * sizeof(item_t))` with `reallocarray(NULL, count, sizeof(item_t))` returns `NULL` with `ENOMEM` when multiplication would overflow `size_t`.",
      },
    ],
    practicalExample: {
      title: "Migrating Dangerous Path Formatting to Explicit Bounds Verification",
      scenario:
        "A system utility constructs a configuration file path from a user-supplied profile name using `sprintf` and `strcat`.",
      vulnerableOrAttack: {
        language: "c",
        filename: "unsafe_path.c",
        code: `#include <stdio.h>
#include <string.h>

void build_config_path(char *out, const char *home, const char *profile) {
    /* BUG: No destination size parameter; sprintf and strcat can overflow */
    sprintf(out, "%s/.config/", home);
    strcat(out, profile);
    strcat(out, ".conf");
}`,
        annotation:
          "`build_config_path` lacks a capacity argument and chains `sprintf` and `strcat`, allowing long `home` or `profile` strings to overflow `out`.",
      },
      hardenedOrDefense: {
        language: "c",
        filename: "safe_path.c",
        code: `#include <stdio.h>
#include <stddef.h>

int build_config_path(char *out, size_t out_cap, const char *home, const char *profile) {
    if (out == NULL || out_cap == 0 || home == NULL || profile == NULL) {
        return -1;
    }

    int written = snprintf(out, out_cap, "%s/.config/%s.conf", home, profile);
    if (written < 0 || (size_t)written >= out_cap) {
        out[0] = '\\0';
        return -1;
    }
    return 0;
}`,
        annotation:
          "Passing `out_cap`, using a single `snprintf`, and rejecting `written >= out_cap` prevents overflow and clears partial output on truncation.",
      },
      walkthrough: [
        "Grep the codebase for banned symbols (`gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf %s`).",
        "Add explicit `size_t cap` parameters to internal helper functions that accept output buffers.",
        "Check `snprintf` return values so truncated paths or SQL/command strings are rejected rather than used partially.",
        "Enable compiler warnings `-Wformat-overflow -Wstringop-overflow -Werror=implicit-function-declaration` and `_FORTIFY_SOURCE=3`.",
      ],
    },
    caveats: [
      {
        title: "Silent Truncation Can Still Be a Security Bug",
        detail:
          "Using `strlcpy` or `snprintf` without checking the return value stops memory corruption but can truncate paths, extensions, or authorization strings into valid unintended targets.",
        example:
          "Ignoring `snprintf` return on a 16-byte buffer turns `\"/srv/uploads/user.txt\"` into `\"/srv/uploads/us\"`, silently opening or writing a different file.",
      },
      {
        title: "Pointer-Only Parameters Defeat sizeof()",
        detail:
          "Writing `sizeof(out)` inside a function where `out` is `char *out` evaluates to 8 bytes (pointer size) on 64-bit systems, not the buffer capacity.",
        example:
          "In `void fmt(char *out)` called with `char path[256]`, `snprintf(out, sizeof(out), ...)` passes `8` instead of `256` and drops everything past 7 characters.",
      },
      {
        title: "C11 Annex K (*_s) Portability Gaps Across Toolchains",
        detail:
          "`strcpy_s` and `memcpy_s` are available on MSVC but absent from glibc and musl; relying on Annex K in cross-platform C forces ad-hoc shims with inconsistent error-handler semantics.",
        example:
          "Compiling code calling `memcpy_s` with `gcc` on Linux fails with `implicit declaration of function 'memcpy_s'` unless an external shim library is linked.",
      },
    ],
    edgeCases: [
      {
        title: "Non-Constant Format String in snprintf",
        scenario:
          "Calling `snprintf(dst, cap, user_input)` instead of `snprintf(dst, cap, \"%s\", user_input)` introduces a format string vulnerability even though the buffer size is bounded.",
        mitigation:
          "Always supply a literal format string (`\"%s\"`) and compile with `-Wformat -Wformat-security -Werror=format-security`.",
        example:
          "Passing `user_input = \"%p.%p\"` to `snprintf(dst, sizeof(dst), user_input)` writes hex stack addresses into `dst` even though `sizeof(dst)` is bounded.",
      },
      {
        title: "Off-by-One Allocation for NUL Byte in strlen() Copies",
        scenario:
          "Allocating `malloc(strlen(s))` instead of `malloc(strlen(s) + 1)` leaves no room for the trailing NUL when copying with `memcpy`.",
        mitigation:
          "Prefer `strdup` / `strndup` (with NULL checks) or compute `size_t len = strlen(s);` and verify `len <= SIZE_MAX - 1` before `malloc(len + 1)`.",
        example:
          "For `s = \"hello\"` (`strlen(s) == 5`), `char *p = malloc(5); strcpy(p, s);` writes `'\\0'` at `p[5]`, causing a 1-byte heap-buffer-overflow.",
      },
      {
        title: "Overlapping Buffers Passed to memcpy",
        scenario:
          "Shifting bytes inside a single buffer with `memcpy(buf, buf + offset, len)` invokes undefined behavior and corrupts data under backward-copying AVX/SSE libc routines.",
        mitigation:
          "Use `memmove` whenever source and destination ranges can overlap, and enable `-fsanitize=address` in CI to detect overlapping `memcpy` calls.",
        example:
          "Calling `memcpy(buf, buf + 4, 32)` fails under ASan with `ERROR: AddressSanitizer: memcpy-param-overlap: memory ranges overlap`.",
      },
    ],
    detection: [
      {
        source: "CI SAST / linter logs (clang-tidy, Semgrep, CodeQL)",
        signal:
          "Build alerts flagging banned unbounded symbols (`gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf %s`) or ignored return values on `snprintf`.",
        example:
          "`unsafe_path.c:6:5: warning: call to function 'sprintf' is insecure [clang-analyzer-security.insecureAPI.strcpy]`.",
      },
      {
        source: "Release artifact binary audit (`checksec --fortify-file`, `nm -u`)",
        signal:
          "Shipped ELF binaries importing unfortified `memcpy`/`snprintf` symbols instead of `__memcpy_chk`/`__snprintf_chk`, indicating `_FORTIFY_SOURCE` regression.",
        example:
          "`checksec --fortify-file=./tool` prints `Fortified functions: 0` while `nm -u ./tool` lists raw `U memcpy` and `U sprintf`.",
      },
      {
        source: "Systemd journal / runtime crash logs",
        signal:
          "Process aborts containing `*** buffer overflow detected ***: terminated` from glibc `__fortify_fail`, revealing an active overrun trapped at runtime.",
        example:
          "`systemd-coredump: Process 9104 (cfgtool) dumped core; stderr: *** buffer overflow detected ***: terminated`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit a C codebase with Semgrep and compiler fortify flags, replace unsafe string routines with `snprintf` return-checked wrappers, and verify `_FORTIFY_SOURCE=3` catches simulated dynamic overruns.",
      tools: ["gcc / clang (-D_FORTIFY_SOURCE=3)", "Semgrep C rules", "clang-tidy (bugprone-*)"],
      verificationSteps: [
        "Run `clang-tidy` with `cert-*` and `bugprone-*` checks to flag all legacy unbounded string calls.",
        "Inspect compiled symbols using `nm -u binary` to confirm `__snprintf_chk` and `__memcpy_chk` fortified wrappers are linked.",
        "Pass an oversized input to the hardened wrapper and verify it returns `-1` and zeroes `out[0]` without crashing.",
        "Reintroduce a test `sprintf` call in a scratch branch and confirm CI SAST (`Semgrep` / `-Werror=format-overflow`) blocks the build.",
      ],
    },
    relatedIds: [31, 35, 39, 45],
  },
  {
    id: 33,
    slug: "33-heap-exploitation",
    stageId: 2,
    title: "Heap Exploitation (Overflow, Use-After-Free, Double-Free)",
    type: "Offensive",
    difficulty: "Advanced",
    summary:
      "Study how heap overflows, use-after-free bugs (UAF), and double frees corrupt allocator metadata. Turn these bugs into read/write primitives.",
    mentalModel:
      "Heap buffers live next to allocator freelist metadata and C++ vtable pointers, and their lifetime is not fixed like stack variables. A use-after-free keeps a pointer to freed memory. An overflow writes into the next chunk. Both let the attacker steer how the allocator recycles chunks, so a controlled allocation lands on top of a sensitive object or a freelist pointer.",
    instantExamples: {
      small:
        "Calling `free(active)` without setting `active = NULL`, then allocating a same-size `char *note = malloc(32)`, causes `active` and `note` to alias the exact same chunk.",
      tricky:
        "Nullifying `active = NULL` inside a cleanup helper still leaves a use-after-free if another struct or callback table kept a copy of the original pointer.",
    },
    standards: [
      "CWE-416: Use After Free",
      "CWE-415: Double Free",
      "CWE-122: Heap-based Buffer Overflow",
    ],
    subtopics: [
      {
        title: "Heap Chunk Layout and Freelist Binning (ptmalloc2)",
        explanation:
          "Allocators like glibc `ptmalloc2` organize freed memory into size-indexed bins (tcache, fastbins, unsorted, small, large). Inline chunk headers store `prev_size`, `size` (plus `PREV_INUSE` flag), and `fd`/`bk` freelist pointers.",
        keyMechanism:
          "While a chunk is free, its user data area stores freelist `fd` pointers; writing to a freed object corrupts the freelist.",
        example:
          "Right after `free(p)` puts a 32-byte allocation into glibc tcache, the first 8 bytes at `p` hold the mangled `next` pointer instead of old user data.",
      },
      {
        title: "Use-After-Free (UAF) Type Confusion and Vtable Hijacking",
        explanation:
          "If Object A containing a function pointer is freed, a dangling pointer remains. Triggering a new allocation of the same size class places attacker-controlled bytes into Object A's slot, hijacking indirect calls on next use.",
        keyMechanism:
          "Same-size reallocation turns a temporal memory error into controlled object substitution.",
        example:
          "Freeing a 32-byte `SessionHandler` and allocating a 32-byte user string places string bytes directly over the `on_event` function pointer slot.",
      },
      {
        title: "Tcache Poisoning and Double-Free Primitives",
        explanation:
          "In older glibc versions, freeing the same chunk twice placed it in the thread-local tcache twice, letting two subsequent `malloc` calls return the same address or redirect `next` pointers to an arbitrary target address.",
        keyMechanism:
          "Modern glibc mitigates naive tcache tampering with per-tcache `key` checks and Safe-Linking pointer mangling.",
        example:
          "Calling `free(p); free(p);` on glibc >= 2.29 detects the matching `tcache_entry->key` and aborts with `free(): double free detected in tcache 2`.",
      },
      {
        title: "Heap Buffer Overflows and Adjacent Chunk Corruption",
        explanation:
          "Writing past the end of a heap buffer overwrites either the adjacent chunk's inline header (`size` and `PREV_INUSE` bit) or a neighboring application object on the same slab, enabling chunk overlap during consolidation or direct function-pointer corruption.",
        keyMechanism:
          "Spatial heap overruns corrupt neighboring metadata or sibling objects without touching the stack.",
        example:
          "Writing 32 bytes into a 24-byte `malloc(24)` buffer clobbers the adjacent chunk's 8-byte `size` field, triggering `malloc(): corrupted top size` on the next allocation.",
      },
    ],
    practicalExample: {
      title: "Demonstrating a Use-After-Free Object Overlap and Nullification Fix",
      scenario:
        "A media session manager deletes a `SessionHandler` struct when a reset command arrives, but leaves a global pointer `active_handler` referencing the freed chunk.",
      vulnerableOrAttack: {
        language: "c",
        filename: "uaf_session.c",
        code: `#include <stdlib.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    void (*on_event)(const char *);
    char name[24];
} SessionHandler;

void default_cb(const char *msg) { printf("Session: %s\\n", msg); }

int main(void) {
    SessionHandler *active = malloc(sizeof(SessionHandler));
    active->on_event = default_cb;
    strcpy(active->name, "guest");

    free(active);
    /* BUG: active is dangling; a same-size allocation reuses the chunk */
    char *user_note = malloc(sizeof(SessionHandler));
    memset(user_note, 'A', sizeof(SessionHandler));

    /* Dereferencing active now reads bytes from user_note */
    active->on_event("ping");
    return 0;
}`,
        annotation:
          "After `free(active)`, the allocator places the 32-byte user allocation (a 48-byte `0x30` chunk including header metadata on 64-bit glibc) into tcache; `malloc(sizeof(SessionHandler))` immediately returns the same chunk for `user_note`, corrupting `active->on_event`.",
      },
      hardenedOrDefense: {
        language: "c",
        filename: "safe_session.c",
        code: `#include <stdlib.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    void (*on_event)(const char *);
    char name[24];
} SessionHandler;

void default_cb(const char *msg) { printf("Session: %s\\n", msg); }

static void destroy_handler(SessionHandler **hp) {
    if (hp != NULL && *hp != NULL) {
        free(*hp);
        *hp = NULL;
    }
}

int main(void) {
    SessionHandler *active = malloc(sizeof(SessionHandler));
    if (!active) return 1;
    active->on_event = default_cb;
    snprintf(active->name, sizeof(active->name), "%s", "guest");

    destroy_handler(&active);
    if (active != NULL) {
        active->on_event("ping");
    }
    return 0;
}`,
        annotation:
          "Passing `SessionHandler **` to a cleanup helper guarantees the pointer is set to `NULL` immediately upon `free()`, preventing post-free dereferences or double-frees.",
      },
      walkthrough: [
        "Trace object ownership and identify all aliases pointing to heap-allocated structs across error and reset paths.",
        "Compile the vulnerable snippet with `-fsanitize=address` and observe ASan's `heap-use-after-free` report showing both the `free` and `malloc` stack traces.",
        "Refactor ownership to a single destroy wrapper taking a double pointer (`**`) that zeroes the pointer immediately after `free()`.",
        "Audit remaining aliases with static analysis (`clang-analyzer` / CodeQL) to ensure no secondary references outlive the owner.",
      ],
    },
    caveats: [
      {
        title: "Setting One Pointer to NULL Does Not Clear Aliases",
        detail:
          "If two structs hold copies of the same heap pointer, nullifying one inside `destroy_handler` leaves the second alias dangling unless reference counting or single ownership is enforced.",
        example:
          "Setting `active = NULL` after `free(active)` still causes a UAF crash when `event_queue[0]->handler` retains a stale copy of the freed address.",
      },
      {
        title: "Heap Layout Nondeterminism Across Allocator Versions",
        detail:
          "Chunk reuse order depends on tcache occupancy, thread arenas, and glibc version; an unexploitable crash in one build can become deterministic overlap under different thread scheduling.",
        example:
          "A dangling pointer crashes harmlessly when tcache is full under glibc 2.31, yet silently aliases a freshly allocated struct when tcache serves LIFO slots on glibc 2.39.",
      },
      {
        title: "Custom Memory Pools Bypass OS Allocator Mitigations and ASan",
        detail:
          "Applications implementing private freelist pools on top of large `malloc`/`mmap` arenas bypass glibc Safe-Linking and ASan redzones unless explicitly instrumented with `ASAN_POISON_MEMORY_REGION`.",
        example:
          "A custom slab pool returning recycled 64-byte slots from one `mmap` block passes `-fsanitize=address` cleanly even during an active UAF unless the pool calls `ASAN_POISON_MEMORY_REGION` on free.",
      },
    ],
    edgeCases: [
      {
        title: "Tcache Poisoning vs. Safe-Linking Pointer Mangling",
        scenario:
          "Since glibc 2.32, `tcache` and `fastbin` `next` pointers are XOR-mangled with `(chunk_addr >> 12)` (`PROTECT_PTR`). Blindly overwriting `fd` without knowing the heap base address produces an unaligned, invalid pointer that crashes.",
        mitigation:
          "Combine heap hardening (glibc >= 2.34) with pointer-leak prevention and type-isolated allocators so attackers cannot leak `(heap_addr >> 12)`.",
        example:
          "Overwriting a freed tcache `next` field with raw `0x7fff12340000` fails `REVEAL_PTR` alignment checks in glibc 2.35 and aborts with `malloc(): unaligned tcache chunk detected`.",
      },
      {
        title: "Zero-Size Allocations (malloc(0))",
        scenario:
          "Calling `malloc(0)` returns either `NULL` or a minimum-sized valid chunk depending on libc; subsequent writes of even 1 byte corrupt adjacent heap metadata.",
        mitigation:
          "Explicitly reject zero-byte allocation sizes before calling `malloc`, and check for integer overflow in `count * elem_size` via `calloc` or `reallocarray`.",
        example:
          "Passing `count = 0` or an overflowing `uint16_t` size that wraps to `0` into `malloc(0)` returns a valid non-NULL 0x20-byte chunk on glibc, so `buf[0] = 'x'` runs without a NULL check failure.",
      },
      {
        title: "Reference-Count Overflow Triggering Premature Free",
        scenario:
          "A shared object uses a narrow `uint16_t` or unchecked `int` reference counter; incrementing it past its maximum wraps to `0`, causing the next release to free the object while live references remain.",
        mitigation:
          "Use 64-bit atomic reference counts with saturation checks (refusing further increments or pinning permanently at threshold) instead of wrap-prone counters.",
        example:
          "Incrementing a `uint16_t refcount` 65,536 times wraps it to `0`, so the next `obj_put()` calls `free(obj)` while 65,535 live handles still reference it.",
      },
    ],
    detection: [
      {
        source: "Runtime libc / allocator abort logs (`systemd-journald`)",
        signal:
          "Process aborts reporting `double free or corruption`, `corrupted size vs. prev_size`, or `free(): invalid pointer` from `ptmalloc2` integrity checks.",
        example:
          "`sessiond[3312]: free(): double free detected in tcache 2` followed by `SIGABRT` in `journalctl -u sessiond`.",
      },
      {
        source: "CI sanitizer & fuzzing pipelines",
        signal:
          "AddressSanitizer reports for `heap-use-after-free`, `heap-buffer-overflow`, or `attempting double-free`, paired with allocation and deallocation stack traces.",
        example:
          "`ERROR: AddressSanitizer: heap-use-after-free on address 0x603000000040 READ of size 8; freed by thread T0 at uaf_session.c:17`.",
      },
      {
        source: "Crash dump / EDR telemetry",
        signal:
          "Indirect-call `SIGSEGV` crashes where the faulting target register holds ASCII/data bytes or unmapped heap pointers, signaling vtable or callback corruption.",
        example:
          "Core dump shows `SIGSEGV` on `call rax` with `RAX=0x4141414141414141` inside `dispatch_event()`, indicating a heap callback slot was overwritten by string bytes.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Inspect live heap chunk headers and tcache bins using `pwndbg` (`heap`, `bins`, `vis_heap_chunks`) on a vulnerable sample compiled with `-g`, then verify ASan detects the UAF and double-free before applying pointer nullification.",
      tools: ["gdb + pwndbg (`bins` / `vis_heap_chunks`)", "AddressSanitizer (-fsanitize=address)", "Valgrind Memcheck"],
      verificationSteps: [
        "Break before and after `free(active)` in `pwndbg` and run `bins` to observe the chunk entering tcache.",
        "Run the unpatched binary under `-fsanitize=address` and confirm `ERROR: AddressSanitizer: heap-use-after-free` triggers.",
        "Apply `destroy_handler(&active)` and verify Valgrind reports zero invalid reads and zero leaks.",
        "Call `destroy_handler(&active)` a second time in the hardened test and verify it is a safe no-op with zero double-free alerts.",
      ],
    },
    relatedIds: [34, 38, 43, 45],
  },
  {
    id: 34,
    slug: "34-safe-unlinking-type-isolated-heaps",
    stageId: 2,
    title: "Safe Unlinking & Type-Isolated Heap Allocators",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Harden heap allocators with pointer checks, Safe-Linking, quarantine on free, and separate zones per type. This blocks metadata corruption and use-after-free overlap.",
    mentalModel:
      "Classic heap exploits use two facts about general allocators: metadata sits next to user buffers, and a freed chunk can be reused at once as any other type. Hardened allocators break both facts. They check freelist invariants, store metadata out of band, zero memory on free, and split allocations by type or size into isolated arenas.",
    instantExamples: {
      small:
        "Checking `if (fd->bk != p || bk->fd != p) abort();` before unlinking stops forged freelist pointers from mutating arbitrary memory.",
      tricky:
        "Preloading `LD_PRELOAD=libhardened_malloc.so` protects standard `malloc()` calls, yet quietly misses statically linked modules and custom `mmap` object pools.",
    },
    standards: [
      "CWE-416: Use After Free",
      "CWE-122: Heap-based Buffer Overflow",
      "NIST SP 800-218 (SSDF) PW.4",
    ],
    subtopics: [
      {
        title: "Safe Unlinking and Safe-Linking (glibc ptmalloc2)",
        explanation:
          "Safe unlinking checks `P->fd->bk == P && P->bk->fd == P` before removing a chunk from a doubly linked bin, preventing arbitrary write-what-where via forged `fd`/`bk` pointers. Safe-Linking XORs single-linked freelist pointers with ASLR-derived `(addr >> 12)`.",
        keyMechanism:
          "Metadata invariant checks turn forged freelist corruption into immediate process termination (`corrupted double-linked list`).",
        example:
          "In glibc >= 2.32, Safe-Linking stores `(pos >> 12) ^ ptr` in tcache `next` slots, while safe unlinking verifies `P->fd->bk == P && P->bk->fd == P` before removing `P`.",
      },
      {
        title: "Type-Isolated Arenas (PartitionAlloc / Apple kalloc_type)",
        explanation:
          "Modern browsers (Chromium PartitionAlloc dedicated partitions) and kernels (XNU `kalloc_type`, Linux `CONFIG_RANDOM_KMALLOC_CACHES`) place distinct object types or data/pointer classes into separate virtual memory arenas so freeing Type A cannot yield memory for Type B.",
        keyMechanism:
          "Type segregation blocks UAF-driven vtable and function-pointer type confusion even when a dangling pointer exists.",
        example:
          "Under XNU `kalloc_type`, freeing a pointer-bearing kernel struct returns its slot to a typed zone, so a user-controlled data buffer from `KHEAP_DATA_BUFFERS` can never reuse it.",
      },
      {
        title: "Out-of-Band Metadata, Guard Pages, and Zero-on-Free",
        explanation:
          "Hardened allocators like `hardened_malloc` and `mimalloc` secure mode store chunk metadata in separate bitmap regions, insert random guard pages between slabs, and zero freed chunks to stop info leaks and uninitialized-read bugs.",
        keyMechanism:
          "Separating control metadata from user slabs removes inline header overwrite targets altogether.",
        example:
          "In `hardened_malloc`, slab slot states live in out-of-band bitmaps and every `free()` zeroes the slot, so overflowing past a chunk hits a sibling slot or an unmapped `PROT_NONE` guard page instead of allocator headers.",
      },
      {
        title: "Quarantine and Dangling-Pointer Reference Protection (MiraclePtr)",
        explanation:
          "Delaying freed-slot reuse via FIFO quarantine lists or Chromium's MiraclePtr (`BackupRefPtr` / `raw_ptr<T>`) keeps freed memory poisoned and unallocated while any tracked reference remains alive.",
        keyMechanism:
          "Quarantine breaks deterministic same-size UAF reallocation windows and turns dangling dereferences into safe crashes or poisoned reads.",
        example:
          "With `raw_ptr<Session>` (`BackupRefPtr`), calling `delete session` while a `raw_ptr` still holds a reference zaps the memory with poison bytes and holds the slot quarantined until the last `raw_ptr` dies.",
      },
    ],
    practicalExample: {
      title: "Validating Safe Unlinking Checks and Deploying Hardened Allocator Policies",
      scenario:
        "A security engineering team compares standard allocator behavior against a hardened allocator (`hardened_malloc` / Chromium PartitionAlloc style isolation) and implements explicit freelist validation in a custom slab allocator.",
      vulnerableOrAttack: {
        language: "c",
        filename: "naive_unlink.c",
        code: `typedef struct chunk {
    struct chunk *fd;
    struct chunk *bk;
} chunk_t;

/* BUG: Unlinks without checking doubly-linked invariants */
void unsafe_unlink(chunk_t *p) {
    chunk_t *fd = p->fd;
    chunk_t *bk = p->bk;
    fd->bk = bk;
    bk->fd = fd;
}`,
        annotation:
          "Without verifying `fd->bk == p` and `bk->fd == p`, an attacker who overwrites `p->fd` and `p->bk` gains an arbitrary memory write primitive during unlink.",
      },
      hardenedOrDefense: {
        language: "c",
        filename: "safe_unlink.c",
        code: `#include <stdlib.h>

typedef struct chunk {
    struct chunk *fd;
    struct chunk *bk;
} chunk_t;

void safe_unlink(chunk_t *p) {
    chunk_t *fd = p->fd;
    chunk_t *bk = p->bk;
    if (fd == NULL || bk == NULL || fd->bk != p || bk->fd != p) {
        abort();
    }
    fd->bk = bk;
    bk->fd = fd;
}`,
        annotation:
          "Verifying symmetric back-links before mutating pointers ensures `fd` and `bk` genuinely point to `p`, aborting immediately on metadata tampering.",
      },
      walkthrough: [
        "Replace custom in-house `malloc` wrappers or freelists lacking integrity checks with audited allocators or add symmetric unlink invariants.",
        "Enable runtime heap hardening in glibc (Safe-Linking in glibc >= 2.32, or `LD_PRELOAD=libc_malloc_debug.so.0` with `GLIBC_TUNABLES=glibc.malloc.check=3` in staging) or preload `libhardened_malloc.so` for high-risk parser services.",
        "In kernel or browser architectures, separate network/untrusted buffer pools from control objects containing function pointers.",
        "Test out-of-bounds and double-free inputs to confirm the allocator aborts cleanly rather than returning overlapping chunks.",
      ],
    },
    caveats: [
      {
        title: "Safe-Linking Does Not Protect Application Data Inside Chunks",
        detail:
          "XOR-mangling `next` pointers only protects freelist metadata; a UAF inside the same size class or type-compatible struct can still overwrite application function pointers.",
        example:
          "Safe-Linking stays completely untouched when `free(handler)` is followed by `malloc(sizeof(*handler))` that overwrites `handler->callback` via normal user-data writes.",
      },
      {
        title: "Quarantine and Zero-on-Free Increase RSS and CPU Overhead",
        detail:
          "Delaying chunk reuse via quarantine lists and zeroing large buffers on `free()` increases memory footprint and allocation latency, requiring profiling on throughput-critical services.",
        example:
          "Enabling a 256 MB quarantine plus zero-on-free on a video transcoding worker can raise p99 frame allocation latency and push container RSS past cgroup memory limits.",
      },
      {
        title: "LD_PRELOAD Allocators Do Not Cover Static or Private Memory Pools",
        detail:
          "Statically linked binaries and libraries implementing custom `mmap` pools ignore `LD_PRELOAD=libhardened_malloc.so`; allocator hardening must be linked or configured per runtime.",
        example:
          "Running `LD_PRELOAD=/usr/lib/libhardened_malloc.so ./nginx` does not guard `ngx_palloc` chunks allocated out of nginx's internal `mmap`-backed request pools.",
      },
    ],
    edgeCases: [
      {
        title: "Large-Chunk Unlinking Still Requires Size Consistency Checks",
        scenario:
          "Even if `fd->bk == p` passes via a fake chunk inside a controlled buffer, mismatched `size` vs. `next_chunk->prev_size` can bypass naive checks.",
        mitigation:
          "Validate both `fd->bk == p && bk->fd == p` and `chunksize(p) == prev_size(next_chunk(p))` before coalescing.",
        example:
          "When `p->size` claims `0x100` bytes but `next_chunk->prev_size` stores `0x80`, an allocator checking only `fd->bk == p` misses the fake chunk until `chunksize(p) != prev_size(next)` aborts.",
      },
      {
        title: "Cross-Thread Freeing Under Arena Contention",
        scenario:
          "A multi-threaded daemon allocates in Thread A and frees in Thread B, causing chunks to enter remote free queues rather than Thread A's local tcache.",
        mitigation:
          "Test allocator hardening under multi-threaded stress harnesses (TSan + ASan) to verify quarantine and lock-free freelist consistency.",
        example:
          "Under producer-consumer load, Thread A's `malloc()` skips its empty local cache and drains Thread B's remote free queue, shifting chunk reuse timing and masking single-threaded UAF tests.",
      },
      {
        title: "Guard-Page VMA Exhaustion Under Heavy Allocation Bursts",
        scenario:
          "Aggressive guard-page insertion increases Virtual Memory Area (VMA) count and can hit Linux `vm.max_map_count` limits, causing unexpected `ENOMEM` failures in high-concurrency services.",
        mitigation:
          "Benchmark VMA usage under peak load, raise `vm.max_map_count` where needed, or pair slab hardening with probabilistic guard-page sampling (GWP-ASan).",
        example:
          "Allocating 40,000 guarded slabs with 2 VMAs each exceeds the default Linux `vm.max_map_count=65530`, causing `mmap` to fail with `ENOMEM` even with gigabytes of free RAM.",
      },
    ],
    detection: [
      {
        source: "Allocator abort & GWP-ASan crash telemetry",
        signal:
          "Runtime aborts with `corrupted double-linked list`, guard-page `SIGSEGV` faults, or GWP-ASan sampled heap UAF/OOB stack traces aggregated from production hosts.",
        example:
          "`GWP-ASan: Use After Free at 0x7f4a20001ff0 (0 bytes into a 16-byte allocation at 0x7f4a20001ff0) in decode_frame`.",
      },
      {
        source: "Service configuration / container manifest drift audit",
        signal:
          "Alerts when hardened `LD_PRELOAD` allocator configuration (`libhardened_malloc.so`) or Scudo/PartitionAlloc build flags are dropped during deployment.",
        example:
          "Policy check fails when `systemctl show parser.service -p Environment` no longer includes `LD_PRELOAD=/usr/lib/libhardened_malloc.so`.",
      },
      {
        source: "Linux kernel `dmesg` / `systemd-coredump`",
        signal:
          "Spikes in `SIGABRT` heap-integrity exits or `ENOMEM` / `vm.max_map_count` exhaustion warnings on allocator-hardened services.",
        example:
          "`parserd[5180]: corrupted double-linked list` (`SIGABRT`) or `wc -l /proc/<pid>/maps` crossing 60,000 VMAs alongside `mmap: Cannot allocate memory`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a sample C service with `LD_PRELOAD=/usr/lib/libhardened_malloc.so` (or `mimalloc` secure build) and compare how double-free, UAF, and 1-byte slab overflows behave vs. standard glibc.",
      tools: ["hardened_malloc / mimalloc", "GLIBC_TUNABLES (glibc.malloc.perturb / libc_malloc_debug)", "gdb + pwndbg"],
      verificationSteps: [
        "Trigger a simulated double-free under glibc >= 2.34 and confirm `double free or corruption (out)` aborts immediately.",
        "Run the test binary with `LD_PRELOAD` pointing to `hardened_malloc` and verify guard-page/canary violation aborts on 1-byte overflow.",
        "Run with `GLIBC_TUNABLES=glibc.malloc.perturb=85` and confirm freed memory is overwritten with deterministic poison bytes rather than retaining secrets.",
        "Invoke `safe_unlink` in a local unit test with a forged `fd`/`bk` pair and verify `abort()` (`SIGABRT`) triggers before any pointer mutation.",
      ],
    },
    relatedIds: [33, 38, 43, 45],
  },
  {
    id: 35,
    slug: "35-format-string-exploitation",
    stageId: 2,
    title: "Format String Exploitation & Primitive Memory Leaks",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Find code that passes untrusted input as a format string, or reads past buffers. These bugs leak stack and libc pointers and defeat ASLR. `%n` specifiers let an attacker corrupt memory.",
    mentalModel:
      "`printf`-family functions read the format string like small code. It decides how many arguments to pull from registers and the stack. If untrusted input becomes the format argument, the attacker turns a log call into a memory reader (`%p`, `%s`) or writer (`%n`). No overflow is needed, so stack canaries do not help.",
    instantExamples: {
      small:
        "Passing `username = \"%p.%p.%p\"` into `printf(username)` prints live register and stack addresses instead of literal text, leaking ASLR bases without crashing.",
      tricky:
        "Even with `_FORTIFY_SOURCE=3` blocking `%n` in writable memory, `snprintf(msg, cap, user_input)` still leaks stack pointers via `%6$p` and stalls CPU via `%99999999c`.",
    },
    standards: [
      "CWE-134: Use of Externally-Controlled Format String",
      "CWE-125: Out-of-bounds Read",
      "OWASP ASVS 5.0 V1.4 (Memory, String, and Unmanaged Code)",
    ],
    subtopics: [
      {
        title: "Variadic Calling Convention and %p / %x Leaks",
        explanation:
          "On x86-64 System V ABI, `printf(fmt, ...)` pulls its first 5 variadic arguments from `RSI, RDX, RCX, R8, R9` before reading the stack at `%6$p`, whereas `snprintf(dst, size, fmt, ...)` consumes `RDI, RSI, RDX` for fixed arguments so stack slots start at `%4$p`. Unvalidated `%p` leaks stack canaries, saved RBP, and libc pointers.",
        keyMechanism:
          "Direct parameter access (`%N$p`) reads arbitrary stack offsets to defeat ASLR and stack canaries in one request.",
        example:
          "Calling `printf(\"%6$p.%11$p\")` skips the 5 register arguments (`RSI..R9`) on x86-64 and prints the 1st and 6th stack words directly in hexadecimal.",
      },
      {
        title: "Arbitrary Pointer Dereference (%s) and Write (%n)",
        explanation:
          "Placing a target address in a stack-resident buffer and referencing it via `%N$s` reads strings at that address, while `%N$n` writes the number of bytes printed so far to the pointed integer.",
        keyMechanism:
          "`%n` turns a formatting routine into an arbitrary write primitive without sequential buffer overflow.",
        example:
          "In `printf(\"hello%n\", &count)`, `%n` writes `5` into `count`; if the format string is user-controlled, `%N$n` writes the printed byte count to whichever pointer sits in slot `N`.",
      },
      {
        title: "Buffer Over-Reads as Info-Leak Primitives",
        explanation:
          "Separate from format strings, out-of-bounds reads (such as Heartbleed-style `memcpy` of unvalidated length or missing NUL terminators) expose heap secrets and ASLR pointers.",
        keyMechanism:
          "Any info-leak primitive pairs with code-reuse or data-corruption exploits to bypass ASLR/PIE.",
        example:
          "Copying `hdr.len = 4096` bytes from a 16-byte heap buffer into a network reply sends 4080 bytes of adjacent heap pointers and session keys back to the peer.",
      },
      {
        title: "Compiler Format Enforcement and Runtime %n Hardening",
        explanation:
          "Combining `-Wformat -Wformat-security -Werror=format-security` with `__attribute__((format(printf, ...)))` on custom logging wrappers catches non-literal format strings at build time, while `-D_FORTIFY_SOURCE=3` aborts runtime `%n` specifiers located in writable memory.",
        keyMechanism:
          "Enforcing compile-time literal format strings removes both info-leak (`%p`/`%s`) and write (`%n`) primitives at the source.",
        example:
          "Building `vuln_log.c` with `-Werror=format-security` immediately fails compilation with `error: format not a string literal and no format arguments`.",
      },
    ],
    practicalExample: {
      title: "Fixing an Unvalidated Format String in a Syslog Wrapper",
      scenario:
        "An authentication daemon logs failed usernames directly as the format argument to `snprintf` / `syslog`.",
      vulnerableOrAttack: {
        language: "c",
        filename: "vuln_log.c",
        code: `#include <stdio.h>

void log_failed_login(const char *username) {
    char msg[256];
    /* BUG: username is interpreted as format specifiers (e.g., "%p.%p.%p") */
    snprintf(msg, sizeof(msg), username);
    printf("AUDIT: %s\\n", msg);
}`,
        annotation:
          "Supplying `username = \"%1$p.%4$p.%6$p\"` reads variadic register (`RCX`) and stack slots (starting at `%4$p` for `snprintf`) into `msg`, leaking stack addresses and canary values.",
      },
      hardenedOrDefense: {
        language: "c",
        filename: "safe_log.c",
        code: `#include <stdio.h>

void log_failed_login(const char *username) {
    char msg[256];
    if (username == NULL) {
        return;
    }
    /* Static literal format string treats username strictly as data */
    snprintf(msg, sizeof(msg), "failed_user=%s", username);
    printf("AUDIT: %s\\n", msg);
}`,
        annotation:
          "Hardcoding the format literal `\"failed_user=%s\"` forces `snprintf` to consume exactly one `const char *` argument regardless of `%` characters in `username`.",
      },
      walkthrough: [
        "Compile with `-Wformat -Wformat-security -Werror=format-security` to turn non-literal format strings into build failures.",
        "Test the unhardened binary with `%p.%p.%p.%p` and observe leaked hex pointer values in the audit output.",
        "Replace `snprintf(msg, sizeof(msg), username)` with an explicit literal format specifier (`\"%s\"`).",
        "Verify `%n` is disabled at runtime via `-D_FORTIFY_SOURCE=3` on hardened builds.",
      ],
    },
    caveats: [
      {
        title: "Wrappers Around vsnprintf Hide Vulnerabilities from Basic Warnings",
        detail:
          "Custom `my_log(const char *fmt, ...)` helpers do not trigger `-Wformat-security` unless annotated with `__attribute__((format(printf, 1, 2)))`.",
        example:
          "Calling `audit_log(user_input)` compiles with zero warnings under `-Werror=format-security` until `__attribute__((format(printf, 1, 2)))` is added to `audit_log`'s declaration.",
      },
      {
        title: "Info Leaks Bypass ASLR Without Crashing the Service",
        detail:
          "Unlike stack smashing, `%p` format leaks leave process state intact, allowing repeated silent extraction of pointers across persistent worker processes.",
        example:
          "Probing `%4$p` through `%20$p` on a login endpoint returns stack canary and `libc` return addresses in HTTP responses while generating zero crash logs.",
      },
      {
        title: "External Localization (gettext / i18n) Catalogs Can Inject Format Strings",
        detail:
          "Passing runtime-loaded `.mo`/`.po` translation strings directly as format arguments allows a compromised translation bundle with mismatched specifiers to trigger `%s` reads or `%n` writes.",
        example:
          "A tampered locale entry translating `\"Hello %s\"` into `\"Hello %s %p %n\"` passes `gettext()` straight into `printf()` and reads unpassed stack arguments.",
      },
    ],
    edgeCases: [
      {
        title: "Format String %n Disabled via _FORTIFY_SOURCE",
        scenario:
          "When compiled with `-D_FORTIFY_SOURCE=2` or `3` (and `-O2`), glibc's `__printf_chk` aborts with `*** %n in writable segment detected ***` whenever `%n` appears in a format string located in writable memory (such as the stack or heap).",
        mitigation:
          "Always enable `-D_FORTIFY_SOURCE=3` and `-Werror=format-security`; note that `%p`/`%s` info leaks are still possible if format strings remain untrusted, so literal format strings remain mandatory.",
        example:
          "Under `-O2 -D_FORTIFY_SOURCE=3`, passing `\"%1$n\"` in a heap buffer triggers `SIGABRT`, yet passing `\"%4$p\"` still prints a live stack address.",
      },
      {
        title: "Wide-Character Format Specifiers (%ls / wprintf)",
        scenario:
          "Developers fix `printf` and `snprintf` calls but miss `wprintf`, `swprintf`, or `syslog` equivalents handling UTF-16/wchar_t inputs.",
        mitigation:
          "Audit all variadic formatting functions (`printf`, `dprintf`, `syslog`, `err`, `warn`, `wprintf`) with Semgrep and compiler format attributes.",
        example:
          "A codebase that sanitizes `snprintf` still leaks memory when `syslog(LOG_ERR, err_msg)` receives an unvalidated error string containing `%x.%x`.",
      },
      {
        title: "Field-Width Resource Exhaustion (%999999999c)",
        scenario:
          "Even when `%n` is blocked by `_FORTIFY_SOURCE`, an untrusted format string containing a massive field width (such as `%2147483647c`) forces gigabytes of padding output, causing CPU spikes, log-disk exhaustion, or OOM inside `asprintf`.",
        mitigation:
          "Enforce static literal format strings everywhere and bound logged user field lengths with explicit precision specifiers (e.g., `%.64s`).",
        example:
          "Sending `\"%1000000000c\"` to an unguarded `asprintf(&out, user_str)` forces a ~1 GB space allocation and triggers the Linux OOM killer.",
      },
    ],
    detection: [
      {
        source: "Application / reverse-proxy access & auth logs",
        signal:
          "Repeated format-specifier probes (`%p`, `%x`, `%s`, `%n`, or positional `%N$`) appearing in usernames, HTTP headers, or CLI arguments.",
        example:
          "`AUDIT: failed_user=%1$p.%4$p.%6$p` or HTTP `User-Agent: %x.%x.%x.%s` repeated from one source IP in nginx access logs.",
      },
      {
        source: "Linux `systemd-journald` / libc abort logs",
        signal:
          "Process aborts logging `*** %n in writable segment detected ***` from fortified glibc `printf` wrappers.",
        example:
          "`authd[7421]: *** %n in writable segment detected ***` followed by `Process 7421 (authd) of user 998 dumped core (SIGABRT)`.",
      },
      {
        source: "CI compiler & SAST gates",
        signal:
          "`-Werror=format-security` build errors or Semgrep/CodeQL CWE-134 alerts flagging non-constant format arguments passed to variadic formatting functions.",
        example:
          "`vuln_log.c:6:32: error: format not a string literal and no format arguments [-Werror=format-security]`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Compile a small logger with and without `-D_FORTIFY_SOURCE=3 -O2`, inspect stack leaks using `%p` inputs in `gdb`, and observe glibc aborting `%n` in writable memory.",
      tools: ["gcc / clang (-Wformat-security)", "gdb / pwndbg", "Semgrep"],
      verificationSteps: [
        "Pass `%1$p.%4$p.%6$p` to the unpatched logger and verify leaked pointers match register and stack frame values in `gdb`.",
        "Compile with `-D_FORTIFY_SOURCE=3 -O2` and pass `%n` to observe glibc's `%n in writable segment detected` abort.",
        "Add `-Werror=format-security` and confirm the vulnerable build fails compilation while the fixed literal-format version compiles cleanly.",
        "Pass `%1$p.%4$p` to the hardened logger and confirm the literal string prints verbatim with zero hex address disclosure.",
      ],
    },
    relatedIds: [31, 32, 38, 39],
  },
  {
    id: 36,
    slug: "36-rop-and-stack-pivoting",
    stageId: 2,
    title: "Return-Oriented Programming (ROP) & Stack Pivoting",
    type: "Offensive",
    difficulty: "Advanced",
    summary:
      "Studying how attackers chain existing code gadgets to bypass non-executable memory (NX/DEP).",
    mentalModel:
      "NX/DEP blocks execution of attacker-injected bytes. Code in the binary and `libc` stays executable. `ret` reads the next instruction address from the stack. An attacker who controls stack data, or who pivots `RSP` into heap data, chains gadgets like `pop reg; ret` into a virtual machine.",
    instantExamples: {
      small:
        "Even when the stack is non-executable (`NX`), placing `[addr(pop rdi; ret), addr(arg), addr(fn)]` on the stack loads `RDI` and jumps to `fn` using existing executable code.",
      tricky:
        "On x86-64 System V ABI, an 8-byte misaligned `RSP` makes glibc SSE `movaps` fault inside the target call, while inserting one extra `ret` gadget restores 16-byte alignment.",
    },
    standards: [
      "CWE-121: Stack-based Buffer Overflow",
      "CWE-787: Out-of-bounds Write",
      "OWASP ASVS 5.0 V1.4 (Memory, String, and Unmanaged Code)",
    ],
    subtopics: [
      {
        title: "Gadget Discovery and Register Setup",
        explanation:
          "On variable-length x86-64 ISAs, even unintended mid-instruction byte offsets ending in `0xC3` (`ret`) form valid gadgets such as `pop rdi; ret`. On fixed-width ARM64, gadgets must align to 4-byte instruction boundaries ending in `ret` or `br`.",
        keyMechanism:
          "Chaining `pop rdi; ret` + argument value + function address sets ABI call registers purely via stack data.",
        example:
          "In x86-64, byte sequence `5f c3` decodes to `pop rdi; ret`, even when those two bytes sit in the middle of a longer unrelated `.text` instruction.",
      },
      {
        title: "Stack Pivoting (leave; ret / xchg rsp, rax)",
        explanation:
          "When an overflow only grants 16-32 bytes of space past saved RIP (or occurs on the heap), a `leave; ret` (`mov rsp, rbp; pop rbp; ret`) or `xchg rsp, reg; ret` gadget moves `RSP` into a larger controlled heap or `.bss` buffer.",
        keyMechanism:
          "Overwriting saved `RBP` plus saved `RIP` with `leave; ret` relocates the stack pointer cleanly.",
        example:
          "Setting saved `RBP` to `&heap_buf` and saved `RIP` to a `leave; ret` gadget executes `mov rsp, rbp; pop rbp; ret`, resuming return execution from `heap_buf + 8`.",
      },
      {
        title: "ret2libc and ret2dlresolve Mechanics",
        explanation:
          "With ASLR defeated by an info leak, `ret2libc` invokes `system` or `mprotect` directly. Under Partial RELRO without a libc leak, `ret2dlresolve` crafts fake ELF `.dynsym`/`.dynstr` entries on the stack to trick `_dl_runtime_resolve` into resolving an arbitrary symbol.",
        keyMechanism:
          "Full RELRO (`-Wl,-z,relro,-z,now`) eliminates lazy dynamic linking and blocks `ret2dlresolve`.",
        example:
          "On a Partial RELRO binary (`readelf -d` missing `BIND_NOW`), calling the `.plt[0]` stub with a synthetic relocation index asks `_dl_runtime_resolve` to look up a symbol name from controlled memory.",
      },
      {
        title: "Jump-Oriented (JOP) and Call-Oriented (COP) Code Reuse",
        explanation:
          "When backward-edge `ret` tampering is blocked by hardware shadow stacks or PAC, code-reuse techniques can still chain indirect `jmp reg` or `call reg` dispatcher gadgets unless constrained by forward-edge CFI and landing pads.",
        keyMechanism:
          "Full code-reuse resilience requires pairing backward-edge protection (Shadow Stack / PAC) with forward-edge CFI (IBT/BTI + signature checks).",
        example:
          "Even if Intel CET Shadow Stack guards every `ret`, a corrupted function pointer table can still chain `add rbx, 8; jmp qword ptr [rbx]` gadgets unless IBT and Clang CFI are enabled.",
      },
    ],
    practicalExample: {
      title: "Auditing Gadget Availability and Stack Pivot Exposure in a Binary",
      scenario:
        "An engineer evaluates why a binary compiled with NX enabled but lacking CFI/Full RELRO remains susceptible to code-reuse chains if an overflow occurs, and applies compiler mitigations to break gadget chains.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "audit_gadgets.sh",
        code: `#!/usr/bin/env bash
# Inspect security properties and discover x86-64 ROP gadgets in an unhardened binary
checksec --file=./legacy_daemon

# Enumerate ABI register-loading and stack-pivot gadgets
ROPgadget --binary ./legacy_daemon --only "pop|ret|leave|xchg" | head -n 20

# Check if lazy binding (.plt / .got.plt) permits ret2dlresolve
readelf -d ./legacy_daemon | grep -E "BIND_NOW|RELRO"`,
        annotation:
          "Even with NX enabled, Partial RELRO and missing CFI/CET allow gadget chaining using existing `pop rdi; ret` and `leave; ret` sequences.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "harden_build.sh",
        code: `#!/usr/bin/env bash
# Compile with PIE, Full RELRO, Stack Canaries, and Intel CET (IBT + Shadow Stack)
gcc -O2 -D_FORTIFY_SOURCE=3 \\
    -fstack-protector-strong \\
    -fPIE -pie \\
    -Wl,-z,relro,-z,now,-z,noexecstack \\
    -fcf-protection=full \\
    -mshstk \\
    daemon.c -o hardened_daemon

readelf -n ./hardened_daemon | grep -E "IBT|SHSTK"`,
        annotation:
          "Enabling `-fcf-protection=full` (Intel CET IBT + Shadow Stack) alongside Full RELRO and PIE prevents `ret` tampering and restricts indirect jump targets.",
      },
      walkthrough: [
        "Run `checksec` and `readelf -d` on release binaries to verify whether PIE, Full RELRO, and CET/PAC properties are present.",
        "Measure gadget density with `ROPgadget` or `ropper` to understand the code-reuse surface exposed inside the main binary.",
        "Enable `-fcf-protection=full` (x86-64) or `-mbranch-protection=standard` (ARM64) plus `-Wl,-z,relro,-z,now` in build scripts.",
        "Confirm hardware protection notes (`NT_GNU_PROPERTY_TYPE_0` with IBT/SHSTK) appear in `readelf -n` output.",
      ],
    },
    caveats: [
      {
        title: "Statically Linked Binaries Multiply Available Gadgets",
        detail:
          "Linking `-static` bundles the entire C library into the main executable, offering thousands of `syscall; ret` and register gadgets even in tiny utilities.",
        example:
          "A 20-line C utility linked dynamically may yield ~100 gadgets in `ROPgadget`, whereas compiling the same file with `gcc -static` swells it to over 15,000 gadgets.",
      },
      {
        title: "JOP and COP Persist Without Forward-Edge CFI",
        detail:
          "Hardware Shadow Stacks stop backward-edge `ret` tampering, but Jump-Oriented Programming (JOP) and Call-Oriented Programming (COP) require forward-edge IBT/BTI and fine-grained CFI.",
        example:
          "Compiling with `-fcf-protection=return` (Shadow Stack only) traps `ret` mismatches yet still permits corrupted `call rax` indirect branches unless `-fcf-protection=full` and `-fsanitize=cfi` are added.",
      },
      {
        title: "Shared Libraries Expose Abundant Gadgets Once ASLR Is Leaked",
        detail:
          "Minimizing gadgets in the main executable alone does not stop ROP if an info leak reveals the base address of `libc.so` or `libcrypto.so`; all mapped libraries must carry CET/PAC and Full RELRO.",
        example:
          "Hardening `./app` with `-fcf-protection=full` loses hardware protection if it links an older `libvendor.so` lacking `SHSTK`/`IBT` ELF notes.",
      },
    ],
    edgeCases: [
      {
        title: "ret2dlresolve Under Partial RELRO vs. Full RELRO",
        scenario:
          "A binary compiled with Partial RELRO (`-Wl,-z,relro` without `-z,now`) keeps `.got.plt` writable and invokes `_dl_runtime_resolve` lazily, letting a stack pivot forge symbol resolution without leaking libc.",
        mitigation:
          "Enforce Full RELRO (`-Wl,-z,relro,-z,now`) across all executables and shared libraries so `_dl_runtime_resolve` is never reachable post-startup.",
        example:
          "Running `readelf -d ./legacy_daemon` shows `GNU_RELRO` without `BIND_NOW`, keeping `.got.plt[2]` populated with `_dl_runtime_resolve`.",
      },
      {
        title: "Stack Alignment Faults on x86-64 movaps",
        scenario:
          "On x86-64 System V ABI, glibc functions like `printf` and `system` execute SSE `movaps` instructions requiring 16-byte `RSP` alignment; misaligned ROP chains crash inside glibc.",
        mitigation:
          "Security auditors testing PoCs account for alignment with a single `ret` gadget; defenders should never treat an accidental alignment crash as non-exploitable.",
        example:
          "A test PoC crashing with `SIGSEGV` at `movaps xmmword ptr [rsp+0x50], xmm0` when `RSP` ends in `0x8` succeeds as soon as one 8-byte `ret` alignment pad is prepended.",
      },
      {
        title: "Sigreturn-Oriented Programming (SROP)",
        scenario:
          "When `rt_sigreturn` is reachable via a `syscall` gadget, a single synthetic signal frame on the stack can overwrite every CPU register at once without needing register-popping gadgets.",
        mitigation:
          "Combine hardware shadow stacks (CET) with strict seccomp-BPF syscall allowlists and memory-safety fixes so attackers cannot control stack frames or invoke arbitrary syscalls.",
        example:
          "Setting `RAX=15` (`SYS_rt_sigreturn` on x86-64) and executing `syscall` causes the kernel to restore `RDI, RSI, RDX, RSP, RIP` directly from a 248-byte `ucontext_t` frame on the stack.",
      },
    ],
    detection: [
      {
        source: "CI binary hardening gate (`checksec`, `readelf -n`, `readelf -d`)",
        signal:
          "Release artifacts missing `BIND_NOW`, `PIE`, or `.note.gnu.property` `IBT`/`SHSTK` (x86-64) or `PAC`/`BTI` (ARM64) flags.",
        example:
          "CI fails when `readelf -n ./legacy_daemon` omits `x86 feature: IBT, SHSTK` or `checksec --format=json` reports `\"relro\": \"partial\"`.",
      },
      {
        source: "Linux kernel `dmesg` / `systemd-coredump`",
        signal:
          "Hardware control-protection faults (`SIGSEGV` with `SEGV_CPERR` / `#CP`) triggered by Intel CET Shadow Stack or IBT violations during attempted code-reuse.",
        example:
          "`kernel: traps: daemon[8812] control protection ip:5591a2001340 sp:7ffd9b00 error:1` (`#CP` shadow stack return mismatch).",
      },
      {
        source: "Linux `auditd` / seccomp-BPF logs",
        signal:
          "Unexpected `execve`, `mprotect(PROT_EXEC)`, or `SIGSYS` seccomp violations originating from network-facing parser worker processes.",
        example:
          "`type=SECCOMP msg=audit(...): comm=\"parserd\" sig=31 arch=c000003e syscall=59` (blocked `execve` triggered by `SIGSYS`).",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Inspect the difference in binary ELF notes and dynamic sections between a default `gcc` build and a hardened `-fcf-protection=full -Wl,-z,relro,-z,now -fPIE -pie` build.",
      tools: ["ROPgadget / ropper", "checksec", "readelf", "gdb + pwndbg"],
      verificationSteps: [
        "Run `ROPgadget --binary` on a default binary and confirm `pop rdi; ret` and `leave; ret` gadgets exist.",
        "Recompile with `-fcf-protection=full -Wl,-z,relro,-z,now -fPIE -pie` and verify `readelf -d` shows `BIND_NOW`.",
        "Run `readelf -n` on the hardened ELF and confirm `x86 feature: IBT, SHSTK` is embedded in `.note.gnu.property`.",
        "Inspect all shared libraries listed by `ldd ./hardened_daemon` with `readelf -n` to confirm none lack `IBT`/`SHSTK` compatibility notes.",
      ],
    },
    relatedIds: [37, 38, 40, 41],
  },
  {
    id: 37,
    slug: "37-dep-nx-wx",
    stageId: 2,
    title: "Data Execution Prevention (DEP / NX Bit / Write XOR Execute)",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Enforcing hardware memory permissions so writable memory (stack, heap, data segments) can never be executable at the same time (W^X).",
    mentalModel:
      "Computers store code and data in the same RAM. Early exploits jumped into attacker bytes on the stack. Modern CPUs add an Execute-Disable bit per memory page (NX on x86-64, XN on ARM64). W^X means a memory page is writable or executable, never both. The CPU raises a fault (page fault, SIGSEGV, or Access Violation) if code runs from a writable page.",
    instantExamples: {
      small:
        "Mapping a JIT page `PROT_READ | PROT_WRITE`, writing bytecode, then switching to `PROT_READ | PROT_EXEC` via `mprotect()` keeps the page never both writable and executable.",
      tricky:
        "Linking a single legacy `.S` object file missing `.section .note.GNU-stack` causes GNU `ld` to mark `PT_GNU_STACK` as `RWE`, silently disabling NX for the entire process stack.",
    },
    standards: [
      "CWE-119: Improper Restriction of Operations within Bounds of a Memory Buffer",
      "OWASP ASVS 5.0 V15.3 (Defensive Coding)",
      "MITRE D3FEND D3-PSEP (Process Segment Execution Prevention)",
    ],
    subtopics: [
      {
        title: "Hardware MMU NX/XN Bits and ELF PT_GNU_STACK",
        explanation:
          "Linux reads the ELF `PT_GNU_STACK` program header during `execve()`. Unless an assembly object lacks `.note.GNU-stack` or explicitly requests an executable stack, the kernel maps the stack `RW-` (`PF_R | PF_W`).",
        keyMechanism:
          "Instruction fetch from a page with the NX bit set triggers an immediate hardware page fault before decoding.",
        example:
          "When `readelf -l ./app` shows `GNU_STACK ... RW`, the MMU sets page-table bit 63 (NX) on stack pages, so jumping into stack memory immediately traps with `SIGSEGV`.",
      },
      {
        title: "W^X Policy and JIT Compiler Dual-Mapping Hazards",
        explanation:
          "Browsers and language runtimes (V8, JVM) need to emit machine code at runtime. Mapping a region `RWX` (`PROT_READ | PROT_WRITE | PROT_EXEC`) violates W^X and creates an instant shellcode landing zone.",
        keyMechanism:
          "Safe JITs toggle permissions (`RW-` -> `R-X` via `mprotect`) or use dual-mapped shared memory with separate `RW-` and `R-X` virtual views.",
        example:
          "Allocating `mmap(..., PROT_READ | PROT_WRITE)` and flipping it via `mprotect(mem, 4096, PROT_READ | PROT_EXEC)` removes the `rwxp` mapping from `/proc/<pid>/maps`.",
      },
      {
        title: "Kernel Space Execution Prevention (SMEP / PXN)",
        explanation:
          "User-space NX alone does not stop a compromised kernel from executing user-space memory. Intel SMEP and ARM PXN force hardware faults if Ring 0 / EL1 attempts to execute pages belonging to user-space.",
        keyMechanism:
          "Supervisor Mode Execution Prevention (SMEP) closes userland-shellcode escalation in kernel exploits.",
        example:
          "With CR4 bit 20 (`SMEP`) set in `/proc/cpuinfo` flags, a kernel bug that redirects `RIP` to a userland `0x7f...` page panics with `unable to execute user-space code`.",
      },
      {
        title: "OS Runtime W^X Enforcement (PR_SET_MDWE, systemd, SELinux)",
        explanation:
          "Linux `prctl(PR_SET_MDWE)` (used by systemd `MemoryDenyWriteExecute=yes`), SELinux `execmem`/`execstack` booleans, and macOS Hardened Runtime enforce kernel-level rejection of runtime `mmap`/`mprotect` calls requesting writable-and-executable pages.",
        keyMechanism:
          "Kernel-enforced MDWE blocks dynamic `PROT_WRITE | PROT_EXEC` transitions even if an attacker gains code-reuse control over `mprotect`.",
        example:
          "Adding `MemoryDenyWriteExecute=yes` in a systemd unit causes `mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, ...)` to return `MAP_FAILED` with `errno == EPERM`.",
      },
    ],
    practicalExample: {
      title: "Auditing Executable Stacks and Hardening JIT Memory Transitions",
      scenario:
        "A security audit flags an executable stack in a binary linking legacy assembly, and a custom VM maps JIT code buffers with `PROT_READ | PROT_WRITE | PROT_EXEC`.",
      vulnerableOrAttack: {
        language: "c",
        filename: "insecure_jit.c",
        code: `#include <sys/mman.h>
#include <string.h>

void *alloc_jit_rwx(const unsigned char *code, size_t len) {
    /* BUG: Simultaneous RWX mapping violates W^X */
    void *mem = mmap(NULL, 4096,
                     PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return NULL;
    memcpy(mem, code, len);
    return mem;
}`,
        annotation:
          "Keeping the page simultaneously writable and executable (`RWX`) lets any arbitrary-write bug inject executable instructions directly into the JIT buffer.",
      },
      hardenedOrDefense: {
        language: "c",
        filename: "wx_jit.c",
        code: `#include <sys/mman.h>
#include <string.h>

void *alloc_jit_wx(const unsigned char *code, size_t len) {
    if (len > 4096) return NULL;
    void *mem = mmap(NULL, 4096,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return NULL;

    memcpy(mem, code, len);

    /* Transition strictly from RW- to R-X; fail closed if mprotect fails */
    if (mprotect(mem, 4096, PROT_READ | PROT_EXEC) != 0) {
        munmap(mem, 4096);
        return NULL;
    }
    __builtin___clear_cache((char *)mem, (char *)mem + len);
    return mem;
}`,
        annotation:
          "Allocating `RW-`, writing the validated machine code, transitioning via `mprotect` to `R-X`, and flushing the instruction cache preserves W^X.",
      },
      walkthrough: [
        "Inspect all ELF binaries and shared libraries with `readelf -l` (`GNU_STACK` should be `RW`, never `RWE`) and `execstack -q`.",
        "Check `/proc/<pid>/maps` in staging for any `rwxp` segments introduced by JITs, FFI libraries (libffi), or legacy assembly.",
        "Pass `-Wl,-z,noexecstack` in linker flags and audit assembly files for `.section .note.GNU-stack,\"\",@progbits`.",
        "Enforce `SELinux execmem` / `seccomp` or `MemoryDenyWriteExecute=yes` in systemd units to block runtime `PROT_WRITE | PROT_EXEC` mappings.",
      ],
    },
    caveats: [
      {
        title: "One Missing Assembly Note Marks the Entire Process Stack Executable",
        detail:
          "If a single `.S` object file linked into an executable omits `.note.GNU-stack`, GNU `ld` marks `PT_GNU_STACK` as `RWE`, silently disabling NX for the whole stack.",
        example:
          "Linking `asm_crc.o` without `.section .note.GNU-stack,\"\",@progbits` turns `GNU_STACK` from `RW` to `RWE` unless `-Wl,-z,noexecstack` is passed to the linker.",
      },
      {
        title: "NX Does Not Prevent Code-Reuse Attacks (ROP/JOP)",
        detail:
          "Because NX only blocks execution of data pages, attackers pivot to chaining existing `R-X` code pages via ROP unless paired with ASLR, Canaries, and CFI.",
        example:
          "A binary passing `checksec` with `NX enabled` still executes `pop rdi; ret` sequences from `.text` (`r-xp`) when `PIE`, canaries, and CET are absent.",
      },
      {
        title: "Third-Party FFI and Regex JIT Libraries Quietly Allocate RWX Pages",
        detail:
          "Dependencies such as older `libffi` closures or PCRE2 JIT engines allocate anonymous `rwxp` mappings unless compiled with W^X-compliant trampolines or JIT disabled.",
        example:
          "Inspecting `/proc/<pid>/maps` on a Python or C service using an older `libffi` build reveals a `7f... rwxp 00000000 00:00 0` closure page despite clean ELF headers.",
      },
    ],
    edgeCases: [
      {
        title: "GNU Nested Functions Trampolines Triggering RWE Stacks",
        scenario:
          "Using GCC nested function extensions and taking the function's address forces GCC to generate executable trampolines on the stack, re-enabling `PT_GNU_STACK RWE`.",
        mitigation:
          "Ban nested functions with `-Wtrampolines -Werror=trampolines` and pass explicit context structs with standard C function pointers instead of stack or heap trampolines.",
        example:
          "Passing the address of an inner `int cmp(const void *a, const void *b)` nested function to `qsort()` emits a stack trampoline and trips `-Werror=trampolines`.",
      },
      {
        title: "Writable + Executable Dual-Mapping Race in Multi-Threaded JITs",
        scenario:
          "Calling `mprotect(..., PROT_READ | PROT_WRITE)` on an active JIT page in Thread A while Thread B executes from the same page opens a time-of-check-to-time-of-use race.",
        mitigation:
          "Use `memfd_create` / dual-mapped pages with W^X-enforced `pthread_jit_write_protect_np` (Apple Silicon) or dedicated sealed pages.",
        example:
          "If Thread A flips a shared 4 KB code page to `RW-` to patch a hot loop while Thread B still executes from it, Thread B faults or executes half-written instructions.",
      },
      {
        title: "Runtime mprotect() W->X Promotion After Startup",
        scenario:
          "A binary starts with clean `RW-` mappings, but a ROP chain calls `mprotect(heap_page, 4096, PROT_READ | PROT_EXEC)` to make attacker-controlled heap data executable.",
        mitigation:
          "Enable `MemoryDenyWriteExecute=yes` (`PR_SET_MDWE`) or seccomp-BPF rules blocking `PROT_EXEC` transitions on non-JIT services.",
        example:
          "With `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0)` active, even a valid `mprotect(page, 4096, PROT_READ | PROT_EXEC)` on an anonymous heap page fails with `-EACCES`.",
      },
    ],
    detection: [
      {
        source: "CI ELF inspection (`readelf -lW`, `execstack -q`)",
        signal:
          "Build gate alert when any executable or shared library reports `PT_GNU_STACK` flags `RWE` instead of `RW`.",
        example:
          "`execstack -q ./legacy_lib.so` outputs `X ./legacy_lib.so` and `readelf -lW` prints `GNU_STACK ... RWE`.",
      },
      {
        source: "Host / EDR memory mapping audit (`/proc/<pid>/maps`)",
        signal:
          "Detection of anonymous `rwxp` memory segments inside production services that are not allowlisted JIT runtimes.",
        example:
          "`awk '$2 ~ /rwx/' /proc/$(pidof parserd)/maps` matches `7f8a1c000000-7f8a1c001000 rwxp 00000000 00:00 0`.",
      },
      {
        source: "Linux `auditd` / SELinux AVC / seccomp logs",
        signal:
          "SELinux `execmem` or `execstack` denials, or `EPERM` failures from `PR_SET_MDWE` / `MemoryDenyWriteExecute=yes` on unauthorized `mmap`/`mprotect` calls.",
        example:
          "`type=AVC msg=audit(...): avc: denied { execmem } for pid=2140 comm=\"worker\" scontext=system_u:system_r:httpd_t:s0`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Inspect `GNU_STACK` and `/proc/self/maps` across a normal binary, one linked with `-z execstack`, and a systemd service hardened with `MemoryDenyWriteExecute=yes`.",
      tools: ["readelf -l", "checksec", "systemd-analyze security", "gdb (`vmmap` in pwndbg)"],
      verificationSteps: [
        "Run `readelf -lW binary | grep -A1 GNU_STACK` and confirm flags show `RW` rather than `RWE`.",
        "Inspect `vmmap` in `pwndbg` to confirm zero `rwxp` mappings exist during normal runtime.",
        "Verify `MemoryDenyWriteExecute=yes` in a systemd service causes `mmap(..., PROT_WRITE | PROT_EXEC)` to fail with `EPERM`.",
        "Link a test build with `-Wl,-z,execstack` to confirm `readelf -lW` catches `RWE`, then restore `-Wl,-z,noexecstack` and confirm `RW`.",
      ],
    },
    relatedIds: [31, 36, 38, 41],
  },
  {
    id: 38,
    slug: "38-aslr-kaslr-pie",
    stageId: 2,
    title: "ASLR, KASLR & Position-Independent Executables (PIE)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Randomizing memory base addresses of the stack, heap, shared libraries, executable code, and kernel so hardcoded exploit addresses fail.",
    mentalModel:
      "Attack tools need exact addresses of code gadgets, GOT entries, or kernel symbols before they run. ASLR hides those addresses by loading code at a random base each time the program starts. PIE (Position-Independent Executable) lets the loader move the program itself, and KASLR does the same for the kernel. Randomization forces attackers to first abuse a separate information leak before any hijack works.",
    instantExamples: {
      small:
        "Compiling with `-fPIE -pie` under `kernel.randomize_va_space=2` moves `&main` to a different 64-bit base (`0x55...` vs `0x56...`) on every launch instead of fixed `0x400000`.",
      tricky:
        "ASLR never randomizes the bottom 12 page-offset bits (`0x000`..`0xfff`), and `fork()` without `execve()` hands every child worker the exact same randomized base addresses.",
    },
    standards: [
      "OWASP ASVS 5.0 V15.3 (Defensive Coding)",
      "MITRE D3FEND D3-SAOR (Segment Address Offset Randomization)",
      "CIS Linux Benchmark (kernel.randomize_va_space = 2)",
    ],
    subtopics: [
      {
        title: "PIE vs. Non-PIE Main Executables",
        explanation:
          "When `kernel.randomize_va_space=2` is set on Linux, the stack, heap, and shared libraries (`libc.so`) randomize, but a binary compiled without `-fPIE -pie` (`ET_EXEC`) still loads at a fixed base (`0x400000`), leaving main-binary ROP gadgets predictable.",
        keyMechanism:
          "`ET_DYN` ELF type (`-fPIE -pie`) lets the kernel randomize the executable's own `.text`, `.rodata`, and `.got` bases.",
        example:
          "Two runs of a non-PIE `ET_EXEC` binary both load `main` at `0x401146`, while a `-fPIE -pie` `ET_DYN` binary loads at `0x55b4...` on run 1 and `0x5621...` on run 2.",
      },
      {
        title: "Entropy Bits and 32-Bit Brute-Force Limits",
        explanation:
          "On 64-bit Linux, mmap/PIE base randomization provides roughly 28-32 bits of entropy (configurable via `vm.mmap_rnd_bits`), whereas 32-bit processes often have only 8-16 bits of entropy, making brute-force guessing feasible.",
        keyMechanism:
          "64-bit address spaces combined with `vm.mmap_rnd_bits=32` prevent brute-forcing across forking servers.",
        example:
          "With 8-bit 32-bit ASLR entropy (`256` possible bases), retrying a crashing worker succeeds in ~128 tries on average, whereas 32-bit 64-bit entropy requires ~2 billion guesses.",
      },
      {
        title: "KASLR and Kernel Pointer Redaction",
        explanation:
          "KASLR shifts the Linux/Windows kernel image base at boot. Because kernel memory is shared across boots until reboot, exposing `/proc/kallsyms` or `dmesg` kernel pointers to unprivileged users breaks KASLR.",
        keyMechanism:
          "Pair KASLR with `kernel.kptr_restrict=2` and `kernel.dmesg_restrict=1` to stop local unprivileged leaks.",
        example:
          "With `kernel.kptr_restrict=0`, `grep ' _text' /proc/kallsyms` prints the exact live kernel base (`ffffffff9a400000`), whereas `kptr_restrict=2` zeroes it to `0000000000000000`.",
      },
      {
        title: "Windows High-Entropy ASLR and Mandatory Force-ASLR",
        explanation:
          "On 64-bit Windows, linking with `/DYNAMICBASE /HIGHENTROPYVA` expands relocation entropy across the 64-bit address space. Enabling Exploit Protection Force-ASLR relocates legacy third-party DLLs compiled without `/DYNAMICBASE` that would otherwise load at fixed addresses.",
        keyMechanism:
          "One non-relocatable DLL in a process gives attackers a fixed gadget base unless Force-ASLR is enforced.",
        example:
          "Inspecting a PE binary with `dumpbin /headers app.exe` shows `Dynamic base` and `High entropy VA` when `/DYNAMICBASE /HIGHENTROPYVA` are linked.",
      },
    ],
    practicalExample: {
      title: "Verifying Full ASLR + PIE + Kernel Hardening Across Host and Binary",
      scenario:
        "A production container host runs a network-facing C service compiled without PIE, leaving the main executable at a fixed address despite OS ASLR being active.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "check_non_pie.sh",
        code: `#!/usr/bin/env bash
# Explicitly non-PIE ET_EXEC binary loads at fixed 0x400000 every run
# (Modern Linux GCC defaults to PIE, so -fno-PIE -no-pie reproduces legacy builds)
gcc -O2 -fno-PIE -no-pie server.c -o server_nopie
readelf -h ./server_nopie | grep Type
# Output: Type: EXEC (Executable file)

# Repeating gdb/ldd runs show server_nopie .text stays fixed at 0x400000
cat /proc/sys/kernel/randomize_va_space`,
        annotation:
          "Even with `randomize_va_space=2`, an `EXEC` (non-PIE) binary pins its own `.text` and `.plt`/`.got` at predictable addresses.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "enable_pie_aslr.sh",
        code: `#!/usr/bin/env bash
# Compile as Position-Independent Executable (ET_DYN)
gcc -O2 -fPIE -pie server.c -o server_pie
readelf -h ./server_pie | grep Type
# Output: Type: DYN (Position-Independent Executable file)

# Enforce full OS ASLR, high mmap entropy, and kernel pointer redaction
sysctl -w kernel.randomize_va_space=2
sysctl -w vm.mmap_rnd_bits=32
sysctl -w kernel.kptr_restrict=2
sysctl -w kernel.dmesg_restrict=1`,
        annotation:
          "Combining `-fPIE -pie` with `randomize_va_space=2`, 32-bit mmap entropy, and `kptr_restrict=2` randomizes every segment and hides kernel bases.",
      },
      walkthrough: [
        "Run `readelf -h` or `checksec` across all production binaries and verify `Type: DYN` (PIE enabled).",
        "Check `/proc/sys/kernel/randomize_va_space` equals `2` (never `0` or `1`, which omits heap randomization).",
        "Verify `kernel.kptr_restrict=2` and `kernel.dmesg_restrict=1` on Linux hosts so local users cannot read kernel addresses.",
        "Configure the service architecture to re-`execve()` worker processes rather than relying solely on `fork()` when mitigating brute-force leaks.",
      ],
    },
    caveats: [
      {
        title: "fork() Preserves Parent ASLR Layout Across Child Workers",
        detail:
          "Preforking daemons (like classic worker pools that `fork()` without `execve()`) share identical randomized addresses across all children, letting an attacker leak or byte-by-byte brute-force addresses across crashes.",
        example:
          "In a preforking server, child PID 201 and child PID 202 both map `libc.so.6` at `0x7f1a3c200000`, so a pointer leaked from worker 201 stays valid on worker 202.",
      },
      {
        title: "Relative Offset Calculations Still Hold Inside a Mapped Module",
        detail:
          "ASLR randomizes the module base, not internal function offsets; leaking a single pointer within `libc.so` or the main binary reveals the exact base address of every symbol in that module.",
        example:
          "If `puts` is at offset `0x80e50` inside `libc.so.6`, leaking `puts = 0x7f9a10080e50` immediately yields `libc_base = 0x7f9a10000000` for every other `libc` symbol.",
      },
      {
        title: "vm.mmap_rnd_bits Ceilings Vary by CPU Architecture and VA Width",
        detail:
          "`vm.mmap_rnd_bits=32` applies to 4-level x86-64 Linux kernels, whereas 39-bit VA ARM64 kernels or 32-bit compatibility tasks enforce lower limits and reject out-of-range sysctl settings.",
        example:
          "Running `sysctl -w vm.mmap_rnd_bits=32` on a 39-bit VA ARM64 device fails with `Invalid argument` because the kernel caps `vm.mmap_rnd_bits` at `24`.",
      },
    ],
    edgeCases: [
      {
        title: "Partial Pointer Overwrite Defeating ASLR Without an Info Leak",
        scenario:
          "Because page offsets (lowest 12 bits, `0x000` to `0xfff`) are never randomized by ASLR, overwriting only the lowest 1 or 2 bytes of a saved return pointer redirects execution within the same 4 KB page or 64 KB window.",
        mitigation:
          "Combine PIE/ASLR with stack canaries, hardware shadow stacks (CET), and Function Granular KASLR / fine-grained code randomization where supported.",
        example:
          "Changing only the lowest byte of saved `RIP` from `0x55a1c20012a0` to `0x55a1c2001248` redirects return flow to another function on the same page without ever knowing `0x55a1c2001`.",
      },
      {
        title: "Microarchitectural Timing Side-Channels Against KASLR",
        scenario:
          "Local unprivileged code can probe kernel page mappings via prefetch or cache-timing side channels (Spectre/EntryBleed) even when `kptr_restrict=2` hides `/proc/kallsyms`.",
        mitigation:
          "Keep CPU microcode and kernel KPTI (Kernel Page Table Isolation) mitigations active, and enforce strict sandboxing/seccomp on untrusted workloads.",
        example:
          "Timing `prefetcht0` across candidate kernel addresses distinguishes mapped vs. unmapped TLB entries in nanoseconds even when `/proc/kallsyms` reads all zeroes.",
      },
      {
        title: "ADDR_NO_RANDOMIZE Personality Disabling Per-Process ASLR",
        scenario:
          "A service wrapper or debug harness launches a binary under `setarch -R` (`personality(ADDR_NO_RANDOMIZE)`), silently disabling ASLR for that process tree even though host `randomize_va_space` equals `2`.",
        mitigation:
          "Block `personality` calls setting `ADDR_NO_RANDOMIZE` via seccomp-BPF in containers/systemd units and monitor `/proc/<pid>/personality`.",
        example:
          "Launching `setarch x86_64 -R ./server_pie` sets `/proc/<pid>/personality` bit `0x0040000`, pinning `.text` at `0x555555554000` on every run despite `randomize_va_space=2`.",
      },
    ],
    detection: [
      {
        source: "CI binary hardening gate (`readelf -h`, `checksec`)",
        signal:
          "Release artifacts built as `ET_EXEC` (non-PIE) instead of `ET_DYN`, or Windows PE binaries missing `/DYNAMICBASE` and `/HIGHENTROPYVA`.",
        example:
          "`readelf -h ./server_nopie` outputs `Type: EXEC (Executable file)` and `checksec` flags `No PIE (0x400000)`.",
      },
      {
        source: "Host configuration-drift / CIS compliance telemetry",
        signal:
          "Alerts when `kernel.randomize_va_space != 2`, `kernel.kptr_restrict < 2`, or `kernel.dmesg_restrict != 1` on production Linux nodes.",
        example:
          "CIS node check fails: `sysctl kernel.randomize_va_space` returned `1` (missing heap randomization) instead of `2`.",
      },
      {
        source: "Linux `auditd` / EDR syscall telemetry",
        signal:
          "Processes invoking `personality(ADDR_NO_RANDOMIZE)` outside approved debugger hosts, or unprivileged read attempts against `/proc/kallsyms`.",
        example:
          "`type=SYSCALL syscall=135 a0=40000 comm=\"launcher\"` (`SYS_personality` with `ADDR_NO_RANDOMIZE` flag `0x40000`) in `audit.log`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Execute a PIE vs. non-PIE binary multiple times inspecting `/proc/self/maps` and `ldd` output, and verify `kptr_restrict` redaction on `/proc/kallsyms`.",
      tools: ["readelf -h", "checksec", "sysctl", "ldd"],
      verificationSteps: [
        "Run a short test binary printing `&main` and `&printf` three consecutive times and confirm both addresses change on every run.",
        "Run `checksec --file=./server_pie` and verify `PIE enabled`.",
        "Run `head /proc/kallsyms` as a non-root user with `kptr_restrict=2` and confirm all kernel symbol addresses print as `0000000000000000`.",
        "Run `./server_pie` under `setarch $(uname -m) -R` in the local lab to see `ADDR_NO_RANDOMIZE` freeze bases, then verify normal execution restores randomization.",
      ],
    },
    relatedIds: [35, 36, 37, 40],
  },
  {
    id: 39,
    slug: "39-stack-canaries",
    stageId: 2,
    title: "Stack Canaries (SSP / /GS)",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Placing a random secret value between local stack buffers and saved control data so a linear buffer overflow corrupts the secret, and the program exits before `ret`.",
    mentalModel:
      "A linear stack overflow must move byte by byte through local buffers to reach saved RBP and RIP. SSP (Stack Smashing Protector) places a random canary word between the buffers and the saved frame data. The lowest canary byte is `0x00`, so string reads stop at the canary. The function checks the canary right before `ret`. A changed value calls `abort()` via `__stack_chk_fail`.",
    instantExamples: {
      small:
        "Compiling with `-fstack-protector-strong` places a secret from `fs:0x28` above local buffers so an 80-byte write into `char buf[64]` triggers `__stack_chk_fail` (`SIGABRT`) before `ret`.",
      tricky:
        "A preforking daemon that calls `fork()` without `execve()` gives every child the exact same `fs:0x28` canary, and an indexed write `arr[idx] = val` jumps right over the canary without modifying it.",
    },
    standards: [
      "CWE-121: Stack-based Buffer Overflow",
      "OWASP ASVS 5.0 V15.3 (Defensive Coding)",
      "MITRE D3FEND D3-SFCV (Stack Frame Canary Validation)",
    ],
    subtopics: [
      {
        title: "Canary Placement and TLS Master Secret (fs:0x28)",
        explanation:
          "On x86-64 Linux, the kernel supplies 16 random bytes in `AT_RANDOM`; glibc copies the canary into Thread-Local Storage at `fs:0x28`. In each protected prologue, the compiler loads `fs:0x28` onto the stack above local arrays and compares it before epilogue `ret`.",
        keyMechanism:
          "The least significant byte is forced to `0x00` (terminator canary) so `strcpy` or `printf %s` leaks cannot casually cross it.",
        example:
          "A live x86-64 canary at `fs:0x28` looks like `0x7c4e91a3f28b0500`: the trailing `0x00` stops NUL-terminated string reads before printing the 7 random upper bytes.",
      },
      {
        title: "-fstack-protector vs. -strong vs. -all",
        explanation:
          "Basic `-fstack-protector` only instruments functions with `char` arrays >= 8 bytes. `-fstack-protector-strong` extends coverage to functions with any local array, address-taken locals, or `alloca`, providing strong coverage without `-all` overhead.",
        keyMechanism:
          "Always prefer `-fstack-protector-strong` (or `-fstack-protector-all` on ultra-sensitive parsers) in release builds.",
        example:
          "A function declaring `int ids[4]` or `char small[6]` gets zero canary protection under `-fstack-protector`, yet receives full prologue/epilogue canary checks under `-fstack-protector-strong`.",
      },
      {
        title: "Compiler Stack Variable Reordering and MSVC /GS",
        explanation:
          "Both GCC/Clang SSP and MSVC `/GS` reorder stack slots so buffers sit closer to the canary (higher addresses) while non-buffer scalar variables and pointers sit lower, reducing the chance of overwriting local function pointers before the canary.",
        keyMechanism:
          "Slot reordering isolates scalar flags and pointers away from sequential array overflows.",
        example:
          "Even when `int is_admin = 0;` is declared after `char buf[32];`, `-O2 -fstack-protector-strong` places `is_admin` below `buf` so overflowing `buf` hits the canary instead of `is_admin`.",
      },
      {
        title: "Kernel and Embedded Canary Architectures",
        explanation:
          "The Linux kernel (`CONFIG_STACKPROTECTOR_STRONG`) reads per-CPU or per-task canaries from `gs:0x28` (x86-64) or per-task `sp_el0` offsets (ARM64), while bare-metal embedded targets require seeding `__stack_chk_guard` from a hardware TRNG during early boot.",
        keyMechanism:
          "Per-task randomized canaries prevent a single kernel or embedded secret leak from compromising every thread or device.",
        example:
          "With `CONFIG_STACKPROTECTOR_PER_TASK=y` on ARM64 Linux, every kernel task gets its own `tsk->stack_canary`, while bare-metal boot code populates `__stack_chk_guard = trng_read64()` before `main()`.",
      },
    ],
    practicalExample: {
      title: "Verifying Stack Canary Instrumentation and Disassembly Checks",
      scenario:
        "An engineer audits a C microservice binary whose build flags omitted `-fstack-protector-strong` and verifies the canary prologue/epilogue instructions in `objdump`.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "no_canary_check.sh",
        code: `#!/usr/bin/env bash
# Explicitly disabled or missing stack protector leaves raw ret vulnerable
gcc -O2 -fno-stack-protector parser.c -o parser_unprotected
checksec --file=./parser_unprotected
# Canary: No canary found

objdump -d -M intel ./parser_unprotected | grep -A12 "<parse_token>:"`,
        annotation:
          "Without `-fstack-protector-strong`, `parse_token` omits `fs:0x28` validation, allowing any linear overflow past `buf` to directly overwrite saved RIP.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "strong_canary_check.sh",
        code: `#!/usr/bin/env bash
# Enable strong SSP across all address-taken locals and arrays
gcc -O2 -fstack-protector-strong parser.c -o parser_protected
checksec --file=./parser_protected
# Canary: Canary found

# Verify fs:0x28 load in prologue and __stack_chk_fail branch in epilogue
objdump -d -M intel ./parser_protected | grep -E "fs:0x28|stack_chk_fail"`,
        annotation:
          "Compiling with `-fstack-protector-strong` emits the `mov rax, QWORD PTR fs:0x28` load and conditional call to `__stack_chk_fail@plt`.",
      },
      walkthrough: [
        "Audit production binaries using `checksec` or `readelf -s` (searching for `__stack_chk_fail`).",
        "Note that `checksec` reports `Canary found` if even one function uses `__stack_chk_fail`; confirm `-fstack-protector-strong` is set globally in `CFLAGS`.",
        "Inspect critical parsing functions with `objdump -d` to verify `fs:0x28` (x86-64) or `__stack_chk_guard` (ARM64) instrumentation.",
        "Combine SSP with `-fstack-clash-protection` so large stack allocations probe guard pages incrementally.",
      ],
    },
    caveats: [
      {
        title: "Non-Sequential Writes and Format Strings Bypass Canaries Completely",
        detail:
          "Stack canaries only detect linear overwrites reaching the canary slot; an arbitrary indexed write (`arr[idx] = val`) or `%n` jumps straight over the canary without modifying it.",
        example:
          "Writing `table[idx] = target` with an unchecked out-of-bounds `idx` modifies a slot past the canary word, leaving the canary untouched when `xor rax, fs:0x28` runs at epilogue.",
      },
      {
        title: "Preforking Servers Share the Same Canary Across Child Workers",
        detail:
          "A daemon that `fork()`s workers without calling `execve()` leaves every child with an identical `fs:0x28` canary, permitting byte-by-byte brute forcing (at most 256 guesses per byte) unless workers re-exec or randomize per request.",
        example:
          "If a preforking daemon shares one canary across workers, guessing the 7 non-zero bytes one byte at a time takes at most `7 * 256 = 1792` worker crashes instead of `2^56` attempts.",
      },
      {
        title: "checksec Canary Found Does Not Prove Full Translation-Unit Coverage",
        detail:
          "`checksec` checks for the presence of `__stack_chk_fail` anywhere in the binary; a single protected library object masks unprotected application files unless `-fstack-protector-strong` is enforced globally.",
        example:
          "`checksec --file=./app` reports `Canary found` because `util.o` references `__stack_chk_fail`, even though `parser.o` was compiled with `-fno-stack-protector`.",
      },
    ],
    edgeCases: [
      {
        title: "Overflowing Function Pointers Inside the Same Struct",
        scenario:
          "If a `struct { char buf[32]; void (*cb)(void); }` lives on the stack, overflowing `buf` corrupts `cb` inside the same struct before the canary check at function epilogue ever runs.",
        mitigation:
          "Avoid placing function pointers after buffers in stack structs, enable `-fsanitize=bounds` in testing, and pair SSP with forward-edge CFI.",
        example:
          "Because the C ABI forbids reordering fields inside a struct, writing 40 bytes into `s.buf[32]` overwrites `s.cb` and hijacks `s.cb()` before the function reaches its epilogue canary check.",
      },
      {
        title: "Canary Leak via Unterminated String Read",
        scenario:
          "An off-by-one write overwrites the `0x00` lowest byte of the stack canary, causing a subsequent `printf(\"%s\", buf)` to print the remaining 7 random canary bytes.",
        mitigation:
          "Prevent off-by-one writes with strict bounds checking and disable info leaks; never rely on the NUL canary byte alone as a secrecy boundary.",
        example:
          "Writing 65 non-zero bytes into `char buf[64]` directly adjacent to the canary replaces the canary's `0x00` byte with `'A'`, so `puts(buf)` prints all 7 upper canary bytes.",
      },
      {
        title: "Static Compile-Time Canary on Embedded or Bare-Metal Targets",
        scenario:
          "Firmware compiled with `-fstack-protector-strong` without initializing `__stack_chk_guard` from a hardware RNG falls back to a fixed constant (such as `0x00000aff`), letting an overflow restore the known value cleanly.",
        mitigation:
          "Seed `__stack_chk_guard` from a hardware TRNG in early startup code (`__attribute__((no_stack_protector))`) before calling protected routines.",
        example:
          "On an unseeded Cortex-M firmware image, `__stack_chk_guard` stays fixed at `0x00000aff` across every device and reboot, turning SSP into a static constant check.",
      },
    ],
    detection: [
      {
        source: "Linux `systemd-journald` / crash aggregator logs",
        signal:
          "Process terminations logging `*** stack smashing detected ***: terminated` (`SIGABRT` via `__stack_chk_fail`), identifying an active stack corruption attempt.",
        example:
          "`parser_protected[6041]: *** stack smashing detected ***: terminated` logged alongside `Process 6041 dumped core (SIGABRT)`.",
      },
      {
        source: "CI build-flag & DWARF compiler-metadata audit",
        signal:
          "Alerts when any compiled object unit or shipped binary omits `-fstack-protector-strong` or explicitly includes `-fno-stack-protector` in `DW_AT_producer`.",
        example:
          "`readelf --debug-dump=info ./app | grep DW_AT_producer` flags `parser.o: GNU C17 -O2 -fno-stack-protector`.",
      },
      {
        source: "EDR / service supervisor restart telemetry",
        signal:
          "High-frequency `SIGABRT` worker restarts on a preforking daemon from a single source IP, signaling byte-by-byte canary brute-force probing.",
        example:
          "Supervisor telemetry shows 180 `SIGABRT` worker exits in 30s on `netd` while one client IP sends incrementing 65..72 byte probes.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Disassemble a C function compiled with `-fno-stack-protector` vs. `-fstack-protector-strong` and observe `__stack_chk_fail` abort when a 64-byte stack buffer is overrun in `pwndbg`.",
      tools: ["gcc / clang", "objdump", "checksec", "gdb + pwndbg (`canary` command)"],
      verificationSteps: [
        "Run `canary` inside `pwndbg` on a paused protected binary to inspect the live TLS value at `fs:0x28` and its stack copy.",
        "Confirm `objdump -d` shows `xor rax, QWORD PTR fs:0x28` followed by `je` skipping `__stack_chk_fail`.",
        "Trigger a controlled test overflow in a lab binary and verify `*** stack smashing detected ***: terminated` (SIGABRT).",
        "Inspect build logs or `readelf --debug-dump=info` on a debug build to verify `-fstack-protector-strong` is active across every translation unit.",
      ],
    },
    relatedIds: [31, 35, 38, 41],
  },
  {
    id: 40,
    slug: "40-full-relro",
    stageId: 2,
    title: "Relocation Read-Only (Full RELRO)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Resolve every ELF dynamic symbol at process startup and then mark the Global Offset Table (GOT) read-only, so attackers cannot hijack external function calls.",
    mentalModel:
      "With lazy binding, the binary leaves `.got.plt` writable so the dynamic linker can resolve external functions like `printf` or `system` on their first call. This gives attackers a table of writable function pointers at known offsets. Full RELRO (`-Wl,-z,relro,-z,now`) resolves every symbol upfront at startup and calls `mprotect(PROT_READ)` on the GOT before user code runs.",
    instantExamples: {
      small:
        "Linking with `-Wl,-z,relro,-z,now` resolves `puts@got.plt` before `main()` and maps the GOT `r--p`, turning any GOT overwrite attempt into an immediate `SIGSEGV`.",
      tricky:
        "A Full RELRO server still reintroduces writable lazy GOT entries if it loads plugins via `dlopen(path, RTLD_LAZY)` instead of `RTLD_NOW`, or if a privileged setuid binary relies on `LD_BIND_NOW=1`.",
    },
    standards: [
      "OWASP ASVS 5.0 V15.3 (Defensive Coding)",
      "CWE-123: Write-what-where Condition",
      "System V ABI / ELF Specification (PT_GNU_RELRO, DT_BIND_NOW)",
    ],
    subtopics: [
      {
        title: "PLT / GOT Lazy Binding Mechanics",
        explanation:
          "When code calls `puts@plt`, the stub jumps indirectly through `puts@got.plt`. On the first call, `.got.plt` points back into `.plt` to invoke `_dl_runtime_resolve`, which patches `.got.plt` with `puts`'s resolved libc address.",
        keyMechanism:
          "Because `.got.plt` must stay writable for lazy resolution, any arbitrary-write or format-string `%n` bug can overwrite a GOT slot.",
        example:
          "Before the first `puts()` call in a Partial RELRO binary, `puts@got.plt` holds the address of `puts@plt+6` in a writable `rw-p` page so `_dl_runtime_resolve` can patch it later.",
      },
      {
        title: "Partial RELRO vs. Full RELRO",
        explanation:
          "Partial RELRO (`-Wl,-z,relro`) reorders ELF sections so `.init_array`, `.fini_array`, `.dynamic`, and `.got` sit before `.bss` and become read-only, yet leaves `.got.plt` writable. Adding `-z,now` (`BIND_NOW`) resolves all symbols eagerly and locks `.got.plt` read-only too.",
        keyMechanism:
          "Full RELRO requires both `-z,relro` and `-z,now`, turning GOT overwrites into an instant segmentation fault.",
        example:
          "`gcc -Wl,-z,relro` yields `Partial RELRO` (no `BIND_NOW`, writable `.got.plt`), whereas `gcc -Wl,-z,relro,-z,now` emits `BIND_NOW` and protects the entire GOT under `PT_GNU_RELRO`.",
      },
      {
        title: "Eliminating ret2dlresolve Attack Surface",
        explanation:
          "With Full RELRO active, the dynamic linker clears the `PLTGOT` resolver link slots and never invokes `_dl_runtime_resolve` at runtime, closing `ret2dlresolve` attacks.",
        keyMechanism:
          "Removing runtime lazy symbol resolution eliminates forged ELF relocation table exploitation.",
        example:
          "Inspecting `.got.plt` in `gdb` under Full RELRO shows entries `[1]` (`link_map`) and `[2]` (`_dl_runtime_resolve`) remain `0x0`, removing the runtime resolver target.",
      },
      {
        title: "PT_GNU_RELRO Coverage of Constructors and Dynamic Metadata",
        explanation:
          "Beyond the GOT, `PT_GNU_RELRO` places `.dynamic`, `.init_array`, and `.fini_array` into page-aligned read-only memory after relocation completes, stopping arbitrary-write primitives from hijacking process exit destructors.",
        keyMechanism:
          "Locking `.fini_array` and `.dynamic` removes classic fallback function-pointer targets once `.got.plt` is protected.",
        example:
          "When `PT_GNU_RELRO` covers `.fini_array`, attempting to write a new destructor address into `.fini_array[0]` triggers `SIGSEGV` instead of running at `exit()`.",
      },
    ],
    practicalExample: {
      title: "Upgrading Partial RELRO to Full RELRO and Auditing ELF Segments",
      scenario:
        "A release build pipeline links services with lazy binding (Partial RELRO), leaving `.got.plt` writable in production services.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "check_partial_relro.sh",
        code: `#!/usr/bin/env bash
# Explicitly request lazy binding to reproduce Partial RELRO across toolchains
# (Some modern Linux distros enable -z,now by default in GCC specs)
gcc -O2 -fPIE -pie -Wl,-z,relro,-z,lazy service.c -o service_partial
checksec --file=./service_partial
# RELRO: Partial RELRO

# Verify BIND_NOW is absent and .got.plt overlaps writable segment
readelf -d ./service_partial | grep -E "FLAGS|BIND_NOW"`,
        annotation:
          "With Partial RELRO (`-z,lazy`), `.got.plt` remains inside the writable `RW` `PT_LOAD` segment, making GOT hijacking possible via any write primitive.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "enable_full_relro.sh",
        code: `#!/usr/bin/env bash
# Enforce Full RELRO across executable and shared libraries
gcc -O2 -fPIE -pie -Wl,-z,relro,-z,now service.c -o service_full
checksec --file=./service_full
# RELRO: Full RELRO

# Confirm BIND_NOW flag is set in .dynamic
readelf -d ./service_full | grep -E "BIND_NOW|FLAGS"`,
        annotation:
          "Passing `-Wl,-z,relro,-z,now` instructs `ld-linux.so` to resolve all imports at startup and apply `PT_GNU_RELRO` read-only protection across the entire GOT.",
      },
      walkthrough: [
        "Scan all shipped ELF binaries and `.so` plugins with `checksec` or `hardening-check`.",
        "Add `-Wl,-z,relro,-z,now` to global `LDFLAGS` in Makefiles, CMake (`CMAKE_EXE_LINKER_FLAGS`), and Rust/CGO builds.",
        "Measure startup time impact on binaries linking hundreds of large shared libraries (e.g., GUI or ML runtimes).",
        "Confirm `BIND_NOW` appears in `readelf -d` and `.got.plt` sits inside a read-only `vmmap` region at runtime.",
      ],
    },
    caveats: [
      {
        title: "Eager Binding Can Increase Cold-Start Latency on Heavy Binaries",
        detail:
          "Resolving thousands of unused C++ symbols across dozens of shared libraries at `execve()` adds measurable startup time for short-lived CLI processes, though negligible for long-running daemons.",
        example:
          "A short-lived C++ CLI linking 60 shared libraries may add ~15-40 ms at `execve()` under `-z,now` to eagerly resolve symbols it never invokes.",
      },
      {
        title: "Full RELRO Only Locks ELF GOT/DTORs, Not Heap Vtables or Hooks",
        detail:
          "Once `.got.plt` is read-only, attackers shift write primitives toward writable function pointers in `.data`/`.bss` (such as custom callbacks or C++ vtable pointers on the heap).",
        example:
          "A Full RELRO binary blocks overwrites to `printf@got.plt` yet still allows mutating a writable global `void (*log_hook)(const char *)` stored in `.bss`.",
      },
      {
        title: "Runtime LD_BIND_NOW=1 Is Stripped for Setuid/Capability Binaries",
        detail:
          "Relying on the `LD_BIND_NOW=1` environment variable instead of linking `-Wl,-z,relro,-z,now` fails on privileged `AT_SECURE` binaries because `ld-linux.so` ignores untrusted `LD_*` variables.",
        example:
          "Launching `LD_BIND_NOW=1 /usr/bin/sudo_helper` (setuid root) strips `LD_BIND_NOW` via `AT_SECURE`, leaving the binary in lazy Partial RELRO unless linked with `-z,now`.",
      },
    ],
    edgeCases: [
      {
        title: "ret2dlresolve Under Partial RELRO vs. Full RELRO",
        scenario:
          "Under Partial RELRO, an attacker with a stack pivot and zero libc address leaks can craft fake `Elf64_Rela` and `Elf64_Sym` structures and invoke `_dl_runtime_resolve` to resolve `system`. Under Full RELRO, `.got.plt[1]` (`link_map`) and `.got.plt[2]` (`_dl_runtime_resolve`) remain zeroed and read-only.",
        mitigation:
          "Enforce Full RELRO (`-z,relro,-z,now`) on every binary, especially network parsers without ASLR leaks.",
        example:
          "On a Partial RELRO build (`-z,lazy`), `x/3gx &_GLOBAL_OFFSET_TABLE_` shows live `link_map` and `_dl_runtime_resolve` pointers, whereas Full RELRO leaves both slots `0x0` in `r--p` memory.",
      },
      {
        title: "dlopen() With RTLD_LAZY Overriding Binary Policy",
        scenario:
          "A plugin-loading server compiled with Full RELRO calls `dlopen(plugin_path, RTLD_LAZY)`, reintroducing lazy GOT resolution inside the dynamically loaded plugin.",
        mitigation:
          "Always call `dlopen(path, RTLD_NOW)` and compile plugins themselves with `-Wl,-z,relro,-z,now`.",
        example:
          "Calling `dlopen(\"./mod_auth.so\", RTLD_LAZY)` on a Partial RELRO plugin maps `mod_auth.so`'s `.got.plt` as `rw-p` inside an otherwise Full RELRO host.",
      },
      {
        title: "Unresolved Optional Symbols Breaking Eager Binding",
        scenario:
          "A legacy plugin references an optional external symbol on an unreachable error path; switching from lazy binding to `-z,now` causes `execve()` or `dlopen()` to abort at startup with an undefined symbol error.",
        mitigation:
          "Declare optional external references as weak symbols or resolve them explicitly via `dlsym()` with NULL checks instead of disabling Full RELRO.",
        example:
          "Linking with `-Wl,-z,now` makes `./service` exit at startup with `symbol lookup error: undefined symbol: optional_trace_cb` until `optional_trace_cb` is marked `__attribute__((weak))`.",
      },
    ],
    detection: [
      {
        source: "CI ELF linker verification (`checksec --format=json`, `readelf -d`)",
        signal:
          "Release gate failure when any executable or `.so` plugin reports `Partial RELRO` or lacks `BIND_NOW` / `PT_GNU_RELRO`.",
        example:
          "`checksec --file=./service_partial` prints `RELRO: Partial RELRO` and `readelf -d ./service_partial | grep BIND_NOW` exits with status `1`.",
      },
      {
        source: "CI SAST code review rules (Semgrep / clang-tidy)",
        signal:
          "Alerts on `dlopen()` calls passing `RTLD_LAZY` instead of `RTLD_NOW` in plugin-loading hosts.",
        example:
          "Semgrep finding `c.lang.security.dlopen-rtld-lazy`: `plugin_loader.c:42 calls dlopen(path, RTLD_LAZY)`.",
      },
      {
        source: "Runtime process memory-map audit (`/proc/<pid>/maps`)",
        signal:
          "GOT address ranges mapped as writable (`rw-p`) instead of read-only (`r--p`) in production containers or daemons.",
        example:
          "`pwndbg` `vmmap` on `&_GLOBAL_OFFSET_TABLE_` shows `55a1c2003000 55a1c2004000 rw-p` instead of expected `r--p`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Inspect `.got.plt` permissions in `/proc/<pid>/maps` (`vmmap` in `pwndbg`) for a binary built with Partial RELRO vs. Full RELRO.",
      tools: ["checksec", "readelf -d / -l", "gdb + pwndbg (`got`, `vmmap`)"],
      verificationSteps: [
        "Run `got` in `pwndbg` on a Partial RELRO binary and note unresolved entries pointing back into `.plt` in a writable page.",
        "Recompile with `-Wl,-z,relro,-z,now` and run `got` again to confirm every symbol is pre-resolved to libc addresses.",
        "Run `vmmap` on the `.got` address range in the Full RELRO binary and verify permissions are strictly `r--p` (read-only).",
        "Audit any `dlopen` calls in the project to confirm `RTLD_NOW` is enforced and verify loaded `.so` plugins report `Full RELRO` in `checksec`.",
      ],
    },
    relatedIds: [35, 36, 38, 41],
  },
  {
    id: 41,
    slug: "41-cfi-cet-bti",
    stageId: 2,
    title: "Control Flow Integrity (CFI / CFG) & Hardware CET / BTI",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Restrict indirect calls, indirect jumps, and returns to compiler-checked targets, and use hardware shadow stacks to defeat ROP and JOP.",
    mentalModel:
      "Memory corruption exploits hijack control flow in two ways: returns (a `ret` that jumps to a tampered stack address) and forward jumps (a `call rax` or `br x8` that uses a corrupted function pointer or vtable). Control Flow Integrity (CFI) keeps every runtime jump inside a checked control-flow graph: shadow stacks protect returns, while Clang CFI, Windows CFG/XFG, Intel Indirect Branch Tracking (IBT), and ARM Branch Target Identification (BTI) restrict forward jumps.",
    instantExamples: {
      small:
        "Compiling with `clang -flto -fsanitize=cfi -fsanitize-trap=cfi -fcf-protection=full` traps mismatched indirect calls with `ud2` (`SIGILL`) and guards returns via Intel CET Shadow Stack.",
      tricky:
        "Loading just one legacy `.so` library missing `IBT`/`SHSTK` ELF notes silently disables hardware CET for the entire Linux process, and CFI never catches data-only attacks like flipping `is_admin = 1`.",
    },
    standards: [
      "OWASP ASVS 5.0 V15.3 (Defensive Coding)",
      "MITRE D3FEND D3-CFI (Control Flow Integrity)",
      "Intel CET / ARMv8.5-A BTI Specifications",
    ],
    subtopics: [
      {
        title: "Backward-Edge Protection: Hardware Shadow Stacks (Intel CET SHSTK / ARM GCS)",
        explanation:
          "Intel CET Shadow Stack (and ARMv9.4 Guarded Control Stack) maintains a hardware-protected secondary stack storing only return addresses, inaccessible to normal `mov` writes. At `ret`, the CPU compares the normal stack return address against the shadow stack and raises a `#CP` control-protection fault on mismatch.",
        keyMechanism:
          "Even with an arbitrary stack overwrite, altering a saved return address traps immediately at `ret`.",
        example:
          "If a stack write changes saved `RIP` from `0x55a01240` to `0x55a01999`, CPU `ret` compares it against the hardware Shadow Stack (`0x55a01240`) and raises `#CP` (`SIGSEGV` / `SEGV_CPERR`).",
      },
      {
        title: "Forward-Edge Coarse Hardware Pads (Intel IBT / ARM BTI)",
        explanation:
          "Intel Indirect Branch Tracking (IBT) and ARM Branch Target Identification (BTI) require every indirect call/jump target to begin with an explicit landing pad instruction (`endbr64` on x86-64, `bti c/j` on ARM64). Jumping into mid-function ROP/JOP gadgets raises a hardware fault.",
        keyMechanism:
          "Coarse hardware landing pads eliminate arbitrary mid-instruction and non-entry gadgets.",
        example:
          "An indirect `call rax` pointing to a mid-function `pop rdi; ret` gadget (no leading `endbr64`) raises `#CP` immediately under Intel IBT.",
      },
      {
        title: "Fine-Grained Compiler CFI (Clang -fsanitize=cfi & Windows XFG)",
        explanation:
          "Hardware IBT/BTI still allows calling any valid function entry (`endbr64`). Fine-grained CFI (Clang `-fsanitize=cfi` with LTO, Linux Kernel `KCFI`, and Microsoft eXtended Flow Guard XFG) checks function-signature type hashes before indirect calls so a `void (*)(int)` slot cannot invoke `execve`.",
        keyMechanism:
          "Signature-checked jump tables shrink the valid target set from thousands of functions to only type-matching callees.",
        example:
          "Casting `int (*)(int)` to `void (*)(const char *)` and calling it in a Clang `-flto -fsanitize=cfi -fsanitize-trap=cfi` build executes `ud2` (`SIGILL`) before entering the target.",
      },
      {
        title: "Windows Control Flow Guard (CFG) and eXtended Flow Guard (XFG)",
        explanation:
          "On Windows PE binaries, `/guard:cf` validates indirect call targets against a kernel-managed bitmap of valid function entries, while XFG embeds a 55-bit prototype type hash immediately before each indirect target to prevent cross-signature function invocation.",
        keyMechanism:
          "Combining OS-managed CFG bitmaps with XFG type hashes enforces fine-grained forward-edge integrity across user and kernel binaries.",
        example:
          "With `/guard:cf`, an indirect call checks `__guard_dispatch_icall_fptr` against the CFG bitmap and fails fast (`STATUS_STACK_BUFFER_OVERRUN` / `0xC0000409`) if the target bit is unset.",
      },
    ],
    practicalExample: {
      title: "Enabling Clang Fine-Grained CFI and Hardware CET Protection",
      scenario:
        "A C++ plugin host dispatches callbacks through polymorphic vtables and function pointers; the team adds both hardware CET (`-fcf-protection=full`) and Clang LTO CFI (`-fsanitize=cfi`).",
      vulnerableOrAttack: {
        language: "c",
        filename: "unprotected_indirect.c",
        code: `#include <stdio.h>
#include <stdlib.h>

typedef void (*action_fn)(const char *);

void log_status(const char *s) { printf("Status: %s\\n", s); }
void run_admin(const char *cmd) { printf("Admin op: %s\\n", cmd); }

struct Task {
    char label[16];
    action_fn callback;
};

void execute_task(struct Task *t, const char *arg) {
    /* Without CFI, corrupting callback lets any address be called */
    t->callback(arg);
}`,
        annotation:
          "Without forward-edge CFI, any heap or stack corruption of `t->callback` allows jumping to arbitrary functions or ROP gadgets.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "build_cfi_cet.sh",
        code: `#!/usr/bin/env bash
# Production build: Clang fine-grained trapping CFI (ud2/SIGILL) + Intel CET (IBT + SHSTK)
# (Use -fno-sanitize-trap=cfi only in dev/CI diagnostics, never in production)
clang -O2 -flto -fvisibility=hidden \\
    -fsanitize=cfi -fsanitize-trap=cfi \\
    -fcf-protection=full -mshstk \\
    -fPIE -pie -Wl,-z,relro,-z,now \\
    unprotected_indirect.c -o task_runner_cfi

# Verify Intel CET GNU properties and CFI trap instructions
readelf -n ./task_runner_cfi | grep -E "IBT|SHSTK"`,
        annotation:
          "Combining `-flto -fsanitize=cfi -fsanitize-trap=cfi` (type-checked indirect calls trapping via `ud2` without UBSan runtime bloat) with `-fcf-protection=full -mshstk` enforces both fine-grained forward-edge and hardware backward-edge integrity.",
      },
      walkthrough: [
        "Enable Link-Time Optimization (`-flto`) and hidden symbol visibility (`-fvisibility=hidden`) so Clang can construct complete type-based jump tables.",
        "Add `-fsanitize=cfi -fsanitize-trap=cfi` (or `-fsanitize=kcfi` for kernel modules) and test indirect dispatch paths for legitimate type-cast incompatibilities.",
        "Add `-fcf-protection=full` (x86-64) or `-mbranch-protection=standard` (ARM64) so Linux kernels (6.6+ user-space shadow stack) enforce hardware CET/BTI.",
        "Verify every shared library loaded into the process supports CET/IBT; one legacy `.so` without the GNU CET property disables shadow stack/IBT for the process.",
      ],
    },
    caveats: [
      {
        title: "One Unprotected Shared Library Disables Hardware CET Process-Wide",
        detail:
          "On Linux and Windows, if a process loads a single `.so` or `.dll` lacking the CET IBT/SHSTK property note, the kernel/OS compatibility loader disables CET enforcement for the entire process.",
        example:
          "If `./task_runner_cfi` has `IBT, SHSTK` but links `liblegacy.so` compiled without `-fcf-protection=full`, Linux `ld.so` disables shadow stack for the whole process at load time.",
      },
      {
        title: "C Function Pointer Type Casts Break Strict Clang CFI",
        detail:
          "Legacy C code casting `void *(*)(void *)` callbacks (such as `dlsym` or `pthread_create` wrappers) fails CFI type checks at runtime unless refactored or selectively handled with `cfi-icall` attributes.",
        example:
          "Passing a `void (*)(struct ctx *)` function cast to `void *(*)(void *)` into `pthread_create()` aborts with `SIGILL` under `-fsanitize=cfi-icall` unless wrapped in a signature-matching trampoline.",
      },
      {
        title: "Diagnostic Mode (-fno-sanitize-trap=cfi) Exposes UBSan Runtime in Production",
        detail:
          "Compiling with `-fno-sanitize-trap=cfi` links verbose UBSan diagnostic handlers unsuitable for production; keep non-trapping diagnostics in CI testing and enforce `-fsanitize-trap=cfi` in release artifacts.",
        example:
          "`nm -u ./release_bin | grep __ubsan_handle_cfi` catches a release build that accidentally shipped diagnostic UBSan handlers instead of compact `ud2` traps.",
      },
    ],
    edgeCases: [
      {
        title: "Data-Only Attacks Remain Unchecked by CFI",
        scenario:
          "An attacker overwrites a boolean `is_authorized` variable or an argument string passed to an already-legitimate `system()` or `open()` call without altering any code pointer.",
        mitigation:
          "Treat CFI as a control-flow defense, not a replacement for memory safety; pair CFI with bounds checking, ASan/fuzzing, and least-privilege seccomp sandboxing.",
        example:
          "Overwriting `char cmd[32]` passed to an existing `exec_helper(cmd)` call executes with a 100% valid control-flow graph and triggers zero CET or Clang CFI faults.",
      },
      {
        title: "Coarse IBT/BTI Allows Calling Any Signature-Mismatched Function Entry",
        scenario:
          "If hardware CET IBT is enabled without fine-grained compiler CFI/XFG, a corrupted callback can still invoke any function starting with `endbr64`.",
        mitigation:
          "Layer fine-grained compiler CFI (`-fsanitize=cfi` / `KCFI` / Windows XFG) on top of hardware IBT/BTI and Shadow Stacks.",
        example:
          "With `-fcf-protection=full` alone, overwriting `t->callback` with `&run_admin` succeeds because `run_admin` starts with `endbr64`, whereas fine-grained signature CFI restricts calls by prototype.",
      },
      {
        title: "Cross-DSO Function Pointers Failing Single-Module Clang CFI",
        scenario:
          "A main executable compiled with `-fsanitize=cfi` invokes a callback pointer returned by a dynamically loaded `.so` plugin; standard single-module CFI rejects valid targets outside the executable's LTO unit.",
        mitigation:
          "Compile the host executable and all trusted shared libraries with `-fsanitize-cfi-cross-dso` or isolate untrusted plugins in separate processes.",
        example:
          "Calling a valid `plugin_init()` pointer returned by `dlsym(handle, \"plugin_init\")` traps with `SIGILL` under single-module `-fsanitize=cfi` until `-fsanitize-cfi-cross-dso` is enabled.",
      },
    ],
    detection: [
      {
        source: "CI binary & shared-library property gate (`readelf -n`, `ldd`)",
        signal:
          "Build alert when any shipped executable or transitive `.so` dependency lacks `IBT`/`SHSTK` (x86-64) or `BTI` (ARM64) ELF notes, which silently disables hardware CET process-wide.",
        example:
          "`ldd ./task_runner_cfi | awk '/=>/ {print $3}' | xargs -I{} readelf -n {}` flags `liblegacy.so` missing `x86 feature: IBT, SHSTK`.",
      },
      {
        source: "OS crash telemetry (`dmesg`, `systemd-coredump`, Windows Event Log)",
        signal:
          "Hardware control-protection traps (`SIGSEGV` with `SEGV_CPERR` / `#CP`), `SIGILL` (`ud2`) from trapping Clang CFI, or Windows CFG/XFG fast-fail crashes.",
        example:
          "`task_runner_cfi[5102]: trapped with SIGILL at 0x55a01284 (ud2)` or Windows Event ID `1000` with exception code `0xc0000409` (`FAST_FAIL_GUARD_ICALL_CHECK_FAILURE`).",
      },
      {
        source: "Build-configuration / pipeline drift monitor",
        signal:
          "Release pipelines dropping `-flto` or `-fsanitize-trap=cfi`, or accidentally shipping diagnostic `-fno-sanitize-trap=cfi` builds.",
        example:
          "Release gate fails when `readelf -s ./task_runner_cfi` detects `__ubsan_handle_cfi_check_fail` or `objdump -d` shows indirect calls without jump-table checks.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Compile a C program with Clang `-flto -fsanitize=cfi -fsanitize-trap=cfi` containing an intentional function-pointer signature mismatch (`int (*)(int)` called via `void (*)(const char *)`) and observe the CFI trap.",
      tools: ["clang (-fsanitize=cfi, -flto)", "readelf -n", "gdb"],
      verificationSteps: [
        "Compile with `-flto -fvisibility=hidden -fsanitize=cfi -fsanitize-trap=cfi` and confirm an invalid indirect function cast aborts via `ud2` (`SIGILL`).",
        "Confirm that calling a signature-matching `log_status` callback succeeds normally with zero CFI faults.",
        "Inspect `readelf -n` and confirm both `IBT` and `SHSTK` property bits are emitted.",
        "Run `ldd` on the binary and verify every linked shared object carries `SHSTK`/`IBT` notes so kernel enforcement stays active.",
      ],
    },
    relatedIds: [36, 37, 39, 42],
  },
  {
    id: 42,
    slug: "42-arm-pointer-authentication",
    stageId: 2,
    title: "ARM Pointer Authentication (PAC)",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Sign return addresses and other pointers in the unused upper bits of ARMv8.3-A+ pointers with hardware keys, then check the signature before each use.",
    mentalModel:
      "On 64-bit ARM systems, 48-bit (or 52-bit) virtual addresses leave the top bits of every pointer unused. Pointer Authentication Code (PAC) computes a hardware QARMA (or vendor-specific) cryptographic MAC over the pointer value, a context value (such as `SP` for return addresses), and a secret hardware key (`APIAKey`, `APIBKey`, `APDAKey`). The CPU stores the PAC tag in those upper bits and faults if authentication fails.",
    instantExamples: {
      small:
        "Compiling AArch64 code with `-mbranch-protection=standard` emits `paciasp` before saving `x30` and `autiasp` before `ret`, poisoning or faulting any tampered return address.",
      tricky:
        "Hint-space `paciasp`/`autiasp` silently execute as NOPs on pre-ARMv8.3 cores or kernels without `CONFIG_ARM64_PTR_AUTH`, giving zero runtime protection even when `readelf -n` reports `PAC`.",
    },
    standards: [
      "ARMv8.3-A Pointer Authentication Extension (PAuth)",
      "MITRE D3FEND D3-PAN (Pointer Authentication)",
      "OWASP MASVS / Platform Hardening",
    ],
    subtopics: [
      {
        title: "PAC Key Registers and Context Modifiers",
        explanation:
          "ARM64 provides five 128-bit hardware keys inaccessible to EL0 user-space: two for instructions (`APIAKey`, `APIBKey`), two for data (`APDAKey`, `APDBKey`), and one generic (`APGAKey`). Binding `SP` as the modifier in `paciasp`/`autiasp` ties a signed return address to its exact stack frame depth.",
        keyMechanism:
          "Context binding (`SP` or object address) stops an attacker from transplanting a valid signed pointer from one stack frame or struct to another.",
        example:
          "`paciasp` signs `x30` using `APIAKey` plus current `SP`; copying that signed `x30` into a different frame with a shifted `SP` fails `autiasp` even though the signature was genuine.",
      },
      {
        title: "PAC Failure Semantics (Error-Code Poisoning vs. FPAC Faulting)",
        explanation:
          "On classic ARMv8.3-A without FPAC, a failed `autia` instruction does not immediately trap; instead it flips high-order error bits in the pointer so the next dereference or `ret` faults. ARMv8.6-A `FPAC` raises an immediate synchronous exception on `aut*` failure.",
        keyMechanism:
          "ARMv8.6-A FPAC prevents attackers from stripping or bypassing forged pointers via non-dereferencing code paths.",
        example:
          "On pre-FPAC silicon, failing `autiasp` writes error bits into `x30[54:53]` (faulting only when `ret` executes), whereas `FEAT_FPAC` traps synchronously with `SIGILL` right on `autiasp`.",
      },
      {
        title: "Combined Authenticate-and-Return (retaa / braa)",
        explanation:
          "When targeting `-march=armv8.3-a` or newer, compilers emit single-instruction `retaa` and `braa` combinations that authenticate and branch atomically without leaving an unsigned raw address in a general-purpose register (baseline ARMv8.0 builds instead emit hint-space `paciasp`/`autiasp` for backward compatibility).",
        keyMechanism:
          "Atomic `braa`/`retaa` eliminates register-spill TOCTOU windows between authentication and branch.",
        example:
          "Replacing two instructions `autiasp; ret` with a single `retaa` authenticates `x30` with `SP` and branches atomically, leaving no raw authenticated pointer spilled to a register.",
      },
      {
        title: "Data Pointer Signing and Apple arm64e ABI Hardening",
        explanation:
          "Beyond return-address signing (`pac-ret`), Apple's `arm64e` ABI signs C++ vtable pointers, Objective-C `isa` pointers, and function pointers using `APDAKey`/`APIBKey` with distinct type-salted discriminators.",
        keyMechanism:
          "Type-salted data-pointer authentication protects forward-edge vtables and heap metadata against UAF type confusion.",
        example:
          "Under `arm64e`, each C++ vtable slot is signed with `paciza`/`pacia` blended with a 16-bit type discriminator plus slot address, blocking cross-class vtable swaps.",
      },
    ],
    practicalExample: {
      title: "Compiling with ARM64 Standard Branch Protection (PAC + BTI)",
      scenario:
        "An embedded Linux / Apple Silicon / ARM64 server team enables compiler-managed PAC return-address signing alongside BTI landing pads for all user-space services.",
      vulnerableOrAttack: {
        language: "plaintext",
        filename: "arm64_unprotected.s",
        code: `// Function prologue/epilogue without PAC on AArch64:
// Return address sits raw on the stack; any overflow directly controls ret.
process_frame:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    ...
    ldp     x29, x30, [sp], #32
    ret`,
        annotation:
          "Raw `x30` (Link Register) is saved and restored directly from the stack without cryptographic signing or `SP` context binding.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "build_arm64_pac_bti.sh",
        code: `#!/usr/bin/env bash
# Compile for AArch64 with PAC (pac-ret) and Branch Target Identification (BTI)
aarch64-linux-gnu-gcc -O2 \\
    -mbranch-protection=standard \\
    -fPIE -pie -Wl,-z,relro,-z,now \\
    frame_handler.c -o frame_handler_pac

# Inspect disassembly for paciasp / autiasp (or hint equivalents) and BTI notes
aarch64-linux-gnu-objdump -d ./frame_handler_pac | grep -E "paciasp|autiasp|retaa|bti"
aarch64-linux-gnu-readelf -n ./frame_handler_pac | grep -E "PAC|BTI"`,
        annotation:
          "`-mbranch-protection=standard` emits `paciasp` in prologues, `autiasp` (or `retaa`) in epilogues, and `bti` landing pads, embedding `AArch64 feature: BTI, PAC` in ELF notes.",
      },
      walkthrough: [
        "Add `-mbranch-protection=standard` (which enables both `pac-ret` and `bti`) to AArch64 `CFLAGS`/`CXXFLAGS`.",
        "Verify `readelf -n` shows `PAC` and `BTI` in `.note.gnu.property` across both the executable and all dynamically linked `.so` libraries.",
        "On leaf or non-leaf functions, confirm `paciasp` / `autiasp` (hint instructions `hint #25` / `hint #29` for backward compatibility on pre-v8.3 cores) wrap stack-saved `x30`.",
        "On security-critical platforms (e.g., Apple arm64e / PAC-enabled kernels), audit custom C++ vtable or struct pointer signing for context-modifier uniqueness.",
      ],
    },
    caveats: [
      {
        title: "Hint-Space PAC Instructions Execute as NOPs on Older CPUs",
        detail:
          "`paciasp` and `autiasp` encode in ARM hint space so binaries run on older ARMv8.0 CPUs without crashing, which means PAC provides zero protection unless verified on ARMv8.3-A+ silicon with kernel `PR_PAC_SET_ENABLED_KEYS` active.",
        example:
          "Running a `-mbranch-protection=standard` binary on a Raspberry Pi 4 (ARMv8.0 Cortex-A72) decodes `hint #25`/`hint #29` as silent NOPs while `readelf -n` still lists `PAC`.",
      },
      {
        title: "Classic Non-FPAC Cores Allow Strip-and-Re-Sign Gadgets",
        detail:
          "Where `aut*` poisons rather than faults (pre-v8.6 FPAC), an attacker who reaches an `xpac` (strip PAC) instruction or a non-faulting gadget can strip error bits or probe pointer validity.",
        example:
          "On an ARMv8.3 core without `FPAC`, executing `autia x8, x9` followed by `xpaci x8` clears the poisoned upper bits without raising a fault, masking the failed check.",
      },
      {
        title: "Native retaa/braa Instructions Fault on Pre-ARMv8.3 Silicon",
        detail:
          "Building with `-march=armv8.3-a -mbranch-protection=standard` emits non-hint `retaa`/`braa` instructions that trap with `SIGILL` on older ARMv8.0-v8.2 CPUs; portable Linux packages must target baseline hint-space encodings.",
        example:
          "Shipping a binary compiled with `-march=armv8.3-a` to an ARMv8.2 Graviton2 node crashes at the first function return with `SIGILL` (`Illegal instruction`) on `retaa`.",
      },
    ],
    edgeCases: [
      {
        title: "ARM PAC Signing Oracle via Arbitrary Read/Call Primitives",
        scenario:
          "If an application exposes a gadget or JIT/serialization routine that takes an attacker-controlled address and signs it with `pacia`/`pacda` using a predictable or zero modifier (a 'signing oracle'), the attacker can mint valid PAC signatures for arbitrary target addresses.",
        mitigation:
          "Always bind PAC signatures to strong unique context modifiers (such as `SP` or type-salted struct addresses), avoid signing pointers derived from untrusted inputs, and prefer `arm64e`/FPAC hardware where `aut*` traps immediately.",
        example:
          "A helper that calls `ptrauth_sign_unauthenticated(raw_ptr, ptrauth_key_asia, 0)` on an untrusted pointer produces a valid `APIAKey` signature with modifier `0` usable at any matching call site.",
      },
      {
        title: "User-Space Key Sharing Across fork()",
        scenario:
          "If a preforking daemon forks worker processes without re-randomizing `APIAKey`/`APDAKey` per `execve()`, a leaked signed pointer from one worker remains valid across sibling workers.",
        mitigation:
          "Use `execve()` for worker isolation or rotate PAC keys via `prctl(PR_PAC_RESET_KEYS)` after `fork()` in privileged worker managers.",
        example:
          "Calling `prctl(PR_PAC_RESET_KEYS, PR_PAC_APIAKEY, 0, 0, 0)` immediately in a freshly `fork()`ed child rotates `APIAKey` so signed return pointers leaked from sibling workers fail authentication.",
      },
      {
        title: "Reduced PAC Tag Width Under 52-Bit Virtual Addressing (LVA)",
        scenario:
          "Enabling 52-bit virtual addresses alongside Top-Byte Ignore leaves as few as 3 to 7 unused upper pointer bits for the PAC tag, shrinking brute-force resistance on auto-restarting services.",
        mitigation:
          "Enforce crash rate-limiting and exponential restart backoff on network daemons, keep 48-bit VA where sufficient, and combine PAC with MTE and FPAC.",
        example:
          "With 52-bit VA + TBI leaving only 3 PAC bits (`bits[54:52]`), a blind guess matches with `1/8` probability on a single try unless crash rate limits and `FPAC` halt retries.",
      },
    ],
    detection: [
      {
        source: "CI AArch64 ELF property check (`aarch64-linux-gnu-readelf -n`)",
        signal:
          "Release gate alert when any AArch64 executable or `.so` dependency is missing `AArch64 feature: BTI, PAC` in `.note.gnu.property`.",
        example:
          "`aarch64-linux-gnu-readelf -n ./libcodec.so` prints no `NT_GNU_PROPERTY_TYPE_0` `PAC` entry, failing the ARM64 hardening pipeline check.",
      },
      {
        source: "Host hardware / kernel feature inventory (`/proc/cpuinfo`, `dmesg`)",
        signal:
          "ARM64 production nodes lacking `paca` / `pacg` / `fpac` CPU features or running kernels with `CONFIG_ARM64_PTR_AUTH` disabled, causing hint-space PAC instructions to execute as NOPs.",
        example:
          "`grep -m1 Features /proc/cpuinfo` on a target node omits `paca` and `pacg`, revealing that PAC instructions run as no-ops on that fleet.",
      },
      {
        source: "Crash dump & `systemd-coredump` telemetry",
        signal:
          "`SIGSEGV` crashes on poisoned non-canonical high-bit return addresses (pre-FPAC) or synchronous `SIGILL` traps from `FPAC` authentication failures.",
        example:
          "Crash dump shows `SIGSEGV` at `pc=0x0020aaaa12340840` (poisoned bit 53 after failed `autiasp`) or `SIGILL` directly on `autiasp` under `FEAT_FPAC`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Cross-compile a C binary with `aarch64-linux-gnu-gcc -mbranch-protection=standard`, run it under `qemu-aarch64`, and inspect `paciasp`/`autiasp` instructions and `.note.gnu.property` flags.",
      tools: ["aarch64-linux-gnu-gcc", "qemu-aarch64", "aarch64-linux-gnu-objdump", "readelf -n"],
      verificationSteps: [
        "Run `aarch64-linux-gnu-readelf -n` and confirm `AArch64 feature: BTI, PAC` is present.",
        "Inspect disassembled prologues and epilogues to confirm `paciasp` precedes storing `x30` and `autiasp` precedes `ret`.",
        "In a QEMU/ARMv8.3+ debugger session, corrupt saved `x30` on the stack and verify `autiasp` poisons the upper bits (or traps under FPAC) before `ret` executes.",
        "Verify active hardware or QEMU CPU feature support (`grep paca /proc/cpuinfo` or `qemu-aarch64 -cpu max`) so PAC instructions are enforced rather than executed as NOPs.",
      ],
    },
    relatedIds: [39, 41, 43, 45],
  },
  {
    id: 43,
    slug: "43-arm-mte",
    stageId: 2,
    title: "ARM Memory Tagging Extension (MTE / Enhanced MTE)",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Use ARMv8.5-A+ hardware tagging to link each pointer with its 16-byte memory block, so buffer overflows and Use-After-Free bugs trigger a fault.",
    mentalModel:
      "Software sanitizers like AddressSanitizer catch overflows and use-after-free bugs but cost about 2x CPU and memory, which is too slow for production. ARM Memory Tagging Extension (MTE) moves this check into the CPU: every 16-byte aligned memory block carries a 4-bit tag (`0-15`) in hardware tag RAM, and every pointer carries a 4-bit tag in bits `[59:56]`. On every load or store, the CPU checks that the two tags match, at near-zero cost.",
    instantExamples: {
      small:
        "Under `GLIBC_TUNABLES=glibc.mem.tagging=3`, `malloc(16)` tags a chunk `0x5` and `free()` rotates it to `0x9`, so writing `buf[0] = 'Y'` via the stale `0x5` pointer raises `SEGV_MTESERR`.",
      tricky:
        "Because MTE uses 16-byte granules, overflowing `char name[10]` into an adjacent `int role` inside the same 16-byte struct block shares one tag and triggers zero hardware fault.",
    },
    standards: [
      "ARMv8.5-A / ARMv8.7-A Enhanced MTE (FEAT_MTE3 / FEAT_MTE_ASYNC)",
      "Android Memory Safety / Scudo MTE Baseline",
      "MITRE D3FEND D3-MTE / Hardware Memory Tagging",
    ],
    subtopics: [
      {
        title: "Lock-and-Key Spatial and Temporal Detection",
        explanation:
          "`malloc()` generates a random 4-bit tag (via `irg`) and paints the 16-byte granules (`stg`). Adjacent allocations receive different tags (catching spatial buffer overflows), and `free()` rotates the granule tag (catching dangling-pointer UAFs).",
        keyMechanism:
          "Because pointer tags live in bits `[59:56]` (ARM Top-Byte Ignore), existing ABI pointer arithmetic continues working transparently.",
        example:
          "Pointer `0x0500aaaa00001000` carries tag `0x5` in bits `[59:56]`; adding `+16` crosses into the neighbor granule tagged `0x7`, immediately mismatching on load or store.",
      },
      {
        title: "Synchronous (SYNC), Asynchronous (ASYNC), and Asymmetric Modes",
        explanation:
          "`SYNC` mode traps synchronously on the exact faulting load/store (ideal for crash-stopping security). `ASYNC` mode logs tag mismatches into `TFSR_EL1` checked at kernel entry/syscall (lower overhead). `ASYMM` (Enhanced MTE) checks reads asynchronously and writes synchronously.",
        keyMechanism:
          "Asymmetric / SYNC modes stop heap-write corruption immediately before an attacker can corrupt adjacent control data.",
        example:
          "In `PR_MTE_TCF_SYNC`, a bad `str w0, [x1]` faults at that exact instruction with `SEGV_MTESERR`, while `PR_MTE_TCF_ASYNC` reports `SEGV_MTEAERR` later at the next syscall boundary.",
      },
      {
        title: "Probabilistic Security Model and Multi-Step Exploit Mitigation",
        explanation:
          "With a 4-bit tag (16 possible values, often 15 non-zero tags), a single blind guess succeeds 1/16 (6.25%) of the time. However, real-world exploits typically require multiple independent tagged accesses (e.g., 3 steps), compounding blind failure exponentially.",
        keyMechanism:
          "MTE converts deterministic memory corruption into noisy crashes that trigger watchdog restarts and telemetry alerts.",
        example:
          "Even if a single blind out-of-bounds guess has a `1/15` match chance, chaining 3 independent blind accesses succeeds only `(1/15)^3 = 0.03%` of the time before crashing.",
      },
      {
        title: "Toolchain and Kernel Enablement (Scudo, -fsanitize=memtag, PROT_MTE)",
        explanation:
          "Heap tagging needs allocator support (Android Scudo hardened allocator or glibc `mem.tagging`), stack tagging needs compiler instrumentation (`-fsanitize=memtag -march=armv8.5-a+memtag`), and the kernel must map tag-checked pages with `PROT_MTE` (`CONFIG_ARM64_MTE`) so mismatches surface as `SEGV_MTESERR`.",
        keyMechanism:
          "Instrumenting stack frames and globals closes the gap left by heap-only tagging, while `PR_MTE_TCF_SYNC` upgrades detection from best-effort logging to a deterministic fault on mismatch.",
        example:
          "Building with `clang -march=armv8.5-a+memtag -fsanitize=memtag-stack` emits `irg` and `stg` instructions around stack arrays while `mmap(..., PROT_MTE)` enables tag RAM on those pages.",
      },
    ],
    practicalExample: {
      title: "Enabling ARM64 Scudo/glibc MTE Tagging and Testing SYNC Fault Behavior",
      scenario:
        "A mobile/ARM64 server team enables MTE synchronous checking via `prctl(PR_SET_TAGGED_ADDR_CTRL)` / glibc `GLIBC_TUNABLES=glibc.mem.tagging=3` to trap heap overflows and UAFs in production.",
      vulnerableOrAttack: {
        language: "c",
        filename: "mte_uaf_test.c",
        code: `#include <stdlib.h>
#include <stdio.h>

int main(void) {
    char *buf = malloc(16);
    if (!buf) return 1;
    buf[0] = 'X';
    free(buf);

    /* Without MTE (or with MTE disabled), reading/writing buf[0] silently succeeds */
    buf[0] = 'Y';
    printf("Wrote to freed chunk: %c\\n", buf[0]);
    return 0;
}`,
        annotation:
          "Without MTE, writing to `buf[0]` after `free(buf)` silently corrupts heap freelist metadata or adjacent chunks.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "run_with_mte.sh",
        code: `#!/usr/bin/env bash
# Enable synchronous MTE checking on Linux ARM64 (glibc 2.34+ / Android Scudo)
# Bitmask: 1 = enable tagging, 2 = synchronous (SIGSEGV SEGV_MTESERR)
GLIBC_TUNABLES=glibc.mem.tagging=3 ./mte_uaf_test

# Or enable in-process via prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC | (0xfffe << PR_MTE_TAG_SHIFT), ...)
# Expected result on free() + write: SIGSEGV (SEGV_MTESERR) on tag mismatch`,
        annotation:
          "Setting `glibc.mem.tagging=3` enables hardware MTE in `SYNC` mode; `free()` retags the 16-byte granule so the dangling write triggers an immediate `SEGV_MTESERR` fault.",
      },
      walkthrough: [
        "Verify silicon and kernel support (`grep mte /proc/cpuinfo` and `CONFIG_ARM64_MTE=y`).",
        "Configure the allocator (Android Scudo or `glibc.mem.tagging`) to assign distinct neighbor tags on `malloc` and re-tag on `free`.",
        "Select `SYNC` or `ASYMM` (`ASYMM` gives synchronous protection on writes with lower read overhead) via `PR_MTE_TCF_*`.",
        "Collect `SEGV_MTESERR` crash telemetry to surface latent spatial/temporal bugs encountered under production load.",
      ],
    },
    caveats: [
      {
        title: "MTE Only Covers Heap/Stack Allocations That Are Explicitly Tagged",
        detail:
          "Default `glibc.mem.tagging` tags heap chunks allocated by `malloc()`, whereas stack tagging requires compiler instrumentation (`-fsanitize=memtag`) and global `.bss` buffers remain untagged unless instrumented.",
        example:
          "Running with `GLIBC_TUNABLES=glibc.mem.tagging=3` traps a `malloc(16)` overrun with `SEGV_MTESERR`, yet misses an overflow in a static `char global_buf[16]` in `.bss` unless compiled with `-fsanitize=memtag-globals`.",
      },
      {
        title: "16-Byte Granule Alignment Leaves Intra-Object Overflows Unchecked",
        detail:
          "All bytes within the same 16-byte granule share one tag; overflowing a 10-byte `char name[10]` into an adjacent 4-byte `int role` inside the same 16-byte granule does not trigger a tag mismatch.",
        example:
          "In `struct User { char name[10]; uint16_t pad; int role; };`, all 16 bytes share tag `0x4`, so writing 16 bytes to `name` overwrites `role` silently under MTE `SYNC` mode.",
      },
      {
        title: "Fifteen Usable Tags Mean Tag Collisions Are Always Possible",
        detail:
          "Tag 0 marks unallocated memory, leaving 15 usable tags, so two live allocations can share a tag by chance and a cross-object overflow between them stays invisible. MTE is a probabilistic mitigation that complements bounds checks and memory-safe languages rather than replacing them.",
        example:
          "If two non-adjacent heap chunks both receive random tag `0xa`, an indexed out-of-bounds read jumping from chunk A into chunk B succeeds silently without faulting.",
      },
    ],
    edgeCases: [
      {
        title: "MTE 4-Bit (1/16)^3 Multi-Step Blind Tag Probability",
        scenario:
          "A single blind out-of-bounds read/write guesses a 4-bit tag with 1/16 (6.25%) probability. However, a realistic 3-step exploit chain requiring three independent blind tag matches (e.g., leak, UAF overwrite, and re-tagged target dereference) drops to `(1/16)^3 = 1/4096` (~0.024%) blind success rate, crashing the target 99.976% of the time.",
        mitigation:
          "Pair MTE `SYNC` mode with crash rate-limiting / automatic service quarantine (do not infinitely respawn crashing workers without backoff) and eliminate info leaks that reveal pointer tags.",
        example:
          "Without systemd `StartLimitBurst=5`, a service restarting endlessly lets an automated retry loop eventually hit a `1/4096` tag match; adding restart throttling halts it after 5 `SEGV_MTESERR` crashes.",
      },
      {
        title: "Tag Leakage via Unmasked Pointers in Logs or Side-Channels",
        scenario:
          "Printing or serializing raw `%p` pointers exposes bits `[59:56]` (the allocation tag), turning MTE's probabilistic protection into zero-guess deterministic bypasses if adjacent tags are predictable.",
        mitigation:
          "Ensure tag generation uses hardware `irg` with random exclusion masks (never sequential tags) and strip or redact raw pointers in telemetry.",
        example:
          "Logging `debug: session=0x0b00b40072001040` in an error message discloses tag `0xb` in the top byte (`0x0b`) directly to any user who can read that output.",
      },
      {
        title: "Assembly, FFI and JIT Code Silently Stripping Pointer Tags",
        scenario:
          "Hand-written assembly, FFI shims, and JIT engines that mask or truncate pointers (for example `(uintptr_t)ptr & 0x00FFFFFFFFFFFFFF`) drop the top-byte tag, so later dereferences either fault with `SEGV_MTESERR` in benign code or bypass checking entirely.",
        mitigation:
          "Use the `__arm_mte_get_tag` / `__arm_mte_set_tag` intrinsics or `ptrauth`-aware helpers when manipulating tagged pointers, and fuzz JIT and FFI boundaries with MTE `SYNC` mode enabled.",
        example:
          "A JS engine storing pointer-tagged values by clearing bits `[63:56]` zeroes the MTE tag from `0x7` to `0x0`, causing benign dereferences of tagged heap chunks to crash with `SEGV_MTESERR`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run an ARM64 MTE-enabled container or QEMU (`qemu-aarch64 -cpu max,mte=on`) test binary with `PR_MTE_TCF_SYNC` to observe `SEGV_MTESERR` on a 1-byte heap overflow and a UAF.",
      tools: ["qemu-aarch64 (-cpu max,mte=on)", "aarch64-linux-gnu-gcc", "Android Scudo / glibc tunables"],
      verificationSteps: [
        "Run the MTE test binary under `qemu-aarch64 -cpu max,mte=on` with `PR_MTE_TCF_SYNC` enabled.",
        "Confirm a 1-byte overflow past a 16-byte aligned heap chunk raises `SIGSEGV` (`si_code == SEGV_MTESERR`).",
        "Confirm a UAF write after `free()` raises `SEGV_MTESERR` because `free()` rotates the granule tag.",
        "Prove the process really maps tag-checked memory: `grep PROT_MTE /proc/<pid>/maps` must show heap segments flagged `mt`, and `/proc/<pid>/status` must report `Tagged_addr_ctrl` with the synchronous TCF bits set.",
      ],
    },
    detection: [
      {
        source: "Linux kernel logs and Android tombstones",
        signal:
          "`SEGV_MTEAERR` and `SEGV_MTESERR` faults in `dmesg` or `DEBUG` tombstones indicate a tag mismatch, which is strong evidence of heap overflow, use-after-free, or tag-guessing exploitation rather than a benign null dereference.",
        example:
          "Android tombstone: `signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), fault addr 0x0500b40072001010` (`Cause: [GWP-ASan/MTE]: Buffer Overflow`).",
      },
      {
        source: "Crash clustering and symbolicated stack traces",
        signal:
          "Clusters of crashes at the same allocation site that appear only after MTE is enabled reveal latent spatial or temporal bugs that never faulted under untagged memory.",
        example:
          "Crash aggregator groups 42 `SEGV_MTESERR` reports at `parse_header+0x38` immediately after flipping `memtagMode=sync` in a canary release.",
      },
      {
        source: "EDR and eBPF syscall telemetry",
        signal:
          "Repeated `SIGSEGV` with `SEGV_MTESERR` followed by fast process restarts under the same UID matches automated exploit retries against a 1/16 tag guess and should trip a rate-based alert.",
        example:
          "eBPF alert fires when UID `10042` logs 12 `SEGV_MTESERR` faults and `execve` respawns within 15 seconds on `mediad`.",
      },
    ],
    relatedIds: [33, 34, 42, 45],
  },
  {
    id: 44,
    slug: "44-trusted-execution-environments",
    stageId: 2,
    title: "Trusted Execution Environments (TEEs - Intel SGX/TDX, AMD SEV-SNP)",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Encrypt enclave and confidential VM memory with hardware keys, protect its integrity, and prove the exact booted code with remote attestation, so a compromised host OS or hypervisor cannot read or change data in use.",
    mentalModel:
      "Normal security stops at the OS kernel or cloud hypervisor: a malicious root admin or compromised host can dump guest RAM directly. Trusted Execution Environments (TEEs) move the trust boundary into CPU silicon. The memory controller encrypts enclave and VM pages with hardware-held temporary keys (MKTME/AES-XTS), checks memory integrity and ownership (RMP in AMD SEV-SNP, PAMT in Intel TDX), and signs hardware measurements so remote clients verify the exact booted code before releasing secrets.",
    instantExamples: {
      small:
        "Before releasing a decryption key, the key broker checks the CPU-signed `VCEK`/`PCK` report signature, fresh `report_data` nonce, `debug == false`, `tcb_svn`, and `MRTD` measurement.",
      tricky:
        "Checking only `measurement == expected` without verifying `debug == false`, `tcb_svn`, or a `dm-verity` rootfs lets a rogue host boot the measured kernel on an unpatched CPU or swap unmeasured disk files at mount time.",
    },
    standards: [
      "Confidential Computing Consortium (CCC) Attestation Architecture",
      "AMD SEV-SNP & Intel TDX / SGX Hardware Specifications",
      "NIST SP 800-207 / Zero Trust Data-in-Use Isolation",
    ],
    subtopics: [
      {
        title: "Process Enclaves (Intel SGX) vs. Confidential VMs (AMD SEV-SNP / Intel TDX)",
        explanation:
          "Intel SGX isolates small application enclaves (`EPC` memory) inside an untrusted host OS, requiring application refactoring and expensive enclave transitions (`ECALL`/`OCALL`). AMD SEV-SNP and Intel TDX elevate isolation to the entire VM boundary, running unmodified Linux/containers inside hardware-encrypted VMs.",
        keyMechanism:
          "VM-level TEEs remove the hypervisor from the Trusted Computing Base (TCB) without rewriting application code.",
        example:
          "Migrating a microservice to Intel SGX requires splitting secret code across `ECALL`/`OCALL` bridges, whereas AMD SEV-SNP and Intel TDX boot an unmodified container VM inside encrypted memory.",
      },
      {
        title: "Memory Integrity and Rollback Protection (RMP / PAMT)",
        explanation:
          "Early SEV encrypted RAM against passive reads but allowed hypervisors to remap or replay ciphertext pages. AMD SEV-SNP adds the Reverse Map Table (RMP) and Intel TDX adds the Physical Address Metadata Table (PAMT) so the CPU verifies 1-to-1 guest-physical-to-host-physical ownership.",
        keyMechanism:
          "Hardware ownership tables prevent hypervisor page-remapping and ciphertext-replay attacks.",
        example:
          "If a compromised hypervisor remaps two guest physical pages to the same host page under SEV-SNP, the CPU RMP check raises `#PF` (`RMP violation`) and halts the tampering.",
      },
      {
        title: "Cryptographic Remote Attestation and Secret Provisioning",
        explanation:
          "Before sending TLS keys or decryption secrets to a confidential VM, a relying party requests a hardware-signed attestation report (containing PCR/MRTD launch measurements, TCB version, and a fresh nonce) rooted in the CPU vendor's fused endorsement key (VCEK / PCK).",
        keyMechanism:
          "Zero-trust attestation binds secret release strictly to verified firmware, kernel, and initrd measurements.",
        example:
          "Embedding `SHA-512(tls_ephemeral_pubkey || challenge)` inside `report_data` proves the TLS endpoint itself generated the fresh hardware quote rather than relaying a quote from another VM.",
      },
      {
        title: "Sealing Secrets to Measurements (Key Broker and vTPM Patterns)",
        explanation:
          "After a policy check succeeds, the key broker releases a wrapped data-encryption key (KEK-wrapped DEK) or the guest unseals a disk key with a vTPM whose state is itself attested. Keys are sealed to a concrete measurement and TCB level, so a different image or an unpatched CPU cannot unseal them.",
        keyMechanism:
          "Sealing converts attestation from a one-time gate into a continuous property: keys simply do not decrypt on an unverified platform.",
        example:
          "Sealing a LUKS disk key to vTPM `PCR 7` + `PCR 11` (measured UKI) means altering one byte of kernel cmdline changes `PCR 11` and causes automatic unseal failure at boot.",
      },
    ],
    practicalExample: {
      title: "Verifying an AMD SEV-SNP / Intel TDX Attestation Policy Before Releasing Secrets",
      scenario:
        "A key broker service validates an incoming Confidential VM attestation report before unsealing a data-encryption key, verifying nonce freshness, debug-mode disablement, and expected boot measurement.",
      vulnerableOrAttack: {
        language: "python",
        filename: "naive_attestation_check.py",
        code: `def verify_tee_report_unsafe(report: dict, expected_measurement: str) -> bool:
    # BUG: Ignores signature verification, nonce freshness, and debug policy flags!
    # A rogue hypervisor can spoof JSON or replay an old report from a debug VM.
    return report.get("measurement") == expected_measurement


def release_dek_unsafe(report: dict, dek: bytes) -> bytes:
    if verify_tee_report_unsafe(report, EXPECTED_MRTD):
        return dek  # Unsealed for any caller who can POST a JSON body
    raise PermissionError("measurement mismatch")`,
        annotation:
          "Comparing only a self-reported measurement string without verifying the silicon signature, challenge nonce, and `DEBUG=0` policy lets a rogue host replay or forge reports.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "verify_snp_attestation.py",
        code: `import hmac

def verify_snp_policy(verified_claims: dict, expected_nonce: bytes,
                      expected_measurement: str, min_tcb_svn: int) -> None:
    """
    Validate parsed claims ONLY AFTER cryptographic verification of the
    AMD VCEK / Intel PCK certificate chain and report ECDSA signature.
    """
    if not hmac.compare_digest(verified_claims["report_data"], expected_nonce):
        raise PermissionError("Attestation nonce mismatch (possible replay)")

    if verified_claims["policy_debug_allowed"]:
        raise PermissionError("Rejecting TEE with debug mode enabled")

    if verified_claims["tcb_svn"] < min_tcb_svn:
        raise PermissionError("CPU microcode/TCB version below security baseline")

    if not hmac.compare_digest(verified_claims["measurement"], expected_measurement):
        raise PermissionError("Boot measurement mismatch (tampered guest image)")`,
        annotation:
          "After verifying the hardware ECDSA certificate chain to the AMD/Intel root, the verifier checks nonce binding (`report_data`), `debug == False`, minimum TCB microcode level, and exact boot measurement.",
      },
      walkthrough: [
        "Verify the attestation report signature against the vendor root CA (AMD ARK/ASK/VCEK or Intel Root/PCK) and CRL/OCSP.",
        "Bind a fresh 64-byte challenge nonce (e.g., hash of the client's TLS ephemeral public key) into `report_data` to stop replay and relay attacks.",
        "Enforce `policy.debug == 0`, `single_socket` / `smt` requirements, and a minimum TCB SVN (Security Version Number) matching patched microcode.",
        "Compare `measurement` (`MRTD`/`RTMR` on TDX, launch digest on SEV-SNP) against reproducible Measured Boot (dm-verity / UKI) hashes.",
      ],
    },
    caveats: [
      {
        title: "Unencrypted Guest-Host I/O Channels Still Require Guest-Side TLS and Validation",
        detail:
          "Shared virtio bounce buffers, network packets, and virtual disks sit outside encrypted guest memory; the guest kernel must treat all hypervisor-provided I/O, ACPI tables, and virtio descriptors as untrusted.",
        example:
          "Sending plaintext database queries over `virtio-net` inside an SEV-SNP VM still exposes them in shared SWIOTLB bounce buffers unless guest-side TLS terminates inside the confidential VM.",
      },
      {
        title: "Debug Policy or Stale Microcode Invalidates Hardware Guarantees",
        detail:
          "Attesting only the guest image measurement while ignoring `tcb_svn` or `debug` flags allows an attacker to run the exact image on unpatched silicon vulnerable to known microcode flaws.",
        example:
          "An attestation report with `policy_debug_allowed = true` carries the exact expected `measurement` hash yet permits the hypervisor to decrypt guest RAM via the SEV debug API.",
      },
      {
        title: "Attestation Verifies Boot, Not Runtime Behavior",
        detail:
          "A valid report proves which code started, not that it is still intact. A guest that is later exploited, or one that loads unsigned kernel modules after measurement, keeps a valid report; re-attest periodically or use runtime integrity monitoring for long-lived confidential workloads.",
        example:
          "If a web API inside an attested TDX VM suffers remote code execution 3 days after boot, `snpguest`/`tdx` still returns the original clean boot `MRTD` digest.",
      },
    ],
    edgeCases: [
      {
        title: "SEV-SNP and TDX Side-Channels (Controlled-Channel, Cache, and Voltage/Rowhammer)",
        scenario:
          "Because the untrusted hypervisor still controls physical page faults, scheduling, and interrupts, it can observe page-level access patterns (controlled-channel side channels), mount cache-timing probes across SMT siblings, or attempt microarchitectural/voltage fault injection.",
        mitigation:
          "Disable SMT/Hyper-Threading on high-assurance TEE nodes (`nosmt`), use constant-time cryptographic implementations (`openssl` / `boringssl` constant-time paths) that avoid secret-dependent branches or memory accesses, and enforce minimum patched TCB SVN baselines.",
        example:
          "Clearing page-present bits in the hypervisor EPT lets a rogue host log the exact sequence of 4 KB code pages touched during a non-constant-time RSA signing loop.",
      },
      {
        title: "Writable Mutable State Outside Measured Read-Only Rootfs",
        scenario:
          "Measuring only the guest kernel/initrd while booting a writable root disk from the untrusted host lets the hypervisor inject tampered configs or binaries at mount time.",
        mitigation:
          "Use signed Unified Kernel Images (UKIs) and `dm-verity` read-only root filesystems, and encrypt/integrity-protect persistent disks with keys sealed to the TEE measurement.",
        example:
          "If `/etc/pam.d/sshd` lives on an unverified ext4 root disk, the host edits it offline before boot while the measured OVMF + kernel `MRTD` stays unchanged.",
      },
      {
        title: "Live Migration and Snapshot Paths Bypassing the TEE Boundary",
        scenario:
          "Enabling SEV-SNP or TDX live migration without migration-agent policy lets a privileged host migrate a guest into a weaker or debug-enabled destination, or capture guest state at a point where the relying party never re-verifies the report.",
        mitigation:
          "Disable live migration for high-assurance workloads, require a fresh attestation of the destination platform bound to a new nonce, and treat hypervisor snapshots of confidential guests as credential-compromising events that force key rotation.",
        example:
          "Permitting `MIGRATE_MA=1` in the guest policy without locking the migration agent measurement allows a host to transfer guest state to an unattested host with older microcode.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Inspect a sample SEV-SNP or TDX guest attestation workflow using `snpguest` or `trustauthority-cli`, verifying how `report_data`, `tcb_svn`, and `measurement` change when firmware or nonce inputs differ.",
      tools: ["snpguest / virtee", "Intel Trust Authority / dcap-qpl", "dm-verity / systemd-measure"],
      verificationSteps: [
        "Generate an attestation report inside a Confidential VM (`snpguest report`) bound to a 64-byte nonce file.",
        "Fetch and validate the VCEK certificate chain (`snpguest fetch` + `snpguest verify`) offline.",
        "Modify 1 byte in the guest initrd or expected nonce and verify attestation policy verification rejects the report.",
        "Replay a previously captured report against a fresh server-generated nonce and confirm the key broker refuses to release the DEK, proving nonce binding is enforced.",
      ],
    },
    detection: [
      {
        source: "Key broker and KMS audit logs",
        signal:
          "Repeated attestation failures from the same host, reports with `debug` enabled, or a `tcb_svn` below the published baseline are the primary signals of a host attempting to unseal secrets from an unverified platform.",
        example:
          "KMS audit event: `action=UnsealDEK decision=DENY reason=policy_debug_allowed host_id=hv-09 tcb_svn=12 min_tcb_svn=15`.",
      },
      {
        source: "Confidential VM launch and measurement inventory",
        signal:
          "Alert when a launched `MRTD`/`RTMR` digest does not match any image digest in the signed release catalog, or when a guest boots without `dm-verity` and a signed UKI.",
        example:
          "Inventory mismatch: `vm=cvm-prod-04 mrtd=8f2a...9c11 not_in=signed_uki_catalog` or kernel cmdline missing `roothash=`.",
      },
      {
        source: "Hypervisor and cloud control-plane telemetry",
        signal:
          "Unexpected live-migration, snapshot, or memory-dump operations targeting confidential VMs, especially from an unfamiliar principal, indicate an attempt to capture guest state outside the TEE boundary.",
        example:
          "CloudTrail/audit alert: `CreateInstanceSnapshot` or `virsh dump --memory-only cvm-prod-04` invoked by principal `ops-temp` on a SEV-SNP host.",
      },
    ],
    relatedIds: [38, 41, 93, 94],
  },
  {
    id: 45,
    slug: "45-binary-protection-analysis-fuzzing",
    stageId: 2,
    title: "Binary Protection Analysis & Fuzz Testing",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Check compiled ELF/PE/Mach-O binaries for missing mitigations (NX, PIE, stack canaries, Full RELRO, CFI), and run coverage-guided fuzzing with sanitizers to find memory bugs before release.",
    mentalModel:
      "Binary assurance means checking static hardening, then stress testing the program automatically. `checksec` and `readelf` prove that compiler defenses are compiled in (a broad safety net), while coverage-guided fuzzers (libFuzzer, AFL++) mutate inputs guided by code coverage inside sanitizer-instrumented builds (ASan + UBSan). This finds hidden parsing crashes, integer overflows, and use-after-free bugs before attackers see the binary.",
    instantExamples: {
      small:
        "Running `clang -fsanitize=fuzzer,address,undefined tlv_parser.c fuzz_tlv.c -o fuzz_tlv && ./fuzz_tlv` mutates `[0x01, 0x21, ...]` in milliseconds and saves a minimal ASan stack-overflow reproducer.",
      tricky:
        "`checksec` reports `Canary: Yes` even if a static `.a` dependency was built with `-fno-stack-protector`, and a fuzzer stalls at 0 new edges if a CRC32 check rejects mutated frames before reaching parser code.",
    },
    standards: [
      "OWASP ASVS 5.0 V14.2",
      "NIST SP 800-218 (SSDF) PW.8",
      "OSS-Fuzz / ClusterFuzz Continuous Fuzzing Baseline",
    ],
    subtopics: [
      {
        title: "Automated Mitigation Auditing (checksec, hardening-check, readelf)",
        explanation:
          "CI pipelines verify every shipped binary and shared library enforces NX (`PT_GNU_STACK RW`), PIE (`ET_DYN`), Stack Canaries (`__stack_chk_fail`), Full RELRO (`BIND_NOW`), `_FORTIFY_SOURCE`, and CET/PAC notes.",
        keyMechanism:
          "Failing CI on any missing binary mitigation stops accidental build-flag regressions (e.g., a third-party dependency dropping `-fPIE`).",
        example:
          "Running `checksec --format=json --file=./tlv_release` in CI checks `relro == \"full\"`, `canary == \"yes\"`, `nx == \"yes\"`, and `pie == \"yes\"` before allowing a release tag.",
      },
      {
        title: "Coverage-Guided Fuzzing (libFuzzer / AFL++)",
        explanation:
          "Unlike blind random fuzzing, coverage-guided engines instrument every basic block edge (`-fsanitize=fuzzer`) and retain mutated inputs that reach new code paths, systematically exploring deep parser states.",
        keyMechanism:
          "Edge-coverage feedback turns blind mutation into structured exploration of nested protocol and file formats.",
        example:
          "When `libFuzzer` flips byte 0 to `0x01`, `cov:` jumps from `4` to `7` edges, so the fuzzer keeps that seed and mutates byte 1 (`len`) until `len > 32` hits the bug.",
      },
      {
        title: "Sanitizer-Paired Fuzzing (ASan + UBSan + MSan)",
        explanation:
          "A small 1-byte heap over-read or signed integer overflow often causes zero crash in normal builds. Running fuzz targets compiled with AddressSanitizer (`-fsanitize=address`) and UndefinedBehaviorSanitizer (`-fsanitize=undefined`) turns silent memory corruption into deterministic, reproducible crashes.",
        keyMechanism:
          "Sanitizers act as high-sensitivity bug oracles during fuzzing without altering parser logic.",
        example:
          "A 1-byte stack overrun in `parse_tlv` returns `0` cleanly in a plain build, yet under `-fsanitize=address` immediately aborts with `ERROR: AddressSanitizer: stack-buffer-overflow`.",
      },
      {
        title: "Crash Triage, Deduplication and Regression Corpora",
        explanation:
          "Fuzzing output is only useful when crashes are deduplicated by stack hash, minimized with `-minimize_crash=1`, and promoted into a permanent regression corpus that replays in CI on every commit.",
        keyMechanism:
          "Turning each discovered crash into a checked-in reproducer prevents the same bug class from silently returning in a later refactor.",
        example:
          "Running `./fuzz_tlv -minimize_crash=1 crash-4f2a...` shrinks a 512-byte crashing blob to a 35-byte reproducer checked into `corpus/regressions/` and replayed with `-runs=0` on every PR.",
      },
    ],
    practicalExample: {
      title: "Writing a libFuzzer + ASan/UBSan Harness and Running a CI Binary Check",
      scenario:
        "A team exposes a C TLV (Type-Length-Value) network frame parser and integrates both a `checksec` release gate and a continuous `libFuzzer` + ASan/UBSan harness.",
      vulnerableOrAttack: {
        language: "c",
        filename: "tlv_parser.c",
        code: `#include <stdint.h>
#include <stddef.h>
#include <string.h>

int parse_tlv(const uint8_t *data, size_t size) {
    if (size < 2) return -1;
    uint8_t type = data[0];
    uint8_t len = data[1];
    char out[32];

    /* BUG: len (0..255) is checked against out only if type == 1, or misses size check */
    if (type == 1 && len <= size - 2) {
        memcpy(out, data + 2, len); /* Stack overflow when len > 32 */
    }
    return 0;
}`,
        annotation:
          "While `len <= size - 2` prevents an out-of-bounds read from `data`, failing to check `len <= sizeof(out)` lets `len` up to 255 overflow `out[32]`.",
      },
      hardenedOrDefense: {
        language: "c",
        filename: "fuzz_tlv.c",
        code: `#include <stdint.h>
#include <stddef.h>

int parse_tlv(const uint8_t *data, size_t size);

/* libFuzzer entrypoint: compile with clang -fsanitize=fuzzer,address,undefined */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_tlv(data, size);
    return 0;
}`,
        annotation:
          "Compiling `fuzz_tlv.c` with `clang -g -O1 -fsanitize=fuzzer,address,undefined` discovers the 33+ byte TLV stack overflow in milliseconds and saves a minimal crash reproducer.",
      },
      walkthrough: [
        "Build the fuzz target with `clang -g -O1 -fsanitize=fuzzer,address,undefined tlv_parser.c fuzz_tlv.c -o fuzz_tlv`.",
        "Seed a `corpus/` directory with 5-10 valid protocol frames and run `./fuzz_tlv corpus/ -max_total_time=60`.",
        "When ASan outputs `crash-<hash>`, reproduce deterministically via `./fuzz_tlv crash-<hash>` and patch the missing `len >= sizeof(out)` check.",
        "Run `checksec --format=json --file=./release_bin` in CI to assert `nx: true`, `pie: true`, `canary: true`, `relro: full`, and `fortify: true`.",
      ],
    },
    caveats: [
      {
        title: "Do Not Ship Sanitizer-Instrumented Binaries to Production",
        detail:
          "AddressSanitizer and UndefinedBehaviorSanitizer carry memory/CPU overhead and expose sensitive crash/env debug controls (`ASAN_OPTIONS`) unsuitable for production; keep sanitizers in fuzzing/CI and use MTE/CET/Fortify in production.",
        example:
          "Shipping an ASan-linked setuid binary lets a local user pass `ASAN_OPTIONS=log_path=/etc/cron.d/pwn` to abuse privileged log writes and adds ~2x RAM overhead.",
      },
      {
        title: "Checksum and Compression Gates Stall Fuzzers Without Dictionaries",
        detail:
          "If a parser verifies a CRC32 or cryptographic signature before parsing fields, coverage-guided fuzzers stall at the checksum branch unless you bypass checksum validation under `#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` or supply structure-aware mutators.",
        example:
          "A PNG or custom packet fuzzer stuck at `cov: 12` for hours immediately climbs to `cov: 340` once `verify_crc32()` is bypassed under `#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`.",
      },
      {
        title: "Fuzzing Finds Crashes, Not Authorization or Logic Flaws",
        detail:
          "Coverage-guided fuzzing is excellent at memory-safety and parser robustness bugs but structurally blind to missing authorization checks, business-logic abuse, and authentication flaws, which need manual review, property-based API tests, and abuse-case design.",
        example:
          "Running `libFuzzer` for 100M iterations on a JWT parser catches OOB reads cleanly yet passes with zero findings even if the caller forgets to verify `token.role == \"admin\"`.",
      },
    ],
    edgeCases: [
      {
        title: "Non-Deterministic State Leakage Between Fuzzing Iterations",
        scenario:
          "Because `libFuzzer` invokes `LLVMFuzzerTestOneInput` millions of times in the same process, mutating global state causes crashes that cannot be reproduced by replaying the single crash file alone.",
        mitigation:
          "Reset all global or static caches inside `LLVMFuzzerTestOneInput` before returning, and verify every crash file reproduces standalone.",
        example:
          "A static `int session_count` incremented across fuzz iterations overflows on run #2,147,483,648, yet replaying `./fuzz_tlv crash-abc` standalone exits `0` because `session_count` starts at `0`.",
      },
      {
        title: "checksec False Confidence on Partially Protected Static Dependencies",
        scenario:
          "A binary links a prebuilt `.a` static library compiled without `-fstack-protector-strong` or `-D_FORTIFY_SOURCE`; `checksec` still reports `Canary: Yes` because other functions in the binary use canaries.",
        mitigation:
          "Enforce uniform hardening flags across all subprojects/dependencies and audit per-function symbols or compile-unit `DW_AT_producer` DWARF flags.",
        example:
          "`checksec --file=./daemon` prints `Canary: Canary found`, while `readelf --debug-dump=info ./daemon` shows vendored `libcodec.a` objects built with `-fno-stack-protector`.",
      },
      {
        title: "Coverage Plateaus That Look Like Exhausted Fuzzing",
        scenario:
          "A fuzzer saturates at the same edge count for hours because the target requires a multi-field magic header, a valid length chain, or a checksum, giving a false impression that the parser is already hardened.",
        mitigation:
          "Track edges and corpus growth as CI metrics, seed the corpus with real protocol captures, add a dictionary of magic values, and require coverage deltas before accepting a fuzzing milestone as complete.",
        example:
          "`libFuzzer` logs `#5000000 pulse cov: 9 ft: 9` because every frame must start with magic bytes `\"TLVv2\"`; supplying `-dict=tlv.dict` with `\"TLVv2\"` breaks the plateau in seconds.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Write a `libFuzzer` harness for a small C parser with an intentional length bug, capture the ASan crash artifact, fix the bounds check, and verify zero crashes across 1M+ executions plus a clean `checksec` report.",
      tools: ["clang (-fsanitize=fuzzer,address,undefined)", "AFL++", "checksec", "gdb + pwndbg"],
      verificationSteps: [
        "Run `./fuzz_tlv -max_total_time=10` and confirm libFuzzer discovers and writes a `crash-*` test case triggering ASan `stack-buffer-overflow`.",
        "Fix `parse_tlv` to reject `len > sizeof(out)` and re-run `./fuzz_tlv crash-*` to confirm clean pass, followed by 1,000,000 fuzz runs with zero errors.",
        "Compile the release binary with full hardening flags and verify `checksec --file=./tlv_release` reports Full RELRO, Canary, NX, PIE, and Fortify enabled.",
        "Replay the minimized crash corpus in CI (`./fuzz_tlv corpus/ -runs=0`) and confirm zero crashes so the regression gate blocks any reintroduction of the bug.",
      ],
    },
    detection: [
      {
        source: "CI fuzzing dashboards and OSS-Fuzz reports",
        signal:
          "New crash hashes, falling edge-coverage growth, or a corpus that stops expanding for multiple runs signal either a newly found bug class or a fuzzing harness that needs better seeds and dictionaries.",
        example:
          "OSS-Fuzz / ClusterFuzz issue: `New crash in parse_tlv (stack-buffer-overflow WRITE 33); artifact saved to crash-9a4e1b...` or `cov` flatlined at `12` edges across 24h.",
      },
      {
        source: "Build artifact hardening inventory",
        signal:
          "Any released binary or shared object whose `checksec` output shows `NX disabled`, `No PIE`, `No canary`, or `Partial RELRO` is a release-blocking regression that should page the owning team.",
        example:
          "CI release check fails: `checksec --file=./dist/libtlv.so -> RELRO: Partial RELRO, PIE: No PIE`.",
      },
      {
        source: "Production crash telemetry (coredump, Breakpad, Crashpad)",
        signal:
          "Crash signatures that also exist in the fuzzing corpus indicate a shipped-but-unfixed bug; signatures with attacker-shaped frames (controlled length, loop counters, pointer values) suggest active exploitation attempts.",
        example:
          "Crashpad minidump stacks at `parse_tlv+0x2c` match open ClusterFuzz hash `9a4e1b` with input header bytes `01 ff` (`len=255` into 32-byte buffer).",
      },
    ],
    relatedIds: [31, 33, 39, 40],
  },
];

