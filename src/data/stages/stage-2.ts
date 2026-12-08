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
      "Auditing and demonstrating how unbounded writes into fixed-size stack buffers corrupt adjacent local variables, saved frame pointers, and saved return addresses.",
    mentalModel:
      "On x86-64 and ARM64 architectures, the call stack mixes control metadata (saved return addresses and frame pointers) with mutable program data (local buffers) in the same contiguous region, growing downward toward lower addresses while writes progress upward toward higher addresses. Whenever a copy routine lacks a strict bound matching the destination allocation, untrusted bytes walk past the buffer boundary and overwrite control flow state evaluated at function epilogue.",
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
      },
      {
        title: "Adjacent Local Variable Corruption",
        explanation:
          "Even when stack canaries protect the saved return address, overflowing a buffer can silently overwrite adjacent stack variables placed at higher addresses (such as an `is_authenticated` flag or length integer) before any canary check runs.",
        keyMechanism:
          "Compiler stack-slot reordering mitigates some cases, but structs and arrays in the same frame remain adjacent.",
      },
      {
        title: "Off-by-One Frame Pointer Overwrite",
        explanation:
          "Writing a single NUL byte past a buffer directly adjacent to the saved RBP alters the least significant byte of the caller frame pointer. When the caller executes `leave; ret`, RSP shifts into attacker-controlled stack data.",
        keyMechanism:
          "A 1-byte overflow corrupts the LSB of saved RBP, redirecting the caller epilogue stack frame.",
      },
      {
        title: "Stack Clash and Guard-Page Skipping",
        explanation:
          "Allocating large stack frames or variable-length buffers (`alloca` / VLAs) can decrement `RSP` past the OS stack guard page in a single subtraction, colliding the stack directly with adjacent memory regions such as the heap or shared mappings.",
        keyMechanism:
          "Compiler `-fstack-clash-protection` probes every 4 KB page increment during stack growth so the guard page always traps before collision.",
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
      },
      {
        title: "Compiler Frame Reordering Varies by Optimization Level",
        detail:
          "Under `-O0`, locals may sit in declaration order, whereas `-O2` with stack protector places buffers closer to the canary; vulnerability triage must test release-build binaries.",
      },
      {
        title: "Debug Builds Disable Fortification and Mask Layout Bugs",
        detail:
          "`_FORTIFY_SOURCE` checks are inactive at `-O0`, and extra debug frame padding can absorb small overflows that become exploitable under `-O2` release flags.",
      },
    ],
    edgeCases: [
      {
        title: "Off-by-One Frame Pointer Overwrite",
        scenario:
          "A loop writes `i <= 64` instead of `i < 64` into `buf[64]`, overwriting only the lowest byte of saved RBP with `0x00`.",
        mitigation:
          "Compile with `-fsanitize=address` during CI testing to catch 1-byte redzone violations immediately, and enforce strict `< sizeof(buf)` loop bounds.",
      },
      {
        title: "Variable-Length Arrays (VLAs) and alloca()",
        scenario:
          "Allocating `char buf[user_len]` on the stack with `alloca()` or a C99 VLA lets a large `user_len` jump across the stack guard page straight into adjacent mappings (Stack Clash).",
        mitigation:
          "Ban `alloca()` and VLAs via `-Wvla -Werror=vla`, compile with `-fstack-clash-protection`, and use bounded heap allocations.",
      },
      {
        title: "Struct Alignment Padding Absorbing Small Overflows",
        scenario:
          "A 2-byte overrun past an odd-sized stack buffer writes only into compiler alignment padding in one build, hiding the bug until a toolchain upgrade or struct layout change shifts a pointer into that slot.",
        mitigation:
          "Run CI tests with `-fsanitize=address` and `-fsanitize=bounds` so redzones detect every out-of-bounds byte regardless of alignment padding.",
      },
    ],
    detection: [
      {
        source: "Linux systemd-coredump / kernel dmesg",
        signal:
          "Process terminations with `SIGSEGV` at non-canonical or unmapped instruction pointers, or `SIGABRT` carrying `*** stack smashing detected ***` from `__stack_chk_fail` on exposed parser daemons.",
      },
      {
        source: "EDR / host crash telemetry",
        signal:
          "Repeated worker restarts or crash bursts (`SEGV_MAPERR`) from a network-facing service within a short window, indicating stack overflow probing or brute-force attempts.",
      },
      {
        source: "CI sanitizer & SAST pipeline logs",
        signal:
          "AddressSanitizer `ERROR: AddressSanitizer: stack-buffer-overflow` reports or Semgrep/CodeQL findings for unchecked `memcpy`/`strcpy` length arguments.",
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
      "Eliminating linear buffer overflows at the source by replacing unbounded C library calls with explicit destination-size-checked string and memory routines.",
    mentalModel:
      "Classic C string functions (`gets`, `strcpy`, `strcat`, `sprintf`) accept only a destination pointer and assume the caller already verified enough space exists. Safe memory APIs require the destination capacity as an explicit parameter and enforce truncation or fail-closed error returns, moving bounds safety from caller discipline to API contract.",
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
      },
      {
        title: "Truncation-Aware APIs (snprintf, strlcpy, memcpy_s)",
        explanation:
          "`snprintf(dst, sizeof(dst), ...)` always NUL-terminates when size > 0 and returns the would-be length, enabling callers to detect silent truncation. `strlcpy` (POSIX.1-2024 / BSD / glibc 2.38+) similarly enforces NUL termination, while C11 Annex K `memcpy_s` is Windows/MSVC-oriented and unimplemented in glibc/musl.",
        keyMechanism:
          "Checking `ret < 0 || (size_t)ret >= sizeof(dst)` turns silent truncation into an explicit validation failure.",
      },
      {
        title: "Compile-Time Object Size Checking (_FORTIFY_SOURCE=3)",
        explanation:
          "Modern glibc with `-D_FORTIFY_SOURCE=3` and `-O2` replaces `memcpy`, `strcpy`, and `snprintf` calls with `__builtin_dynamic_object_size`-checked variants that abort immediately if a runtime copy exceeds the compiler-known allocation size.",
        keyMechanism:
          "`_FORTIFY_SOURCE=3` tracks dynamic allocations (`malloc(n)`) in addition to static stack buffers.",
      },
      {
        title: "Length-Tracked Slice Abstractions and Allocation Overflow Guards",
        explanation:
          "Pairing every pointer with an explicit `(ptr, len, cap)` slice struct (or C++ `std::span` / `std::string_view`) eliminates implicit NUL-scan assumptions, while `calloc`/`reallocarray` or `__builtin_mul_overflow` prevents integer wraparound in allocation sizing prior to copying.",
        keyMechanism:
          "Carrying explicit capacity metadata alongside every buffer prevents pointer-decay size loss across function boundaries.",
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
      },
      {
        title: "Pointer-Only Parameters Defeat sizeof()",
        detail:
          "Writing `sizeof(out)` inside a function where `out` is `char *out` evaluates to 8 bytes (pointer size) on 64-bit systems, not the buffer capacity.",
      },
      {
        title: "C11 Annex K (*_s) Portability Gaps Across Toolchains",
        detail:
          "`strcpy_s` and `memcpy_s` are available on MSVC but absent from glibc and musl; relying on Annex K in cross-platform C forces ad-hoc shims with inconsistent error-handler semantics.",
      },
    ],
    edgeCases: [
      {
        title: "Non-Constant Format String in snprintf",
        scenario:
          "Calling `snprintf(dst, cap, user_input)` instead of `snprintf(dst, cap, \"%s\", user_input)` introduces a format string vulnerability even though the buffer size is bounded.",
        mitigation:
          "Always supply a literal format string (`\"%s\"`) and compile with `-Wformat -Wformat-security -Werror=format-security`.",
      },
      {
        title: "Off-by-One Allocation for NUL Byte in strlen() Copies",
        scenario:
          "Allocating `malloc(strlen(s))` instead of `malloc(strlen(s) + 1)` leaves no room for the trailing NUL when copying with `memcpy`.",
        mitigation:
          "Prefer `strdup` / `strndup` (with NULL checks) or compute `size_t len = strlen(s);` and verify `len <= SIZE_MAX - 1` before `malloc(len + 1)`.",
      },
      {
        title: "Overlapping Buffers Passed to memcpy",
        scenario:
          "Shifting bytes inside a single buffer with `memcpy(buf, buf + offset, len)` invokes undefined behavior and corrupts data under backward-copying AVX/SSE libc routines.",
        mitigation:
          "Use `memmove` whenever source and destination ranges can overlap, and enable `-fsanitize=address` in CI to detect overlapping `memcpy` calls.",
      },
    ],
    detection: [
      {
        source: "CI SAST / linter logs (clang-tidy, Semgrep, CodeQL)",
        signal:
          "Build alerts flagging banned unbounded symbols (`gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf %s`) or ignored return values on `snprintf`.",
      },
      {
        source: "Release artifact binary audit (`checksec --fortify-file`, `nm -u`)",
        signal:
          "Shipped ELF binaries importing unfortified `memcpy`/`snprintf` symbols instead of `__memcpy_chk`/`__snprintf_chk`, indicating `_FORTIFY_SOURCE` regression.",
      },
      {
        source: "Systemd journal / runtime crash logs",
        signal:
          "Process aborts containing `*** buffer overflow detected ***: terminated` from glibc `__fortify_fail`, revealing an active overrun trapped at runtime.",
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
      "Understanding how heap buffer overflows, dangling pointers (UAF), and double-free bugs corrupt allocator metadata or reallocated application objects to gain arbitrary read/write primitives.",
    mentalModel:
      "Unlike the stack, heap allocations have arbitrary lifetimes and live alongside allocator freelist metadata or C++ vtable pointers. When an application frees an object while keeping a stale reference (Use-After-Free) or overflows across adjacent chunks, the attacker manipulates the allocator's chunk recycling determinism so a controlled allocation overlaps a sensitive object or freelist pointer.",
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
      },
      {
        title: "Use-After-Free (UAF) Type Confusion and Vtable Hijacking",
        explanation:
          "If Object A containing a function pointer is freed, a dangling pointer remains. Triggering a new allocation of the same size class places attacker-controlled bytes into Object A's slot, hijacking indirect calls on next use.",
        keyMechanism:
          "Same-size reallocation turns a temporal memory error into controlled object substitution.",
      },
      {
        title: "Tcache Poisoning and Double-Free Primitives",
        explanation:
          "In older glibc versions, freeing the same chunk twice placed it in the thread-local tcache twice, letting two subsequent `malloc` calls return the same address or redirect `next` pointers to an arbitrary target address.",
        keyMechanism:
          "Modern glibc mitigates naive tcache tampering with per-tcache `key` checks and Safe-Linking pointer mangling.",
      },
      {
        title: "Heap Buffer Overflows and Adjacent Chunk Corruption",
        explanation:
          "Writing past the end of a heap buffer overwrites either the adjacent chunk's inline header (`size` and `PREV_INUSE` bit) or a neighboring application object on the same slab, enabling chunk overlap during consolidation or direct function-pointer corruption.",
        keyMechanism:
          "Spatial heap overruns corrupt neighboring metadata or sibling objects without touching the stack.",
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
      },
      {
        title: "Heap Layout Nondeterminism Across Allocator Versions",
        detail:
          "Chunk reuse order depends on tcache occupancy, thread arenas, and glibc version; an unexploitable crash in one build can become deterministic overlap under different thread scheduling.",
      },
      {
        title: "Custom Memory Pools Bypass OS Allocator Mitigations and ASan",
        detail:
          "Applications implementing private freelist pools on top of large `malloc`/`mmap` arenas bypass glibc Safe-Linking and ASan redzones unless explicitly instrumented with `ASAN_POISON_MEMORY_REGION`.",
      },
    ],
    edgeCases: [
      {
        title: "Tcache Poisoning vs. Safe-Linking Pointer Mangling",
        scenario:
          "Since glibc 2.32, `tcache` and `fastbin` `next` pointers are XOR-mangled with `(chunk_addr >> 12)` (`PROTECT_PTR`). Blindly overwriting `fd` without knowing the heap base address produces an unaligned, invalid pointer that crashes.",
        mitigation:
          "Combine heap hardening (glibc >= 2.34) with pointer-leak prevention and type-isolated allocators so attackers cannot leak `(heap_addr >> 12)`.",
      },
      {
        title: "Zero-Size Allocations (malloc(0))",
        scenario:
          "Calling `malloc(0)` returns either `NULL` or a minimum-sized valid chunk depending on libc; subsequent writes of even 1 byte corrupt adjacent heap metadata.",
        mitigation:
          "Explicitly reject zero-byte allocation sizes before calling `malloc`, and check for integer overflow in `count * elem_size` via `calloc` or `reallocarray`.",
      },
      {
        title: "Reference-Count Overflow Triggering Premature Free",
        scenario:
          "A shared object uses a narrow `uint16_t` or unchecked `int` reference counter; incrementing it past its maximum wraps to `0`, causing the next release to free the object while live references remain.",
        mitigation:
          "Use 64-bit atomic reference counts with saturation checks (refusing further increments or pinning permanently at threshold) instead of wrap-prone counters.",
      },
    ],
    detection: [
      {
        source: "Runtime libc / allocator abort logs (`systemd-journald`)",
        signal:
          "Process aborts reporting `double free or corruption`, `corrupted size vs. prev_size`, or `free(): invalid pointer` from `ptmalloc2` integrity checks.",
      },
      {
        source: "CI sanitizer & fuzzing pipelines",
        signal:
          "AddressSanitizer reports for `heap-use-after-free`, `heap-buffer-overflow`, or `attempting double-free`, paired with allocation and deallocation stack traces.",
      },
      {
        source: "Crash dump / EDR telemetry",
        signal:
          "Indirect-call `SIGSEGV` crashes where the faulting target register holds ASCII/data bytes or unmapped heap pointers, signaling vtable or callback corruption.",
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
      "Hardening dynamic memory allocators against metadata corruption and Use-After-Free object overlap through pointer verification, Safe-Linking, quarantine, and type-segregated zones.",
    mentalModel:
      "Classic heap exploits rely on two properties of general-purpose allocators: inline metadata sits directly next to user buffers, and freed chunks of any object type can be immediately reallocated as a completely different type. Hardened allocators break both assumptions by validating freelist invariants, moving metadata out-of-band, zeroing on free, and segregating allocations by type or size into isolated arenas.",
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
      },
      {
        title: "Type-Isolated Arenas (PartitionAlloc / Apple kalloc_type)",
        explanation:
          "Modern browsers (Chromium PartitionAlloc dedicated partitions) and kernels (XNU `kalloc_type`, Linux `CONFIG_RANDOM_KMALLOC_CACHES`) place distinct object types or data/pointer classes into separate virtual memory arenas so freeing Type A cannot yield memory for Type B.",
        keyMechanism:
          "Type segregation blocks UAF-driven vtable and function-pointer type confusion even when a dangling pointer exists.",
      },
      {
        title: "Out-of-Band Metadata, Guard Pages, and Zero-on-Free",
        explanation:
          "Hardened allocators like `hardened_malloc` and `mimalloc` secure mode store chunk metadata in separate bitmap regions, insert random guard pages between slabs, and zero freed chunks to stop info leaks and uninitialized-read bugs.",
        keyMechanism:
          "Separating control metadata from user slabs removes inline header overwrite targets altogether.",
      },
      {
        title: "Quarantine and Dangling-Pointer Reference Protection (MiraclePtr)",
        explanation:
          "Delaying freed-slot reuse via FIFO quarantine lists or Chromium's MiraclePtr (`BackupRefPtr` / `raw_ptr<T>`) keeps freed memory poisoned and unallocated while any tracked reference remains alive.",
        keyMechanism:
          "Quarantine breaks deterministic same-size UAF reallocation windows and turns dangling dereferences into safe crashes or poisoned reads.",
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
      },
      {
        title: "Quarantine and Zero-on-Free Increase RSS and CPU Overhead",
        detail:
          "Delaying chunk reuse via quarantine lists and zeroing large buffers on `free()` increases memory footprint and allocation latency, requiring profiling on throughput-critical services.",
      },
      {
        title: "LD_PRELOAD Allocators Do Not Cover Static or Private Memory Pools",
        detail:
          "Statically linked binaries and libraries implementing custom `mmap` pools ignore `LD_PRELOAD=libhardened_malloc.so`; allocator hardening must be linked or configured per runtime.",
      },
    ],
    edgeCases: [
      {
        title: "Large-Chunk Unlinking Still Requires Size Consistency Checks",
        scenario:
          "Even if `fd->bk == p` passes via a fake chunk inside a controlled buffer, mismatched `size` vs. `next_chunk->prev_size` can bypass naive checks.",
        mitigation:
          "Validate both `fd->bk == p && bk->fd == p` and `chunksize(p) == prev_size(next_chunk(p))` before coalescing.",
      },
      {
        title: "Cross-Thread Freeing Under Arena Contention",
        scenario:
          "A multi-threaded daemon allocates in Thread A and frees in Thread B, causing chunks to enter remote free queues rather than Thread A's local tcache.",
        mitigation:
          "Test allocator hardening under multi-threaded stress harnesses (TSan + ASan) to verify quarantine and lock-free freelist consistency.",
      },
      {
        title: "Guard-Page VMA Exhaustion Under Heavy Allocation Bursts",
        scenario:
          "Aggressive guard-page insertion increases Virtual Memory Area (VMA) count and can hit Linux `vm.max_map_count` limits, causing unexpected `ENOMEM` failures in high-concurrency services.",
        mitigation:
          "Benchmark VMA usage under peak load, raise `vm.max_map_count` where needed, or pair slab hardening with probabilistic guard-page sampling (GWP-ASan).",
      },
    ],
    detection: [
      {
        source: "Allocator abort & GWP-ASan crash telemetry",
        signal:
          "Runtime aborts with `corrupted double-linked list`, guard-page `SIGSEGV` faults, or GWP-ASan sampled heap UAF/OOB stack traces aggregated from production hosts.",
      },
      {
        source: "Service configuration / container manifest drift audit",
        signal:
          "Alerts when hardened `LD_PRELOAD` allocator configuration (`libhardened_malloc.so`) or Scudo/PartitionAlloc build flags are dropped during deployment.",
      },
      {
        source: "Linux kernel `dmesg` / `systemd-coredump`",
        signal:
          "Spikes in `SIGABRT` heap-integrity exits or `ENOMEM` / `vm.max_map_count` exhaustion warnings on allocator-hardened services.",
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
      "Auditing unvalidated format strings and buffer over-reads that allow attackers to leak randomized stack/libc pointers (defeating ASLR) or corrupt memory via `%n` specifiers.",
    mentalModel:
      "`printf`-family functions use the format string itself as an executable mini-bytecode describing how many arguments to pull from registers and the stack. Passing untrusted input as the format argument lets an attacker turn a passive logging call into an arbitrary stack/memory reader (`%p`, `%s`) or writer (`%n`), bypassing stack canaries without overflowing a single byte.",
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
      },
      {
        title: "Arbitrary Pointer Dereference (%s) and Write (%n)",
        explanation:
          "Placing a target address in a stack-resident buffer and referencing it via `%N$s` reads strings at that address, while `%N$n` writes the number of bytes printed so far to the pointed integer.",
        keyMechanism:
          "`%n` turns a formatting routine into an arbitrary write primitive without sequential buffer overflow.",
      },
      {
        title: "Buffer Over-Reads as Info-Leak Primitives",
        explanation:
          "Separate from format strings, out-of-bounds reads (such as Heartbleed-style `memcpy` of unvalidated length or missing NUL terminators) expose heap secrets and ASLR pointers.",
        keyMechanism:
          "Any info-leak primitive pairs with code-reuse or data-corruption exploits to bypass ASLR/PIE.",
      },
      {
        title: "Compiler Format Enforcement and Runtime %n Hardening",
        explanation:
          "Combining `-Wformat -Wformat-security -Werror=format-security` with `__attribute__((format(printf, ...)))` on custom logging wrappers catches non-literal format strings at build time, while `-D_FORTIFY_SOURCE=3` aborts runtime `%n` specifiers located in writable memory.",
        keyMechanism:
          "Enforcing compile-time literal format strings removes both info-leak (`%p`/`%s`) and write (`%n`) primitives at the source.",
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
      },
      {
        title: "Info Leaks Bypass ASLR Without Crashing the Service",
        detail:
          "Unlike stack smashing, `%p` format leaks leave process state intact, allowing repeated silent extraction of pointers across persistent worker processes.",
      },
      {
        title: "External Localization (gettext / i18n) Catalogs Can Inject Format Strings",
        detail:
          "Passing runtime-loaded `.mo`/`.po` translation strings directly as format arguments allows a compromised translation bundle with mismatched specifiers to trigger `%s` reads or `%n` writes.",
      },
    ],
    edgeCases: [
      {
        title: "Format String %n Disabled via _FORTIFY_SOURCE",
        scenario:
          "When compiled with `-D_FORTIFY_SOURCE=2` or `3` (and `-O2`), glibc's `__printf_chk` aborts with `*** %n in writable segment detected ***` whenever `%n` appears in a format string located in writable memory (such as the stack or heap).",
        mitigation:
          "Always enable `-D_FORTIFY_SOURCE=3` and `-Werror=format-security`; note that `%p`/`%s` info leaks are still possible if format strings remain untrusted, so literal format strings remain mandatory.",
      },
      {
        title: "Wide-Character Format Specifiers (%ls / wprintf)",
        scenario:
          "Developers fix `printf` and `snprintf` calls but miss `wprintf`, `swprintf`, or `syslog` equivalents handling UTF-16/wchar_t inputs.",
        mitigation:
          "Audit all variadic formatting functions (`printf`, `dprintf`, `syslog`, `err`, `warn`, `wprintf`) with Semgrep and compiler format attributes.",
      },
      {
        title: "Field-Width Resource Exhaustion (%999999999c)",
        scenario:
          "Even when `%n` is blocked by `_FORTIFY_SOURCE`, an untrusted format string containing a massive field width (such as `%2147483647c`) forces gigabytes of padding output, causing CPU spikes, log-disk exhaustion, or OOM inside `asprintf`.",
        mitigation:
          "Enforce static literal format strings everywhere and bound logged user field lengths with explicit precision specifiers (e.g., `%.64s`).",
      },
    ],
    detection: [
      {
        source: "Application / reverse-proxy access & auth logs",
        signal:
          "Repeated format-specifier probes (`%p`, `%x`, `%s`, `%n`, or positional `%N$`) appearing in usernames, HTTP headers, or CLI arguments.",
      },
      {
        source: "Linux `systemd-journald` / libc abort logs",
        signal:
          "Process aborts logging `*** %n in writable segment detected ***` from fortified glibc `printf` wrappers.",
      },
      {
        source: "CI compiler & SAST gates",
        signal:
          "`-Werror=format-security` build errors or Semgrep/CodeQL CWE-134 alerts flagging non-constant format arguments passed to variadic formatting functions.",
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
      "Understanding how code-reuse techniques chain short existing executable instruction sequences (gadgets) ending in `ret` to bypass non-executable memory (NX/DEP).",
    mentalModel:
      "W^X (NX/DEP) stops attackers from executing bytes they inject onto the stack or heap, but it cannot remove the executable instructions already mapped into the process (the binary and libc). Because `ret` pops the next instruction pointer from the stack, an attacker who controls stack memory (or pivots `RSP` into controlled heap memory) turns existing `pop reg; ret` and `syscall; ret` fragments into a Turing-complete virtual machine.",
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
      },
      {
        title: "Stack Pivoting (leave; ret / xchg rsp, rax)",
        explanation:
          "When an overflow only grants 16-32 bytes of space past saved RIP (or occurs on the heap), a `leave; ret` (`mov rsp, rbp; pop rbp; ret`) or `xchg rsp, reg; ret` gadget moves `RSP` into a larger controlled heap or `.bss` buffer.",
        keyMechanism:
          "Overwriting saved `RBP` plus saved `RIP` with `leave; ret` relocates the stack pointer cleanly.",
      },
      {
        title: "ret2libc and ret2dlresolve Mechanics",
        explanation:
          "With ASLR defeated by an info leak, `ret2libc` invokes `system` or `mprotect` directly. Under Partial RELRO without a libc leak, `ret2dlresolve` crafts fake ELF `.dynsym`/`.dynstr` entries on the stack to trick `_dl_runtime_resolve` into resolving an arbitrary symbol.",
        keyMechanism:
          "Full RELRO (`-Wl,-z,relro,-z,now`) eliminates lazy dynamic linking and blocks `ret2dlresolve`.",
      },
      {
        title: "Jump-Oriented (JOP) and Call-Oriented (COP) Code Reuse",
        explanation:
          "When backward-edge `ret` tampering is blocked by hardware shadow stacks or PAC, code-reuse techniques can still chain indirect `jmp reg` or `call reg` dispatcher gadgets unless constrained by forward-edge CFI and landing pads.",
        keyMechanism:
          "Full code-reuse resilience requires pairing backward-edge protection (Shadow Stack / PAC) with forward-edge CFI (IBT/BTI + signature checks).",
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
      },
      {
        title: "JOP and COP Persist Without Forward-Edge CFI",
        detail:
          "Hardware Shadow Stacks stop backward-edge `ret` tampering, but Jump-Oriented Programming (JOP) and Call-Oriented Programming (COP) require forward-edge IBT/BTI and fine-grained CFI.",
      },
      {
        title: "Shared Libraries Expose Abundant Gadgets Once ASLR Is Leaked",
        detail:
          "Minimizing gadgets in the main executable alone does not stop ROP if an info leak reveals the base address of `libc.so` or `libcrypto.so`; all mapped libraries must carry CET/PAC and Full RELRO.",
      },
    ],
    edgeCases: [
      {
        title: "ret2dlresolve Under Partial RELRO vs. Full RELRO",
        scenario:
          "A binary compiled with Partial RELRO (`-Wl,-z,relro` without `-z,now`) keeps `.got.plt` writable and invokes `_dl_runtime_resolve` lazily, letting a stack pivot forge symbol resolution without leaking libc.",
        mitigation:
          "Enforce Full RELRO (`-Wl,-z,relro,-z,now`) across all executables and shared libraries so `_dl_runtime_resolve` is never reachable post-startup.",
      },
      {
        title: "Stack Alignment Faults on x86-64 movaps",
        scenario:
          "On x86-64 System V ABI, glibc functions like `printf` and `system` execute SSE `movaps` instructions requiring 16-byte `RSP` alignment; misaligned ROP chains crash inside glibc.",
        mitigation:
          "Security auditors testing PoCs account for alignment with a single `ret` gadget; defenders should never treat an accidental alignment crash as non-exploitable.",
      },
      {
        title: "Sigreturn-Oriented Programming (SROP)",
        scenario:
          "When `rt_sigreturn` is reachable via a `syscall` gadget, a single synthetic signal frame on the stack can overwrite every CPU register at once without needing register-popping gadgets.",
        mitigation:
          "Combine hardware shadow stacks (CET) with strict seccomp-BPF syscall allowlists and memory-safety fixes so attackers cannot control stack frames or invoke arbitrary syscalls.",
      },
    ],
    detection: [
      {
        source: "CI binary hardening gate (`checksec`, `readelf -n`, `readelf -d`)",
        signal:
          "Release artifacts missing `BIND_NOW`, `PIE`, or `.note.gnu.property` `IBT`/`SHSTK` (x86-64) or `PAC`/`BTI` (ARM64) flags.",
      },
      {
        source: "Linux kernel `dmesg` / `systemd-coredump`",
        signal:
          "Hardware control-protection faults (`SIGSEGV` with `SEGV_CPERR` / `#CP`) triggered by Intel CET Shadow Stack or IBT violations during attempted code-reuse.",
      },
      {
        source: "Linux `auditd` / seccomp-BPF logs",
        signal:
          "Unexpected `execve`, `mprotect(PROT_EXEC)`, or `SIGSYS` seccomp violations originating from network-facing parser worker processes.",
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
      "Enforcing hardware page-table permissions so writable memory regions (stack, heap, data segments) cannot simultaneously be marked executable (W^X).",
    mentalModel:
      "Von Neumann architectures store instructions and data in the same physical RAM, enabling early exploits to jump directly into user-supplied bytes on the stack. Modern MMUs add an Execute-Disable bit (NX on AMD64/x86-64, XN/PXN/UXN on ARM64) per 4 KB page-table entry: enforcing Write XOR Execute (`W^X`) ensures the CPU raises a page fault (`SIGSEGV` / Access Violation) on any instruction fetch from writable data memory.",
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
      },
      {
        title: "W^X Policy and JIT Compiler Dual-Mapping Hazards",
        explanation:
          "Browsers and language runtimes (V8, JVM) need to emit machine code at runtime. Mapping a region `RWX` (`PROT_READ | PROT_WRITE | PROT_EXEC`) violates W^X and creates an instant shellcode landing zone.",
        keyMechanism:
          "Safe JITs toggle permissions (`RW-` -> `R-X` via `mprotect`) or use dual-mapped shared memory with separate `RW-` and `R-X` virtual views.",
      },
      {
        title: "Kernel Space Execution Prevention (SMEP / PXN)",
        explanation:
          "User-space NX alone does not stop a compromised kernel from executing user-space memory. Intel SMEP and ARM PXN force hardware faults if Ring 0 / EL1 attempts to execute pages belonging to user-space.",
        keyMechanism:
          "Supervisor Mode Execution Prevention (SMEP) closes userland-shellcode escalation in kernel exploits.",
      },
      {
        title: "OS Runtime W^X Enforcement (PR_SET_MDWE, systemd, SELinux)",
        explanation:
          "Linux `prctl(PR_SET_MDWE)` (used by systemd `MemoryDenyWriteExecute=yes`), SELinux `execmem`/`execstack` booleans, and macOS Hardened Runtime enforce kernel-level rejection of runtime `mmap`/`mprotect` calls requesting writable-and-executable pages.",
        keyMechanism:
          "Kernel-enforced MDWE blocks dynamic `PROT_WRITE | PROT_EXEC` transitions even if an attacker gains code-reuse control over `mprotect`.",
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
      },
      {
        title: "NX Does Not Prevent Code-Reuse Attacks (ROP/JOP)",
        detail:
          "Because NX only blocks execution of data pages, attackers pivot to chaining existing `R-X` code pages via ROP unless paired with ASLR, Canaries, and CFI.",
      },
      {
        title: "Third-Party FFI and Regex JIT Libraries Quietly Allocate RWX Pages",
        detail:
          "Dependencies such as older `libffi` closures or PCRE2 JIT engines allocate anonymous `rwxp` mappings unless compiled with W^X-compliant trampolines or JIT disabled.",
      },
    ],
    edgeCases: [
      {
        title: "GNU Nested Functions Trampolines Triggering RWE Stacks",
        scenario:
          "Using GCC nested function extensions and taking the function's address forces GCC to generate executable trampolines on the stack, re-enabling `PT_GNU_STACK RWE`.",
        mitigation:
          "Ban nested functions with `-Wtrampolines -Werror=trampolines` and pass explicit context structs with standard C function pointers instead of stack or heap trampolines.",
      },
      {
        title: "Writable + Executable Dual-Mapping Race in Multi-Threaded JITs",
        scenario:
          "Calling `mprotect(..., PROT_READ | PROT_WRITE)` on an active JIT page in Thread A while Thread B executes from the same page opens a time-of-check-to-time-of-use race.",
        mitigation:
          "Use `memfd_create` / dual-mapped pages with W^X-enforced `pthread_jit_write_protect_np` (Apple Silicon) or dedicated sealed pages.",
      },
      {
        title: "Runtime mprotect() W->X Promotion After Startup",
        scenario:
          "A binary starts with clean `RW-` mappings, but a ROP chain calls `mprotect(heap_page, 4096, PROT_READ | PROT_EXEC)` to make attacker-controlled heap data executable.",
        mitigation:
          "Enable `MemoryDenyWriteExecute=yes` (`PR_SET_MDWE`) or seccomp-BPF rules blocking `PROT_EXEC` transitions on non-JIT services.",
      },
    ],
    detection: [
      {
        source: "CI ELF inspection (`readelf -lW`, `execstack -q`)",
        signal:
          "Build gate alert when any executable or shared library reports `PT_GNU_STACK` flags `RWE` instead of `RW`.",
      },
      {
        source: "Host / EDR memory mapping audit (`/proc/<pid>/maps`)",
        signal:
          "Detection of anonymous `rwxp` memory segments inside production services that are not allowlisted JIT runtimes.",
      },
      {
        source: "Linux `auditd` / SELinux AVC / seccomp logs",
        signal:
          "SELinux `execmem` or `execstack` denials, or `EPERM` failures from `PR_SET_MDWE` / `MemoryDenyWriteExecute=yes` on unauthorized `mmap`/`mprotect` calls.",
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
      "Randomizing virtual memory base addresses of the stack, heap, shared libraries, executable code, and kernel so hardcoded exploit gadget addresses fail reliably.",
    mentalModel:
      "ROP chains and `ret2libc` payloads depend on knowing exact virtual addresses of gadgets, GOT entries, or kernel symbols in advance. ASLR and PIE eliminate fixed addresses by compiling code with PC-relative addressing and randomizing base offsets at `execve()` or boot time, forcing an attacker to chain a separate information-leak vulnerability before any control-flow hijack can succeed.",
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
      },
      {
        title: "Entropy Bits and 32-Bit Brute-Force Limits",
        explanation:
          "On 64-bit Linux, mmap/PIE base randomization provides roughly 28-32 bits of entropy (configurable via `vm.mmap_rnd_bits`), whereas 32-bit processes often have only 8-16 bits of entropy, making brute-force guessing feasible.",
        keyMechanism:
          "64-bit address spaces combined with `vm.mmap_rnd_bits=32` prevent brute-forcing across forking servers.",
      },
      {
        title: "KASLR and Kernel Pointer Redaction",
        explanation:
          "KASLR shifts the Linux/Windows kernel image base at boot. Because kernel memory is shared across boots until reboot, exposing `/proc/kallsyms` or `dmesg` kernel pointers to unprivileged users breaks KASLR.",
        keyMechanism:
          "Pair KASLR with `kernel.kptr_restrict=2` and `kernel.dmesg_restrict=1` to stop local unprivileged leaks.",
      },
      {
        title: "Windows High-Entropy ASLR and Mandatory Force-ASLR",
        explanation:
          "On 64-bit Windows, linking with `/DYNAMICBASE /HIGHENTROPYVA` expands relocation entropy across the 64-bit address space. Enabling Exploit Protection Force-ASLR relocates legacy third-party DLLs compiled without `/DYNAMICBASE` that would otherwise load at fixed addresses.",
        keyMechanism:
          "One non-relocatable DLL in a process gives attackers a fixed gadget base unless Force-ASLR is enforced.",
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
      },
      {
        title: "Relative Offset Calculations Still Hold Inside a Mapped Module",
        detail:
          "ASLR randomizes the module base, not internal function offsets; leaking a single pointer within `libc.so` or the main binary reveals the exact base address of every symbol in that module.",
      },
      {
        title: "vm.mmap_rnd_bits Ceilings Vary by CPU Architecture and VA Width",
        detail:
          "`vm.mmap_rnd_bits=32` applies to 4-level x86-64 Linux kernels, whereas 39-bit VA ARM64 kernels or 32-bit compatibility tasks enforce lower limits and reject out-of-range sysctl settings.",
      },
    ],
    edgeCases: [
      {
        title: "Partial Pointer Overwrite Defeating ASLR Without an Info Leak",
        scenario:
          "Because page offsets (lowest 12 bits, `0x000` to `0xfff`) are never randomized by ASLR, overwriting only the lowest 1 or 2 bytes of a saved return pointer redirects execution within the same 4 KB page or 64 KB window.",
        mitigation:
          "Combine PIE/ASLR with stack canaries, hardware shadow stacks (CET), and Function Granular KASLR / fine-grained code randomization where supported.",
      },
      {
        title: "Microarchitectural Timing Side-Channels Against KASLR",
        scenario:
          "Local unprivileged code can probe kernel page mappings via prefetch or cache-timing side channels (Spectre/EntryBleed) even when `kptr_restrict=2` hides `/proc/kallsyms`.",
        mitigation:
          "Keep CPU microcode and kernel KPTI (Kernel Page Table Isolation) mitigations active, and enforce strict sandboxing/seccomp on untrusted workloads.",
      },
      {
        title: "ADDR_NO_RANDOMIZE Personality Disabling Per-Process ASLR",
        scenario:
          "A service wrapper or debug harness launches a binary under `setarch -R` (`personality(ADDR_NO_RANDOMIZE)`), silently disabling ASLR for that process tree even though host `randomize_va_space` equals `2`.",
        mitigation:
          "Block `personality` calls setting `ADDR_NO_RANDOMIZE` via seccomp-BPF in containers/systemd units and monitor `/proc/<pid>/personality`.",
      },
    ],
    detection: [
      {
        source: "CI binary hardening gate (`readelf -h`, `checksec`)",
        signal:
          "Release artifacts built as `ET_EXEC` (non-PIE) instead of `ET_DYN`, or Windows PE binaries missing `/DYNAMICBASE` and `/HIGHENTROPYVA`.",
      },
      {
        source: "Host configuration-drift / CIS compliance telemetry",
        signal:
          "Alerts when `kernel.randomize_va_space != 2`, `kernel.kptr_restrict < 2`, or `kernel.dmesg_restrict != 1` on production Linux nodes.",
      },
      {
        source: "Linux `auditd` / EDR syscall telemetry",
        signal:
          "Processes invoking `personality(ADDR_NO_RANDOMIZE)` outside approved debugger hosts, or unprivileged read attempts against `/proc/kallsyms`.",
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
      "Inserting a runtime-random secret guard value between local stack buffers and saved control pointers so sequential buffer overflows trigger immediate termination before `ret`.",
    mentalModel:
      "A sequential stack buffer overflow must walk linearly past local buffers to reach saved RBP and saved RIP. Stack Smashing Protector (SSP) places a per-process random canary word (whose lowest byte is typically `0x00` to halt NUL-terminated string over-reads) between local buffers and saved frame state, verifying its integrity right before `ret` so corruption aborts via `__stack_chk_fail`.",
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
      },
      {
        title: "-fstack-protector vs. -strong vs. -all",
        explanation:
          "Basic `-fstack-protector` only instruments functions with `char` arrays >= 8 bytes. `-fstack-protector-strong` extends coverage to functions with any local array, address-taken locals, or `alloca`, providing strong coverage without `-all` overhead.",
        keyMechanism:
          "Always prefer `-fstack-protector-strong` (or `-fstack-protector-all` on ultra-sensitive parsers) in release builds.",
      },
      {
        title: "Compiler Stack Variable Reordering and MSVC /GS",
        explanation:
          "Both GCC/Clang SSP and MSVC `/GS` reorder stack slots so buffers sit closer to the canary (higher addresses) while non-buffer scalar variables and pointers sit lower, reducing the chance of overwriting local function pointers before the canary.",
        keyMechanism:
          "Slot reordering isolates scalar flags and pointers away from sequential array overflows.",
      },
      {
        title: "Kernel and Embedded Canary Architectures",
        explanation:
          "The Linux kernel (`CONFIG_STACKPROTECTOR_STRONG`) reads per-CPU or per-task canaries from `gs:0x28` (x86-64) or per-task `sp_el0` offsets (ARM64), while bare-metal embedded targets require seeding `__stack_chk_guard` from a hardware TRNG during early boot.",
        keyMechanism:
          "Per-task randomized canaries prevent a single kernel or embedded secret leak from compromising every thread or device.",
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
      },
      {
        title: "Preforking Servers Share the Same Canary Across Child Workers",
        detail:
          "A daemon that `fork()`s workers without calling `execve()` leaves every child with an identical `fs:0x28` canary, permitting byte-by-byte brute forcing (at most 256 guesses per byte) unless workers re-exec or randomize per request.",
      },
      {
        title: "checksec Canary Found Does Not Prove Full Translation-Unit Coverage",
        detail:
          "`checksec` checks for the presence of `__stack_chk_fail` anywhere in the binary; a single protected library object masks unprotected application files unless `-fstack-protector-strong` is enforced globally.",
      },
    ],
    edgeCases: [
      {
        title: "Overflowing Function Pointers Inside the Same Struct",
        scenario:
          "If a `struct { char buf[32]; void (*cb)(void); }` lives on the stack, overflowing `buf` corrupts `cb` inside the same struct before the canary check at function epilogue ever runs.",
        mitigation:
          "Avoid placing function pointers after buffers in stack structs, enable `-fsanitize=bounds` in testing, and pair SSP with forward-edge CFI.",
      },
      {
        title: "Canary Leak via Unterminated String Read",
        scenario:
          "An off-by-one write overwrites the `0x00` lowest byte of the stack canary, causing a subsequent `printf(\"%s\", buf)` to print the remaining 7 random canary bytes.",
        mitigation:
          "Prevent off-by-one writes with strict bounds checking and disable info leaks; never rely on the NUL canary byte alone as a secrecy boundary.",
      },
      {
        title: "Static Compile-Time Canary on Embedded or Bare-Metal Targets",
        scenario:
          "Firmware compiled with `-fstack-protector-strong` without initializing `__stack_chk_guard` from a hardware RNG falls back to a fixed constant (such as `0x00000aff`), letting an overflow restore the known value cleanly.",
        mitigation:
          "Seed `__stack_chk_guard` from a hardware TRNG in early startup code (`__attribute__((no_stack_protector))`) before calling protected routines.",
      },
    ],
    detection: [
      {
        source: "Linux `systemd-journald` / crash aggregator logs",
        signal:
          "Process terminations logging `*** stack smashing detected ***: terminated` (`SIGABRT` via `__stack_chk_fail`), identifying an active stack corruption attempt.",
      },
      {
        source: "CI build-flag & DWARF compiler-metadata audit",
        signal:
          "Alerts when any compiled object unit or shipped binary omits `-fstack-protector-strong` or explicitly includes `-fno-stack-protector` in `DW_AT_producer`.",
      },
      {
        source: "EDR / service supervisor restart telemetry",
        signal:
          "High-frequency `SIGABRT` worker restarts on a preforking daemon from a single source IP, signaling byte-by-byte canary brute-force probing.",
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
      "Resolving all dynamic ELF library symbols at process startup and marking the Global Offset Table (GOT) read-only so attackers cannot hijack external function calls.",
    mentalModel:
      "Under default lazy binding, an ELF binary leaves `.got.plt` writable so the dynamic linker (`ld-linux.so`) can lazily resolve external functions like `printf` or `system` on their first call. That convenience leaves a permanent table of writable function pointers at known offsets. Full RELRO (`-Wl,-z,relro,-z,now`) resolves every symbol upfront during `execve()` and calls `mprotect(PROT_READ)` on the entire GOT before user code runs.",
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
      },
      {
        title: "Partial RELRO vs. Full RELRO",
        explanation:
          "Partial RELRO (`-Wl,-z,relro`) reorders ELF sections so `.init_array`, `.fini_array`, `.dynamic`, and `.got` sit before `.bss` and become read-only, yet leaves `.got.plt` writable. Adding `-z,now` (`BIND_NOW`) resolves all symbols eagerly and locks `.got.plt` read-only too.",
        keyMechanism:
          "Full RELRO requires both `-z,relro` and `-z,now`, turning GOT overwrites into an instant segmentation fault.",
      },
      {
        title: "Eliminating ret2dlresolve Attack Surface",
        explanation:
          "With Full RELRO active, the dynamic linker clears the `PLTGOT` resolver link slots and never invokes `_dl_runtime_resolve` at runtime, closing `ret2dlresolve` attacks.",
        keyMechanism:
          "Removing runtime lazy symbol resolution eliminates forged ELF relocation table exploitation.",
      },
      {
        title: "PT_GNU_RELRO Coverage of Constructors and Dynamic Metadata",
        explanation:
          "Beyond the GOT, `PT_GNU_RELRO` places `.dynamic`, `.init_array`, and `.fini_array` into page-aligned read-only memory after relocation completes, stopping arbitrary-write primitives from hijacking process exit destructors.",
        keyMechanism:
          "Locking `.fini_array` and `.dynamic` removes classic fallback function-pointer targets once `.got.plt` is protected.",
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
      },
      {
        title: "Full RELRO Only Locks ELF GOT/DTORs, Not Heap Vtables or Hooks",
        detail:
          "Once `.got.plt` is read-only, attackers shift write primitives toward writable function pointers in `.data`/`.bss` (such as custom callbacks or C++ vtable pointers on the heap).",
      },
      {
        title: "Runtime LD_BIND_NOW=1 Is Stripped for Setuid/Capability Binaries",
        detail:
          "Relying on the `LD_BIND_NOW=1` environment variable instead of linking `-Wl,-z,relro,-z,now` fails on privileged `AT_SECURE` binaries because `ld-linux.so` ignores untrusted `LD_*` variables.",
      },
    ],
    edgeCases: [
      {
        title: "ret2dlresolve Under Partial RELRO vs. Full RELRO",
        scenario:
          "Under Partial RELRO, an attacker with a stack pivot and zero libc address leaks can craft fake `Elf64_Rela` and `Elf64_Sym` structures and invoke `_dl_runtime_resolve` to resolve `system`. Under Full RELRO, `.got.plt[1]` (`link_map`) and `.got.plt[2]` (`_dl_runtime_resolve`) remain zeroed and read-only.",
        mitigation:
          "Enforce Full RELRO (`-z,relro,-z,now`) on every binary, especially network parsers without ASLR leaks.",
      },
      {
        title: "dlopen() With RTLD_LAZY Overriding Binary Policy",
        scenario:
          "A plugin-loading server compiled with Full RELRO calls `dlopen(plugin_path, RTLD_LAZY)`, reintroducing lazy GOT resolution inside the dynamically loaded plugin.",
        mitigation:
          "Always call `dlopen(path, RTLD_NOW)` and compile plugins themselves with `-Wl,-z,relro,-z,now`.",
      },
      {
        title: "Unresolved Optional Symbols Breaking Eager Binding",
        scenario:
          "A legacy plugin references an optional external symbol on an unreachable error path; switching from lazy binding to `-z,now` causes `execve()` or `dlopen()` to abort at startup with an undefined symbol error.",
        mitigation:
          "Declare optional external references as weak symbols or resolve them explicitly via `dlsym()` with NULL checks instead of disabling Full RELRO.",
      },
    ],
    detection: [
      {
        source: "CI ELF linker verification (`checksec --format=json`, `readelf -d`)",
        signal:
          "Release gate failure when any executable or `.so` plugin reports `Partial RELRO` or lacks `BIND_NOW` / `PT_GNU_RELRO`.",
      },
      {
        source: "CI SAST code review rules (Semgrep / clang-tidy)",
        signal:
          "Alerts on `dlopen()` calls passing `RTLD_LAZY` instead of `RTLD_NOW` in plugin-loading hosts.",
      },
      {
        source: "Runtime process memory-map audit (`/proc/<pid>/maps`)",
        signal:
          "GOT address ranges mapped as writable (`rw-p`) instead of read-only (`r--p`) in production containers or daemons.",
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
      "Restricting indirect calls, indirect jumps, and function returns to compiler-approved valid targets or hardware-enforced shadow stacks and landing pads to defeat ROP and JOP.",
    mentalModel:
      "Memory corruption exploits hijack control flow along two edges: the backward edge (`ret` returning to a tampered stack address) and the forward edge (`call rax` / `br x8` jumping via a corrupted function pointer or vtable). Control Flow Integrity enforces that every runtime transition stays within a static or hardware-verified control-flow graph: Shadow Stacks lock the backward edge, while Clang CFI, Windows CFG/XFG, Intel IBT, and ARM BTI constrain the forward edge.",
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
      },
      {
        title: "Forward-Edge Coarse Hardware Pads (Intel IBT / ARM BTI)",
        explanation:
          "Intel Indirect Branch Tracking (IBT) and ARM Branch Target Identification (BTI) require every indirect call/jump target to begin with an explicit landing pad instruction (`endbr64` on x86-64, `bti c/j` on ARM64). Jumping into mid-function ROP/JOP gadgets raises a hardware fault.",
        keyMechanism:
          "Coarse hardware landing pads eliminate arbitrary mid-instruction and non-entry gadgets.",
      },
      {
        title: "Fine-Grained Compiler CFI (Clang -fsanitize=cfi & Windows XFG)",
        explanation:
          "Hardware IBT/BTI still allows calling any valid function entry (`endbr64`). Fine-grained CFI (Clang `-fsanitize=cfi` with LTO, Linux Kernel `KCFI`, and Microsoft eXtended Flow Guard XFG) checks function-signature type hashes before indirect calls so a `void (*)(int)` slot cannot invoke `execve`.",
        keyMechanism:
          "Signature-checked jump tables shrink the valid target set from thousands of functions to only type-matching callees.",
      },
      {
        title: "Windows Control Flow Guard (CFG) and eXtended Flow Guard (XFG)",
        explanation:
          "On Windows PE binaries, `/guard:cf` validates indirect call targets against a kernel-managed bitmap of valid function entries, while XFG embeds a 55-bit prototype type hash immediately before each indirect target to prevent cross-signature function invocation.",
        keyMechanism:
          "Combining OS-managed CFG bitmaps with XFG type hashes enforces fine-grained forward-edge integrity across user and kernel binaries.",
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
      },
      {
        title: "C Function Pointer Type Casts Break Strict Clang CFI",
        detail:
          "Legacy C code casting `void *(*)(void *)` callbacks (such as `dlsym` or `pthread_create` wrappers) fails CFI type checks at runtime unless refactored or selectively handled with `cfi-icall` attributes.",
      },
      {
        title: "Diagnostic Mode (-fno-sanitize-trap=cfi) Exposes UBSan Runtime in Production",
        detail:
          "Compiling with `-fno-sanitize-trap=cfi` links verbose UBSan diagnostic handlers unsuitable for production; keep non-trapping diagnostics in CI testing and enforce `-fsanitize-trap=cfi` in release artifacts.",
      },
    ],
    edgeCases: [
      {
        title: "Data-Only Attacks Remain Unchecked by CFI",
        scenario:
          "An attacker overwrites a boolean `is_authorized` variable or an argument string passed to an already-legitimate `system()` or `open()` call without altering any code pointer.",
        mitigation:
          "Treat CFI as a control-flow defense, not a replacement for memory safety; pair CFI with bounds checking, ASan/fuzzing, and least-privilege seccomp sandboxing.",
      },
      {
        title: "Coarse IBT/BTI Allows Calling Any Signature-Mismatched Function Entry",
        scenario:
          "If hardware CET IBT is enabled without fine-grained compiler CFI/XFG, a corrupted callback can still invoke any function starting with `endbr64`.",
        mitigation:
          "Layer fine-grained compiler CFI (`-fsanitize=cfi` / `KCFI` / Windows XFG) on top of hardware IBT/BTI and Shadow Stacks.",
      },
      {
        title: "Cross-DSO Function Pointers Failing Single-Module Clang CFI",
        scenario:
          "A main executable compiled with `-fsanitize=cfi` invokes a callback pointer returned by a dynamically loaded `.so` plugin; standard single-module CFI rejects valid targets outside the executable's LTO unit.",
        mitigation:
          "Compile the host executable and all trusted shared libraries with `-fsanitize-cfi-cross-dso` or isolate untrusted plugins in separate processes.",
      },
    ],
    detection: [
      {
        source: "CI binary & shared-library property gate (`readelf -n`, `ldd`)",
        signal:
          "Build alert when any shipped executable or transitive `.so` dependency lacks `IBT`/`SHSTK` (x86-64) or `BTI` (ARM64) ELF notes, which silently disables hardware CET process-wide.",
      },
      {
        source: "OS crash telemetry (`dmesg`, `systemd-coredump`, Windows Event Log)",
        signal:
          "Hardware control-protection traps (`SIGSEGV` with `SEGV_CPERR` / `#CP`), `SIGILL` (`ud2`) from trapping Clang CFI, or Windows CFG/XFG fast-fail crashes.",
      },
      {
        source: "Build-configuration / pipeline drift monitor",
        signal:
          "Release pipelines dropping `-flto` or `-fsanitize-trap=cfi`, or accidentally shipping diagnostic `-fno-sanitize-trap=cfi` builds.",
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
      "Cryptographically signing return addresses and code/data pointers inside the unused upper bits of 64-bit ARMv8.3-A+ pointers using hardware-held keys before storage and authenticating before use.",
    mentalModel:
      "On 64-bit ARM systems using 48-bit (or 52-bit) virtual addresses, the top bits of every pointer are unused architectural metadata. ARM Pointer Authentication (PAC) computes a hardware QARMA (or implementation-defined) cryptographic MAC over the pointer value, a context modifier (such as `SP` for return addresses), and a secret hardware key (`APIAKey`, `APIBKey`, `APDAKey`), embedding the PAC tag in those upper bits and faulting on authentication mismatch.",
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
      },
      {
        title: "PAC Failure Semantics (Error-Code Poisoning vs. FPAC Faulting)",
        explanation:
          "On classic ARMv8.3-A without FPAC, a failed `autia` instruction does not immediately trap; instead it flips high-order error bits in the pointer so the next dereference or `ret` faults. ARMv8.6-A `FPAC` raises an immediate synchronous exception on `aut*` failure.",
        keyMechanism:
          "ARMv8.6-A FPAC prevents attackers from stripping or bypassing forged pointers via non-dereferencing code paths.",
      },
      {
        title: "Combined Authenticate-and-Return (retaa / braa)",
        explanation:
          "When targeting `-march=armv8.3-a` or newer, compilers emit single-instruction `retaa` and `braa` combinations that authenticate and branch atomically without leaving an unsigned raw address in a general-purpose register (baseline ARMv8.0 builds instead emit hint-space `paciasp`/`autiasp` for backward compatibility).",
        keyMechanism:
          "Atomic `braa`/`retaa` eliminates register-spill TOCTOU windows between authentication and branch.",
      },
      {
        title: "Data Pointer Signing and Apple arm64e ABI Hardening",
        explanation:
          "Beyond return-address signing (`pac-ret`), Apple's `arm64e` ABI signs C++ vtable pointers, Objective-C `isa` pointers, and function pointers using `APDAKey`/`APIBKey` with distinct type-salted discriminators.",
        keyMechanism:
          "Type-salted data-pointer authentication protects forward-edge vtables and heap metadata against UAF type confusion.",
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
      },
      {
        title: "Classic Non-FPAC Cores Allow Strip-and-Re-Sign Gadgets",
        detail:
          "Where `aut*` poisons rather than faults (pre-v8.6 FPAC), an attacker who reaches an `xpac` (strip PAC) instruction or a non-faulting gadget can strip error bits or probe pointer validity.",
      },
      {
        title: "Native retaa/braa Instructions Fault on Pre-ARMv8.3 Silicon",
        detail:
          "Building with `-march=armv8.3-a -mbranch-protection=standard` emits non-hint `retaa`/`braa` instructions that trap with `SIGILL` on older ARMv8.0-v8.2 CPUs; portable Linux packages must target baseline hint-space encodings.",
      },
    ],
    edgeCases: [
      {
        title: "ARM PAC Signing Oracle via Arbitrary Read/Call Primitives",
        scenario:
          "If an application exposes a gadget or JIT/serialization routine that takes an attacker-controlled address and signs it with `pacia`/`pacda` using a predictable or zero modifier (a 'signing oracle'), the attacker can mint valid PAC signatures for arbitrary target addresses.",
        mitigation:
          "Always bind PAC signatures to strong unique context modifiers (such as `SP` or type-salted struct addresses), avoid signing pointers derived from untrusted inputs, and prefer `arm64e`/FPAC hardware where `aut*` traps immediately.",
      },
      {
        title: "User-Space Key Sharing Across fork()",
        scenario:
          "If a preforking daemon forks worker processes without re-randomizing `APIAKey`/`APDAKey` per `execve()`, a leaked signed pointer from one worker remains valid across sibling workers.",
        mitigation:
          "Use `execve()` for worker isolation or rotate PAC keys via `prctl(PR_PAC_RESET_KEYS)` after `fork()` in privileged worker managers.",
      },
      {
        title: "Reduced PAC Tag Width Under 52-Bit Virtual Addressing (LVA)",
        scenario:
          "Enabling 52-bit virtual addresses alongside Top-Byte Ignore leaves as few as 3 to 7 unused upper pointer bits for the PAC tag, shrinking brute-force resistance on auto-restarting services.",
        mitigation:
          "Enforce crash rate-limiting and exponential restart backoff on network daemons, keep 48-bit VA where sufficient, and combine PAC with MTE and FPAC.",
      },
    ],
    detection: [
      {
        source: "CI AArch64 ELF property check (`aarch64-linux-gnu-readelf -n`)",
        signal:
          "Release gate alert when any AArch64 executable or `.so` dependency is missing `AArch64 feature: BTI, PAC` in `.note.gnu.property`.",
      },
      {
        source: "Host hardware / kernel feature inventory (`/proc/cpuinfo`, `dmesg`)",
        signal:
          "ARM64 production nodes lacking `paca` / `pacg` / `fpac` CPU features or running kernels with `CONFIG_ARM64_PTR_AUTH` disabled, causing hint-space PAC instructions to execute as NOPs.",
      },
      {
        source: "Crash dump & `systemd-coredump` telemetry",
        signal:
          "`SIGSEGV` crashes on poisoned non-canonical high-bit return addresses (pre-FPAC) or synchronous `SIGILL` traps from `FPAC` authentication failures.",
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
      "Hardware lock-and-key memory tagging on ARMv8.5-A+ that assigns 4-bit tags to pointers and 16-byte memory granules to trap spatial buffer overflows and temporal Use-After-Free bugs probabilistically.",
    mentalModel:
      "Software sanitizers like AddressSanitizer catch spatial overflows and UAFs at high CPU/memory cost (roughly 2x slowdown), making them unusable in production. ARM MTE moves lock-and-key tagging into silicon: every 16-byte aligned memory granule carries a 4-bit allocation tag (`[0..15]`) in hardware tag RAM, and every pointer carries a 4-bit address tag in bits `[59:56]`. On every load/store, the CPU verifies `ptr_tag == mem_tag` at near-zero overhead.",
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
      },
      {
        title: "Synchronous (SYNC), Asynchronous (ASYNC), and Asymmetric Modes",
        explanation:
          "`SYNC` mode traps synchronously on the exact faulting load/store (ideal for crash-stopping security). `ASYNC` mode logs tag mismatches into `TFSR_EL1` checked at kernel entry/syscall (lower overhead). `ASYMM` (Enhanced MTE) checks reads asynchronously and writes synchronously.",
        keyMechanism:
          "Asymmetric / SYNC modes stop heap-write corruption immediately before an attacker can corrupt adjacent control data.",
      },
      {
        title: "Probabilistic Security Model and Multi-Step Exploit Mitigation",
        explanation:
          "With a 4-bit tag (16 possible values, often 15 non-zero tags), a single blind guess succeeds 1/16 (6.25%) of the time. However, real-world exploits typically require multiple independent tagged accesses (e.g., 3 steps), compounding blind failure exponentially.",
        keyMechanism:
          "MTE converts deterministic memory corruption into noisy crashes that trigger watchdog restarts and telemetry alerts.",
      },
      {
        title: "Toolchain and Kernel Enablement (Scudo, -fsanitize=memtag, PROT_MTE)",
        explanation:
          "Heap tagging needs allocator support (Android Scudo hardened allocator or glibc `mem.tagging`), stack tagging needs compiler instrumentation (`-fsanitize=memtag -march=armv8.5-a+memtag`), and the kernel must map tag-checked pages with `PROT_MTE` (`CONFIG_ARM64_MTE`) so mismatches surface as `SEGV_MTESERR`.",
        keyMechanism:
          "Instrumenting stack frames and globals closes the gap left by heap-only tagging, while `PR_MTE_TCF_SYNC` upgrades detection from best-effort logging to a deterministic fault on mismatch.",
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
      },
      {
        title: "16-Byte Granule Alignment Leaves Intra-Object Overflows Unchecked",
        detail:
          "All bytes within the same 16-byte granule share one tag; overflowing a 10-byte `char name[10]` into an adjacent 4-byte `int role` inside the same 16-byte granule does not trigger a tag mismatch.",
      },
      {
        title: "Fifteen Usable Tags Mean Tag Collisions Are Always Possible",
        detail:
          "Tag 0 marks unallocated memory, leaving 15 usable tags, so two live allocations can share a tag by chance and a cross-object overflow between them stays invisible. MTE is a probabilistic mitigation that complements bounds checks and memory-safe languages rather than replacing them.",
      },
    ],
    edgeCases: [
      {
        title: "MTE 4-Bit (1/16)^3 Multi-Step Blind Tag Probability",
        scenario:
          "A single blind out-of-bounds read/write guesses a 4-bit tag with 1/16 (6.25%) probability. However, a realistic 3-step exploit chain requiring three independent blind tag matches (e.g., leak, UAF overwrite, and re-tagged target dereference) drops to `(1/16)^3 = 1/4096` (~0.024%) blind success rate, crashing the target 99.976% of the time.",
        mitigation:
          "Pair MTE `SYNC` mode with crash rate-limiting / automatic service quarantine (do not infinitely respawn crashing workers without backoff) and eliminate info leaks that reveal pointer tags.",
      },
      {
        title: "Tag Leakage via Unmasked Pointers in Logs or Side-Channels",
        scenario:
          "Printing or serializing raw `%p` pointers exposes bits `[59:56]` (the allocation tag), turning MTE's probabilistic protection into zero-guess deterministic bypasses if adjacent tags are predictable.",
        mitigation:
          "Ensure tag generation uses hardware `irg` with random exclusion masks (never sequential tags) and strip or redact raw pointers in telemetry.",
      },
      {
        title: "Assembly, FFI and JIT Code Silently Stripping Pointer Tags",
        scenario:
          "Hand-written assembly, FFI shims, and JIT engines that mask or truncate pointers (for example `(uintptr_t)ptr & 0x00FFFFFFFFFFFFFF`) drop the top-byte tag, so later dereferences either fault with `SEGV_MTESERR` in benign code or bypass checking entirely.",
        mitigation:
          "Use the `__arm_mte_get_tag` / `__arm_mte_set_tag` intrinsics or `ptrauth`-aware helpers when manipulating tagged pointers, and fuzz JIT and FFI boundaries with MTE `SYNC` mode enabled.",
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
      },
      {
        source: "Crash clustering and symbolicated stack traces",
        signal:
          "Clusters of crashes at the same allocation site that appear only after MTE is enabled reveal latent spatial or temporal bugs that never faulted under untagged memory.",
      },
      {
        source: "EDR and eBPF syscall telemetry",
        signal:
          "Repeated `SIGSEGV` with `SEGV_MTESERR` followed by fast process restarts under the same UID matches automated exploit retries against a 1/16 tag guess and should trip a rate-based alert.",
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
      "Enforcing hardware memory encryption, integrity protection, and cryptographic remote attestation for enclaves or confidential VMs so even a compromised host OS or hypervisor cannot read or tamper with data in use.",
    mentalModel:
      "Traditional security stops at the OS kernel or cloud hypervisor: a malicious root admin or compromised host hypervisor can dump guest RAM directly. Confidential Computing TEEs move the trust boundary down into CPU silicon. The CPU memory controller encrypts enclave/VM pages with hardware-managed ephemeral keys (MKTME/AES-XTS), checks memory integrity/ownership (RMP in AMD SEV-SNP, PAMT in Intel TDX), and signs hardware measurements so remote clients verify the exact booted code before releasing secrets.",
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
      },
      {
        title: "Memory Integrity and Rollback Protection (RMP / PAMT)",
        explanation:
          "Early SEV encrypted RAM against passive reads but allowed hypervisors to remap or replay ciphertext pages. AMD SEV-SNP adds the Reverse Map Table (RMP) and Intel TDX adds the Physical Address Metadata Table (PAMT) so the CPU verifies 1-to-1 guest-physical-to-host-physical ownership.",
        keyMechanism:
          "Hardware ownership tables prevent hypervisor page-remapping and ciphertext-replay attacks.",
      },
      {
        title: "Cryptographic Remote Attestation and Secret Provisioning",
        explanation:
          "Before sending TLS keys or decryption secrets to a confidential VM, a relying party requests a hardware-signed attestation report (containing PCR/MRTD launch measurements, TCB version, and a fresh nonce) rooted in the CPU vendor's fused endorsement key (VCEK / PCK).",
        keyMechanism:
          "Zero-trust attestation binds secret release strictly to verified firmware, kernel, and initrd measurements.",
      },
      {
        title: "Sealing Secrets to Measurements (Key Broker and vTPM Patterns)",
        explanation:
          "After a policy check succeeds, the key broker releases a wrapped data-encryption key (KEK-wrapped DEK) or the guest unseals a disk key with a vTPM whose state is itself attested. Keys are sealed to a concrete measurement and TCB level, so a different image or an unpatched CPU cannot unseal them.",
        keyMechanism:
          "Sealing converts attestation from a one-time gate into a continuous property: keys simply do not decrypt on an unverified platform.",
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
      },
      {
        title: "Debug Policy or Stale Microcode Invalidates Hardware Guarantees",
        detail:
          "Attesting only the guest image measurement while ignoring `tcb_svn` or `debug` flags allows an attacker to run the exact image on unpatched silicon vulnerable to known microcode flaws.",
      },
      {
        title: "Attestation Verifies Boot, Not Runtime Behavior",
        detail:
          "A valid report proves which code started, not that it is still intact. A guest that is later exploited, or one that loads unsigned kernel modules after measurement, keeps a valid report; re-attest periodically or use runtime integrity monitoring for long-lived confidential workloads.",
      },
    ],
    edgeCases: [
      {
        title: "SEV-SNP and TDX Side-Channels (Controlled-Channel, Cache, and Voltage/Rowhammer)",
        scenario:
          "Because the untrusted hypervisor still controls physical page faults, scheduling, and interrupts, it can observe page-level access patterns (controlled-channel side channels), mount cache-timing probes across SMT siblings, or attempt microarchitectural/voltage fault injection.",
        mitigation:
          "Disable SMT/Hyper-Threading on high-assurance TEE nodes (`nosmt`), use constant-time cryptographic implementations (`openssl` / `boringssl` constant-time paths) that avoid secret-dependent branches or memory accesses, and enforce minimum patched TCB SVN baselines.",
      },
      {
        title: "Writable Mutable State Outside Measured Read-Only Rootfs",
        scenario:
          "Measuring only the guest kernel/initrd while booting a writable root disk from the untrusted host lets the hypervisor inject tampered configs or binaries at mount time.",
        mitigation:
          "Use signed Unified Kernel Images (UKIs) and `dm-verity` read-only root filesystems, and encrypt/integrity-protect persistent disks with keys sealed to the TEE measurement.",
      },
      {
        title: "Live Migration and Snapshot Paths Bypassing the TEE Boundary",
        scenario:
          "Enabling SEV-SNP or TDX live migration without migration-agent policy lets a privileged host migrate a guest into a weaker or debug-enabled destination, or capture guest state at a point where the relying party never re-verifies the report.",
        mitigation:
          "Disable live migration for high-assurance workloads, require a fresh attestation of the destination platform bound to a new nonce, and treat hypervisor snapshots of confidential guests as credential-compromising events that force key rotation.",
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
      },
      {
        source: "Confidential VM launch and measurement inventory",
        signal:
          "Alert when a launched `MRTD`/`RTMR` digest does not match any image digest in the signed release catalog, or when a guest boots without `dm-verity` and a signed UKI.",
      },
      {
        source: "Hypervisor and cloud control-plane telemetry",
        signal:
          "Unexpected live-migration, snapshot, or memory-dump operations targeting confidential VMs, especially from an unfamiliar principal, indicate an attempt to capture guest state outside the TEE boundary.",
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
      "Auditing compiled ELF/PE/Mach-O binaries for missing compiler/OS mitigations (NX, PIE, Canaries, Full RELRO, CFI) and running coverage-guided fuzzing with sanitizers to uncover memory corruption bugs before release.",
    mentalModel:
      "Binary assurance combines static hardening verification with dynamic automated stress testing. `checksec` and `readelf` prove that compiler defenses are compiled in (catch-all safety net), while coverage-guided fuzzers (libFuzzer, AFL++) mutate inputs guided by edge coverage inside sanitizer-instrumented builds (ASan + UBSan) to trigger hidden parsing crashes, integer overflows, and UAFs before attackers ever see the binary.",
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
      },
      {
        title: "Coverage-Guided Fuzzing (libFuzzer / AFL++)",
        explanation:
          "Unlike blind random fuzzing, coverage-guided engines instrument every basic block edge (`-fsanitize=fuzzer`) and retain mutated inputs that reach new code paths, systematically exploring deep parser states.",
        keyMechanism:
          "Edge-coverage feedback turns blind mutation into structured exploration of nested protocol and file formats.",
      },
      {
        title: "Sanitizer-Paired Fuzzing (ASan + UBSan + MSan)",
        explanation:
          "A small 1-byte heap over-read or signed integer overflow often causes zero crash in normal builds. Running fuzz targets compiled with AddressSanitizer (`-fsanitize=address`) and UndefinedBehaviorSanitizer (`-fsanitize=undefined`) turns silent memory corruption into deterministic, reproducible crashes.",
        keyMechanism:
          "Sanitizers act as high-sensitivity bug oracles during fuzzing without altering parser logic.",
      },
      {
        title: "Crash Triage, Deduplication and Regression Corpora",
        explanation:
          "Fuzzing output is only useful when crashes are deduplicated by stack hash, minimized with `-minimize_crash=1`, and promoted into a permanent regression corpus that replays in CI on every commit.",
        keyMechanism:
          "Turning each discovered crash into a checked-in reproducer prevents the same bug class from silently returning in a later refactor.",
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
      },
      {
        title: "Checksum and Compression Gates Stall Fuzzers Without Dictionaries",
        detail:
          "If a parser verifies a CRC32 or cryptographic signature before parsing fields, coverage-guided fuzzers stall at the checksum branch unless you bypass checksum validation under `#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION` or supply structure-aware mutators.",
      },
      {
        title: "Fuzzing Finds Crashes, Not Authorization or Logic Flaws",
        detail:
          "Coverage-guided fuzzing is excellent at memory-safety and parser robustness bugs but structurally blind to missing authorization checks, business-logic abuse, and authentication flaws, which need manual review, property-based API tests, and abuse-case design.",
      },
    ],
    edgeCases: [
      {
        title: "Non-Deterministic State Leakage Between Fuzzing Iterations",
        scenario:
          "Because `libFuzzer` invokes `LLVMFuzzerTestOneInput` millions of times in the same process, mutating global state causes crashes that cannot be reproduced by replaying the single crash file alone.",
        mitigation:
          "Reset all global or static caches inside `LLVMFuzzerTestOneInput` before returning, and verify every crash file reproduces standalone.",
      },
      {
        title: "checksec False Confidence on Partially Protected Static Dependencies",
        scenario:
          "A binary links a prebuilt `.a` static library compiled without `-fstack-protector-strong` or `-D_FORTIFY_SOURCE`; `checksec` still reports `Canary: Yes` because other functions in the binary use canaries.",
        mitigation:
          "Enforce uniform hardening flags across all subprojects/dependencies and audit per-function symbols or compile-unit `DW_AT_producer` DWARF flags.",
      },
      {
        title: "Coverage Plateaus That Look Like Exhausted Fuzzing",
        scenario:
          "A fuzzer saturates at the same edge count for hours because the target requires a multi-field magic header, a valid length chain, or a checksum, giving a false impression that the parser is already hardened.",
        mitigation:
          "Track edges and corpus growth as CI metrics, seed the corpus with real protocol captures, add a dictionary of magic values, and require coverage deltas before accepting a fuzzing milestone as complete.",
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
      },
      {
        source: "Build artifact hardening inventory",
        signal:
          "Any released binary or shared object whose `checksec` output shows `NX disabled`, `No PIE`, `No canary`, or `Partial RELRO` is a release-blocking regression that should page the owning team.",
      },
      {
        source: "Production crash telemetry (coredump, Breakpad, Crashpad)",
        signal:
          "Crash signatures that also exist in the fuzzing corpus indicate a shipped-but-unfixed bug; signatures with attacker-shaped frames (controlled length, loop counters, pointer values) suggest active exploitation attempts.",
      },
    ],
    relatedIds: [31, 33, 39, 40],
  },
];

