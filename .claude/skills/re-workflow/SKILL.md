---
name: re-workflow
description: Use when reverse-engineering or triaging a binary/CTF challenge/crackme/malware sample with chimera — sets the recon-first mindset, the cheap→expensive MCP call order, when to offload to a subagent, and how to log tool gaps. Load this before touching a new target.
---

# Chimera RE Workflow (mindset first, token-aware)

The goal is to reach the answer with the fewest expensive calls and the least
context bloat. **Breadth before depth. Name the path before drilling.**

## The loop

1. **Recon (breadth-first, cheap).** Establish what the target *is* before
   analyzing how it works. Order, cheapest first:
   - `status` → `detect_framework` / `detect_protections` → `get_info`
   - `get_strings` (paged: `offset`/`limit` — never pull all at once)
   - `get_imports` / `get_sections` — cheap, no analysis needed, shows the
     binary's dependency surface and section layout (entropy, sizes, permissions)
   - only then `analyze` (the expensive full pass), then `get_functions`
   - **Docker/OCI target?** `extract_container` pulls and extracts the filesystem
     first, then `analyze` individual binaries. Use `switch_binary`/`list_binaries`
     for multi-binary container projects.
   - **Frozen Python/Node?** `py_extract` (PyInstaller) / `node_extract` (nexe/SEA)
     carve the source before wasting a Ghidra pass on the runtime.
   - If recon means reading large dumps (full strings, disassembly, many
     files), **spawn the `re-recon` subagent** so that output never lands in
     your context — you get back a triage summary, not the raw bytes.

2. **Mindset call (before any deep work).** State out loud, in one short block:
   - the target's class and the **single most likely path** to the answer
   - the **dead-ends** you will NOT pursue (and why) — this is what saves the
     most time
   - what would falsify the chosen path
   If a cheaper tool already answers the question (source present? strings
   leak the flag? a constant is right there?), take it and stop.

3. **Depth (one path, targeted).** Drill the chosen path only:
   `get_function` (decompiled source of an analyzed function) / `decompile` (one
   function to C on demand from a bare path — prefers r2ghidra `pdg` for genuine
   Ghidra-quality C, falls back to r2 `pdc`) / `get_disassembly` (paged) /
   `emulate_function` for a leaf
   routine / `dotnet_trace` for VM'd .NET / `detect_gpu` + the
   `gpu-acceleration` skill for a crack. When the logic is huge, generated, or
   keyed on runtime state, **consider the `dynamic-analysis` skill** — running
   the target as an oracle (Wine for Windows PEs on Linux, or `emulate_function`
   for one routine) can beat hand-tracing thousands of instructions; if no
   oracle exists, it also covers extracting a generated state machine statically.
   **Reach for a solving primitive before hand-scripting** (these exist so you
   don't re-roll them each time): `find_dispatch_tables` recovers a state/jump
   table (the biggest one is usually the state count) even on an ILT binary —
   and when it finds NO strong table, the target is likely a **control-flow-
   flattened / MBA / computed-goto VM** (every block ends in `jmp rax`), so reach
   for `recover_cfg` (MCP) / `chimera deflatten` — it liveness-backtracks each
   block's footer expression and emulates it (whole image mapped) to resolve the
   computed successors, returning the real edges + a DOT (this is the Ghidra-
   script deflattening technique from public write-ups, in chimera, no Ghidra);
   `emulate_function full_image=true` / `chimera emulate --full-image` runs an
   obfuscated routine end-to-end (maps the whole PE, stubs import/Qt/syscall
   calls, lazily maps faults, MS-x64 ABI, captures printable writes) when the
   plain leaf-emulator halts at the first `call`; `disassemble_many`
   bulk-disassembles its targets; `symexec` (angr) discovers an UNKNOWN input that reaches a win address / prints a
success string while avoiding failures — the crackme/keygen/serial-check solver
`pathfind` and `emulate_function` can't do (declare the input as symbolic stdin /
argv and let the solver invert the constraints); when a check is a straight
   unrolled cascade of per-byte compares (`if(buf[0]==c0) if(buf[1]==c1)...`) the
   expected password/sequence is simpler than symexec — the constants live only as
   `cmp` immediates (never a contiguous string, so `get_strings` and FLOSS
   `deobfuscate_strings` both miss them): `recover_cmp_string` (MCP) / `chimera
   cmp-string --addr <fn>` reads them back in order (arch-aware, so 32-bit targets
   work). The store-side mirror — a hardcoded byte array (key/blob/shellcode/table)
   built with inline `mov [buf+i],imm` stores rather than a `.data` blob — is
   `recover_data_bytes` / `chimera data-bytes --addr <fn>` (splits word/dword
   immediates LE); its `gadget_target`/`--gadget-target 0xC3` inverts an ADDITIVE
   gadget (target runs `data[i]+input[i]` as code per byte → input that makes each
   byte `0xC3`=`ret`), handing back the required input directly; `pathfind` BFS-searches a
   recovered FSM edge list for the accepting input (`exact_length` = the N-char
   password shape); `run_under_wine` is the one-call Wine oracle; `hdl_sim` /
   `chimera hdl-sim` is the HDL analogue — compile a Verilog/SystemVerilog design
   with Icarus (iverilog) and run its testbench, capturing `$display` output, for
   a "reverse this hardware core" target (edit a testbench to drive input); `evm_tour`
   disassembles/executes on-chain EVM bytecode (a `pure` function) with no node
   — and its LIVE complement `eth_fetch` / `chimera eth-fetch` does a read-only
   `eth_call` or reads a transaction's calldata over JSON-RPC (network opt-in,
   default off), the capability for an **EtherHiding/ClearFake** dropper that
   hides its payload on-chain;
   `bp-dump`/`run_with_breakpoints` reads a runtime-computed value (a derived key)
   at a breakpoint with no sudo. **When the in-host oracles can't drive it** — an
   aggressively anti-analysis Windows PE that fast-fails/self-modifies under Wine,
   or a value that only exists once the process is live on real Windows —
   `x64dbg` (MCP) / `chimera x64dbg` drives a REAL x64dbg on a Windows box over
   the x64dbgmcp plugin's HTTP API: full live control (registers, memory,
   breakpoints, single-step, assemble, patch, module/thread/callstack) as a
   chimera tool instead of a separate MCP server. On WSL2 mirrored networking the
   Windows loopback IS the Linux loopback, so the default 127.0.0.1:8888 works;
   else set `url=`/`CHIMERA_X64DBG_URL`. Loop: `exec cmd="init C:\path\t.exe"` →
   `bp_set addr=` → `run` → `regs`/`mem_read` → `stepin`; `raw` reaches any
   endpoint. NOTE: the plugin must be running in x64dbg; a debugger-aware target
   may need ScyllaHide first (it can raise/fast-fail before your bp hits).
   `aeskeys`/`find_aes_keys` recovers an AES key
   from a memory dump or live process. **A crashed process left an ELF CORE
   dump?** `core_triage` (MCP) / `chimera core` parses it — PT_LOAD maps, NT_FILE
   module mappings, NT_PRSTATUS registers — and correlates the faulting `rip` /
   stack return to `module+offset`, resolves any address, and searches/dumps
   process memory (the backbone of a backdoor post-mortem; pair with find_aes_keys
   over a dumped region). `memory` (Volatility) is for whole-OS images, not a
   userspace core. To DEFEAT a check instead of solving it —
   NOP an anti-debug test, force a branch, stub an import, or drop in new code —
   `patch` (MCP) / `chimera patch` rewrites a PE/ELF/Mach-O in place: to kill a
   check just NOP its gating instruction with `nop:true` / `--nop <VA>` (auto-sized
   by disassembly, so the short 2-byte AND near 6-byte conditional-jump forms both
   work with no byte-counting — repeat per branch); or give it `asm` source
   (assembled at the target VA via keystone, so relative branches are correct) or
   raw `bytes_hex`, or apply a bundled `--recipe`; it defaults to a dry-run diff so
   you preview before writing. Patching past the gate is usually faster than
   reversing it — recover the exact input only when the flag is derived from it. For a **YARA-keygen** challenge (a
   `.yara` rule you must craft an input to match) reach for `yara_solve` (MCP) /
   `chimera yara-solve` — it compiles the condition (uint/int reads, filesize,
   arithmetic + comparisons) to a Z3 model and brute-forces short hash windows to
   synthesise a matching file (the flag), then verifies with yara-python. See the `dynamic-analysis` skill for the
   runtime-key-recovery playbook. **To actually EXECUTE an untrusted target**
   (crackme/malware/CTF/Wine PE) do it confined — `chimera sandbox-run` or the
   `sandbox-runner` agent; see the `sandbox` skill (network off by default).
   Persist findings with the write-back tools (`rename_function`, `set_comment`,
   `add_note`, `batch_annotate`) so the reasoning survives compaction and the
   next session reads it back. `diff_functions` compares two analyzed binaries
   (BinDiff-style Jaccard similarity) — use it for patch analysis or variant
   comparison when you have both versions cached.

4. **Log the gap, then fill it.** Whenever you step outside chimera (stock
   `ast`/`dis`, a hand-rolled decryptor, an external tool), that's a capability
   gap — the goal is to build the missing primitive so it's never re-rolled. To
   rank which gaps to fill first, hand the solve to the `benchmark-supervisor`
   (gap-auditor) agent for a prioritized fix list.

## Operating rules

- **Copilot with the user.** Surface recon/intel and your mindset call to the
  user and invite a course-correction *before* a long drill, not after.
- **On a small model (Sonnet/Haiku), consult Opus as advisor** for the mindset
  call and dead-end pruning before committing to a path — cheap insurance
  against a wasted deep dive.
- **No-API flow.** Everything routes through chimera's MCP tools + CLI; never
  assume a hosted API. `detect_gpu`, `emulate_function`, `pyextract` etc. all
  run locally.
- **Context hygiene = token savings.** Page every list. Offload heavy reads to
  a subagent. Don't re-read a file you just wrote. Keep only conclusions.
  A reply over ~100 KB comes back as `{"truncated": true, "full_reply": <file>}`
  — grep that file for what you need instead of reading it whole.
- **Turn budget.** Write the question list first; spend ~2–4 tool calls per
  question; stop once every asked item has evidence. A turn that doesn't move
  a question toward evidence is a dead end — prune it.
- **Seen / inferred / unknown.** Tag every claim in a finding as *seen* (tool
  output, address, bytes), *inferred* (your reasoning over seen facts), or
  *unknown*. Record open unknowns with `add_note` so a later session resumes
  them; before declaring done, re-check each unknown is resolved or stated.

## Recipe: control-flow-flattened / MBA / computed-goto VM

When a function is a wall of pointer-encrypted calls + MBA arithmetic ending in
`jmp rax` (this VM-obfuscation style), do NOT hand-trace it and do NOT try to
force a single branch in an emulator (the dispatch is keyed on the exact state,
so a forced/foreign value derails into garbage). Instead:

1. `recover_cfg(path, entry)` → the real CFG. Zoom out: one node usually splits
   the graph into a `QMessageBox::warning`/bad-boy half and an
   `information`/good-boy half. That split node's condition is the check.
2. Find the gate: the block before the split compares a computed value to a
   hardcoded constant (`movabs rcx, <target>; sub; sete`). That constant is the
   target hash/checksum — recover it (it's the same value whether you read it
   statically at the gate or via the emulator).
3. Recover the per-element update that builds the checked value (the keypress /
   per-byte hash). `emulate_function full_image=true` runs it end-to-end;
   diff two runs with different inputs to isolate the input-dependent ops, or
   pull the multiplier/mod constants straight from the disasm. Reduce it to a
   small Python model.
4. Invert offline (branch-and-bound / modular inverse / BFS) to get the input.
   The **flag is often decrypted at runtime keyed on that input** — so the input
   (passcode/code) is the deliverable; enter it in the real app for the flag
   string, or emulate the decrypt with the input if it's self-contained.

**Different shape — a classic bytecode interpreter** (a dispatch LOOP reading
opcodes from a bytecode blob, not per-block computed jumps): find the loop by
its fetch/decode/handler signature (`op = code[pc++]` → `switch`/`jmp
[table+op*8]`/threaded `goto *handlers[op]`); locate the VM context struct (pc,
stack, registers, the code pointer); enumerate every handler and infer each
operand's width from how many times it does `pc++`; build an `{opcode → mnemonic,
operands, semantics}` ISA dictionary and write a small disassembler over the
blob, then re-host it in Python to solve. `find_dispatch_tables` locates the
handler table (biggest = opcode count); `dotnet_trace` covers a VM'd .NET
method. For VMProtect/Themida, cluster 20–30 handler samples by operand pattern.

## Recipe: generated obfuscated-function/DLL swarm (n-funcs / matryoshka verifier)
A binary with thousands of near-identical generated functions (or embedded
DLLs/resources), each doing one small obfuscated op, composed into a giant
verifier (the "thousands of tiny generated functions" pattern). Do NOT try to emulate the
whole thing (one op can be millions of instructions — full run ~10^13):
1. **Blackbox one primitive.** If a self-contained routine (decompressor,
   transform) has no external calls, don't identify its algorithm — copy/emulate
   it. `emulate_function full_image=true` with **`input_buffers`** (inject the
   input blob at a scratch VA, point an arg reg at it, `read_back` the output) is
   a buffer-in/out oracle that recovers its exact output. (This peels a
   custom decompressor and models its transforms.)
2. **Recognize the template's algebra.** The swarm is generated from a few
   templates differing only in constants. Emulate ONE instance on chosen inputs
   to identify the op — substitution / permutation / **modular exponentiation
   mod 2^256** (a `block[0]|=1` "force odd" + acc=1 + nested bit-loops with imul =
   RTL square-and-multiply; invert with `d=pow(e,-1,1<<256)`) / a matrix power in
   `GL(n,N)` (invert via `d=e^-1 mod GL(n,N).order()`, sage). Test GF(2)-affinity
   fast: `f(a)^f(b)==f(a^b)^f(0)`.
3. **Extract constants statically, invert symbolically.** Parse each instance's
   tables/exponents from its disasm; compose the per-check op chain and invert it
   (inverse S/P tables, modular-inverse exponent, matrix inverse-power) — all in
   Python, no emulation.
4. **Watch for cross-instance coupling.** An extra XOR against a global table
   that the driver updates after each check (e.g. `counter[dep]+=iteration`)
   makes the checks order-dependent. Recover the order by solving the linear
   system `target = C·x` (C = dependency-coefficient matrix, target = the
   expected table) with sage `solve_right`, then keygen in that order.

## Anti-tamper / launcher checks (do this before fighting a crash)
A GUI target may refuse to run unless launched a specific way — e.g. it calls
`getenv("SOME_VAR")` at startup and `exit(1)`+MessageBox if unset (the var is
set by its `run.bat`). Find the check (grep the adjacent strings → the `getenv`
+ `cmp rax,0` site), then satisfy it: under Wine, a Unix export is NOT forwarded
to the CRT — set it in `HKCU\Environment` (`wine reg add`) or a `cmd /c set …&&`
launch. Qt6 under Wine+Xvfb (no WM/GPU) often paints the main window BLACK, but
top-level *dialogs* (incl. the success/flag MessageBox) still render — so a
runtime flag can be read from the dialog if you can drive input; if you can't
(keypad won't render, input is synthetic-ignored), recover the input instead
(see the VM recipe) rather than fighting the GUI.

## Gotchas that mislead recon
- **A function count ≈ the import count on a native PE64 is a lie.** A
  `/INCREMENTAL`-linked MSVC binary routes calls through an Incremental Link
  Table of `jmp` thunks that defeats a disassembler's call-graph walk (it
  reports ~112 when there are thousands). Chimera cross-checks `.pdata`'s
  RUNTIME_FUNCTION table and backfills; `analyze` warns when this happens.
  Resolve each `call`/`jmp` through its ILT thunk before trusting an edge, and
  a capstone disasm fallback (`[disasm]` extra) reads functions r2 can't.
- **`native` in the framework line reads as C/C++ but may not be** — chimera
  now fingerprints the VB6/twinBASIC family, **Go** (framework `go`, via
  go.buildinfo/pclntab), and **.NET NativeAOT** (framework `dotnet-aot`, via the
  `.managed`+`hydrated` sections — native, no IL, expect a managed crypto stack
  like BouncyCastle); watch for the ones still unlabelled (Delphi, Rust, Nim).
- **A ".NET" DLL/EXE may be MIXED-MODE (C++/CLI) — the real logic is native.**
  If the COR20 header's IL_ONLY flag is clear (kernel32 imports next to mscoree,
  a native entry point), `EntryPointToken` is an RVA to native code (a native
  DllMain), invisible to dnSpy/ILSpy. chimera labels this framework `dotnet-mixed`,
  reports `dotnet_native_entry_rva`, and runs BOTH native deep analysis (Ghidra/
  FLOSS) AND ILSpy — so decompile the native entry, don't stop at the managed
  metadata. (A named-pipe/socket "server" the managed side talks to is often the
  native half; the password/secret is usually visible in plaintext at the runtime
  `lstrcmpA`/`memcmp` if you'd rather catch it dynamically than reverse the check.)
- **A ".NET" assembly may be CIL-OBFUSCATED — ILSpy/dnSpy output is PARTIAL, not
  the whole program.** A method-body-encryption protector stores INVALID CIL in
  the real methods; at runtime the invalid body throws `InvalidProgramException`,
  a readable stub catches exactly that, recovers the faulty method's token from
  the exception's `StackTrace`, decrypts the real CIL (often RC4/XOR'd, sometimes
  in a non-standard PE section named after a method hash) and rebuilds it as a
  `DynamicMethod` (`DynamicILInfo.SetCode`). The decompiler silently shows only
  the ~half of methods with valid CIL — so DON'T trust a clean-looking managed
  decompile. `detect_protections` now reports `dotnet_obfuscation` when it sees
  this signature; recover the real bodies per-sample (AsmResolver/dnlib) or
  dynamically (run it and dump the reconstructed body), and decrypt encrypted
  bodies from the high-entropy sections with `decrypt_blob`. Full deobfuscation
  is bespoke per obfuscator — the intended solve is often to drive the sample
  and let it decrypt the final payload itself.
- **A UEFI firmware image** (OVMF/BIOS/SPI flash — a `_FVH` volume, e.g. a
  bootkit or a boot-stage CTF) is NOT an ELF: `analyze` now detects it and points
  to `fw_extract` (MCP) / `chimera fw-extract`, which carves the firmware volumes
  and lists the FFS PE/TE modules by GUID + UI-name (spot the implant among the
  stock DXEs), extracting each as a normal .efi PE to analyze. To then RUN the
  firmware, `qemu_boot` (MCP) / `chimera qemu-boot` boots it headless under QEMU
  and captures the console — the firmware analogue of run_under_wine — driving an
  interactive EFI/DOS shell via `input_lines` (confined: no net, disk
  copy-on-write). Some flag material appears ONLY at runtime (a boot-stage ransom
  note, a segment the firmware prints via the shell), which static carving misses.
- **A section at ~random entropy over a large fraction of the file** is the
  likely encrypted/compressed payload — chimera surfaces it in the summary.
- **Native desktop binary (PE .exe/.dll/.sys or ELF)? Load the `desktop-re`
  skill** for the native static→dynamic flow + the PE-vs-ELF specifics
  (ILT/.pdata, PLT/GOT, TLS/ctors, .NET/Go/Rust). **Mobile app (APK/AAB/IPA)?
  Load the `mobile-re` skill** (fingerprint→
  decompile→manifest→SSL-pin/root bypass→API), and spawn the `mobile-recon`
  agent for the breadth-first triage. **Cross-platform mobile frameworks have
  dedicated tools** — don't try to read Dart AOT or Hermes bytecode as plain
  native/JS. **Flutter**: `chimera
  flutter-extract` (static B(l)utter — Dart classes/methods) and `chimera
  flutter-patch` (reFlutter — repackage for traffic MITM, since Flutter ignores
  the system proxy + bundles its own CA, or dump Dart code offsets). **React
  Native**: `analyze` auto-detects the bundle and runs `hermes-decompile`
  (Hermes bytecode) or webcrack (plain-JSC minified bundle) + source-map
  recovery. **Standalone obfuscated .js/.html** (a web CTF page, a malicious
  dropper's inline script — NOT a mobile bundle; `analyze` mis-sniffs HTML as a
  binary): `js_deobf` (MCP) / `chimera js-deobf` follows the web module graph
  from the entry — inline `<script>`s PLUS every local external `<script src>` /
  ES-imported file (remote URLs + bare npm pkgs skipped, network off) — runs
  webcrack (unflatten/unminify/inline the string array), and line-splits the
  result so a multi-MB one-liner is greppable — needs node+webcrack. When the
  secret is an element of a constant array literal picked by a hardcoded index
  (the "indexed table → flag" pattern), pass `resolve="NAME[IDX]"` to read that
  element STATICALLY (no node, no eval) instead of hand-reading the array.
  **A huge native binary that just "asks for a flag" may be a whole JS/Python
  app frozen into one executable** — don't Ghidra-decompile the runtime.
  Fingerprint the freezer and carve the source back out first: `node_extract`
  (MCP) / `chimera node-extract` recovers the embedded JS from a **nexe / Node
  SEA / pkg** binary (appended `<nexe~~sentinel>` bundle, or an injected
  `NODE_SEA_BLOB`) — and also unpacks an **Electron `app.asar`** (point it at the
  asar under `resources/`, not the launcher .exe: the app's real JS/HTML lives in
  the asar, the .exe is just the runtime). `pyextract` does the same for
  **PyInstaller**. Then run `js-deobf` / `py_unwrap` on the recovered code — the
  flag logic is there, not in the native layer.
  **Others**: `rust-decompile`, `vmp-devirt` (VMProtect).
- **R8/ProGuard-obfuscated Android**: `a.b.c` class names aren't a dead end —
  Kotlin `@Metadata`/`@DebugMetadata` annotations survive R8 and carry the
  original fully-qualified names, so an obfuscated→real map is recoverable
  (near-100% on `*Repository`/`*ViewModel`/`*UseCase`). Fingerprint the HTTP
  stack (Retrofit/OkHttp/Ktor/Apollo) and DI (Koin/Hilt) early, then trace
  UI → ViewModel → repository → network rather than grepping for endpoints.

## Anti-patterns
- **Dead-end circuit breaker (model, not input, is usually the bug).** When a
  hand-derived transform (a cipher, a hash, a decode loop) produces garbage
  across *multiple* plausible inputs, suspect the MODEL before the inputs — stop
  generating more input guesses. Re-derive the transform from ground truth: the
  live `get_function` disassembly, or a single input→output pair from
  `emulate_function` (esp. with `input_buffers`) / `run_with_breakpoints` /
  `x64dbg` on the real routine. One ground-truth pair catches an off-by-one that
  hours of key-guessing never will. Set an **attempt budget**: after a few failed
  tries on ONE hypothesis, switch to ground-truth verification instead of more
  variants. And **never trust a compacted/summarized "validated" model** — a
  "byte-exact validated" claim carried across a context boundary must be
  re-verified against the binary before you build on it (a real time-sink: a
  remembered PRGA step of 19 was actually 18 — 19 was a different constant's
  length — and corrupted every output). `emulate_function` is the cheap "validate
  my hand model" oracle, not just a blind solver.
- Running `analyze` (slow, Ghidra-heavy) before cheap detection has told you
  it's even the right instrument — a source-provided or bytecode target may
  need no disassembly at all (see the `python-bytecode` skill).
- Drilling before the mindset call. Depth without a named path burns tokens.
- Pulling full strings/disassembly into main context instead of a subagent.
- Hand-tracing a huge generated validator when an oracle would answer it, OR
  grinding a dynamic oracle that doesn't exist — the `dynamic-analysis` skill
  is the decision guide.
- **For a network+RE target (binary + pcap): decrypt the CAPTURE statically
  first — don't chase a runtime key.** The intended solve is usually to reverse
  the protocol/key derivation from the binary and decrypt the recorded traffic
  offline. The traffic often *leaks the very inputs the key depends on*: a token
  or header in the capture can be a reversible encoding of the environment
  (time / user / hostname) that the key is derived from — recover those by
  inverting it, no execution needed. Trying to run the sample to dump the key
  frequently FAILS (it depends on time/user/host/peer that differ on replay, so
  it exits or crashes before the crypto) and burns huge effort. Reach for the
  dynamic key-grab (Wine + `bp-dump`) only after confirming the key genuinely
  can't be derived from the binary + capture. When the key derives from a small
  factor (an RNG seed, a counter), BRUTE it against a known-plaintext ciphertext
  in the capture (e.g. a fixed handshake word) — derive key per candidate, decrypt,
  compare. Once you have the key, `decrypt_blob` (MCP) / `chimera decrypt --algo
  rc4|xor|chacha20|salsa20` is the cipher step (RC4/XOR + the ChaCha20/Salsa20
  stream ciphers — recognisable by the `expand 32-byte k` constant, and taking a
  `nonce` + optional `counter`; decodes input raw/hex/base64 and the key
  raw/hex/**utf16le** — utf16le covers a hex-digest key taken as wide chars).
  Note the plaintext may itself be UTF-16LE.
- **A file-encryptor whose key is RSA-wrapped: recover it with `rsa_recover`
  (MCP) / `chimera rsa-solve`, don't hand-roll `pow()`.** Given N/e/c (+ optional
  d or p,q) it decrypts, and with only N/e/c it computes m = c^e mod N — which
  RETURNS THE PLAINTEXT when the encryptor "encrypted" with the private exponent
  (a classic bug: writing the modinv back over the public exponent, so the stored
  value is m^d and raising it to e inverts it with no private key). `factor=true`
  runs Fermat for close primes. Mind endianness — a recovered symmetric key is
  often little-endian; feed those bytes (key + nonce) to `decrypt_blob`. The
  cleanest finish is often to let the ORIGINAL binary decrypt: rename so it
  processes the file, breakpoint the symmetric-decrypt call, patch in the
  recovered key (it doubles as its own decryptor for a stream cipher).
