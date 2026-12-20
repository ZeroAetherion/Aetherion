# Design note: KASLR and a reproducible PCR 8

Status: **implemented (Option A), together with user-space ASLR.** The kernel is a static PIE
linked at `0xffffffff80000000` and loaded by Limine at a random page-aligned slide (`kaslr: yes`);
PCR 8 is measured over the relocation-normalized image and is the same value on every boot, the one
`cargo xtask repro` publishes (see [reproducible-builds.md](../reproducible-builds.md)). The
section [As implemented](#as-implemented) says where each piece lives and where it differs from
the proposal below; [User-space ASLR](#user-space-aslr) describes the Ring-3 side. The note ends
with the kernel-pointer audit, which KASLR depends on.

## The conflict

PCR 8 measures the kernel image as loaded: `SHA-256(__text_start..__rodata_end)` in a template
(`ophanim_attest::pcr::kernel_pcr`). With a fixed load address, the loaded bytes are the ELF's
`PT_LOAD` bytes, so a verifier can compute PCR 8 from a release build.

KASLR means a position-independent kernel. The bootloader picks a slide and applies the
`R_X86_64_RELATIVE` relocations: every 8-byte slot holding an absolute kernel address (vtables, fn
pointer tables, the GOT, `&'static` data in rodata) gets `link value + slide`. The measured bytes
then depend on the slide, so PCR 8 changes on every boot and nobody can publish its value.

PCR 8 must stay a function of the **build alone**, while the measurement still binds **exactly the
bytes that run**.

## Options

**A. Measure the relocation-normalized image (recommended).** The kernel hashes its loaded
text+rodata, but at each relocation slot inside the range it hashes `loaded value - slide`
instead of the loaded value. Linking with `--apply-dynamic-relocs` writes the link-time value
into each slot of the file. That makes the normalized image equal to the ELF's `PT_LOAD` bytes,
which is what `xtask` already reads. So PCR 8 keeps its definition, its event description and its
published value, and verifiers change nothing.

**B. Measure the kernel file.** Limine hands over the kernel file (`boot::BootMedium` already uses
the Executable File request). Hash the file, and separately check that the loaded image equals the
file's segments relocated by the slide (refuse to boot, or record a PCR 10 invariant, if not). This
is just as strong, but it changes PCR 8's definition: the file includes DWARF and symbols, so any
change to the debug information moves PCR 8. It also needs the whole file mapped and compared.

**C. Measure the slid image, and the slide.** Rejected. The log must be replayable, so it would
have to carry the slide, and the log reaches Ring 3 with every quote (`/dev/aetherion-attest`).
Even without the log, PCR 8 would take one of a few thousand values per build, and brute-forcing
those reveals the slide. Its values could not be published either.

**D. Randomize only kernel data, not the image.** Aetherion builds its own kernel half
(`init_kernel_space`), so it can place the dynamic window (slot 448), the heap (449), thread
stacks (450) and the offsets inside them at random without touching any measured byte. This
needs no build change, no loader support and no change to measured boot. It is a sensible first
step on its own, and it complements A.

## Option A in detail

(The proposal as it was decided. What was built: [As implemented](#as-implemented).)

Build:
- `relocation-model=pie` (the default for `x86_64-unknown-none` is static-PIE with
  `code-model=kernel`; Aetherion overrides it today), linked `-pie` with
  `--apply-dynamic-relocs` and `-z text` (no text relocations).
- `.rela.dyn` (and `.dynamic`) placed **inside** `__text_end..__rodata_end`. The relocation table
  is then itself measured: a loader cannot add slots to hide a patch.
- `xtask verify_elf` changes from "entry in the top 2 GiB" to "`ET_DYN`, linked at
  `0xffffffff80000000`, only `R_X86_64_RELATIVE` relocations, every target inside the image, the
  table sorted by offset". `check_selftest`'s PCR 8 comparison and `repro` keep working unchanged.
- A rule change in CLAUDE.md rule 3. It is an explicit design decision.

Boot (frame, mechanism only):
- Limine applies the relocations and picks the slide (its `kaslr` option applies to relocatable
  executables). The frame derives `slide = actual __text_start - linked __text_start`. The
  linked value is a constant baked into rodata, read before relocation could change it. The frame
  checks the slide: page-aligned, the whole image inside the top 2 GiB `code-model=kernel` needs,
  and in agreement with Limine's Executable Address response.
- A new read-only view, `paging::kernel_relocations() -> &'static [Rela]` (the `.rela.dyn` range,
  inside the r-- rodata mapping, so it is listed in the frame reference allowlist as RAM), next to
  `kernel_image()`.
- No other frame code needs the slide. Every kernel mapping is already built from linker symbols
  and the Executable Address response, never from the link constant. The places that do assume the
  link address are xtask's `verify_elf`, `stack-check`'s symbol reading (static, unaffected) and
  the crash-dump symbolization below.

Measurement (safe code, `attest::init`):
- Stream the image page by page through one 4 KiB buffer: copy the page, subtract the slide at each
  relocation slot that falls in it (the sorted table is walked once), then feed the page to
  SHA-256. A slot that straddles a page boundary is handled by carrying 8 bytes over. A relocation
  that is not `RELATIVE`, or whose slot lies outside the image, refuses to boot before
  anything is measured.
- The slide itself is never logged, quoted or measured.

**Why this still binds the running bytes.** Every byte outside a relocation slot is measured as it
is. A slot is measured as `loaded - slide`, and the digest matches only if
`loaded = link value + slide`, i.e. the correct relocation. The set of slots comes from
`.rela.dyn`, which is itself in the measured range. So the measured digest and the slide together
determine the loaded image exactly. What the measurement does not prove is that the slide was
random. A hostile loader can choose it, but such a loader is outside the trust boundary of every
measured-boot design.

Tests (when it lands): a self-test case boots the same release image twice and requires two
different slides, the same PCR 8 both times, and that value equal to xtask's from the ELF, which
the existing `check_selftest` comparison already does. Host tests cover the normalizer: slots
across page boundaries, an unsorted table, a slot outside the image, a non-`RELATIVE` type.

## As implemented

Build:
- `.cargo/config.toml`: `relocation-model=pie` (`code-model=kernel` kept). `aetherion-kernel/build.rs`
  links `-pie --apply-dynamic-relocs -z text -z norelro`. `linker.ld` puts `.data.rel.ro` into
  `.rodata`, then `.rela.dyn` (between `__rela_start` and `__rela_end`), `.dynamic` (with a
  `PT_DYNAMIC` header), `.dynsym`, `.dynstr` and the hash sections, all before `__rodata_end`: the
  relocation table and everything a loader reads are measured, and read-only once Aetherion's own
  tables are live. The GOT stays in rodata (r--) as before.
- `xtask` (`repro::verify_kernel`, run by every `build`): `ET_DYN`; linked at
  `0xffffffff80000000`; the section symbols in order; the entry inside text; `PT_DYNAMIC`'s
  `DT_RELA` / `DT_RELASZ` / `DT_RELAENT` naming exactly `__rela_start..__rela_end` and no second
  table (`DT_REL`, `DT_JMPREL`, `DT_RELR`); the table non-empty and accepted by the same normalizer
  the kernel runs (`LoadedImage { slide: 0 }.digest()` must equal SHA-256 of the file's image: only
  `R_X86_64_RELATIVE` with symbol 0, sorted, non-overlapping, inside the image, every slot holding
  its addend); no relocation in text.
- `boot/limine.conf`: `kaslr: yes`. Limine draws the slide from its own generator (seeded from
  RDSEED / RDRAND where the CPU has them, and the TSC) as `rand32 & 0x3ffff000`: page aligned,
  below 1 GiB, 18 bits. With no hardware entropy the slide is still applied but is weaker; a slide
  of 0 is valid.

Boot (frame, mechanism only; no new `unsafe` site):
- `paging::KERNEL_LINK_BASE`, `paging::kernel_slide()` (= loaded `__kernel_start` minus the link
  base) and `paging::slide_ok`. `init_kernel_space` refuses a slide that is not page aligned, that
  takes the image out of the top 2 GiB, or that disagrees with Limine's Executable Address response
  (`boot::limine::executable_virtual_base`).
- `paging::kernel_image()` returns a `KernelImage`: the `'static` text+rodata view (the one
  allowlisted reference site, as before), its link-time start and bounds, the slide, and the
  relocation table as a **safe subslice of that view** (the proposal's separate
  `kernel_relocations()` view was not needed).

Measurement (safe code): `ophanim_attest::pcr::LoadedImage::digest` streams SHA-256 over the view,
feeding each measured relocation slot as `loaded - slide`. It refuses (`RelocError`) a table that is
not a whole number of entries, a non-`RELATIVE` type, an unsorted or overlapping slot, a slot
outside the image or straddling the measured range, and a slot whose normalized value is not its
addend (`Misapplied`: a wrongly relocated or patched image). `attest::init` panics ("kernel image
cannot be measured") rather than extend PCR 8 with anything else. The slide is never logged,
quoted or measured. `kernel_pcr` (the verifier's function over the ELF bytes) is unchanged, and so
is the published value.

Diagnostics: the fatal trap dump prints `kernel offset <slide> from 0xffffffff80000000` once (as
Linux's `Kernel Offset:`), after the raw registers, when the machine stops. The resumable `#BP`
line prints RIP as an offset into the image (`kernel+0x...`). Nothing else prints a kernel virtual
address.

Tests:
- Host (`ophanim-attest`): the normalized digest of one image relocated at 2000 slides is always
  the ELF's; a wrong slide, one flipped slot bit and a patched byte are refused or change the
  digest; malformed tables; slots at page edges; an empty table.
- Host (`seraph-frame`, `xtask`): `slide_ok`; the self-test log scan.
- `cargo xtask selftest kaslr`: the same image booted twice (a third time if the two slides are
  equal). The kernel checks the slide, that the table has entries in the measured range, that the
  normalized digest is the booted PCR 8, that raw and normalized digests differ exactly when the
  slide is not 0, that a wrong slide is `Misapplied`, and that the W^X audit is still 0 W+X / 0 USER.
  xtask requires page-aligned slides below 2^31, at least two different ones, and every boot's
  PCR 8 equal to the one it computes from the ELF. (The slide is printed in this self-test build
  only.)
- **Every** finishing self-test's log is scanned for a 16-digit hexadecimal number in the kernel
  half (`check_selftest` / `kernel_address`; `selftest: ...` lines, which only self-test builds
  print and some of which show mappings on purpose, are left out); every second boot's PCR 8 is compared with the ELF's
  as the first boot's already was.
- `cargo xtask stack-check` reads the PIC build: GOT slots through read-only `PT_LOAD` segments,
  and `movslq (table,index,4); add; jmp *reg` recognized as a jump table rather than an unbounded
  indirect call.

## User-space ASLR

`virtue-linux` (`aslr.rs`): every `execve` (and kernel-started program) draws 48 bytes from the
kernel CSPRNG and builds a `Layout`, Linux's 47-bit one:

| What | Where | Entropy |
|---|---|---|
| PIE / static-PIE base | `DYN_BASE` (0x5555_5555_0000) + r pages, aligned to the image's largest `p_align` | 28 bits |
| `PT_INTERP` interpreter | `INTERP_LOW` (0x7d00_0000_0000) + r pages | 28 bits |
| Stack top | `USER_TOP` (2^47 - 4096) - r pages | 22 bits |
| Initial stack image | up to 8 KiB below the stack top, in 16-byte steps | 9 bits |
| `mmap` base (top-down) | stack top - 8 MiB - 1 GiB - r pages | 28 bits |
| `brk` start | image end + r pages, below 32 MiB | 13 bits |

The windows are disjoint by construction (const assertions), nothing reaches the reserved top
page, and `ET_EXEC` programs load where they were linked. The kernel CSPRNG (`linux::random`) is a
`cherub-crypto` `Drbg` (SHAKE256, ratcheting) seeded from RDRAND and TSC jitter through an
`EntropyPool`, stirred with the attestation DRBG (TPM `GetRandom` when there is a TPM) and reseeded
with a fresh RDRAND word and the TSC before every output; it also feeds `AT_RANDOM` and `getrandom`.

- `personality(2)` (135): `0xffffffff` asks; `PER_LINUX` with or without `ADDR_NO_RANDOMIZE`
  (0x0040000) is accepted, anything else `EINVAL`. The persona is per process, inherited by
  `fork`, kept by `execve`, and with `ADDR_NO_RANDOMIZE` the next `execve` gets the fixed layout
  (`Layout::FIXED`: `DYN_BASE`, `INTERP_BASE`, `MMAP_TOP`, `STACK_TOP`).
  `/proc/sys/kernel/randomize_va_space` reads 2.
- `MAP_32BIT`: the lowest free range in [1 GiB, 2 GiB), `ENOMEM` when there is none, ignored with
  a fixed address (as Linux). Fixed low mappings (WoW64's code below 4 GiB, `0x7ffe0000`) are
  never in a randomized window.
- Checkpoints carry the layout instead of drawing one: areas and pages at their saved addresses,
  the `mmap` base and the persona in the process state (personality `STATE_VERSION` 7). Restore
  and fork-from-checkpoint reproduce every address exactly.
- Tests: host tests (200 `execve`s: alignment, windows, no overlap, below `TASK_SIZE_MAX`, more
  than 190 distinct values of each base; `ADDR_NO_RANDOMIZE`; `MAP_32BIT`; checkpoint restore and
  fork at exact addresses, tampered `mmap` base or persona refused) and `nt-test aslr` in the
  `compat` self-tests (3 runs, zero leaks): five images of one static PIE see five PIE bases, `mmap`
  bases and stacks; `ADDR_NO_RANDOMIZE` gives two identical ones. `musl-dyn` checks that a real
  dynamic PIE and ld-musl land in their windows.

## What KASLR is worth here

KASLR is defence in depth, not a boundary. Two things limit it on Aetherion:

- **No kernel/user page-table split.** Every process root carries the kernel half (supervisor-only),
  so prefetch and TLB timing attacks (Gruss et al. 2016; EntryBleed, CVE-2022-4543; the AMD
  prefetch side channel) can find the image from Ring 3. Moving the kernel half out of user roots
  costs a CR3 switch per entry, and the design would have to weigh that against the gaming
  workloads first.
- **Entropy.** `code-model=kernel` confines the image to the top 2 GiB. Limine slides by pages
  within 1 GiB: 18 bits (the image is mapped with 4 KiB pages, so no 2 MiB alignment is needed).
  Option D's data regions have much more room (whole 512 GiB slots); D is not implemented.

The boundaries that matter are the ones already enforced: unsafe confined to `seraph-frame`, W^X
by construction, SMEP/SMAP/UMIP/NX, IOMMU default deny, and capabilities. KASLR only raises the
cost of an exploit that already has a memory-corruption primitive.

## Kernel-pointer audit (v4.1, revisited with KASLR)

KASLR is worthless if a kernel address reaches a place the attacker can read. The audit covered
every Ring-3-visible surface, the logs, and the CPU itself.

| Surface | Result |
|---|---|
| `/proc` (`cpuinfo`, `meminfo`, `stat`, `uptime`, `loadavg`, `version`, `mounts`, `filesystems`; per-pid `cmdline`, `comm`, `maps`, `stat`, `status`, `fd/*`, `exe`, `cwd`) | No kernel address. `/proc/<pid>/stat` reports `startcode`, `endcode`, `startstack`, `kstkesp`, `kstkeip` and `wchan` as 0. `maps` lists the process's own VMAs. `fd` links are paths, `pipe:[n]`, `anon_inode:[...]` and `memfd:` names, with counters for ids. `status`'s `Agent:` is an agent id. |
| `/sys` (cpu topology and caches, PCI functions, NVMe, DRM, net, input) | No kernel address. PCI nodes have ids, class and revision, and no `resource` (BAR) files. The NVMe serial is gated to writers. |
| dmesg / logs | Since v4.2 the console's lines reach Ring 3 through `/dev/kmsg` and `syslog(2)` (READ on `Object::KernelLog`, writers only), so **the console itself must hold no kernel address**. The three it printed (the HHDM offset, the GDT and IDT bases) were removed in v4.1; with KASLR every finishing self-test's log is scanned for one (see above), and the resumable `#BP` line prints an image offset. Device MMIO and physical RAM addresses stay (physical layout, not the image). Fatal trap and panic dumps print raw registers and the `kernel offset` line: the machine stops there, so no Ring-3 reader runs afterwards. `/dev/console` reads keyboard input; `/dev/aetherion-logs` holds only what Ring 3 wrote. |
| `/dev/aetherion-bus` | Kernel intents answer `i64` values (milliseconds since boot, liveness). Events carry agent ids and intent names. `PR_AETHERION_CAPS LIST` returns capability handles (`slot << 32 \| generation`), which are names, not pointers. |
| `/dev/dri` | `MAP_DUMB` offsets are `buffer id * stride` (fake offsets). Every other ioctl reply holds object ids. Dumb buffers are zeroed shared memory. |
| Lanes (`/dev/nvme-lane`, GPU, `/dev/aetherion-net`) | SQEs and CQEs carry slot indices and data-area offsets, never IOVAs or physical addresses. Receive slots are zeroed before every re-post. |
| `/dev/aetherion-attest`, quotes, measurement log | PCR values, digests, nonces, a boot id, the TSC, counts and invariant statements: no addresses. |
| `/dev/ntsync`, `/dev/input`, ptys, AF_UNIX, eventfd/timerfd, epoll, memfd | Object state and counters only. |
| Signal frames | `REG_CR2` is the user's own fault address. GPRs and the FXSAVE image belong to the user context (the kernel never runs x87/SSE). Every field is written explicitly. |
| auxv, initial stack | User addresses only (`AT_PHDR`, `AT_BASE`, `AT_ENTRY`), plus `AT_RANDOM` bytes (the kernel CSPRNG's). |
| `uname`, `/proc/version`, `sysinfo` | Names, the release string and counters: no address. |
| Fault diagnostics | A Ring-3 fault is a signal (`si_addr`, `REG_CR2`: the user's own address) and a personality log line with the user RIP and address; a kernel-half address a program *chose* to touch is its own value. Ring-3 exceptions never reach the kernel trap dump. |
| CPU instructions | **`SGDT`/`SIDT` returned the per-CPU GDT and IDT addresses (kernel image addresses) to any Ring-3 program.** Fixed in v4.1: `CR4.UMIP` is set wherever CPUID offers it (Zen 2 and later, the 9800X3D included), so `SGDT`/`SIDT`/`SLDT`/`SMSW`/`STR` raise #GP in Ring 3 (SIGSEGV in the Linux personality), checked by the `user` self-test. `RDGSBASE`/`RDFSBASE` stay disabled (`CR4.FSGSBASE` off), `SWAPGS` is privileged, and `RDTSCP`/`RDPID` reveal only a CPU number. |

Follow-ups:
- **UMIP emulation for Windows programs (v4.2 queue).** Linux 5.10+ emulates `SGDT`/`SIDT`/`SMSW`
  for 64-bit processes with fixed dummy values, because Windows games under Wine (anti-VM and
  anti-debug checks) run them. Aetherion now delivers SIGSEGV instead. Emulating it means decoding
  the instruction's memory operand in the personality's fault path.
- **User-space ASLR.** Done: see [User-space ASLR](#user-space-aslr).
- **Option D** (randomized kernel window, heap and stack slots) would add entropy for kernel data
  without touching the image; not implemented.
- **Prefetch/TLB side channels.** See above. They are inherent while the kernel half is mapped in
  every root.
