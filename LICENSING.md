# Licensing

> **Copyright (C) 2026 Bobby "Zero" Spicer and The Aetherion Project Developers.**
>
> The Aetherion kernel is licensed under the GNU General Public License, **version 2 only**
> (`GPL-2.0-only`, not "any later version"), **plus the
> [Syscall, User-Space & Firmware Boundary Exception](#the-syscall-user-space--firmware-boundary-exception)**
> below, an additional permission from the copyright holders. [`LICENSE`](LICENSE) holds the
> verbatim GPL-2.0 text only; this file holds the exception, which applies to the kernel together
> with it. `cherub-crypto`, `ophanim-attest` and everything under `user/` are `MIT OR
> Apache-2.0` instead.
>
> **Limit.** The exception is given by the copyright holders of Aetherion, for their own work. A few
> parts of the kernel are by others, some of them derived from Linux. They are listed under
> [Third-party material](#third-party-material) and keep their own terms; the exception adds no
> permission for them.

Aetherion uses two licenses, split at the same boundary that the kernel enforces in hardware:
everything that runs **inside** the kernel is copyleft, everything **outside** it is yours to
license, as far as Aetherion's copyright holders can say for their own work (see the limit above).
Two library crates that both sides need (the cryptography and the attestation verifier) are
permissive, so applications can link them too.

| What | Where | License |
|------|-------|---------|
| The Aetherion kernel: every workspace crate except the two below, and the build tool | `crates/aetherion-kernel` and the Nine-Choir crates `crates/seraph-*`, `cherub-*`, `ophanim-*`, `dominion-*`, `virtue-*`, `power-*`; `xtask/` | `GPL-2.0-only` + the [Syscall, User-Space & Firmware Boundary Exception](#the-syscall-user-space--firmware-boundary-exception) |
| Shared libraries: cryptography and attestation | `crates/cherub-crypto`, `crates/ophanim-attest` | `MIT OR Apache-2.0`, at your option |
| User-space programs, SDKs, headers and starter templates | `user/` (and future SDK crates outside the kernel) | `MIT OR Apache-2.0`, at your option |
| Third-party material | see [below](#third-party-material) | its own license |

The full texts are in [`LICENSE`](LICENSE) (the verbatim GPL-2.0, which GitHub shows as the
repository's license) and in `LICENSE-MIT` / `LICENSE-APACHE`
next to the permissive code ([`user/`](user/LICENSE-MIT),
[`crates/cherub-crypto/`](crates/cherub-crypto/LICENSE-MIT),
[`crates/ophanim-attest/`](crates/ophanim-attest/LICENSE-MIT)). Contributions are accepted under the
[Developer Certificate of Origin 1.1](DCO) (see [CONTRIBUTING.md](CONTRIBUTING.md)).

> This page is a plain-language summary followed by the exception's legal text. It is not legal
> advice. Where the summary and the legal texts differ, the legal texts govern.

## In plain language

This section says how the copyright holders of Aetherion see it, and what they permit, for their own
work. They cannot speak for the holders of [third-party material](#third-party-material). If that
matters for your product, please ask a lawyer.

**If you write software that runs on Aetherion,** you can license it however you want, including
as closed source. Games, anti-cheat clients, launchers, proprietary user-space drivers and tools
that use Aetherion through its system calls, `/dev` nodes, `dominion-ring` bypass lanes or
`dominion-bus` intents are, in the view of Aetherion's copyright holders, *using* the kernel, not
deriving from it. The exception makes sure that Aetherion's copyright holders do not ask you to put
them under the GPL.

**If you ship devices or products built on Aetherion,** you can sell them, build a commercial
ecosystem on top of them and bundle closed-source device firmware (for example a GPU's GSP
firmware or a NIC's controller firmware) with them, as far as their rights go. The GPL's conditions
apply to the kernel itself. If you pass on its source code, changed or not, keep the copyright and
license notices, pass on the license text and the
[notices of the third-party parts](#third-party-material), and mark the files you changed with the
date. If you pass on the kernel in compiled form, changed or not, its complete corresponding source
code goes along with it under `GPL-2.0-only`, or is offered as section 3 of the GPL allows.
Improvements to the kernel stay open for everyone; your products and applications stay yours.

**If you build against the user-space SDK and templates in `user/`,** they are `MIT OR
Apache-2.0`: copy them, link them, ship them, with no copyleft obligations. Keep their MIT or Apache
notices.

**If you verify Aetherion quotes or signed input in your own software** (an anti-cheat server or
client, a launcher, a game), link `ophanim-attest` and `cherub-crypto` directly: both are `MIT
OR Apache-2.0`. Build `ophanim-attest` with `default-features = false`. Its default `service`
feature is the kernel's `attest.*` intent service, which pulls in the `GPL-2.0-only` crates
`ophanim-agent`, `dominion-bus` and `cherub-cap`; without it, the crate links only permissive code.
The kernel links both crates too, which is fine: it uses them under the MIT option, which combines
cleanly with `GPL-2.0-only` (see [License choices](#license-choices)).

**If you write Wasm extensions or soft-start shims,** they are yours to license as well, as long
as they talk to the kernel only through its sandboxed host-call ABI (see 2(f) below). The
kernel-side runtimes that load and run them (`power-ext`, `virtue-adapt`) stay `GPL-2.0-only`. This
too is said by Aetherion's copyright holders for their own work.

**If you change the kernel itself,** your changes are under `GPL-2.0-only` with the same
exception, like the rest of the kernel. That includes any new code compiled or linked into the
kernel image. Changes to `cherub-crypto` and `ophanim-attest` stay `MIT OR Apache-2.0`, like
those crates.

Only version 2 of the GPL applies, not "any later version".

## The Syscall, User-Space & Firmware Boundary Exception

*Version 1.0. Modeled on the Linux kernel's `Linux-syscall-note`.*

As an additional permission on top of the GNU General Public License,
version 2 (the "GPL"), the copyright holders of the Aetherion kernel grant you the following.

**1. Normal use through the Boundary Interfaces.** A program, library, driver or firmware image
(a "Boundary User") that interacts with the Aetherion kernel only through one or more Boundary
Interfaces is considered normal use of the kernel and is not a "work based on the Program" or a
derived work of the Aetherion kernel under the GPL, whatever its license. This holds even if it
relies on the data formats, constants, structure layouts, schemas or protocol descriptions those
interfaces define, and even if it is distributed together with the kernel.

**2. Boundary Interfaces** are:

- (a) **System calls**: the kernel's system-call and exception entry points as reached from
  Ring 3, including the Linux-personality ABI and the native Win32 entry points
  (`WIN32_IMPORT` / `WIN32_CALL`);
- (b) **Device and file interfaces** exposed to user space, including `/dev/*` nodes (for example
  `/dev/dri/*`, `/dev/ntsync`, `/dev/nvme-lane`, `/dev/aetherion-attest`), `/proc` and `/sys`, and
  files on AetherionFS volumes;
- (c) **IPC interfaces**: `dominion-ring` shared-memory rings and bypass lanes and the `dominion-bus`
  typed intents, schemas and wire formats, when used by code that is not compiled or linked into
  the kernel image;
- (d) **Device firmware interfaces**: the registers, mailboxes, queues, DMA protocols and firmware
  loading mechanisms through which the kernel communicates with firmware running on a device's
  own processor (for example GPU GSP firmware, NVMe, NIC or TPM firmware);
- (e) any other interface that this file, in a future version published by the project,
  explicitly names as a stable boundary;
- (f) **The Wasm host-call ABI**: the documented, capability-gated interface between sandboxed
  WebAssembly modules and the kernel's Wasm runtimes. That is the module format the runtimes
  verify and accept, loading through the `ext.load` and `adapt.install_shim` intents, the
  `aetherion` host-function imports (`log`, `now_ns`, `emit`, `random`, each authorized per call by
  an `ExtHost` capability), the exported entry points (`filter`, `observe`, and a shim's `shim`
  export), the event and argument layouts passed to them, and their results.

**3. Firmware.** Closed-source firmware that runs on a device's own processor, and that the
kernel only loads onto the device or communicates with through interfaces under 2(d), is a
separate work. Shipping it on the same medium, image or device as the Aetherion kernel is aggregation
and does not place it under the GPL, provided the firmware is not compiled or linked into the
kernel image.

**4. Wasm extensions and shims.** A WebAssembly module (a `power-ext` extension, a
`virtue-adapt` soft-start shim, or a shim inside an exported bundle) that interacts with the
kernel solely through the Wasm host-call ABI under 2(f), without linking against, embedding or
modifying kernel code, is a Boundary User under section 1, even though the kernel interprets it
in Ring 0. The runtimes themselves (`power-ext`, `virtue-adapt` and the kernel code that hosts
them) are part of the kernel and remain under the GPL.

**5. What this exception does not cover.** It does not cover the Aetherion kernel itself or
modifications to it, and it does not cover code that is compiled, linked or otherwise combined
into the kernel image (including any `GPL-2.0-only` crate in the kernel's build graph). Such code
remains subject to the GPL. (Wasm modules loaded at run time under section 4 are not combined
into the kernel image. Crates that the project licenses permissively, such as `cherub-crypto`
and `ophanim-attest`, keep their own license wherever they are linked.)

**6. Forks.** If you modify the Aetherion kernel, you may extend this exception to your version,
but you are not obliged to. If you do not wish to, delete this exception from your version.

**7. No other change.** This exception grants permissions only. It does not restrict any right you
have under the GPL, and the GPL's terms are otherwise unchanged.

Cargo manifests declare `license = "GPL-2.0-only"`: SPDX has no identifier for this exception, so
the manifests name the base license and this file supplies the additional permission.

## Third-party material

Material by others keeps its own copyright holders and its own license, wherever it is used. The
additional permission above comes from the copyright holders of the Aetherion kernel; they cannot
give it for code whose rights belong to others.

The project prefers its own implementations and components under permissive licenses. It takes in GPL
code by others only after its origin and license have been checked and recorded, because the
exception cannot cover it. See [CONTRIBUTING.md](CONTRIBUTING.md#code-and-data-from-other-projects).
This does not change the license of anything that is already there.

The tables name what is known. They come from a limited search in December 2026, not from a complete
one. If you find something missing, please open an issue.

The source files name such material too, in words and not with an SPDX tag: in the kernel crates a
tag would name the GPL without the exception (see above).

### In the kernel

| Material | Where | License | Notes |
|----------|-------|---------|-------|
| Rust libraries `core`, `alloc`, `compiler_builtins` | not in this repository: part of the toolchain that `rust-toolchain.toml` pins, linked into the kernel | `MIT OR Apache-2.0`; the parts of `compiler_builtins` that come from LLVM as its own notice says; Unicode tables in `core`: Unicode-3.0 | The source is the toolchain's `rust-src` component. |
| Bring-up of the Realtek RTL8125, derived from the Linux driver `r8169` | `crates/power-net-mesh/src/rtl8125.rs` | `GPL-2.0-only` | Copyright (c) 2002 ShuChen, 2003 - 2007 Francois Romieu, and other Linux contributors. Rewritten in Rust and changed. |
| Keyboard code table, from Linux's `hid_keyboard` (`drivers/hid/hid-input.c`) | `crates/seraph-usb/src/hid.rs` | `GPL-2.0-or-later`, used under version 2 | Copyright (c) 2000-2001 Vojtech Pavlik, 2006-2010 Jiri Kosina. |
| Load average calculation, from Linux's `calc_load` (`include/linux/sched/loadavg.h`) | `crates/ophanim-agent/src/acct.rs` (`LoadAvg::sample`) | `GPL-2.0-only` | The original file names no copyright holder. |
| Selection of the code for floating-point exceptions, from Linux's `fpu__exception_code` (`arch/x86/kernel/fpu/core.c`) | `crates/virtue-linux/src/signals.rs` (`fpe_code`) | `GPL-2.0-only` | Copyright (C) 1994 Linus Torvalds; Gareth Hughes, May 2000. |
| Checks and encoding of `struct user_desc`, following Linux's `tls.c`, `ldt.c` and `desc.h` (`arch/x86`) | `crates/seraph-frame/src/seg.rs` | `GPL-2.0-only` | Copyright (C) 1992 Krishna Balasubramanian and Linus Torvalds, 1999 Ingo Molnar, 2002 Andi Kleen. Listed as a precaution. |
| Two sets of epoll flags and one check, following Linux's `fs/eventpoll.c` | `crates/virtue-linux/src/epoll.rs` | `GPL-2.0-or-later`, used under version 2 | Copyright (C) 2001 to 2009 Davide Libenzi. Listed as a precaution. |
| BLAKE3, adapted from the [reference implementation](https://github.com/BLAKE3-team/BLAKE3) | `crates/cherub-crypto/src/blake3.rs` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | By the BLAKE3 authors. |
| Argon2, partly following the [reference implementation](https://github.com/P-H-C/phc-winner-argon2) | `crates/cherub-crypto/src/argon2.rs` | `CC0-1.0 OR Apache-2.0` | Copyright 2015 Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson and Samuel Neves. |
| Calendar formulas by [Howard Hinnant](https://howardhinnant.github.io/date_algorithms.html) | `crates/seraph-hal/src/rtc.rs`, `xtask/src/main.rs` | public domain | |
| Console font "Terminus BSD Console" (95 glyphs, 8x16), from FreeBSD 14.3.0, `sys/dev/vt/font/vt_font_default.c` | `crates/seraph-hal/src/font.rs` (generated) | BSD-2-Clause | Copyright (C) 2020 Dimitar Toshkov Zhekov. The glyphs are unchanged; only the format is another. The notice is in the file and in [`crates/seraph-hal/FONT-LICENSE`](crates/seraph-hal/FONT-LICENSE). |

### In the images (ISO and USB)

| Material | Where | License | Notes |
|----------|-------|---------|-------|
| Limine bootloader (binary release `v8.x-binary`) | not vendored: `cargo xtask fetch-limine` clones it into `limine/`; its UEFI programs are copied into the ISO and the USB image | BSD-2-Clause (see `limine/LICENSE` after fetching), and the licenses of the parts it contains | Limine contains work by others, among them Flanterm, libfdt, stb_image, Nyu-EFI and cc-runtime. If you distribute an image, pass on Limine's license and the notices of those parts too. Where an Aetherion release contains images, their notices are in its `THIRD-PARTY-NOTICES.txt`. Limine is a separate program on the same medium, not part of the kernel. **Before you distribute an image, check the version:** according to Limine's own change log, versions before 12.9.2 contain code whose license did not fit Limine's. That includes the branch `v8.x-binary`. |

### In the tests

These files are compiled only into test programs, never into the kernel. They are part of the source
code.

| Material | Where | License | Notes |
|----------|-------|---------|-------|
| Simulated audio controller, partly derived from QEMU's `hw/audio/intel-hda.c` | `crates/seraph-audio/src/hda/sim.rs` | GPL version 2 or version 3, used under version 2 | Copyright (C) 2010 Red Hat, Inc., written by Gerd Hoffmann. Rewritten in Rust and changed. |
| Two mouse descriptors, largely as in Linux's `drivers/hid/hid-logitech-dj.c` | `crates/seraph-usb/src/tests_mouse.rs` | `GPL-2.0-only` | Copyright (c) 2011 Logitech. |

### Not distributed with the kernel or the images

| Material | Where | License | Notes |
|----------|-------|---------|-------|
| OVMF (UEFI firmware for QEMU) | provided by the host system, never distributed | BSD-2-Clause-Patent | Used only to boot QEMU. |
| `drm` crate (Smithay) | dependency of `user/linux-test` only, fetched from crates.io | MIT | Not part of the kernel workspace, which has no external dependencies. With it, `rustix` and the other 16 crates.io packages (all under permissive licenses), and the permissive `ophanim-attest` (no `service`) + `cherub-crypto`, a distributed `lxtest` binary contains no `GPL-2.0-only` code. |
| Cryptographic test vectors | `crates/cherub-crypto/testdata/` | generated with OpenSSL 3.5 for interoperability tests | Test data only. |

### License choices

Where a work is offered under several licenses, this is the one the project uses for the kernel and
its releases. It does not limit what the authors offer you.

| Work | Offered under | Used under | Why |
|------|---------------|------------|-----|
| `cherub-crypto`, `ophanim-attest` in the kernel; Rust `core` and `alloc` | `MIT OR Apache-2.0` | MIT | The Free Software Foundation regards Apache-2.0 as incompatible with version 2 of the GPL; MIT is compatible. |
| `compiler_builtins` | as a whole: `MIT AND Apache-2.0 WITH LLVM-exception`. Its original work: `MIT OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception`. Work derived from LLVM's compiler-rt: MIT (before 19 January 2019) or `Apache-2.0 WITH LLVM-exception` (after) | original work: MIT. Derived work: as its origin requires | The kernel of this release contains five routines of the crate (`memcpy`, `memmove`, `memset`, `memcmp`, `__udivti3`); their source states no origin in compiler-rt. The list is checked again for every release. |
| Linux code under `GPL-2.0-or-later`; QEMU code under version 2 or version 3 | version 2 or later; version 2 or 3 | version 2 | The kernel is `GPL-2.0-only`. |
| BLAKE3, Argon2 | see above | CC0-1.0 | Compatible with both licenses of `cherub-crypto` and with the GPL. |
| libfdt (in Limine) | `GPL-2.0-or-later OR BSD-2-Clause` | BSD-2-Clause | It is part of a separate program. |
| stb_image (in Limine) | MIT or public domain | MIT | |

### Earlier versions

Most of these parts are also in earlier versions of Aetherion, whose files do not name every origin.
The table says since when. To the project's knowledge the origins, copyright holders and licenses
named above are also correct for these parts as they stand in the earlier versions, except for the
console font, which was another edition then. This is information for those who use or pass on an
earlier version. It does not change the terms under which any earlier version was published, and it is
not a statement about the legal effect of what the earlier files left out. If you pass on an earlier
version, we ask you to pass on this section with it. The tags themselves stay as they are.

| Part | In the source since |
|------|---------------------|
| BLAKE3 | v3.0.0-roadmap-complete |
| Console font: up to v4.4.0 the glyphs come from Terminus Font under the SIL Open Font License 1.1 (Copyright (c) 2010 and (c) 2019 Dimitar Toshkov Zhekov, Reserved Font Name "Terminus Font"), with a centered tilde; that license is in the `FONT-LICENSE` of those versions | v3.0.0-roadmap-complete |
| RTL8125 (register names and numbering; bring-up taken over step by step since v4.1.0), keyboard codes (complete table since v3.2.0), calendar formulas | v3.1.0 |
| Load average calculation | v3.1.2 |
| Floating-point exception codes | v3.4.0 |
| epoll flag sets | v3.4.2 |
| Mouse descriptors in the tests | v4.0.1 |
| Argon2 | v4.2.0 |
| `struct user_desc` | v4.3.0 |
| Simulated audio controller in the tests | v4.4.0 |

### Source code of releases

From v4.4.1 on, the project publishes, on the page of each release that contains a compiled kernel,
the complete source of that kernel: the tag, and the source of the Rust libraries as a file of its
own. This is how the project meets the GPL's source condition for its own releases; it keeps the
source there as long as the compiled files are offered.

## Contributing

Every contribution is made under the license of the files it touches: `GPL-2.0-only` with the
exception above for the kernel, `MIT OR Apache-2.0` for `cherub-crypto`, `ophanim-attest` and
`user/`. Signing off your commits
(`git commit -s`) certifies the [DCO](DCO). See [CONTRIBUTING.md](CONTRIBUTING.md).
