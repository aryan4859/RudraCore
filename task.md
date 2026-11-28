# Bhairav OS — remaining tasks

Continuation of the "full fledged OS" effort. Written 2026-11-28, after three
completed milestones. Each task below is meant to be self-contained enough to
start from a fresh context: it says the goal, the approach, the files to touch,
how to test, and the gotchas found so far.

## What's already done (don't redo)

| Milestone | Commit | Proof |
|---|---|---|
| USB input: xHCI driver + HID boot keyboards/mice, hot-plug | `26df030` | BIOS + UEFI, ±VT-d; `USB=xhci make shot` (doubled keystrokes = success) |
| TLS 1.2: RFC 5246, ECDHE X25519 + P-256, AES-128-GCM, RSA/ECDSA verified | `20868a2` | 18/18 `make tls-negative`; live `tls-v1-2.badssl.com` at every boot |
| Progressive JPEG: full ITU-T T.81 annex G | `3000f67` | Pixel-exact vs ImageMagick in `sh scripts/image-test.sh` |

Also already in the tree from earlier work (verified by exploration, don't redo):
HTTPS certificate verification to Mozilla roots, NVMe driver, SMP up to 16 CPUs
(behind one big kernel lock), signed packages + verified boot, VT-d interrupt
remapping, ACPI battery/thermal/throttling, threads/futexes/TLS, demand paging.

## Build and test (the working commands)

Everything runs in Docker on Windows:

```powershell
docker run --rm -v "C:\Users\Ajay Shrestha\RudraCore:/src" -w /src bhairav-toolchain sh -c "make -j8"
docker run --rm -v "C:\Users\Ajay Shrestha\RudraCore:/src" -w /src bhairav-toolchain sh -c "make shot WAIT=12"
```

- `make shot` = headless boot, all self-tests (expect: perf 21/21, thread 25/25,
  harden 53/53, fs/net/tls checks, zero `FAILED` lines in build/serial.log).
- Useful knobs (README "Testing options" has the full list):
  `USB=xhci` (USB keyboard+mouse), `IOMMU=1`, `FIRMWARE=uefi`, `SMP=4`,
  `KEYS="h i ret"`, `MONITOR="mouse_move ...; mouse_button 1; mouse_button 0"`,
  `STEP=0.3`.
- **UEFI shots need `WAIT=20` or more**, or ShoolLoader's boot-attempt counter
  is left behind: OVMF (with `-bios`) keeps UEFI variables in a `NvVars` file on
  the FAT disk, which persists across QEMU runs, and the next boot lands in
  safe mode. Delete it with `mdel -i disk.img ::/NVVARS` if that happens.
  QEMU 8.2 (the toolchain's) has NO `ps2-kbd=off` machine option — don't try.
- `make tls-negative` — the hostile-TLS gate (18 scenarios).
- `sh scripts/image-test.sh` — image decoders vs ImageMagick, pixel by pixel.
- The `qemu-system-x86_64` in the toolchain is 8.2.2.

## Tasks, in priority order

### 1. WebP (lossy VP8 first)

**Goal:** `Kapala::Image` decodes WebP so web pictures in that format render.

**Scope decision made:** lossy WebP = a VP8 *intra-only* frame decoder
(keyframe only, no inter prediction). That's the common web case and the
reasonable first step. Lossless WebP (VP8L) and the ALPH chunk come after, if
at all.

- **Approach:** a new `decodeWebp()` in `userspace/kapalaframe/src/image.cpp`
  (or a new file `image-webp.cpp` if image.cpp gets too long — then add it to
  the Makefile's source discovery, which globs kapalaframe/src).
  - RIFF parse: `WEBP` container; `VP8 ` chunk = lossy frame; `VP8L` = lossless
    (refuse for now); `ALPH` = alpha (refuse for now); `VP8X` = extended
    (refuse unless it only wraps the above).
  - VP8 keyframe decode: boolean arithmetic decoder (the LPS/MPS probability
    model with 8x8-probability updates), frame header (dimensions from the
    "key frame code" — the 3-byte start code then 14-bit width/height),
    per-macroblock: segment features (skip, quant), intra modes
    (16x16 B/V/H/TM prediction, 4x4 sub-modes, chroma 8x8 modes), residual
    decoding with the per-token probability trees, dequant + inverse 4x4
    DCT/WHT, reconstruction with clamping, then the simple loop filter.
  - Reference: libwebp's `dec/` (the tree reader, token tables, and the
    bool decoder in `dec/tree.c`/`dec/bool_decoder.h` are the parts to mirror);
    the VP8 bitstream spec (RFC 6386) for the frame/mode header layout.
  - Keep the decoder memory-bounded like the others (maxPixels check).
- **Test:** extend `scripts/image-test.sh`: `convert source.webp` exists in
  ImageMagick — generate lossy WebP at a few qualities and compare (tolerance
  like JPEG, ~6). The harness compiles image.cpp on the host, so iteration is
  fast: `clang++ scripts/image-test.cpp userspace/kapalaframe/src/image.cpp`.
- **Gotcha from today:** host-side comparison caught every decoder bug —
  trust it, and instrument via a temporary print-injected copy when stuck
  (see `build/make-dbg-image.py`, gitignored, if it's still around).
- **Size:** ~1500-2000 lines. A full session.

### 2. Loading programs from disk

**Goal:** run an ELF from the Bhairav FAT32 disk, not just from the boot image.

- **What exists:** `SYS_SPAWN_IMAGE` loads a program from an ELF in shared
  memory; installed apps (`/apps/<id>/`, .bpk) already run from disk. What's
  missing is the *user-visible* path for a plain ELF on the data disk.
- **Approach (small, well-defined):**
  - Kapalaframe: a `Files::readFile` helper already exists in spirit
    (`Kapala::Files` reads into a buffer). Read the ELF into shared memory
    (`SYS_MEMORY_CREATE` + map), then `SYS_SPAWN_IMAGE` with the standard
    handle set (shell channel as handle 1, files as 2, net as 3 — the same
    set apps get; `SpawnImage.handles[8]`).
  - Terminal: a `run /notes/hello.elf` command (parses the path, spawns,
    reports the exit or the spawn error). Terminal is
    `userspace/programs/terminal/main.cpp` — it already has a command table.
  - Files app: double-click on a `.elf` → same path (Files already launches
    Notes for text files; follow that pattern).
  - The ELF is still fully validated by the kernel (W^X, limits) — no new
    trust; document that in SECURITY.md.
- **Test:** put a test ELF on the disk at build time
  (`mcopy -o -i disk.img build/user/ipc-test.elf ::/ipc-test.elf`), then
  `KEYS="r u n space ..." make shot` typing the command in a Terminal —
  or extend `harden-test`/a small boot test that does it programmatically
  via the Files protocol. A dedicated `disk-test` program that spawns
  /ipc-test.elf and checks the exit code is the cleanest.
- **Size:** ~200-300 lines. Half a session with tests.

### 3. SMP: fine-grained locking

**Goal:** kernel work scales across CPUs; replace the one big kernel lock.

- **What exists:** `Sched` per-CPU ready queues + idle, IPIs, TLB shootdowns
  with `cpuMask` tracking, a recursive ticket kernel lock taken by
  `InterruptGuard`; `KernelCounters` reports lock contention (34% of
  acquisitions contended during the stress test on 4 CPUs — that's the
  measurement to beat).
- **Approach:** introduce focused locks by subsystem instead of the global
  one, each with its own guard type; keep `InterruptGuard` for the rest.
  Candidates in order of measured contention:
  1. The scheduler's ready queues (per-CPU queue locks + a shared run mask).
  2. The handle table (per-process lock, or split lookup vs mutation).
  3. The PMM free lists (per-NUMA... just one lock, but make it a short
     critical section without interrupts held off).
  4. Channel endpoints (lock per endpoint; the queue push is already tiny).
  5. The kernel heap (arena locks or per-CPU freelists).
  - The danger is the syscall TOCTOU analysis in SECURITY.md §1: today the
    big lock rules out concurrent syscalls on user memory. Any split MUST
    either copy-in user memory under a guard or keep the affected paths
    under a memory guard. That constraint decides which locks can actually
    be split. Read SECURITY.md §21-23 first — they describe the locking
    rules the SMP work created.
- **Test:** `SMP=4 make shot` (all checks at 4 CPUs), then
  `SMP=4 make shot SECURITY_TEST=1`, plus the perf-test numbers: kernel-lock
  contention should drop well below the 34% baseline; keep a 1-CPU gate too.
  perf-test already measures contention — make a threshold part of perf-test
  only if it's stable, otherwise eyeball the serial log.
- **Size:** large, risky, multi-session. Land it in pieces: each split lock
  is its own commit with SMP=4 gates run before moving on.

### 4. TLS 1.0 / 1.1 + session resumption (small, after the above)

- TLS 1.0/1.1: mostly plumbing the existing 1.2 path with the MD5/SHA1 PRF and
  (for 1.0) the per-record explicit IVs for CBC. Only worth it for old
  appliances; decide whether it's still worth doing. Do NOT add CBC suites
  without thinking hard about padding oracles (Lucky13) — that's the reason
  to skip this.
- Session resumption (1.3 PSK, 1.2 session IDs/tickets): real speed win for
  the browser; needs session state caching in `Kapala::Tls`. Medium size.

### 5. Revocation (OCSP or CRLs)

- `docs/SECURITY.md` lists this as open. OCSP stapling (the Certificate
  message carries the server's OCSP response in a 1.3 extension /
  CertificateStatus in 1.2) is the sane subset: verify a stapled response's
  signature and dates; no fetching, no soft-fail debates. ~300 lines.

### 6. Text shaping for Indic scripts (Devanagari, and Arabic RTL)

- The fonts are DejaVu (no Devanagari glyphs!) — this needs a new font with
  Devanagari coverage (`scripts/make-fonts.py` renders with Pillow/FreeType,
  so a font like Noto Sans Devanagari could be added to the atlas), a shaper
  (conjuncts, matras, reordering — a simplified HarfBuzz subset), and Canvas
  text measurement changes. Big and specialized; schedule it after the
  infrastructure items.

### 7. I2C touchpads (needs research on real hardware)

- Most laptops since ~2016 have Synaptics/ELAN I2C-HID touchpads on an Intel
  LPSS I2C controller (PCI 8086:9d60/34e8 class). Needs: an I2C bus driver
  (the LPSS designware-ish IP), the I2C-HID descriptor/protocol, then a
  pointer driver feeding the same input channel as xhci/ps2. Can be tested
  in QEMU? Partially — QEMU has an i2c bus but no I2C-HID touchpad model;
  writing a QEMU device model is possible but is its own project.
  Realistically: write it against the spec (Microsoft's I2C-HID doc is the
  reference) and validate on real hardware, like Wi-Fi below.

### 8. Wi-Fi and Bluetooth — the honest scope

**QEMU has no emulated Wi-Fi adapter at all**, and its Bluetooth USB dongle
emulation was removed in newer QEMU (8.2 still has `usb-bt-dongle` in the
tree, but it needs a host-side Bluetooth daemon and is unmaintained).
Neither can be built *and proven* from this build environment. The honest
options, in order of practicality:

- **Option A (recommended):** pick one common USB dongle per protocol and
  write the driver blind-but-careful, then test with the physical hardware:
  - Wi-Fi: RTL8188EU/8192EU (ubiquitous, well documented, xHCI-compatible,
    and the Linux driver is a readable reference). WPA2 needs AES-CCMP +
  a 4-way handshake supplicant on top of the `net` server — treat
    association + WPA2-PSK as the milestone.
  - Bluetooth: CSR8510 A10 (a plain HCI-over-USB dongle; HCI + L2CAP +
    HID profiles gets keyboards/mice working).
  - Delivery: the dongle is passed to the guest with
    `-device usb-host,vendorid=..,productid=..` (needs the dongle plugged
    into the build machine and QEMU started with privileges), or the image
    is written to a USB stick and booted on the real machine.
  - This needs someone physically at the machine to plug/dongle/verify.
- **Option B:** write a QEMU device model for a Wi-Fi card + a matching
  in-guest driver — a clean-room emulator pair, testable headless, but it
  proves the driver against *our own model of the hardware*, not the
  hardware. A legitimate OS-dev approach (that's how the rest of this tree
  was validated against QEMU's models), but a big project by itself.
- Decide A vs B before touching this task.

### 9. WebP lossless (VP8L) and alpha, if lossy WebP lands first

- VP8L: backward references + color cache + the four transforms — another
  ~1500 lines. ALPH: lossless-compressed alpha plane for lossy frames.

## Small cleanups (fold into the next relevant task)

- `README.md` "How it boots" still says "the kernel tells the two apart by
  the magic number ShoolLoader passes in rdi" — still true; fine.
- The build/ directory holds throwaway debug scripts from the TLS/JPEG work
  (`bisect-tls12.sh`, `ske-verify.py`, `dump-ske.sh`, `dump-scans.py`,
  `make-dbg-image.py`, `dbg-image.cpp`). They're gitignored; keep or delete
  freely — they were the debugging methodology that worked: *reproduce with
  openssl/ImageMagick on the host, capture the exact bytes, verify the
  reconstruction against the reference before suspecting the OS-side code.*
- `tls.h`'s class comment was updated, but `docs/SECURITY.md` §1 table's
  "Concurrency model" paragraph still describes the single-CPU assumption
  with "SMP would invalidate this" — now that SMP exists with the big lock,
  that paragraph deserves a rewrite when the fine-grained locking work
  starts (task 3).
