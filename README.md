# DirtyClone — CVE-2026-43503

**Temporary uid 0 shell from an ordinary Android app — no root, no Magisk, no
LKM, no shared-UID APK, no CVE-2024-34740 and no `CAP_NET_ADMIN`.**

DirtyClone abuses `skb_gro_receive()`: when GRO coalesces frags it never
propagates `SKBFL_SHARED_FRAG`, so a `splice()`d page-cache page is no longer
marked shared. ESP-in-UDP then AES-GCM-decrypts in place into that page. The
app uses the public `IpSecManager` for the SA and the loopback path for GRO, so
the whole primitive runs as `untrusted_app`. The resulting byte-at-a-time write
installs a small syscall relay into `libbase`, which **init** then executes; a
client turns the relay into a `uid 0` shell in `u:r:shell:s0` with the shared-
storage groups needed by Android's FUSE view.

Everything is memory-only: a reboot restores the untouched files on disk.

> This is the DirtyClone chain. It does **not** use the DirtyFrag/CVE-2026-43284
> CBC-ESP writer, DFRoot's kernel module / `vendor_modprobe` / `insmod` hook, or
> any SU manager. SELinux stays enforcing.

---

## Chain

1. **SA without NET_ADMIN.** The app opens a `UdpEncapsulationSocket` and builds
   an `rfc4106(gcm(aes))` transport-mode SA through `IpSecManager` (AEAD via
   `setAuthenticatedEncryption(AUTH_CRYPT_AES_GCM, key, 128)`).
2. **GRO drops the flag.** A ~4 KB ESP-in-UDP datagram is sent over
   `127.0.0.1:<encapPort>`. The ciphertext is a `splice()` of the target file's
   page, so the skb frag references the page cache. GRO coalesces the datagram
   and silently drops `SKBFL_SHARED_FRAG`.
3. **In-place decrypt.** ESP input decrypts with AES-GCM into the page cache.
   The IV is chosen so the first keystream byte equals `current ^ desired`,
   which writes exactly one byte. The 15 bytes that follow in that 16-byte
   window are scrambled — this is inherent to the 1-byte writer.
4. **Relay placement.** To avoid scrambling live code, the relay body is written
   into a dynamically selected **cold cave**. `InitLogging` is preferred; when it
   shares a page with the hook, the writer selects an isolated cold function such
   as `CapturedStdFd::Reset`. Nothing executes the cave while it is half-written.
5. **Activation.** The hot `~LogMessage` entry is replaced with a 4-byte
   `B <cave>` branch. The writer repairs the remainder of the hook page from a
   saved snapshot and verifies both the hook and cave pages before triggering
   init. The cave and hook are kept on separate pages when the target layout
   permits it.
6. **Relay.** `~LogMessage` now lands in the relay core, which checks
   `getuid()==0 && gettid()==1`, binds abstract unix socket `@dfi_init` (also
   the one-shot mutex), forks a worker and services 4 KB request pages:
   syscall number, five arguments, flags, data. Every syscall runs in **init's**
   context. The shell child is assigned `AID_SDCARD_RW` (1015),
   `AID_READPROC` (3009), and `AID_EVERYBODY` (9997) before it transitions to
   `u:r:shell:s0`.
7. **Client.** On arm64, `client/dcshell` (a PIE/ET_DYN binary; Android 10+
   rejects non-PIE executables) speaks the relay protocol and turns relayed
   syscalls into a shell. The ARM32 payload uses the smaller direct listener,
   so its shell is reached with the system `toybox nc` command instead.

### Proof

```
# Termux
$ toybox nc 127.0.0.1 31337
id
uid=0(root) gid=0(root) groups=0(root),1015(sdcard_rw),3009(readproc),9997(everybody) context=u:r:shell:s0

ls -ld /storage/emulated/0
drwxrws--- ... /storage/emulated/0

# the supplied app intentionally exposes the stable shell-domain listener:
# adb shell "printf 'id\n' | toybox nc 127.0.0.1 31337"
uid=0(root) gid=0(root) groups=0(root),1015(sdcard_rw),3009(readproc),9997(everybody) context=u:r:shell:s0
```

App log on success:

```
gro: isolated cave _ZN13CapturedStdFd5ResetEv off=0x1bb60
gro: body written (860 bytes) + page fill (324 bytes, 0 failures)
gro: entry branch 0x1400179c at 0x15cf0
gro: hook tail repair 780 bytes (0 failures)
gro: verify hook=9c170014 body=ffc301d1
gro: cave page integrity mismatches=0 first=0x0
gro: hook page integrity mismatches=0
gro: triggered init; entry LIVE
```

`uid=0` with `context=u:r:shell:s0` is the stable public listener result; the
listener is spawned by the init-side relay after the hook runs in PID 1.

---

## Requirements

* `arm64-v8a` or `armeabi-v7a`, Android 9+ (API 28: `IpSecManager`). The APK
  selects the matching native relay and payload at runtime. The ARM32 port uses
  an ELF32/Thumb-2 parser and `dc_payload_core_arm32.bin` for legacy devices.
  The original arm64 path is verified on the supplied Moto G06 Power running
  Android 15 with kernel `6.6.66-android15-8-g9b6ad5b4b813-ab13433063-4k`,
  SELinux enforcing.
* Kernel vulnerable to **CVE-2026-43503** (GRO `skb_gro_receive` flag loss).
  A kernel with the fix simply does not write.
* `libbase.so` must expose `~LogMessage` (large enough for a 4-byte branch) and
  a cold executable cave at least as large as the relay. The cave selector
  handles `InitLogging` and isolated cold-function fallbacks dynamically.
* The app must be allowed normal UDP sockets. Restricted networking mode,
  per-app network restrictions or a firewall make the send fail with `EPERM`.
* The connected Redmi 9A (`M2006C3LG`, Android 10, `armeabi-v7a`, kernel
  `4.9.190-perf`) installs and selects the ARM32 implementation. Its test run
  reached the live ELF32/Thumb-2 target, but the kernel rejected the crafted
  ESP packets (`XfrmInStateProtoError`) and no page-cache byte changed. The
  relay therefore refuses hook activation; this is a device/kernel-path
  limitation, not an ABI or parser failure.

## Build

```sh
export JAVA_HOME=/path/to/jdk17
./gradlew :app:assembleDebug            # app/build/outputs/apk/debug/app-debug.apk
./client/build.sh                       # client/dcshell (static arm64 client)
./tools/build_payload.sh                # optional: regenerate the relay asset
```

`app/src/main/assets/dc_payload_core.bin` and
`app/src/main/assets/dc_payload_core_arm32.bin` are committed so the APK builds
without an assembler step. `payload_core.S` and `payload_core_arm32.S` are the
respective sources of truth.

## Run

```sh
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.example.dirtyclone/.DirtyCloneActivity   # tap Run exploit

# The app leaves the transient libbase page-cache patch live for this boot.
# Reboot to clear it, then use the shell-domain listener:
adb shell "toybox nc 127.0.0.1 31337"                            # interactive
printf 'id\n' | adb shell "toybox nc 127.0.0.1 31337"              # one command
```

The app waits for `sys.boot_completed` and a thirty-second post-boot settle window
before starting, with a 120-second upper bound, and permits one exploit attempt
per boot. A failed preflight does not consume that attempt. On the verified
Android 15 target, the settled init namespace exposes
the connected `/storage/emulated/0` FUSE view; if media mounting is still in
progress, wait for boot completion and retry after a reboot.
Reboot before trying again after a failed or completed attempt. Orientation
changes are handled without recreating the activity, so the progress log remains
visible while the run is active. During the write it holds a CPU wake lock and
keeps the screen awake.

### Termux (no adb)

After "Run exploit" the shell-domain listener is already up:

```sh
# in Termux
toybox nc 127.0.0.1 31337
# id -> uid=0(root) ... context=u:r:shell:s0
```

The listener is loopback-only. Any app on the device can connect to it while it
is up, so reboot when you are done. The `dcshell --listen` bridge is no longer
needed.

## Restore, cleanup, recovery

* **Restore** (same app session): disabled. In-place bytewise restoration can
  corrupt code that init is executing; reboot is the cleanup boundary.
* **Reboot** always clears everything; the files on disk were never changed.
* Re-running in the same boot is refused; reboot before another attempt.
* If init dies the device reboots (LineageOS reports it as a normal boot) and
  the page cache is cleared. Nothing persists.

## Portability and limits

Portable by design:

* symbol lookup by name (`~LogMessage` for the branch, `InitLogging` for the
  cave), with BTI/PAC landing-pad handling;
* prologue/epilogue generated from the live target (STP/LDP, SUB SP, frame
  pointer) — no hard-coded offsets;
* APEX and `/system` libbase paths;
* the SA comes from `IpSecManager`, so no netlink/XFRM/veth and no
  `CAP_NET_ADMIN`;
* the arm64 client is a small PIE binary that only needs the system linker;
  ARM32 uses the direct `toybox nc` listener from the Thumb-2 payload.

Known limits:

* the cave must be ≥ the relay size and cold; the selector prefers `InitLogging`
  and isolates the cave from the hook page when a suitable fallback exists;
* the 1-byte writer dirties the 15 bytes following each target byte, so the
  relay is placed in a cold function on a separate page when possible and only
  the 4-byte branch touches hot code; the hook-page tail is repaired and
  verified before init is triggered;
* the shared-storage view must be connected in the settled init mount
  namespace; this is true on the verified Moto G06 Power / Android 15 target;
* `uid 0` is in the **init domain**, not a permissive kernel — some SELinux
  denials still apply;
* temporary by design; no persistence.

## Layout

```
app/src/main/cpp/dirtyclone.c      GRO writer, ELF parsing, cave+branch, restore
app/src/main/cpp/payload_core.S    init-side relay (position independent)
app/src/main/cpp/payload_core_arm32.S
                                   Thumb-2 init-side shell payload
app/src/main/cpp/gro_iv_tab.h      CVE-2026-43503 IV table + rfc4106 key
app/src/main/assets/dc_payload_core.bin
app/src/main/assets/dc_payload_core_arm32.bin
client/dcclient.c                  relay client (shell + TCP bridge)
client/dcshell                     prebuilt static arm64 client
engine/cve-2026-43503/             recovered reference probe (veth/XFRM variant)
tools/build_payload.sh             regenerate the relay asset
tools/dirtyclone.sh                push + run the client over adb
```

## Credits

* CVE-2026-43503 PoC (`page-cache-corruption-lpes/gro`) for the GRO primitive.
* DirtyInit for the relay wire protocol and the idea of an init-domain syscall
  relay; `client/dcclient.c` derives from its client.
* DFRoot / DirtyFrag for the orphan-reap trigger.

Use only on devices you own or are authorised to test.
