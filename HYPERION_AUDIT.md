# Oreo — Offset Pipeline, Hyperion Audit, Rebrand Notes

Date: 2026-12-29. Source: `github.com/Orion-Executor` (8 repos: Bootstrapper, Decryptor, Dumper, Emulator, Injector, Module, UI, Website), rebranded to Oreo in this folder.

---

## 1. How the offsets update

| Component | Offsets live in | Update method | Automatic? |
| --- | --- | --- | --- |
| Dumper (Rust) | `Dumper/src/oreo_data.rs`, `oreo_signatures.rs`, `oreo_structs.rs`, `profile.rs`, `hyperion.rs` | Run against a decrypted/loaded `RobloxPlayerBeta.exe`. Resolves RVAs and layout fields with masked byte patterns, semantic instruction matching, xrefs/string anchors, function-prologue validation, and a saved profile cache. Writes `oreo.json`, `offsets.hpp`, `encryptions.hpp`, `structs.hpp`, `fflags.hpp`, `external.hpp`, `hyperion.hpp`, `payload.bin` into `<out>/<version>/` (`main.rs:4338` `write_outputs`). | Semi-auto (tool is automatic, run is manual) |
| Module (C++) | `Module/src/core/roblox/offsets/client.hpp`, `fflags.hpp`; version in `src/core/module_info.hpp` | Copy Dumper output headers into the repo. Current pin: `0.751.0.7511608` / `version-dad5a61e875c45b3`. Runtime `VersionGuard` (`src/core/roblox/version_guard.cpp`) compares the exe FileVersion; override env var `OREO_ALLOW_UNSUPPORTED_CLIENT`. | Manual |
| Injector (C++) | `Injector/src/patches.h` | 124 hardcoded RVAs in 10 patch groups + patch bytes. `Update::RobloxVersion` is declared but never read. No generator script. | Manual (per build, credited to "leaf") |
| Emulator (C++) | `Emulator/include/profile.hpp`, `src/profile.cpp`, `src/resolver.cpp` | GitHub Actions `check-roblox-update.yml` every 2 h: `tools/credoxy_update.py` (Credoxy API, `CREDOXY_API_KEY`, downloads `hyperion.hpp` + `payload.7z`, verifies SHA-256, fetches RobloxApp.zip) -> `make_payload.py` -> `gen_profile_cpp.py` -> tests -> commit -> release. At runtime `resolver.cpp` re-derives image/payload/runtime/struct offsets from live PE + AOB/structural scans. | Fully automatic |
| UI (C++) | `UI/src/oreo_offsets.hpp` | Hand-kept external-reader offsets (FakeDataModel pointer + fixed class field offsets). Was pinned to `0.751.0.7511605` (`version-52ce6b53b208434f`) while the rest of the tree targets `0.751.0.7511608`. Fixed in this session: `FakeDataModelPointer` `0x940D350` -> `0x940F410`, version tag -> `version-dad5a61e875c45b3`. Class offsets verified unchanged against `Dumper/src/external.rs` (ClassDescriptor `0x18`, ChildrenStart `0x70`, LocalPlayer `0x118`, fake->real `0x1F8`, PlaceId `0x1A8`). | Manual |
| Decryptor (C++/Python) | n/a (tooling) | Front end to get the decrypted client image for Dumper: `decrypt_offline.exe` on CDN files, or live `rblx_dumper.exe --kdrv` (needs its kernel driver; research/offset extraction only, not used at runtime). | Manual tool |

### Dumper runbook (new Roblox build)

```powershell
cd Oreo\Dumper
cargo build --release
target\release\oreo_dumper.exe <decrypted RobloxPlayerBeta.exe> <outDir>
```

1. Decrypt the new client (Decryptor or the Emulator Credoxy pipeline).
2. Run the Dumper. It prints resolved RVAs/layouts and writes the output headers.
3. Module: replace `src/core/roblox/offsets/client.hpp` and `fflags.hpp`; bump `ModuleInfo::SupportedClientVersion` and `SupportedClientTag`.
4. Emulator: let the workflow retarget, or run `retarget.ps1 <exe|bin>`.
5. Injector: update the 124 RVAs in `src/patches.h` for the new build by hand (and `Update::RobloxVersion`).
6. UI: update `FakeDataModelPointer` in `src/oreo_offsets.hpp` (verify the other fields against Dumper's `external.hpp`).

Important Injector detail: `write_bytes()` in `Injector/src/memory.cpp` does not check the original bytes at an RVA before writing. If the client updates and `patches.h` is stale, the writes can still "succeed" at wrong addresses. Update the patch table for every client build before injecting.

---

## 2. Hyperion — research notes

Research pass 1 (blog-level):

- `kytech.cloud/blog/byfron-hyperion-roblox-anticheat` (Srx, 1 Mar 2026) — "Byfron and Hyperion: How Roblox Turned a Usermode AC Into a Real Threat"
- `tracexhwidspoofer.com/anti-cheat/byfron` (page updated 29 Dec 2026)

Research pass 2 (deep dive, 2026-12-29): Roblox DevForum announcements, public reverse-engineering repos, and the reversed profile in this repo. All web sources are listed in 2.6.

### 2.1 Timeline and official statements (DevForum / Roblox staff)

| Date | Event | Source |
| --- | --- | --- |
| 2022-10-11 | Roblox announces it acquired Byfron. Stated goals: client-side and server-side anti-cheat, alt account detection, developer tools. | DevForum topic 2018233 "Welcoming Byfron to Roblox" |
| 2023-04-21 | 64-bit Byfron client in A/B test. Roblox staff (MrEakar) confirms the Wine block is intentional, for "security and compatibility concerns". | topic 2305528 |
| 2023-05-03 | Hyperion ships with the 64-bit Windows client; 32-bit UWP client keeps running without it for months. | kytech; topic 2319745 (2023-05-04, "new Hyperion x64 client"); topic 2592103 (2023-09-13, Hyperion rolling out to UWP) |
| 2023-10-27 | "Exploit Prevention Update": Roblox partners with Synapse Softworks (a major exploit maker), mentions a ban wave of hundreds of thousands of players. 783k views, last post 2025-09. | topic 2663101 (Bitdancer) |
| 2024-11-26 | Hyperion blocks RivaTuner Statistics Server / MSI Afterburner from launching. Roblox staff: known incompatibility because RTSS hooks display software; Discord and GeForce overlays stay allowed. | topic 3274953 |
| 2025-09-26 | Security Tactics and Cheat Mitigation docs rewrite ("Never Trust the Client", server-side guidance). | topic 3959613 |
| 2026-10-10 | Crash path writes `HYP*.tmp` memory dumps to `%TEMP%` (Hyperion crash popup; reported with Kaspersky). | topic 4926131 |

Roblox does not publish Hyperion internals. The only official facts are scope (client-side anti-tamper + alt detection) and policy (blocks Wine, blocks display-hooking overlays, ban waves).

### 2.2 First-hand profile (reversed in this repo's Emulator/Dumper)

This is what our own Emulator profile models about the current client (build `0.751.0.7511608` / `version-dad5a61e875c45b3`):

- Hyperion banner in the client image: "Copyright (c) Roblox Corporation. Hyperion anti-tamper technology and the Roblox client are protected under 17 U.S.C. Section 1201..." (0x13D chars, `Emulator/src/services.cpp`).
- Service calls arrive as deliberate access violations (negative fault addresses) handled through a VEH dispatcher. 18 service rules (Acknowledge1–7, Timing1, Notice1, Challenge1, Callbacks1–6, Records1–2) with fixed fault addresses; callbacks must return `0xD3A84AB4` or the rule fails.
- Challenge service: 128-byte challenge blob; response is built from nonce/tag/XOR/hash. Timing service writes 8 timestamps and checks they are plausible. Records service logs detections.
- Hyperion imports include its own scan surface: `kYara`, `kYaraIn`, `kYaraFree`, `kPkt`, `kYaraScan`, `kPktScan`, `kIdJson`, plus identity check (`identity_rva`), main init/call/resume RVAs, kill RVAs, codecvt jump, TLS slots (`Dumper/src/hyperion.rs`). 854 imports total in the current profile.
- Detection kinds the emulator logs (`Emulator/include/detlog.hpp`): Resolve, MemQuery, ProtChange, HandleQuery, ModuleEnum, ProcOpen, ThreadEnum, DebugCheck, TimingProbe, HwidRead, PdataCheck, ServiceStub, ServiceUnknown, PatchApplied/Failed/Reverted, SelfSeen, ChallengeFail, CallbackMiss, TimingImplausible, DebugInfo, StackWalk, EnvAccess, MetaAccess, IdentityCheck, ErrorLeak, RawSyscall.
- After the emulator loads, Hyperion re-hooks `NtOpenMutant` (`Emulator/src/init.cpp:306`), so the emulator must re-apply its stealth after Hyperion init.

### 2.3 Public reverse-engineering findings

- **Code pages are encrypted at rest and decrypted on demand.** `meltedcubes/sebastian` and `allyCLI/Roblox-Client-Decryptor-Dumper` (the same decryptor family our `Decryptor/` comes from) show that Hyperion keeps parts of `.text`/data encrypted in memory and decrypts a page when it is touched. The offline decryptor calls `NtFlushInstructionCache` over each page to trigger the decrypt path page by page. Undecryptable "dead" pages remain. The PE also has misleading section headers (code marked as data, code that only executes in memory), INT3 branch traps, and imports that must be rebuilt into a new section (`.hetalia`). This confirms the "multi-layer packer" description at the code-page level.
- **Violation state is readable from the client image.** `00oven/Roblox-Violation-Reader` (updated for our exact build `version-dad5a61e875c45b3`) finds a Hyperion violation table at RVA `0x11750B6`: selector byte at `+0x7`, 4 slots x 4 bytes at `+0x18`. Value is decoded per byte: `~byte`, then rotate right 6 bits. The same reader reads the Luau violation flags at guard-bit shift 28 (matches our `violation.cpp` guard bits 28..30).
- **How a current public injector gets past Hyperion (Velocity Lite 1.7.3/1.7.4, builds `70bb7966...` / `dd5930ab...`).** Full audit in `ujjal-saha/velocity-reverse-eng`. Pipeline:
  1. Freeze the target with a Job Object: `NtSetInformationJobObject(JobObjectFreezeInformation = 0x12)`.
  2. Find the Hyperion-protected `PAGE_EXECUTE_READ` view named `"BYF"`, copy it, back it with a `"JUSTMAGIC_"` file, `NtUnmapViewOfSection`, recreate as `SEC_COMMIT | PAGE_EXECUTE_WRITECOPY` via `NtCreateSection`, map it back at the same base, set `PAGE_EXECUTE_READ`.
  3. Patch the client: 10 fixed RVAs plus `133`/`125` Jcc patches, `16` NOPs, `2` `xor eax,eax`. Long Jcc (`0F 8x`) becomes `90 E9` (nop + jmp rel32); short Jcc (`7x`) becomes `EB` (jmp short).
  4. Follow the `NtCreateSection` inline hook detour and overwrite 2 bytes at the detour target with `EB E8` (`jmp -0x18`) so Hyperion's section hook stops blocking. Left in place.
  5. Inject with PoolParty variant 7: remote RW page, `TP_DIRECT` struct with callback in an existing code cave, fire `ZwSetIoCompletion` so a Roblox worker-factory thread runs a LoadLibraryA stub. Leaves a Telemetry vtable hook active.
  This is the same technique family as our Injector (`nt_section_block`, `remap_patch`, `jmp_short_eb`, `nop_6bytes`, shuffled apply, thread suspend). Public tools now patch ~120–150 jump sites per build, so our 124-RVA table is in line with the state of the art.
- **Other projects:** `Frivolus/Lunar` (French) plans to snapshot `.text` pages, hook `VirtualProtect`, and explicitly notes injection must happen before Hyperion init because restoring hashes afterwards is too late; it does not use a kernel driver or `CreateRemoteThread`; its Hyperion module is still stubs. `sigma6767asd123/hyperionemu` is another emulator of the same design as ours for an older build `version-cec3ad5889b447cf`. `SaintyzRE/HyperionInjector` is a plain manual mapper using thread hijack; its README notes memory is not whitelisted by Hyperion. `infamouskoala/roblox-disabler` is a placeholder (a printf), not a real tool.
- **Still true from pass 1:** Hyperion is user-mode (ring 3, no persistent kernel driver as of mid-2026), uses code virtualization with per-build shuffled opcode tables, anti-debug timing traps, a reversing-tool blocklist, integrity hashing, environment telemetry (version, packer state, HWID, driver list, monitor EDID, memory-device serials, SMBIOS UUID), `NtQuerySystemInformation` enumeration and YARA-style in-process scans. External read-only (DMA/kernel) is the only architecture outside in-process detection; in-process always means risk.

### 2.4 What this means for Oreo

| Finding | Impact on Oreo | Action |
| --- | --- | --- |
| Hyperion violation table at RVA `0x11750B6` (current build) | Our detection-surface table does not list it. It is an integrity/telemetry record inside the client image. | Do not patch blindly. Optional: read-only check after injection to see if Hyperion recorded anything. RVA changes per build. |
| Page-demand decryption and `BYF` section remap | Our Injector already remaps `.byfron` and patches `nt_section_block` / `jmp_short_eb` / `nop_6bytes` (124 RVAs). | Keep manual per-build update of `patches.h`. |
| Overlay/display hooks are blocked (RTSS) | External overlays and D3D hooks are a hard block. | Oreo uses an in-game UI (ImGui in the DLL), so no external overlay hook is added. |
| Hooks must survive Hyperion init (`NtOpenMutant` re-hook) | Any stealth hook installed before Hyperion init must be re-applied. | Already handled by the emulator init order; recheck per build. |
| Public injectors leave hooks behind (NtCreateSection `EB E8`, Telemetry vtable) | Those are fingerprints. | Our Injector does not leave the NtCreateSection hook; verify patches are clean after build update. |

Gap: no live test. Everything in 2.2–2.3 is from source reading and public writeups. The violation-table check and the new CV/offsets are untested against a running client.

### 2.5 Sources

- DevForum: `https://devforum.roblox.com/t/2018233` (Welcoming Byfron), `/t/2305528` (Wine blocked), `/t/2319745` (Hyperion memory usage), `/t/2592103` (32-bit UWP), `/t/2663101` (Exploit Prevention Update / Synapse), `/t/3274953` (RTSS blocked), `/t/3959613` (security docs), `/t/4926131` (`HYP*.tmp` crash dumps), `/t/3560554` (developer-side injection detection)
- GitHub: `meltedcubes/sebastian`, `allyCLI/Roblox-Client-Decryptor-Dumper`, `ujjal-saha/velocity-reverse-eng`, `00oven/Roblox-Violation-Reader`, `papernikky/Luau-Violation-Reader`, `Frivolus/Lunar`, `sigma6767asd123/hyperionemu`, `SaintyzRE/HyperionInjector`, `infamouskoala/roblox-disabler`, `RoRvzzz/RoRvzzzWare-Proton`, `Aureliustics/Suspend-Roblox-Threads`
- Blog: `kytech.cloud/blog/byfron-hyperion-roblox-anticheat`, `tracexhwidspoofer.com/anti-cheat/byfron`
- Local saved copies: `research/velocity.md`, `research/topic_*.json`, `research/repos/sebastian_main.cpp`, `research/repos/hyp_inject.cpp`, `kytech_hyperion.txt`

---

## 3. What in this code is a Hyperion detection surface

| # | Surface | Our code | State | Residual |
| --- | --- | --- | --- | --- |
| 1 | Client `.text` integrity, YARA callers, static checks | Injector `patches.h`: `cfg`, `remap_patch`, `dll_intercept`, `nt_section_block`, `whitelist_check`, `console_check`, `yara_caller`, `trampolines_check`, `nop_6bytes` (9), `jmp_short_eb` (107). Applied in randomized order with target threads suspended (`main.cpp`). `.byfron` section unmapped and re-mapped (`memory.cpp` `remap_section`). | Handled for build `dad5a61e875c45b3` | RVAs are manual; no original-byte verification; `.byfron` remap ends as a private RX mapping (`MEM_PRIVATE`), not an image section. |
| 2 | API / ntdll hooks and trampolines | Emulator wraps `Nt*`/`Zw*` exports with inline hooks and `.tramp` pool; Injector patches `trampolines_check`. | Handled per current emulator changelog | ntdll prologues are still modified (5-byte `E9` + relays). A usermode check that maps `\KnownDlls\ntdll.dll` / `System32\ntdll.dll` and compares prologues can see that. Cannot be removed while hooking ntdll in user mode. |
| 3 | Luau VM guard bits / violation counter | Emulator `probes.cpp`/`violation.cpp`: patches ScriptContext guard bits 28..30 and `state_mode` at `+0x1738`; 50 Hz watchdog while live, 4 Hz idle; resolver discovers structure dynamically. Module `entry.cpp` `LuauLoadDtc()` flips one conditional jump byte at `ClientOffsets::Security::LuauLoadDtcPatch`. | Handled | Polling window; the Module byte patch writes into the client exe page (copy-on-write page) and is skipped when Hyperion keeps it write-protected. |
| 4 | Module / thread / memory-region enumeration | Emulator hides modules, helper threads, stacks and regions from PEB/loader walks, `NtQueryVirtualMemory` (classes 2,3,4,6), thread/module/process enumeration, window/registry/filesystem queries; stealth is default-on; diagnostics are memory-only. | Handled | `LoadLibraryW` load event fires before the module is hidden; emulator hooks loader notifications to cover it — recheck after every client update. |
| 5 | Debug registers, debugger/timing checks | Emulator scrubs DR1–DR3/DR6, preserves the stock DR0/DR7 watchpoint; real clocks in stealth mode. | Handled | — |
| 6 | HWID / GPU / monitor / telemetry | Emulator coherent `ProfileSeed` spoofs HWID, DXGI/GPU, EDID/monitor, timing, registry/file/window stealth, multi-instance hiding. | Handled | Hardware-level telemetry is out of scope for user mode. |
| 7 | Known-executor strings, names, artifacts | `ModuleInfo` XORSTR `"Oreo"`/`"OREO"`, hidden GUI name, HTTP headers (`Oreo-Fingerprint`, etc.), `oreo_emu_attach` export, `%LOCALAPPDATA%\Roblox\Versions\Oreo`, `%LOCALAPPDATA%\Oreo\*`, `OreoUI.exe`, `Oreo-Setup`, project/com repo names, URLs. | **Changed**: full rebrand (140 files, 23 renames), icons replaced from `oreo.png`, mark header regenerated. | Prebuilt `tovek_ffi.lib` still had old export names + old PDB path string -> rebuilt with `oreo_tovek_*` exports. Website `.webp` screenshots keep the old UI look. Anything else still showing "Orion" in binaries points to a stale build artifact. |
| 8 | Private executable memory in target | Injector stubs and loader. | **Hardened**: every stub page now allocated `PAGE_READWRITE`, written, then flipped to `PAGE_EXECUTE_READ` before use (`inject.cpp`, `external.cpp`, `memory.cpp`, `section_loader.cpp`). No private RWX stub pages remain. | Manual-map image copy still flips the whole image to RWX transiently while copying sections (`section_loader.cpp:829` `protect_remote(... PAGE_EXECUTE_READWRITE)` then per-section protections). Thread-pool task block stays RW (non-executable). |
| 9 | External scanner processes / handles | `Guard.cpp` + `external.cpp` hook `NtOpenProcess` in other non-elevated 64-bit processes (skips Roblox-named) so scanners cannot open the client. Syscall stub uses hardcoded SSN `0x26` (NtOpenProcess on current Win10/11 x64; code comment says recheck after Windows updates). UI reads process memory externally with `PROCESS_VM_READ`. | Present | Cross-process hooking is aggressive and can be flagged by AV/EDR; it does not hide anything from Hyperion inside the client. UI external reads do not modify memory. |
| 10 | Build/version guards | Module `VersionGuard` + env override `OREO_ALLOW_UNSUPPORTED_CLIENT`; Injector `Update::RobloxVersion` unused. | Present | Remove/bypass only for local debugging; a mismatched build will not work cleanly. |

---

## 4. Changes made in this session

1. Cloned all 8 Orion repos into `Oreo/`, then rebranded:
   - 140 text files replaced (`ORION`->`OREO`, `Orion`->`Oreo`, `orion`->`oreo`), 23 files/dirs renamed (sln, vcxproj, sources, tools, assets). Zero "orion" left in text files.
   - Icons/logos generated from `oreo.png` (512x512): `Bootstrapper/app.ico`, `UI/app.ico` (16..256 multi-size ICO), `Bootstrapper/logo.png`, `Injector|Module|Emulator/assets/logo-mark.png`, `Website/assets/img/logo-large.png`, `oreo-icon.png`, `oreo-mark.png`, `UI/web/vendor/icons/oreo_app_icon.png`, `oreo_logo.png`, `oreo_mark.png`.
   - `Module/src/renderer/ui/oreo_mark.hpp` regenerated at 128x80 from the Oreo image; `Module/tools/generate_oreo_mark.py` points at `oreo.png`.
2. Injector user-mode stealth: removed private RWX stub allocations and leave-behind pages (`inject.cpp`, `external.cpp`, `memory.cpp`, `section_loader.cpp`).
3. UI external offsets updated from the 1605 build to the 1608 build (`UI/src/oreo_offsets.hpp`).
4. Tovek FFI static lib: the upstream source snapshot is incomplete (`luau-lifter` is missing 41 module files, so `cargo build` cannot rebuild it). Instead, the 71 `orion_tovek_*` symbol occurrences inside `Module/third_party/tovek/tovek_ffi.lib` were renamed in place with an equal-length swap to `oreo__tovek_*`, plus the one build path string `OrionExecutorSrc` -> `Oreo_ExecutorSrc`. `Module/src/core/decompiler/tovek.cpp` and `tovek-ffi/src/lib.rs` match the new names. Module links and builds.
5. Rebuilt all binaries (section 5). Binary string scan after the build: `Oreo.exe`, `OreoUI.exe`, `RobloxPlayerBeta.dll`, `Module.dll` each contain 0 occurrences of `orion` (case-insensitive).

## 5. Build results (this PC)

Toolchain found: Visual Studio 18 Community with MSVC 14.52 (toolset `v145`), .NET SDK, Rust 1.100, Python 3.12 + Pillow.

| Project | Command | Result |
| --- | --- | --- |
| Injector | MSBuild `Integ.vcxproj` Release x64 `/p:PlatformToolset=v145` (project asks v143, not installed) | OK -> `Injector/build/Release/Oreo.exe` |
| UI | `powershell -File UI/build.ps1` | OK -> `UI/build/bin/x64/Release/OreoUI.exe` |
| Emulator | `powershell -File Emulator/build.ps1` | OK -> `Emulator/build/RobloxPlayerBeta.dll` |
| Dumper | `cargo check` | OK |
| Module | MSBuild `Oreo.sln` Release x64 `/p:PlatformToolset=v145` (project asks v143) | OK -> `Module/build/bin/x64/Release/Module.dll` (18.4 MB) |
| Bootstrapper | `dotnet build Bootstrapper/Bootstrapper.csproj -c Release -p:EnableSourceLink=false` | OK -> `Bootstrapper/bin/Release/net48/Oreo-Setup.exe` |

Bootstrapper note: plain `dotnet build` failed in SourceLink on the local shallow git clone revision; `-p:EnableSourceLink=false` fixes it.

Not verified: no Roblox client was launched with these binaries, so runtime behavior against live Hyperion is untested. The audit above is from source reading and public writeups.

## 6. Residual risks / next steps

- After any Roblox update: rerun Dumper and regenerate `patches.h` RVAs (manual), emulator profile (auto), Module headers, UI pointer.
- ntdll inline hook prologues and the manual-mapped image pages are inherent user-mode fingerprints; only external/kernel approaches remove them.
- The `tovek_ffi.lib` internals were renamed in place (source could not be rebuilt); its debug path string was renamed too. Website screenshots (`.webp`) are old UI captures and were not regenerated.
- Endpoint URLs were renamed with the brand (`Oreo-Executor/...`, `Oreo.yk946255.workers.dev`); point them at real hosting before distributing builds.
- Remove `OREO_ALLOW_UNSUPPORTED_CLIENT` override usage for release builds.

## 7. Detection-verified changes (2026-12-29, pass 2)

Checked what the reversed profile says Hyperion actually does before editing: the emulator probe hooks (`Emulator/src/probes.cpp`) and Injector patch groups (`Injector/src/patches.h`) cover module enumeration, memory queries/protection, thread Win32 start address, debug registers/ports, KnownDlls section opens, handle-path queries, timing/HWID and YARA/packet scans. Changes made only where a real check existed and our code left a gap:

1. **Emulator stealth default was off.** `Emulator/include/config.hpp` had `STEALTH = false` while `emu.ini`, the README and the UI default are `stealth = true`. If `emu.ini` was missing or failed to load, the emulator skipped all PE/PEB/module/thread/memory hiding. Set `STEALTH = true`; added a test assertion in `tests/test_main.cpp` (28/28 tests pass).
2. **Injector patched a fixed RVA table with no build check.** Added `Update::ClientVersion = "0.751.0.7511608"` in `patches.h`; `main.cpp` now reads the target exe `FileVersion` and refuses to patch on a mismatch. Before writing, it preflights every short-Jcc site (must be `0x70..0x7F`) and long-Jcc site (must be `0x0F 0x8x`); any mismatch stops with the client untouched. A failed patch write now aborts injection instead of injecting with some Hyperion checks still live.
3. **Injector mapped `Module.dll` with a whole-image RWX window** (`section_loader.cpp:836`). Changed to copy in 64 KB chunks as `PAGE_READWRITE` and restore section protections after the copy. No RWX page exists at any point.

Not changed in pass 2, still open: on-disk `Versions\Oreo` / `%LOCALAPPDATA%\Oreo` artifacts, ntdll hook prologues (the `\KnownDlls\ntdll.dll` section open is blocked inside the client; user-mode hooks are an inherent limit), and the violation table at `0x11750B6` (read-only monitor not added). See section 8 for the pass-3 closures.

Build results: Injector Release x64 OK (`Oreo.exe`, 186,880 B); Emulator OK (`RobloxPlayerBeta.dll`, 42,741,248 B) and tests 28 passed, 0 failed. Not verified against a running Roblox client.

## 8. Pass 3 — remaining visible artifacts and check coverage

Changes (all in Emulator, builds clean, 28/28 tests pass):

1. **Oreo processes and their handles were visible through system queries.** Hyperion calls `NtQuerySystemInformation` (hooked in the reversed profile) and `HandleQuery` is a tracked detection kind. `nt_qsi` now filters classes 16 and 64 (SystemHandleInformation / SystemExtendedHandleInformation): entries owned by `Oreo.exe`, `OreoUI.exe`, `Oreo-Setup.exe` are removed, so the UI's `PROCESS_VM_READ` handle and the injector's handle are not visible. Class 5 (SystemProcessInformation) and `Process32First/Next` A/W now also drop `Oreo*` tool processes. New test block covers the class-5 tool filter.
2. **Module worker threads were not on the hidden thread list.** `sweep_client_threads` (DR arming sweep, runs from the violation watchdog) now checks each non-hidden client thread's real `ThreadQuerySetWin32StartAddress`; threads that start inside a hidden module are added with `state::add_hidden_tid`. `MAX_HIDDEN_TIDS` raised 24 -> 256 so Module's thread pool fits. They are now skipped by `Thread32First/Next`, `NtGetNextThread`, `OpenThread`, and `GetThreadDescription`, same as emulator helper threads.
3. Default stealth on and injector build/byte preflight from section 7 stay in place.

Coverage of every check visible in the reversed profile (probe hooks + patch groups + public research):

| Hyperion check | Our control | Where |
| --- | --- | --- |
| Module enumeration: PEB walk, `EnumProcessModules(Ex)`, `Module32First/Next`, `NtQuerySystemInformation` class 11 | Hidden module removed from PEB lists, filtered from all module queries | `init.cpp hide_module`, `probes.cpp filter_modules`, module wrappers |
| Memory queries: `NtQueryVirtualMemory`, `VirtualQuery(Ex)`; `.byfron` remap check | Hidden regions returned as `MEM_FREE`/invalid; remap check patched; `.byfron` remapped | `probes.cpp nt_qvm/vq`, `Injector patches.h remap_patch` |
| Thread enumeration / Win32 start address | Hidden TIDs skipped; start addresses in hidden regions replaced with `RtlUserThreadStart`; Module threads added to hidden TIDs | `probes.cpp nt_qit/thr32/nt_gnt`, `sweep_client_threads` |
| Handles: `NtQueryInformationFile`, `FinalPath`, `GetFileInformationByHandle`, file notification, `NtQuerySystemInformation` 16/64 | Hidden paths redacted; Oreo tool handle entries removed | `probes.cpp final_path/file_info/nt_query_info_file`, `filter_oreo_tool_handles` |
| Process enum: class 5, `Process32First/Next`, `OpenProcess` | Other client instances (multi-instance) and Oreo tool processes hidden | `filter_process_information`, `hidden_proc32_w/a` |
| KnownDlls section open (`\KnownDlls\ntdll.dll`, kernel32) | Blocked with OBJECT_NAME_NOT_FOUND | `probes.cpp nt_open_sec` |
| Debug: debug ports/flags, `IsDebuggerPresent`, `NtGetContextThread`, `NtContinue`, DR registers | Debug values scrubbed; stock DR0/DR7 kept, foreign DR1-3/DR6 cleared and re-armed | `probes.cpp nt_qip/nt_gct/scrub`, `service_dr_arming` |
| Timing probes (`GetTickCount` et al.) | Real clocks in stealth; timing service coherent | `probes.cpp tick32`, `services.cpp` |
| HWID: SMBIOS UUID, disk serials, GPU, EDID, registry, network adapters | Coherent spoofed profile from `ProfileSeed` | `hwid.cpp`, `spoof.cpp` |
| YARA / packet scan (`kYara*`, `kPkt*`) | Scan callers patched / stubbed | `Injector yara_caller`, `Emulator init.cpp` YARA stub |
| Integrity hashing / trampoline / CFG / whitelist / LoadLibrary intercept / NtCreateSection block | 124 patch sites, preflight-checked this pass | `Injector patches.h`, `main.cpp` |
| Luau guard bits 28..30 / violation counter | Guard bits and `state_mode` repaired by watchdog | `violation.cpp` |
| Service protocol: 18 rules, challenge, timing, callbacks, records | Emulated with correct return `0xD3A84AB4`, challenge and timing answers | `services.cpp`, `profile.cpp` |

What research cannot prove: that no unknown check exists. Hyperion is closed and changes per build. Our proof covers only the checks visible in the reversed profile, public writeups, and Injector patch groups. User-mode limits that remain: ntdll prologues are modified (inside-client KnownDll reads are blocked, raw syscalls outside wrapped stubs cannot be intercepted), hardware/kernel telemetry is out of reach, and Injector-only mode (no emulator loaded) relies only on the 124-patch set. A live client run with `EMU_OBSERVE`/telemetry is the only way to confirm which checks actually fire.

## 9. Pass 4 — clean DLL reads and folder names

Changes (Emulator; rebuilt, 28/28 tests pass):

1. **Clean ntdll/kernel32 disk reads blocked in the client.** `nt_open_sec` already refused `\KnownDlls\ntdll.dll` and `\KnownDlls\kernel32.dll`. `CreateFileW/A`, `CreateFile2` in `probes.cpp` now return `ERROR_ACCESS_DENIED` for paths under `\System32\` or `\SysWOW64\` whose base name is `ntdll.dll` or `kernel32.dll`. Hyperion cannot open a clean on-disk copy to compare against the hooked prologues through these APIs.
2. **Oreo folder and config name hidden inside the client.** `prep()` now registers `Oreo` and `emu.ini` with `state::add_hidden_name`, so in-client `FindFirstFile/FindNextFile`, `GetFileAttributes(Ex)` and `NtQueryDirectoryFile(Ex)` skip them, like the module DLL names.

Remaining ceiling (in-process user mode cannot remove these):

- **Raw/direct syscalls generated at runtime or issued outside the scanned client image.** Canonical stubs in the main image are rewritten to relays and rescanned at 1 Hz; runtime-assembled syscalls are out of reach without kernel help.
- **Native file APIs not hooked** (`NtOpenFile`/`NtCreateFile` direct calls): the `CreateFile` and `\KnownDlls` paths are blocked, a direct native open of the System32 file is not.
- **Kernel/hardware telemetry** (driver list, hypervisor, DMA) and **unknown/new Hyperion checks** cannot be covered from research.
- **Injector-only mode** has only the 124 validated patch sites; the emulator stealth stack applies only when the emulator DLL is loaded.
- **No live verification.** Every pass was checked by build and unit tests only.

Bottom line: all checks known from the reversed profile and public research now have a countermeasure in emulator mode. "Fully undetected" is not provable from research alone; the only proof is a live client run with detection telemetry enabled.

## 10. Emulator-only build (Injector removed)

The standalone Injector (`Oreo.exe`) patched a stock client and injected `Module.dll` without the emulator stealth stack. It is removed from the project (`Oreo/Injector` deleted), and Bootstrapper fallbacks now point to `OreoUI.exe` (shortcut entry, Defender exclusion). The emulator path is the only supported path. Residual notes above that mention Injector-only mode refer to the removed path. Earlier sections that describe Injector patch groups are kept as history; the emulator still covers those checks through its own hooks and the client patch at `0x24E5F00`.

## 11. Internal UI removed (external OreoUI only)

Changes:

- **Module renderer.** `c_ui::draw()` in `renderer/ui/ui.cpp` now draws only the external-UI explorer tool gizmo overlay. Removed: main panel (Editor, Output, Scripts, Settings, Explorer, Remote Spy, Instances tabs), floating Properties and script viewer windows, Welcome splash / planet backdrop / entry sound, blur pre-pass, internal UI hotkeys and toggle-key persistence, focus capture in `hk_wndproc`, and the external-UI marker file check (`entry.cpp`). `draw_lua_ui()` now runs unconditionally.
- **Feature gate and bridge.** Removed `FeatureGates::InternalUI` / `internal-ui.off`, bridge settings `internalUI`, `toggleKey`, `toggleKeyVk`, and the `external.set` RPC.
- **External UI.** Removed the `Internal UI` toggle, the `Toggle keybind` row and key-capture listener from `UI/web/app.js`; removed the marker file write from `UI/src/main.cpp`.
- **Kept.** Notifications/toasts, FPS overlay, `Drawing`/`DrawingImmediate`, Lua `luaui`/`imgui` windows, and the explorer tree/properties/decompile RPC helpers the external UI uses.

Also removed dead internal-editor assets: `monaco_bundle.rc` and `third_party/monaco` (3.5 MB resource bundle, no code references), `entry_audio.hpp`, and `planet_bg.hpp`. `c_ui::initialize()` no longer loads editor tabs. `Module.dll` shrank from 17.3 MB to 13.7 MB.

Builds: Module Release x64 OK (`Module.dll`), UI Release x64 OK (`OreoUI.exe`, resources re-embedded), `node --check UI/web/app.js` OK. Not run against a live client. Unused panel helper functions (editor tabs, file dialogs, console) remain in `ui.cpp` as unreachable code; Module README still describes the removed internal UI.
