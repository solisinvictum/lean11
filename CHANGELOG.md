# Changelog

Release notes of every version, newest first. The release workflow publishes the section of a tag as its
GitHub release text (a tag without a section fails the release).

## v0.9.0

### Easier first start
- Started without a command in a terminal, lean11 now opens the wizard instead of printing its help. A double-click in a file manager, Explorer or Finder used to leave a window that showed the help and then did nothing (reported on the It's FOSS community forum). In scripts and pipes `lean11` without a command still prints the help.
- The README and the project page have a step-by-step "First run" guide for Linux, macOS and Windows.

### Any winget package
- `--winget <id>` adds any package of the winget catalog by its id, besides the built-in list; `lean11 software resolve --winget <id>` shows the version and installer the build would take, or why a package does not work (no machine-wide or silent installer). In the TUI the Software step has a row to add them. They run as SYSTEM at the end of setup, so add only packages you trust (#31 by @GameSoul7Eugene).
- Dependencies a package names in its winget manifest, such as the Visual C++ runtime, are installed once before it, at the minimum version it asks for. LibreOffice now gets its runtime this way.
- Deskflow (keyboard and mouse sharing) is in the built-in list.

### Checked images
- The Windows image is checked against the chosen edition after the export and again after the final compression, before it is placed on the media: build, architecture, edition ID, installation and product type, version, default language and the update revision must match, or the build stops with the expected and the actual values (#24 by @grassified).

### Faster compression with little memory
- Before compressing, lean11 hands back the memory the update stage kept (the update's package manifests and freed heap pages), so more compressor threads fit. In a container limited to 10 GiB, a 25H2 Lean build with `--netfx3 --updates` compressed with 4 threads instead of 2 and took 1 h 41 min instead of 2 h 38 min. The log shows the memory left for compression.

## v0.8.1

### Faster builds on Windows
With Windows as the host, integrating the updates into a 25H2 Lean image with `--netfx3 --updates` takes 42 min instead of 1 h 46 min with v0.8.0 on the same VM (8 cores, VirtIO disk); the whole build takes about 1 h 35 min. Every file operation costs more on Windows than on Linux, so lean11 now makes fewer of them:
- Files are checked without opening them where Windows 11 allows it (`GetFileInformationByName`), and the checks of the image's folders run on all threads.
- A file with several hard links is hashed once when the image is saved, not once per name.
- An update's metadata (about 193,000 files) is extracted and listed once per build and shared between the images instead of being listed four times per image; its package manifests are read once on many threads and kept in memory.
- The update work folder is removed in the background while the new files are merged into the image.
- The recovery and setup images are serviced at background priority while the Windows image is serviced, so they no longer slow it down, and return to normal priority when lean11 waits for them.

Linux builds take about as long as with v0.8.0. The images are the same as before: test builds on Linux were compared file by file, including security descriptors and registry hives, with the image of v0.8.0.

### Tested
Built from the 25H2 ISO (Lean, `--netfx3 --updates`) on Linux and on Windows 11 as the host, and installed in VMs: setup finishes, `DISM /ScanHealth` finds no corruption, `sfc` repairs nothing, .NET 3.5 runs, recovery is enabled, and Windows Update offers only Defender updates. The TUI was tested on Linux, macOS, Windows 10 (also the legacy console) and Windows 11.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.8.0...v0.8.1

## v0.8.0

### New
- `--compress-level N` (1-100, also `compress_level` in recipes and templates) sets the level of the final compression. Lower levels compress faster and give a larger image: with the default recovery compression, `--compress-level 20` compressed a 25H2 image about a third faster (476 s instead of 706 s) for a 2 % larger ISO (7.47 instead of 7.33 GiB). Without the option nothing changes (level 50, 100 with `--compression maximum`), and recipes and templates without it stay the same.

### Faster builds
A 25H2 Lean build with `--netfx3 --updates` is about four times as fast as with v0.7.0 on Linux: 25:40 instead of about 1 h 40 min on a 32-thread Xeon (22:06 with `--compress-level 20`). With Windows as the host (a VM with 8 cores) it takes 4:21 h instead of about 7:20 h; integrating the updates is still the slow part there (3:15 h) and is the next thing to speed up. The images are the same as before: every test build was compared file by file, including security descriptors and registry hives, with the image of the previous version. Step times on Linux, v0.7.0 and now:
- Integrating updates (4038 s to 655 s): the recovery and setup images are serviced at the same time as the Windows image, a directory listing cache no longer re-reads the component store for every new folder, component payloads are read ahead, update manifests and INF files are parsed once and shared between the images, files are written on several threads, the Windows image is extracted while the update catalog is asked and the cache is checked, and the catalog lookups and download checks run side by side.
- Removing components (266 s to 32 s): the working image between the steps is stored uncompressed, and changes are appended to it instead of rewriting it.
- Compressing (1453 s to 706 s): restored CPU prefetch hints in the LZMS compressor that were lost in its port to Rust, the integrity table and large files are processed on several threads, and two rounds of chunks are compressed at once.
- Checksums (the ISO, the saved progress and the update cache) use a faster SHA-256 on processors without SHA instructions, and the saved progress is hashed in pieces on several threads.

The parallel steps use more memory: about 29 GB at the peak with 32 threads (13 GB with v0.7.0); lean11 starts fewer threads on smaller machines. The update catalog's UUP dump cross-check no longer holds up a build when UUP dump answers slowly.

### Changed
- `--compression` and `--compress-level` now also apply to a build started with `--recipe` (they were ignored there); with `--resume` they are refused, the saved build keeps its settings.
- On Linux the memory limit of a container or systemd unit (cgroup v2) counts as the available memory, so lean11 starts fewer threads and services the images one after the other there instead of running out of memory.

### Tested
Built from the 25H2 ISO (Lean, `--netfx3 --updates`) on Linux and on Windows 11 as the host, and installed in VMs: setup finishes, `DISM /ScanHealth` finds no corruption, .NET 3.5 runs, recovery is enabled, and Windows Update offers only the Defender platform update. A build in a systemd unit limited to 10 GB of memory finished without running out of memory (7.7 GB at the peak, the images serviced one after the other). The TUI was tested on Linux, macOS, Windows 10 (also the legacy console) and Windows 11.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.7.0...v0.8.0

## v0.7.0

### New
- 13 more programs in the software catalog, suggested in [#30](https://github.com/solisinvictum/lean11/issues/30) by [@GameSoul7Eugene](https://github.com/GameSoul7Eugene): IrfanView plugins, K-Lite Codec Pack Standard, Mp3tag, ShareX, LibreOffice, SumatraPDF, Portmaster, Sandboxie-Plus, VeraCrypt, Everything, Notepad++, WinDirStat and Windhawk. Like the other programs they are installed silently for all users during setup. Tested with all of them selected in one image: every installer finished with exit code 0. Paint.NET and Rufus from the same list are not included: Paint.NET's WinGet package has no silent machine-wide installer, and Rufus is a portable program without an installer.

### Fixed
- In a console window with "Use legacy console" turned on, the TUI stayed on screen after quitting with `q`, over the console's previous content ([#27](https://github.com/solisinvictum/lean11/issues/27)). Without VT support the terminal library only switched to a second screen buffer while the text kept going to the original one, and switching back did nothing. lean11 now gives the TUI its own screen buffer in the legacy console and restores the original one when it quits, also after an error. Tested in the legacy console with cmd and Windows PowerShell on Windows 10, and in the normal console and Windows Terminal on Windows 10 and 11.
- A build could not be resumed when saving its progress failed right after "Compress image" (for example a full disk or a file lock): the compressed image was already in the media folder and the working image was deleted, so `--resume` refused the job, while the build history said the step had completed. lean11 now keeps the working image until the checkpoint is saved; if saving fails, it removes the compressed image again (after checking it is the file it wrote), records the failure and leaves a job that `--resume` continues ([#28](https://github.com/solisinvictum/lean11/pull/28)), contributed by [@grassified](https://github.com/grassified).
- Images written by lean11 lost the archive-wide "reparse point fixup" flag (0x80) of Microsoft's images (install.esd came out as 0x80002 instead of 0x80082). lean11 now keeps it like wimlib's export does, so tools applying the image later rewrite absolute link targets the same way as with the original ([#26](https://github.com/solisinvictum/lean11/pull/26)), contributed by [@grassified](https://github.com/grassified).
- On Windows and macOS, a build with `--updates` could not be resumed: `--resume` refused the job with "The staged media differs from the saved progress", because files of the Setup Dynamic Update were recorded in the update's letter case instead of the media's (for example `sources/AcRes.dll` for `sources/acres.dll`). lean11 now records the media files as they are spelled on disk and compares them without letter case, so jobs saved by older versions resume too.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.6.1...v0.7.0

## v0.6.1

### Fixed
- The TUI could not be used in a console window with "Use legacy console" turned on (Windows 10 console properties) ([#27](https://github.com/solisinvictum/lean11/issues/27)). It drew the first screen and then quit with `Error: SetUnderlineColor not supported by winapi.`, so arrow keys and Enter went to the prompt below. The TUI library always reset the underline color after drawing, which the legacy console cannot do; lean11 now draws without it (it never used underline colors). Tested in the legacy console, cmd, Windows PowerShell and Windows Terminal on Windows 10 and 11, and on Linux and macOS.
- The Windows `lean11.exe` needed the Visual C++ runtime (`VCRUNTIME140.dll`) and did not start at all on a PC without the Visual C++ Redistributable, for example a fresh Lean install. The C runtime is now linked into the exe.
- With `--netfx3`, problems are found before the build starts instead of late in it: .NET Framework 3.5 together with options that remove component payloads is refused at validation (the TUI refuses the same combination), and the image's .NET 3.5 support is checked before the media is extracted. A resumed build checks the copied .NET 3.5 package before using it, and the package is removed with the work files.
- Smaller fixes found in review: templates no longer store `netfx3 = false`, an empty `setup_old.exe` on the media no longer hides `setup.exe` when the legacy setup program is chosen, and a setup image without `System32` gives an error instead of a crash.

### Other
- New tests for the Setup and recovery WIM metadata and a locale independent wimlib check ([#25](https://github.com/solisinvictum/lean11/pull/25)), contributed by [@grassified](https://github.com/grassified).
- Code cleanup for the Rust 1.99 lints, no change in behavior.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.6.0...v0.6.1

## v0.6.0

### New: .NET Framework 3.5 built into the image ([#22](https://github.com/solisinvictum/lean11/issues/22))
Programs that need .NET Framework 3.5 (or 2.0) run right after setup, without Windows downloading the feature first.
- `lean11 build ... --netfx3` (in the TUI: Settings, ".NET Framework 3.5") turns on the feature NetFx3 in the image from the source media's own `sources\sxs` package, like `DISM /Enable-Feature /FeatureName:NetFx3 /All /Source:... /LimitAccess`. Nothing is downloaded for it. Off by default; templates and recipes keep the choice.
- Works alone or together with `--updates`: .NET 3.5 is turned on before the cumulative update and the .NET Framework update, so they service it too, in the same order DISM uses.
- The enable session is a native reimplementation checked against DISM on 24H2, 25H2 and 26H2 (component store, hives, FileMaps, WMI): the results match apart from values DISM itself varies between runs.
- Tested in installed VMs on 24H2, 25H2 and 26H2 (Lean and Custom, with and without updates): the feature is on, a .NET 2.0/3.5 test program runs, `DISM /ScanHealth` finds no corruption, and Windows Update offers no cumulative or .NET update for an image built with `--updates`. A 25H2 Lean image with .NET 3.5 took the feature update to 26H2 and kept .NET 3.5.
- x64 images of 24H2, 25H2 and 26H2 only; refused with Core mode and with WinSxS trimming, which leave no component store to service.

### Fixed
- The Lean option "Legacy Internet Explorer" left installed Windows unable to take some updates. It removed the files of the feature `Internet-Explorer-Optional` while the capability `Browser.InternetExplorer`, which owns that feature, stayed registered as installed. Updates that service Internet Explorer mode then failed with `0x800f081f`; seen with the 26H2 feature update on a 25H2 Lean install. The option now removes the capability itself, the same 13 packages `DISM /Remove-Capability` removes, and the updated install takes the cumulative update and the 26H2 feature update. Images built with Lean mode or this option by earlier versions are affected; rebuild them with v0.6.0.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.5.1...v0.6.0

## v0.5.1

### Fixed
- Files with named data streams (alternate data streams) in WIMs written by wimlib read as empty, and changes to them were lost when the image was saved ([#21](https://github.com/solisinvictum/lean11/pull/21)). wimlib can store the file content in an extra stream entry and leave the main entry empty; lean11 took the empty main entry. Now the content stream is chosen by its type, saving writes to that same entry, and an ambiguous layout stops with the file path instead of guessing. Images from Microsoft and DISM do not use this layout, so normal builds are unchanged. Contributed by [@grassified](https://github.com/grassified).

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.5.0...v0.5.1

## v0.5.0

### New: drivers built into the image ([#18](https://github.com/solisinvictum/lean11/issues/18))
Setup finds disks and network adapters Windows has no driver for, and the installed Windows has the drivers from the first start.
- `lean11 build ... --drivers PATH` (repeatable) takes driver folders, INF files and archives (ZIP, CAB, 7z, 7-Zip self-extractors). lean11 imports them natively like `DISM /Add-Driver` (driver store, INF, registry), checked against DISM on Windows 11 26H2. The installed Windows gets every package, setup and WinRE the storage, network and input classes (`--drivers-all-images` for all).
- Signatures are verified before the import with lean11's own Authenticode and catalog checker (chains to Microsoft's roots, file hashes against the catalog, timestamps), compared against Windows' WinVerifyTrust on 95 files without a difference. Unsigned packages go in with a warning and are listed in the report; `--strict-signatures` refuses them.
- `--virtio [stable|latest|ISO]` adds the virtio-win drivers for KVM, QEMU and Proxmox guests, `--virtio-tools` the QEMU guest agent and SPICE agent (default), the whole guest tools or WinFsp. `--virtio-sha256` pins the ISO.
- `--installer FILE [--installer-args ARGS]` runs vendor installers (EXE or MSI) silently as SYSTEM at the end of setup, bound by SHA-256. Known driver installers (NVIDIA, AMD chipset, Intel graphics and Wi-Fi) get their silent switches when their signature checks out.
- `lean11 drivers PATH...` shows which packages a build would take and their signature status (`--json`).
- TUI: new step Drivers (folders and archives, virtio-win, guest programs, installers). The consent to unsigned drivers is asked before each build and never stored.
- Templates and recipes keep the driver choice with paths relative to their folder; paths outside it need a confirmation when the file is loaded (`--allow-external-paths`), installers are bound by their SHA-256.

### Changed
- Programs from `--software` and the new installers share a hardened end-of-setup runner: a fixed script with a JSON manifest, payloads under neutral names in a folder only SYSTEM and administrators can write, arguments as a list, and the SHA-256 checked again right before each start.

### Fixed
- Damaged cabinets (file entries past the end of their folder, data blocks shorter than announced) made the reader panic; they are now reported as damaged files. Found by fuzzing.
- An INF whose `Needs=` sections name each other in a cycle made the build overflow its stack; each section is now expanded once. Found by fuzzing.
- Authenticode: a certificate table inside the PE headers is rejected, and the signing certificate must allow digital signatures (key usage).
- Driver archives: a ZIP announcing more entries or a larger directory than allowed is refused before it is read, and folders count against the entry limit.
- Additional software: the installer script stops if it cannot lock its folder down to SYSTEM and Administrators, and skips list entries whose file name contains a path.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.4.3...v0.5.0

## v0.4.3

### Fixed
- A failed removal of provisioned apps stops the build instead of publishing an ISO with half removed apps ([#20](https://github.com/solisinvictum/lean11/pull/20)). Before, an error late in the removal (for example while reading `AppxProvisioning.xml`) was only logged as a warning after the registration, the app files and the license were already gone, and the build still reported success. Now the half serviced image is discarded, the working image stays at the last saved checkpoint, no ISO or USB stick is written, and the build log names the package and the file that failed. A selection that matches no app in the image is reported as skipped. A job saved by an older version with such a warning has to be built again. Contributed by [@grassified](https://github.com/grassified).

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.4.2...v0.4.3

## v0.4.2

### Changed
- Irreversible options (`remove-winre`, `trim-winsxs`, Core) are no longer taken over silently from a loaded recipe or template ([#17](https://github.com/solisinvictum/lean11/issues/17)). An acknowledgement saved in the file is not reused: on the command line `--recipe` and `--template` need `--accept-core` again (and `--accept-expert` / `--accept-breaking` for custom actions and red choices, which now also work together with `--recipe`); the TUI asks before the build. New templates no longer store acknowledgements.
- TUI: every irreversible option asks on its own when ticked, not only the first one, and adding Core's removals always asks. The review lists irreversible options in red.
- `trim-winsxs` turns Windows Update off as well (`disable-windows-update`). A trimmed component store cannot take updates, so Windows Update used to download and fail the same updates forever (0x800F081F, 0x80073712). Recipes made before this version get the update lock too.
- README: the macOS install with `curl` checks the download against its `.sha256` file.

### Fixed
- lean11 never reads or writes through a symbolic link inside a Windows image. Links only appear when images are mounted with wimlib (`LEAN11_WIMLIB=1`); a crafted image could otherwise make the build read or overwrite files outside the image (files taken from boot.wim, Windows\Setup files, scripts, Group Policy, winpeshl.ini). A link in a media folder given as source (for example a linked install.wim) still works.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.4.1...v0.4.2

## v0.4.1

### Fixed
- Writing the ISO never replaces or deletes an existing file: a file with the output name, a leftover `<name>.iso.part` of another build, or a file that appears at the output path while the build runs. The ISO is written into a hidden folder beside the destination, verified and only then published under its name; if that fails, lean11 reports where the finished ISO was kept. Contributed by [@grassified](https://github.com/grassified) ([#16](https://github.com/solisinvictum/lean11/pull/16)).
- The output folder may be on exFAT or FAT32 (no hard links): the ISO is then published by a rename that refuses to overwrite.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.4.0...v0.4.1

## v0.4.0

### New: current Windows updates built into the image ([#13](https://github.com/solisinvictum/lean11/issues/13))
A fresh install starts on the current patch level instead of downloading the month's updates first.
- `lean11 build ... --updates` (TUI: Settings, "Integrate current updates") integrates the newest cumulative update with its servicing stack and the checkpoint update it needs, the .NET Framework cumulative update, Microsoft Defender platform/engine/signatures, the Malicious Software Removal Tool and the Windows Security app. Defender parts are left out when Defender is disabled.
- The recovery environment (WinRE) gets the Safe OS dynamic update, the installer (boot.wim, `sources`) the Setup dynamic update.
- Before the build lean11 shows what it integrates and downloads; downloads come from Microsoft (Update Catalog), are verified by SHA-256 and cached for the next build. `lean11 updates list <build>` shows the current set of a build line.
- No DISM or Windows needed: the offline servicing (component store, CBS, registry hives, FileMaps, WMI repository, advanced installers) is reimplemented natively and checked against DISM. For 24H2, 25H2 and 26H2 the serviced images equal DISM's result apart from values DISM itself varies between runs (times, session ids, random GUIDs). Test installs pass `sfc /scannow`, `DISM /ScanHealth` and Windows Update.
- x64 images only for now.

### Changed
- README: how to run lean11 on macOS when Gatekeeper hangs on a downloaded binary (`xattr -dr com.apple.quarantine`, or install with `curl`) ([#15](https://github.com/solisinvictum/lean11/issues/15)).
- README: on Windows, exclude the working folder from Defender scanning for builds with updates (3.8 h instead of 12.4 h in a test VM).
- Release notes for every version are kept in CHANGELOG.md and published with each release.

### Fixed
- Windows: resuming a partial ISO download failed with "os error 5".

### Other
- The MSDelta library ([jlevere/msdelta](https://github.com/jlevere/msdelta)) is included in `vendor/msdelta` with the changes the update servicing needs (patch application fixes, encoders identical to Windows).

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.3.0...v0.4.0

## v0.3.0

### New: Windows setup questions answered automatically ([#12](https://github.com/solisinvictum/lean11/issues/12))
After the first reboot Windows setup no longer asks its series of questions by default.
- Region, formats and keyboard follow the ISO's language; `--locale` and `--keyboard` change them.
- The network page is skipped, the privacy pages are answered with No / Required only.
- `--account NAME` creates a local administrator account (no password, or one from `--account-password-file`), so the account pages are skipped too. The password is readable in `autounattend.xml` on the media, templates never carry it.
- `--ask-setup-questions` keeps the old behaviour (setup asks everything).
- The same options are in the TUI settings and in recipes/templates.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.2.0...v0.3.0

## v0.2.0

### New: bootable USB sticks ([#5](https://github.com/solisinvictum/lean11/issues/5))
No Rufus or Ventoy needed anymore.
- `lean11 usb <ISO>` writes any Windows 11 ISO (also an untouched one from Microsoft) or a lean11 build to a stick; `--image` writes a disk image instead.
- `lean11 build ... --usb [DEVICE]` writes the stick right after the build, `--usb-only` skips the ISO file. After a build in a terminal lean11 also asks.
- TUI: Settings, Output (ISO file / USB stick only / both) and USB stick; after an ISO build `u` writes it.
- The stick boots on UEFI (Secure Boot stays on) and on legacy BIOS. A large install image is split into `install.swm` parts automatically (FAT32 4 GiB limit).
- Everything written is read back and verified by SHA-256.
- Only USB/removable drives are offered, never the system disk, and lean11 asks before erasing. Only the writing step asks for administrator rights.
- A mounted Ventoy stick is recognized: lean11 offers to copy the ISO onto it instead.

### Changed
- Downloads default to x64 (the PC you install, not the machine lean11 runs on). `--arch arm64` and the TUI select the ARM image ([#10](https://github.com/solisinvictum/lean11/issues/10)).

### Fixed
- Loading a recipe whose ISO is missing (for example made on another machine): lean11 now takes the same file from its downloads folder or offers to download it, with language and architecture from the file name. `lean11 build NEW.iso --recipe recipe.json` uses another ISO ([#11](https://github.com/solisinvictum/lean11/issues/11)).

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.1.4...v0.2.0

## v0.1.4

### New
- SSH access: `--ssh-key` can be given more than once, and a key file may hold several keys (one per line, `#` comments allowed). The TUI takes such files too ([#9](https://github.com/solisinvictum/lean11/issues/9)).
- Software: Vibepollo added to the optional software ([#8](https://github.com/solisinvictum/lean11/issues/8)).

### Fixed
- SSH access was not set up on PCs with an OEM product key in the firmware (most laptops and branded PCs): Windows skips `SetupComplete.cmd` there. The OpenSSH server is now set up at the first sign-in in that case ([#7](https://github.com/solisinvictum/lean11/issues/7)).

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.1.3...v0.1.4

## v0.1.3

### New
- Containerfile: run lean11 in Docker or Podman, see the new README section ([#2](https://github.com/solisinvictum/lean11/issues/2)).
- GitHub workflow `build-iso`: build a trimmed ISO on a GitHub runner from your fork, no local machine needed ([#2](https://github.com/solisinvictum/lean11/issues/2)).

### Fixed
- Windows Setup stopped with `Windows cannot read the <ProductKey> setting from the unattend answer file` ([#6](https://github.com/solisinvictum/lean11/issues/6)).

### Other
- README: a note from the author and why lean11 is written in Rust.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.1.2...v0.1.3

## v0.1.2

### Fixed
- Builds in a working folder that does not allow 255-character file names (for example eCryptfs-encrypted home folders, which allow 143) no longer fail halfway with "file name too long". lean11 now checks the folder first and stops with a clear message and a hint to choose another working folder ([#4](https://github.com/solisinvictum/lean11/issues/4)).

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.1.1...v0.1.2

## v0.1.1

### Fixed
- TUI: `~` in paths is expanded again.
- TUI: multi-line messages in the build log are shown completely.
- TUI: the footer after a finished build shows the right keys.
- macOS binary: built on the current macOS runner with macOS 11 as the explicit minimum version.

### Other
- README: demo clip and screenshots.

**Full Changelog**: https://github.com/solisinvictum/lean11/compare/v0.1.0...v0.1.1

## v0.1.0

First public release.

### Highlights
- Build trimmed, private Windows 11 ISOs on Linux, macOS (Apple silicon) and Windows, without DISM, a VM or root rights. The DISM, CBS and Appx operations lean11 needs are reimplemented natively (servicing store, component manifests, provisioned apps, offline registry, Task Scheduler cache).
- Three modes: **Lean** (serviceable, Windows Update keeps working), **Core** (smallest, not serviceable) and **Custom** (pick everything yourself from the image's full inventory: apps, features, capabilities, packages, services).
- Catalog of more than 160 privacy, telemetry and hardening settings, each one checked against the image's ADMX templates, Microsoft's documentation or a test install.
- Every removable entry is rated (safe / limits a function / breaks Windows or setup); breaking choices need an explicit confirmation.
- Optional software installed during setup (browsers, VLC, GIMP, package managers and more), taken from the official installers with hash checks.
- SSH access: `--ssh-key` sets up an OpenSSH server on the installed Windows.
- ISO download straight from Microsoft (`lean11 download`), templates and recipes to reuse a choice, resumable builds.
- CLI and terminal wizard (`lean11 tui`), one self-contained binary per platform.

**Full Changelog**: https://github.com/solisinvictum/lean11/commits/v0.1.0
