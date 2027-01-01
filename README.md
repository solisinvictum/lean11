# lean11

> **A note from the author**
>
> lean11 was mentioned by Mental Outlaw in his video
> [Using tiny11builder to Debloat Windows 11](https://www.youtube.com/watch?v=1-GlnimDG3I), and since then a lot of
> you have found your way here. I'm really glad about that: thank you for the stars, the issues and all the
> feedback.
>
> Since it came up in the comments: yes, lean11 was built with heavy help from AI. That is what makes it possible
> for me to build and maintain a project like this next to my day job. It does not mean nobody looks at it: I keep
> an eye on the quality and the behavior of the app, and every single feature has been tested by a human (me)
> before it ships. On top of that, every removable item is rated by real test installs (see
> [docs/KNOWLEDGE.md](docs/KNOWLEDGE.md)). If something does not work for you, please open an issue.
>
> And yes, I know: RUST! RUST IS THE BEST!!!!!1111eleven! Joking aside, it is Rust for purely pragmatic reasons:
> one code base that runs on Windows, Linux and macOS. I first planned to write it in Python, but it would have
> grown too big, and porting it to all three major operating systems would have been too much work. So it is Rust
> from the ground up. Also, nobody wants Java. *scnr*

Build trimmed, private Windows 11 ISOs on Linux, macOS and Windows, without DISM or a VM: remove bundled apps
and features, apply a verified catalog of privacy settings, add custom removals from the image's full inventory,
reuse your choice as a template. The DISM, CBS and Appx operations it needs are reimplemented natively (offline
servicing store, component manifests, provisioned apps, offline registry, Task Scheduler cache).

The interface is a CLI and a terminal wizard (TUI). Project page with downloads: https://solisinvictum.github.io/lean11/

![lean11 wizard: from the Windows ISO to a trimmed ISO](docs/media/lean11-demo.gif)

*The wizard on a real Windows 11 26H2 ISO: pick the build, the edition, components, privacy settings, custom
removals and extra software, then build. The waits for the image inventory and the build (about 30 minutes) are
cut out.*

## What it looks like

Every removable item carries a traffic-light rating with what it is, what happens without it and how that was
verified: **green** only the item goes, **yellow** other functions are affected, **red** setup or Windows breaks
(proven by a test install). See [docs/KNOWLEDGE.md](docs/KNOWLEDGE.md).

<table>
<tr>
<td width="50%"><img src="docs/media/components.png" alt="Components step"><br>
<b>Components.</b> The bundled apps and features lean11 removes, each with its rating and the effect of removing
it.</td>
<td width="50%"><img src="docs/media/privacy.png" alt="Privacy step"><br>
<b>Privacy.</b> A curated catalog of settings (telemetry, ads, app permissions, ...) with their documentation;
<code>r</code> selects all recommended ones.</td>
</tr>
<tr>
<td><img src="docs/media/custom.png" alt="Custom step"><br>
<b>Custom.</b> The full inventory of the chosen edition: apps, features, capabilities, packages, services and
drivers, system apps. Names come from the image (a German ISO here); red items break Windows.</td>
<td><img src="docs/media/software.png" alt="Software step"><br>
<b>Software.</b> Programs installed at the end of setup, in their latest version from the winget catalog and checked
by SHA-256.</td>
</tr>
<tr>
<td><img src="docs/media/review.png" alt="Review step"><br>
<b>Review.</b> Everything that will happen, before anything is written.</td>
<td><img src="docs/media/build.png" alt="Finished build"><br>
<b>Build.</b> The image is extracted, serviced natively and written back; the ISO comes with its SHA-256.</td>
</tr>
</table>

## Install

Download the archive for your system from the [releases page](../../releases) and unpack it:

| System | Archive |
| --- | --- |
| Linux x86_64 | `lean11-<version>-linux-x86_64.tar.gz` |
| macOS (Apple Silicon) | `lean11-<version>-macos-arm64.tar.gz` |
| Windows 10/11 x64 | `lean11-<version>-windows-x64.zip` |

Each archive holds one self-contained binary and a `.sha256` file lies next to it.

On macOS the binary is not notarized. A browser download carries the quarantine flag, and starting it then makes
Gatekeeper show a "cannot be opened" dialog: until that dialog is answered, `lean11` hangs in the terminal without
any output (it may sit behind other windows). Remove the flag from the unpacked folder before the first start:

```
xattr -dr com.apple.quarantine ~/Downloads/lean11-<version>-macos-arm64
```

If a start already hangs, close the dialog (or press Ctrl+C), remove the flag and start it again. Alternatively allow
it under System Settings, Privacy & Security, or download with `curl`, which sets no quarantine flag:

```
base=https://github.com/solisinvictum/lean11/releases/download/v<version>
curl -LO $base/lean11-<version>-macos-arm64.tar.gz -LO $base/lean11-<version>-macos-arm64.tar.gz.sha256
shasum -a 256 -c lean11-<version>-macos-arm64.tar.gz.sha256 && tar xzf lean11-<version>-macos-arm64.tar.gz
```

`shasum -c` prints `OK` for an intact download; on Linux use `sha256sum -c` the same way.

Or build it yourself, see [Build from source](#build-from-source).

On Windows, `lean11.exe` needs no installer and no administrator rights. Run it in Windows Terminal or
PowerShell (`lean11.exe tui`, `lean11.exe build …`). The working folder must be on NTFS (hard links); Defender
scans the extracted image, so a build takes about twice as long as on Linux (about 35 min for Lean in a VM).
With updates integrated this gets much worse, because every component of the update is extracted and scanned:
excluding the working folder from Defender (Windows Security, Virus & threat protection, Exclusions, or
`Add-MpPreference -ExclusionPath <folder>` as administrator) is strongly recommended. Measured 04.12.2026 in a
VM with 8 cores and 16 GB: a 26H2 build with updates took 3.8 h with the exclusion and 12.4 h without it
(the update step alone 2.8 h instead of 10.5 h). Remove the exclusion afterwards (`Remove-MpPreference`).
Verified 26.10.2026: built on Windows 11 26H2, the ISO installs and passes all 232 checks of its privacy settings.

lean11 is one self-contained binary: WIM/ESD reading, extraction and writing (`lean11-wim`, with wimlib's
compressors translated to Rust in `lean11-codecs`), the offline registry (`lean11-hive`), UDF/ISO (`lean11-iso`) and
the Microsoft download (`lean11-msdl`) are built in. wimlib (`wimtools` / `wimlib`) and FUSE 3 are only needed
for the fallback `LEAN11_WIMLIB=1`, which uses `wimlib-imagex` and FUSE mounts instead (and needs root).

## First run

lean11 is a terminal program. Start it from a terminal, not by double-clicking it: without a command it only
prints its help and exits, so a window opened by a double-click shows the help and then does nothing.

**Linux.** Download `lean11-<version>-linux-x86_64.tar.gz`, open a terminal (Konsole, GNOME Terminal, ...) and run:

```sh
cd ~/Downloads
tar xzf lean11-<version>-linux-x86_64.tar.gz
cd lean11-<version>-linux-x86_64
./lean11 tui
```

**macOS.** Download `lean11-<version>-macos-arm64.tar.gz`, open the Terminal app and run:

```sh
cd ~/Downloads
tar xzf lean11-<version>-macos-arm64.tar.gz
xattr -dr com.apple.quarantine lean11-<version>-macos-arm64
cd lean11-<version>-macos-arm64
./lean11 tui
```

If the browser already unpacked the archive, skip the `tar` line. The `xattr` line removes the quarantine flag of
a browser download (see [Install](#install)).

**Windows.** Download `lean11-<version>-windows-x64.zip`, right-click it in Explorer and choose "Extract All". Open
the extracted folder `lean11-<version>-windows-x64`, right-click inside it, choose "Open in Terminal" and run:

```powershell
.\lean11.exe tui
```

The `./` (`.\` on Windows) is needed because the folder is not in your `PATH`. To start it as `lean11` from
anywhere, copy the binary to a folder in your `PATH`, e.g. `~/.local/bin` on Linux.

**In the wizard** the bottom line always shows the keys of the current step; Enter goes on, Esc goes back, q quits.

1. **Mode:** keep "Lean11" for a normal, serviceable Windows.
2. **Source:** press `d` to download the latest Windows 11 ISO from Microsoft (asks for the language, e.g.
   `en-US`), or `b` to browse for an ISO you already have.
3. **Edition:** for example Windows 11 Pro or Home.
4. **Components, Privacy, Custom, Software, Drivers:** what to remove, which privacy settings to apply (`r`
   selects all recommended ones), extra removals, programs and drivers. The defaults are a good start; every item
   shows its rating and what it does.
5. **Settings:** the output (ISO file, USB stick or both), the file name and the working folder (about 40 GiB
   free; on an encrypted home folder see [Use](#use)).
6. **Review:** everything that will happen; Enter starts the build.
7. **Build:** about 30 minutes on Linux. At the end lean11 shows where the ISO is; `u` writes it to a USB stick.

The same build without the wizard: `./lean11 build Win11.iso --out lean11.iso` (more examples under [Use](#use)).
If something goes wrong, please [open an issue](../../issues) with `recipe.json` and `build.log` from the job
folder.

## Use

Building does not need root: the image is extracted into the job folder (real hard links), edited there and
written back. The working folder needs room for the extracted image (about 15 GiB for Windows 11 Pro) besides
the WIM files. Its file system must allow file names of 255 characters and hard links, and it cannot be FAT or
exFAT. An encrypted home folder with eCryptfs (for example Linux Mint's "encrypt home") only allows 143 characters:
put the working folder elsewhere with `--work` (or "Working directory" in the TUI settings), e.g. `/var/tmp`.
lean11 checks this before it starts.

lean11 writes the ISO into a hidden folder beside the destination, verifies it and then publishes it without ever
replacing an existing file: by a hard link, or where the volume has none (exFAT, FAT32) by a rename that refuses to
overwrite. A volume that supports neither (some network shares) cannot take the ISO directly: build to a local
folder and copy it. If publication fails after verification, lean11 reports where it kept the completed image. Use an output directory you control with restricted access if the ISO contains
unattended setup passwords. On Windows, staging inherits permissions from the output directory.

```sh
lean11 tui                                   # wizard: mode, source/download, edition, components, privacy, custom, software, drivers, settings
lean11 download --lang de-DE --out ~/iso          # latest Windows 11 ISO from Microsoft (x64; --arch arm64 for ARM PCs)
lean11 build Win11.iso --out lean11.iso      # Lean11 (serviceable), recovery ESD
lean11 build Win11.iso --compress-level 20 --out lean11.iso   # final compression ~1/3 faster, image ~4 % larger (1-100, default 50)
lean11 build Win11.iso --mode core --accept-core --out lean11-core.iso
lean11 build Win11.iso --mode custom --enable clipchamp --core --accept-core --turbo --out custom.iso
lean11 build Win11.iso --mode custom --ssh-key ~/.ssh/id_ed25519.pub --out remote.iso   # SSH as Administrator after setup
lean11 build --resume <work>/lean11-<id>     # continue a stopped job (verified saved progress)
lean11 recover <work> [--discard]            # interrupted jobs: remove leftover workspaces, discard working copies
lean11 catalog --mode lean                      # what a mode removes or changes
lean11 inventory Win11.iso --kind feature    # full image inventory (apps, features, capabilities, ...)
```

With `--ssh-key` (Custom) the installed Windows runs an OpenSSH server on port 22 right after setup: log in with
`ssh Administrator@<host>` and the key; the session is a fully elevated administrator with PowerShell, and
`Invoke-AsSystem '<command>'` runs a command as SYSTEM (for files and keys owned by TrustedInstaller). Microsoft
Defender still scans what you run unless you add `--enable disable-defender`. Several machines can log in:
repeat `--ssh-key`, or give a file with one key per line like `authorized_keys` (in the TUI as well). The server is
set up at the end of setup, or at the first sign-in on PCs with an OEM product key in the firmware (Windows skips
the end-of-setup script there).

Core's four parts are also single Custom options: `disable-defender` and `disable-windows-update` are reversible
and keep the image serviceable; `remove-winre` and `trim-winsxs` are irreversible and need `--accept-core`
(in the TUI a confirmation), also when they come from `--recipe` or `--template`: an acknowledgement saved in a
recipe or template is never reused. `trim-winsxs` turns `disable-windows-update` on as well, because a trimmed
component store cannot take updates. Both switch setup to the legacy installer: the current one needs the recovery image
and fails without it. Example, only Defender off:
`lean11 build Win11.iso --mode lean --enable disable-defender --out lean11-nodefender.iso`.

### Updates

`--updates` (in the TUI: Settings, "Integrate current updates") builds the current Windows updates into the image, so a
fresh install starts patched instead of downloading the month's cumulative update first. x64 images only.

```sh
lean11 updates list 26300                    # what the current update set of a build line is
lean11 build Win11.iso --mode lean --updates --out lean11-updated.iso
```

lean11 downloads the set from Microsoft (Update Catalog, SHA-256 verified, cached for the next build) and shows
what it integrates before it starts:
- the newest cumulative update with its servicing stack, and the checkpoint update it builds on,
- the .NET Framework cumulative update,
- Microsoft Defender platform, engine and signatures, the Malicious Software Removal Tool and the Windows Security
  app (left out when Defender is disabled),
- the Safe OS dynamic update for the recovery environment (left out without WinRE) and the Setup dynamic update for
  the installer.

The update servicing is a native reimplementation of what DISM does offline (CBS, component store, hives, FileMaps,
advanced installers). It is checked against DISM itself: for 24H2, 25H2 and 26H2 the serviced images equal DISM's
result file for file and value for value (registry hives, component store, WMI repository), apart from values DISM
itself varies between runs (times, session ids, random GUIDs). Installed test VMs pass `sfc /scannow`,
`DISM /ScanHealth` and Windows Update.

### .NET Framework 3.5

`--netfx3` (in the TUI: Settings, ".NET Framework 3.5") turns on .NET Framework 3.5 (including 2.0) in the image, so
older programs that need it run right after setup without Windows downloading the feature. The payload comes from the
source media's own `sources\sxs` folder, nothing is downloaded. x64 images of 24H2, 25H2 and 26H2; not with Core mode or
WinSxS trimming.

```sh
lean11 build Win11.iso --mode lean --netfx3 --updates --out lean11-netfx3.iso
```

With `--updates` the feature is turned on first, so the cumulative update and the .NET Framework update service it,
the same order DISM uses. Like the update servicing, the enable session is native and checked against DISM.

### Setup questions

After the first reboot Windows setup asks for the region, keyboard (and a second layout), network, account and
privacy choices. lean11 answers these pages by default:

- region, formats and keyboard follow the language of the ISO; `--locale en-GB` and `--keyboard de-CH` (or
  `0807:00000807`, several separated by `;`) change them
- the network page is skipped (set up Wi-Fi in Windows afterwards)
- the privacy pages (location, Find my device, diagnostic data, inking and typing, tailored experiences) are
  answered with "No" and "Required only"
- `--account NAME` creates a local administrator account, so setup skips the account pages too; without a password
  or with `--account-password-file FILE` (first line). The password is readable in `autounattend.xml` on the ISO or
  stick, so treat that media like the password. Templates never carry it. Without `--account` setup asks for the
  account as usual

`--ask-setup-questions` leaves all of these pages to setup. In the TUI the same options are under Settings.
The language, keyboard and disk pages before the first reboot are not answered.

### Privacy settings

lean11 brings its own catalog of more than 160 privacy, telemetry and hardening settings (telemetry, app
permissions, search, ads, AI features, Defender data sharing, hosts blocking, firewall, Explorer, browsers, Office,
TLS and more). Every setting is verified against the image's own
ADMX templates, Microsoft's documentation or a test install, and settings for removed components are hidden
(no Edge settings when Edge is removed, no Defender settings when Defender is off). Details and the catalog
format: [docs/PRIVACY.md](docs/PRIVACY.md).

```sh
lean11 privacy list --preset recommended     # what a preset contains (levels: recommended, strict, optional)
lean11 build Win11.iso --privacy recommended --out private.iso
lean11 build Win11.iso --privacy strict --privacy-enable hibernation-off --privacy-disable search-web-off --out strict.iso
```

In the TUI the Privacy step comes after Components: Space toggles a setting (on a category heading: the
category), `r`, `s`, `n` pick the presets recommended, strict or none, `/` filters. Privacy settings build as
Custom, like `--ssh-key`.

### Ratings

Every Components option, privacy setting and (as the knowledge base grows) every inventory item carries a rating,
shown as a colored dot in the TUI together with what the item is, what removing it does and the evidence:

| Dot | Meaning |
|---|---|
| green (safe) | Setup and Windows keep working; only the named item goes, nothing else depends on it. |
| yellow (limited) | Setup and Windows keep working, but other functions or apps that build on it are impaired. |
| red (breaks) | Setup or Windows itself fails (proven by a test install or documented by Microsoft). |
| grey | Not rated yet. |

The ratings live in `crates/lean11-core/data/knowledge.toml`; format: [docs/KNOWLEDGE.md](docs/KNOWLEDGE.md).

### Additional software

Programs can be added to the image and are installed silently and machine-wide at the end of setup: Google Chrome,
Firefox, LibreWolf, Opera, Brave, Vivaldi, Thunderbird, Betterbird, VLC, IrfanView, GIMP, Deskflow, UniGetUI,
Chocolatey, Scoop and Vibepollo. The build takes the latest version from the winget catalog (the same source Windows' `winget`
uses), downloads the installer from the vendor and checks its SHA-256; setup checks it again before running it.
Vibepollo is not in winget: it comes from its latest stable GitHub release, checked against the SHA-256 GitHub
records for the file. Firefox,
Thunderbird and Betterbird come in the image language where available. Scoop installs per account: it is set up
at sign-in and needs internet then (retried at every sign-in until it succeeds). The result is logged to
`C:\Windows\Logs\lean11-software.log`.

```sh
lean11 software list
lean11 software resolve --lang de-DE         # versions, installers and URLs the build would use
lean11 build Win11.iso --mode custom --software firefox,vlc,gimp --out apps.iso
```

Any other package of the winget catalog can be added by its id with `--winget` (repeatable or comma-separated;
find ids with `winget search`, winget.run or winstall.app):

```sh
lean11 software resolve --winget 7zip.7zip --winget Microsoft.PowerToys   # check them first
lean11 build Win11.iso --mode custom --software vlc --winget 7zip.7zip,Microsoft.PowerToys --out apps.iso
```

- Only packages with a machine-wide installer and a silent switch work (MSI, Inno, NSIS, WiX, Burn, or an EXE whose
  manifest gives the switches). Per-user-only installers, MSIX, ZIP and portable packages are refused with the reason.
- Dependencies the manifest names (the Visual C++ runtime, for example) are resolved too, checked against the
  minimum version, and installed once before the packages that need them.
- The packages run as SYSTEM at the end of setup and nobody reviews them for you: add only packages you trust.
  The installer is still bound by the SHA-256 of the winget manifest.

In the TUI the Software step comes after Custom; its last row adds a winget package by its id (`a`, `d` removes
one), and the step shows the version and installer it resolved or why a package does not work. Additional software
builds as Custom.

### Drivers

Drivers can be built into the image, so setup finds the disk and the network of a PC or VM that Windows has no
driver for, and the installed Windows has them from the first start ([#18](https://github.com/solisinvictum/lean11/issues/18)).
lean11 imports them itself, the way `DISM /Add-Driver` does (driver store, INF, registry), without Windows or DISM.

```sh
lean11 drivers ~/drivers/intel-lan.zip ~/drivers/raid/       # dry run: which packages would go in, signatures
lean11 build Win11.iso --mode custom --drivers ~/drivers/intel-lan.zip --drivers ~/drivers/raid/ --out drv.iso
lean11 build Win11.iso --mode custom --virtio --out vm.iso    # KVM, QEMU, Proxmox: virtio-win drivers + guest agent
lean11 build Win11.iso --mode custom --installer nvidia.exe --installer tool.exe --installer-args "/S" --out gpu.iso
```

- `--drivers PATH` (repeatable): a folder (searched for `.inf` files), an INF file or an archive (ZIP, CAB, 7z, a
  7-Zip self-extracting EXE). Other EXE files are vendor installers: give them with `--installer` or unpack them
  first. Only packages for the image's architecture are taken.
- The installed Windows gets every package. Setup (boot.wim) and the recovery environment (WinRE) get the storage,
  network and input classes only, which keeps them small; `--drivers-all-images` gives them everything.
- Signatures are checked before the import: catalog and Authenticode signatures up to Microsoft's roots, the file
  hashes against the catalog, timestamps. Revocation is not checked. Unsigned packages or packages with an invalid
  signature are integrated with a warning and listed in the build report (a test-signed driver for a machine with
  signature enforcement turned off, for example). With Secure Boot on, 64-bit Windows loads the driver of such a
  package only if its `.sys` file carries a Microsoft signature of its own.
  `--strict-signatures` stops the build instead.
- `--virtio [stable|latest|ISO]` adds the virtio-win drivers for KVM/QEMU/Proxmox guests (storage, network, balloon,
  serial, input, GPU, RNG, virtiofs, ...). `stable` (default) and `latest` download the ISO from fedorapeople.org into
  the cache; a local ISO works too. The ISO as a whole has no published checksum, so it is not authenticated: each
  driver in it is checked by its Microsoft signature. The guest programs are MSI packages whose signatures lean11 does
  not check (virtio-win ships some of them unsigned): the build warns, `--strict-signatures` stops it, and the TUI asks.
  Pin a known ISO with `--virtio-sha256`. `--virtio-tools` chooses the guest programs installed at the end of setup: `qemu-ga` (QEMU guest
  agent) and `spice` (SPICE agent) by default, `guest-tools` (the whole installer), `winfsp` (for virtiofs) or `none`.
  Proxmox still recommends virtio-win 0.1.271 and reports failing VSS backups with the guest agent of 0.1.302: if you
  rely on guest agent backups, give an older ISO with `--virtio <file>`.
- `--installer FILE` (repeatable) runs a vendor installer (EXE or MSI) silently as SYSTEM at the end of setup. Known
  driver installers (NVIDIA, AMD chipset, Intel graphics and Wi-Fi) get their silent switches when their signature is
  valid; MSI files get `/qn /norestart`; any other EXE needs `--installer-args` (given after the `--installer` it
  belongs to). The installer is bound by its SHA-256 and checked again before it runs.

Drivers run as kernel code and installers as SYSTEM: only add what you trust. ARM64 images take the ARM64
packages (and virtio-win's `ARM64` folders), but only amd64 is tested so far. In the TUI the Drivers step comes after
Software.

### Templates

A template stores your whole choice without the ISO, edition and output: mode, Components options, privacy
settings, custom actions and settings (compression, account, SSH key, …). Apply it to any ISO, also a newer one:
custom actions are matched to that image by name without version, and what does not exist there is reported
and skipped.

```sh
lean11 build --mode lean --privacy strict --enable disable-defender --save-template mine.json   # no ISO needed
lean11 build Win11.iso --template mine.json --out lean11.iso
lean11 build Win11.iso --template mine.json --privacy-disable hibernation-off --out lean11.iso    # flags change it
```

In the TUI `t` loads and `x` saves a template (in the Mode, Components, Privacy, Settings and Review steps). A
recipe (`s` in Review) is different: it records one build including source and output. A recipe file can also be
loaded as a template. When the ISO a recipe names is missing (a recipe from another machine), lean11 takes the
same file from its downloads folder or offers to download it (language and architecture from the file name);
`lean11 build NEW.iso --recipe recipe.json` uses another ISO.

Templates and recipes also keep the drivers, virtio-win and installer choices (TUI step Drivers). Their paths
are saved relative to the file's folder, so a folder with the template, the driver packages and the installers
can be moved or passed on. Paths outside that folder (absolute, `..` or a link leading out) are shown and need a
confirmation when the file is loaded (CLI `--allow-external-paths`). Installers are bound by their sha256: a
changed file is refused. The consent to unsigned drivers and installers is never taken from a file; the TUI
asks before each build, the CLI warns (`--strict-signatures` refuses them).

The image inventory for custom actions is read in the background as soon as the edition is chosen (it takes a
few minutes); `l` in the Custom step reads it again.

Each build keeps `job.json`, `recipe.json`, `build.log`, `report.json`, `operations.json` and `timings.json` in
its job folder. Core images cannot be updated or serviced: use them only in test VMs.

### USB stick

lean11 writes a bootable installation stick itself, no Rufus or Ventoy needed: right after a build, instead of
the ISO, or from any Windows 11 ISO (also an untouched one from Microsoft).

```sh
lean11 usb --list                            # drives that can be written (USB and removable only)
lean11 usb lean11.iso                        # pick the drive, confirm, write and check
lean11 usb Win11.iso --device /dev/sdb       # any Windows 11 ISO or media folder; macOS /dev/disk4, Windows \\.\PhysicalDrive2
lean11 usb lean11.iso --image stick.img      # a disk image instead of a drive (for VMs or dd)
lean11 build Win11.iso --out lean11.iso --usb             # ISO and stick (the drive is chosen before the build)
lean11 build Win11.iso --usb /dev/sdb --usb-only          # only the stick, no ISO file
```

After a build in a terminal lean11 also asks whether to write the new ISO to a stick. In the TUI, Settings has
"Output" (ISO file, USB stick only, or both) and "USB stick"; after an ISO build `u` writes it.

- The stick boots on UEFI (Secure Boot stays on, the loaders are Microsoft-signed) and on legacy BIOS: one active
  FAT32 partition in an MBR table, only as large as the files need. The BIOS boot code is taken from
  `boot\bootsect.exe` of the medium itself.
- FAT32 holds no file larger than 4 GiB. A larger `install.wim` is split into `install.swm`, `install2.swm`, ...
  (Setup reads split images directly); a larger `install.esd` is first converted to an LZX WIM, which takes a few
  minutes.
- Everything written is read back and compared by SHA-256 (`--no-verify` skips it).
- Only USB or removable drives are offered, never the system disk. lean11 shows the drive with its partitions and
  asks before it erases anything (`--yes` skips the question).
- lean11 itself runs without root: only the small step that writes the drive asks for administrator rights
  (`sudo` or `pkexec` on Linux, `sudo` on macOS, the UAC prompt on Windows). The TUI leaves the full-screen view
  for that moment.
- A mounted Ventoy stick is recognized: lean11 offers to copy the ISO onto it instead of erasing it
  (`--no-ventoy` erases it).

## Build from source

Requirements: Rust 1.96 or newer (rustup) and a C compiler (for the TLS library). There are no
runtime dependencies; `wimtools` and `fuse3` are only needed for the fallback `LEAN11_WIMLIB=1`.

```sh
cargo build --release --locked
```

### Container

The [Containerfile](Containerfile) builds lean11 in a container and runs it in a small Debian image (about
100 MB), with Podman or Docker. Mount a folder for the source ISO, the output and the working copy (about
40 GiB free on a file system with hard links and 255-character names):

```sh
podman build -t lean11 .                     # docker build -t lean11 -f Containerfile .
podman run --rm -it -v "$PWD:/data" lean11 download --lang en-US --out /data
podman run --rm -it -v "$PWD:/data" lean11 build /data/Win11_26H2_English_x64.iso --out /data/lean11.iso
podman run --rm -it -v "$PWD:/data" lean11 tui
```

With Docker add `--user "$(id -u):$(id -g)"` so the files belong to you.

### GitHub Actions

Fork this repository, open **Actions**, choose **build-iso** and **Run workflow**: pick the language, edition,
mode (or a template from your fork) and compression. The workflow downloads Windows 11 from Microsoft, builds it
with the latest lean11 release and uploads the ISO as an artifact (kept for one day by default). A run takes
about 35 minutes on a standard runner and needs about 40 GiB of its disk.

Keep the ISO to yourself: Microsoft's license does not allow redistributing Windows images, and in a public fork
every signed-in GitHub user can download the artifacts of a run. Delete the run once you have the ISO, or use a
private fork (artifacts of private repositories count against your storage quota).

## Questions and feedback

Please use the [issues](../../issues) of this repository for questions, bug reports and ideas: that is where
I read and answer.

A note on the It's FOSS community forum: there is a thread about lean11
([Has anyone used lean11?](https://itsfoss.community/t/16794)) that I wanted to answer. My account there was
deleted, I was not told why, and I am not allowed to sign up again. I asked the forum's support for the reason,
but there was no answer: apparently there is no interest in answering me. So I cannot reply in that thread.
If you came here from it, feel free to ask your question in an issue instead.

## License

Copyright (C) 2026 solisinvictum

lean11 is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General
Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option)
any later version. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.

In short: whoever distributes lean11 or a work based on it, or lets others use a modified version over a network
(for example as a web service), has to make the complete corresponding source code available under the same
license.

Included third-party code keeps its own license: the XPRESS, LZX and LZMS compressors in `crates/lean11-codecs`
are translated from wimlib (LGPL-2.1-or-later and MIT, see that crate's README); the MSDelta decoder comes from
[msdelta](https://github.com/jlevere/msdelta) (MIT OR Apache-2.0), included with lean11's changes in
`vendor/msdelta` (see `LEAN11-PATCH.md` there). lean11 is not affiliated with Microsoft;
Windows is a trademark of Microsoft Corporation.
