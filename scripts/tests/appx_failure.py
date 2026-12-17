#!/usr/bin/env python3
"""Exercise AppX servicing using only generated media; no image is booted.

Run with target/debug/lean11 and a directory on a volume with
40 GiB free (the CLI preflight). Requires wimlib-imagex, hivexregedit and 7z.
Pass --baseline to reproduce the original bug with an unpatched binary.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

APP = "Microsoft.BingWeather_1.0_x64__test"
OTHER = "Example.Keep_1.0_x64__test"
SHARED = "Example.Shared_1.0_x64__test"
STORE = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore"
APPS = "Program Files/WindowsApps"
XML = "ProgramData/Microsoft/Windows/AppxProvisioning.xml"
LICENSE = "ProgramData/Microsoft/Windows/ClipSVC/Install/Apps/Microsoft.BingWeather_test.xml"
SOFTWARE = "Windows/System32/config/SOFTWARE"
OLD_WARNING = "provisioned apps were not removed:"
UPDATE_MARKER = "Windows/synthetic-update.txt"
SETUP_UPDATE_MARKER = "sources/synthetic-update.txt"
UPDATE_BYTES = b"synthetic update payload"


def run(*args, expected=0, input_text=None, env=None, cwd=None):
    cmd = [str(arg) for arg in args]
    result = subprocess.run(cmd, input=input_text, env=env, cwd=cwd, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    if result.returncode != expected:
        raise AssertionError(f"{cmd} returned {result.returncode}, expected {expected}\n{result.stdout}")
    return result.stdout


def empty_hive(path):
    # A single hbin with one security cell, one compressed-name root cell and free space.
    # The layout mirrors the synthetic hive in lean11-hive's synthetic_edit_roundtrip.
    data = bytearray(8192)
    data[:4] = b"regf"
    for offset, value in [(4, 1), (8, 1), (0x14, 1), (0x18, 5), (0x20, 1),
                          (0x24, 0x50), (0x28, 4096), (0x2C, 1)]:
        struct.pack_into("<I", data, offset, value)
    data[4096:4100] = b"hbin"
    struct.pack_into("<I", data, 4104, 4096)
    struct.pack_into("<i2s2xIIII", data, 4096 + 0x20, -48, b"sk", 0x20, 0x20, 1, 20)
    struct.pack_into("<BBH", data, 4096 + 0x38, 1, 0, 0x8000)
    root = 4096 + 0x54
    struct.pack_into("<i2sH", data, root - 4, -88, b"nk", 0x2C)
    for field in (16, 28, 32, 40, 48):
        struct.pack_into("<I", data, root + field, 0xFFFFFFFF)
    struct.pack_into("<I", data, root + 44, 0x20)
    struct.pack_into("<H", data, root + 72, 4)
    data[root + 76:root + 80] = b"ROOT"
    struct.pack_into("<i", data, 4096 + 0xA8, 4096 - 0xA8)
    checksum = 0
    for (word,) in struct.iter_unpack("<I", data[:0x1FC]):
        checksum ^= word
    struct.pack_into("<I", data, 0x1FC, checksum)
    write(path, data)


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def make_media(case, defect=None):
    image = case / "image"
    media = case / "media"
    empty_hive(image / SOFTWARE)
    for rel in ("Windows/System32/config/SYSTEM", "Windows/System32/config/DEFAULT",
                "Users/Default/NTUSER.DAT"):
        write(image / rel, (image / SOFTWARE).read_bytes())
    if defect != "no-store":
        keys = [
            rf"Applications\{APP}\{SHARED}", rf"Applications\{OTHER}\{SHARED}",
            rf"Staged\Microsoft.BingWeather_test\{APP}", rf"Staged\Example.Keep_test\{OTHER}",
            rf"Staged\Example.Shared_test\{SHARED}",
        ]
        paths = {}
        for key in keys:
            parts = rf"{STORE}\{key}".split("\\")
            for length in range(1, len(parts) + 1):
                paths["\\".join(parts[:length])] = None
        registry = "Windows Registry Editor Version 5.00\n\n"
        registry += "\n\n".join(rf"[HKEY_LOCAL_MACHINE\SOFTWARE\{key}]" for key in paths) + "\n"
        run("hivexregedit", "--merge", "--prefix", r"HKEY_LOCAL_MACHINE\SOFTWARE",
            image / SOFTWARE, input_text=registry)
    for package in (APP, OTHER, SHARED):
        payload = image / APPS / package
        if defect != "payload-file" or package != APP:
            payload /= "marker"
        write(payload, package.encode())
    write(image / LICENSE, b"synthetic license")
    if defect == "xml-directory":
        # The path resolves, but reading a directory as a file fails even under root.
        (image / XML).mkdir(parents=True)
    else:
        entries = "".join(f'<Package FullName="{p}"/>' for p in (APP, OTHER, SHARED))
        write(image / XML, f"<Provisioned>{entries}</Provisioned>".encode())
    write(media / "boot/etfsboot.com", bytes(2048))
    write(media / "efi/microsoft/boot/efisys.bin", bytes(2048))
    write(case / "boot/marker", b"synthetic setup")
    install = media / "sources/install.wim"
    install.parent.mkdir()
    run("wimlib-imagex", "capture", image, install, "Synthetic Pro", "--compress=none")
    run("wimlib-imagex", "info", install, "1", "--image-property", "WINDOWS/ARCH=9",
        "--image-property", "WINDOWS/VERSION/MAJOR=10", "--image-property", "WINDOWS/VERSION/BUILD=26300",
        "--image-property", "WINDOWS/EDITIONID=Professional")
    run("wimlib-imagex", "capture", case / "boot", media / "sources/boot.wim", "Synthetic Setup", "--compress=none")
    return media


def build(binary, case, defect, expected, option="news-weather", usb=False):
    media = make_media(case, defect)
    output = case / "result.iso"
    args = ("build", media, "--mode", "custom", "--edition", "1", "--compression", "fast",
            "--keep-work", "--enable", option, "--work", case / "jobs", "--out", output)
    env = None
    if usb:
        args += ("--usb", "--usb-only")
        env = dict(os.environ, LEAN11_TEST_USB_IMAGE=str(case / "usb.img"))
    log = run(binary, *args, expected=expected, env=env)
    job, = (case / "jobs").glob("lean11-*")
    return output, job, log


def extract(wim, directory):
    run("wimlib-imagex", "verify", wim)
    run("wimlib-imagex", "apply", wim, "1", directory)
    return directory


def check_app(image, removed, *, xml_directory=False):
    reg = run("hivexregedit", "--export", "--prefix", r"HKEY_LOCAL_MACHINE\SOFTWARE",
              image / SOFTWARE, rf"\{STORE}")
    assert (rf"\Applications\{APP}]" in reg) != removed
    assert (r"\Deprovisioned\Microsoft.BingWeather_test]" in reg) == removed
    assert (rf"\Staged\Microsoft.BingWeather_test\{APP}]" in reg) != removed
    assert (image / APPS / APP / "marker").exists() != removed
    assert (image / LICENSE).exists() != removed
    for package, family in ((OTHER, "Example.Keep_test"), (SHARED, "Example.Shared_test")):
        assert rf"\Staged\{family}\{package}]" in reg
        assert (image / APPS / package / "marker").read_text() == package
    assert rf"\Applications\{OTHER}\{SHARED}]" in reg
    xml_path = image / XML
    if xml_directory:
        assert xml_path.is_dir(), xml_path
    else:
        assert xml_path.is_file(), xml_path
        xml = xml_path.read_text()
        assert (APP in xml) != removed
        assert OTHER in xml and SHARED in xml


def state(job):
    return json.loads((job / "job.json").read_text())


def operations(job):
    return {op["Id"]: op for op in json.loads((job / "operations.json").read_text())}


def digest(data):
    return [len(data), hashlib.sha256(data).hexdigest()]


def check_failed(output, job, detail, stage="exported"):
    assert not output.exists() and not output.with_suffix(".iso.part").exists()
    assert not any(output.parent.glob(".lean11-iso-*"))
    saved = state(job)
    assert saved["stage"] == stage and not saved["removed"] and not saved["sha256"]
    assert not saved["warnings"]
    image = (job / "install-work.wim").read_bytes()
    assert saved["checkpoint"]["working"] == digest(image)
    assert "sources/install.wim" not in saved["checkpoint"]["media"]
    ops = operations(job)
    assert ops["stage:Serviced"]["State"] == "Failed"
    assert ops["appx"]["State"] == "Failed" and detail in ops["appx"]["Detail"]
    assert f"app:{APP}" not in ops
    assert not ({"stage:Compressed", "stage:BootImage", "stage:Iso", "stage:Usb"} & ops.keys())
    return image


def recipe_digest(recipe):
    # Match Builder's digest of the serialized recipe without its output destination.
    recipe = dict(recipe, output="")
    recipe.pop("no_iso", None)
    encoded = json.dumps(recipe, ensure_ascii=False, separators=(",", ":")).encode()
    return digest(encoded)[1]


def seed_updated_checkpoint(job, repair_xml=False):
    # Use the shapes exported by the real CLI. Stand in for update_image() by making
    # committed WIM and setup media changes and recording their normal checkpoints.
    saved = state(job)
    assert saved["stage"] == "exported"
    assert saved["checkpoint"]["recipe"] == recipe_digest(saved["recipe"])
    saved["recipe"]["updates"] = True
    saved["checkpoint"]["recipe"] = recipe_digest(saved["recipe"])

    wim = job / "install-work.wim"
    write(job / "update-marker.txt", UPDATE_BYTES)
    commands = [f'add update-marker.txt "{UPDATE_MARKER}"']
    if repair_xml:
        entries = "".join(f'<Package FullName="{p}"/>' for p in (APP, OTHER, SHARED))
        write(job / "valid-provisioning.xml", f"<Provisioned>{entries}</Provisioned>".encode())
        commands += [f'delete --recursive "{XML}"', f'add valid-provisioning.xml "{XML}"']
    run("wimlib-imagex", "update", wim, "1", cwd=job, input_text="\n".join(commands) + "\n")
    revision = "12345"
    run("wimlib-imagex", "info", wim, "1", "--image-property", f"WINDOWS/VERSION/SPBUILD={revision}")
    media_marker = job / "media" / SETUP_UPDATE_MARKER
    write(media_marker, UPDATE_BYTES)
    saved["checkpoint"]["working"] = digest(wim.read_bytes())
    saved["checkpoint"]["media"][SETUP_UPDATE_MARKER] = digest(UPDATE_BYTES)
    saved["image"]["service_pack_build"] = revision
    saved["updates"] = [{"Kb": "KB-SYNTHETIC", "Role": "Cumulative", "Title": "Synthetic update",
                         "File": "synthetic.msu", "Build": f"26300.{revision}"}]
    saved["operations"] = [op for op in saved["operations"]
                           if op["Id"] in ("stage:Media", "stage:Exported")]
    saved["operations"].append({
        "Id": "stage:Updated", "Stage": "Integrate updates", "Title": "Integrate updates",
        "State": "Completed", "Detail": None, "DurationMilliseconds": 0,
    })
    saved["timings"].append(["Integrate updates", 0])
    saved["stage"] = "updated"
    (job / "job.json").write_text(json.dumps(saved))
    return saved


def check_updated_resume(binary, root):
    output, job, _ = build(binary, root / "updated-failure", "xml-directory", 1)
    seeded = seed_updated_checkpoint(job)
    working = (job / "install-work.wim").read_bytes()
    log = run(binary, "build", "--resume", job, expected=1)
    assert "Saved progress verified" in log and "Integrate updates: already done" in log
    assert APP in log and "AppxProvisioning.xml" in log
    assert check_failed(output, job, APP, stage="updated") == working
    saved = state(job)
    assert saved["resumed_from"] == "Updated" and saved["checkpoint"] == seeded["checkpoint"]
    assert saved["updates"] == seeded["updates"]
    assert operations(job)["stage:Updated"] == seeded["operations"][-1]
    assert (job / "media" / SETUP_UPDATE_MARKER).read_bytes() == UPDATE_BYTES
    image = extract(job / "install-work.wim", root / "updated-working")
    assert (image / UPDATE_MARKER).read_bytes() == UPDATE_BYTES
    check_app(image, removed=False, xml_directory=True)

    # A second attempt after the AppX failure still starts from the same update.
    log = run(binary, "build", "--resume", job, expected=1)
    assert "Integrate updates: already done" in log and "AppxProvisioning.xml" in log
    assert check_failed(output, job, APP, stage="updated") == working
    assert state(job)["checkpoint"] == seeded["checkpoint"]

    # Resume must reject even a same-size edit to setup media saved by the update.
    write(job / "media" / SETUP_UPDATE_MARKER, bytes(len(UPDATE_BYTES)))
    log = run(binary, "build", "--resume", job, expected=1)
    assert f"The staged file {SETUP_UPDATE_MARKER} changed" in log and not output.exists()

    output, job, _ = build(binary, root / "updated-success", "xml-directory", 1)
    seeded = seed_updated_checkpoint(job, repair_xml=True)
    log = run(binary, "build", "--resume", job)
    assert "Saved progress verified" in log and "Integrate updates: already done" in log
    assert output.is_file() and state(job)["stage"] == "done"
    assert state(job)["updates"] == seeded["updates"]
    assert operations(job)["stage:Updated"] == seeded["operations"][-1]
    published = root / "updated-published"
    run("7z", "x", f"-o{published}", output, "sources/install.wim", SETUP_UPDATE_MARKER)
    assert (published / SETUP_UPDATE_MARKER).read_bytes() == UPDATE_BYTES
    image = extract(published / "sources/install.wim", published / "applied")
    assert (image / UPDATE_MARKER).read_bytes() == UPDATE_BYTES
    check_app(image, removed=True)
    print("Passed: updated checkpoint retained on failure, tampered media rejected, and valid resume published both update markers.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("work_parent", type=Path, help="existing directory on the work volume")
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    assert os.environ.get("LEAN11_WIMLIB") in (None, "", "0"), "This regression exercises the native backend"
    with tempfile.TemporaryDirectory(prefix="lean11-appx-", dir=args.work_parent.resolve()) as temp:
        root = Path(temp)
        case = root / "xml-failure"
        output, job, log = build(binary, case, "xml-directory", 0 if args.baseline else 1)
        if args.baseline:
            saved = state(job)
            assert output.is_file() and saved["stage"] == "done"
            assert any(w.startswith(OLD_WARNING) and "os error" in w
                       for w in saved["warnings"])
            ops = operations(job)
            assert not saved["removed"] and f"app:{APP}" not in ops and "appx" not in ops
            assert ops["stage:Serviced"]["State"] == "Completed"
            assert ops["stage:Iso"]["State"] == "Completed"
            assert f"removed provisioned app {APP}" in log
            working = job / "install-work.wim"
            assert saved["checkpoint"]["working"] == digest(working.read_bytes())
            staged = job / "media/sources/install.wim"
            assert saved["checkpoint"]["media"]["sources/install.wim"] == digest(staged.read_bytes())
            image = extract(working, case / "working")
            # The failure happens after the registry, payload and license edits.
            check_app(image, removed=True, xml_directory=True)
            published = case / "published"
            run("7z", "x", f"-o{published}", output, "sources/install.wim")
            published_image = extract(published / "sources/install.wim", published / "applied")
            check_app(published_image, removed=True, xml_directory=True)
            print("Baseline reproduced: exit 0 and completed servicing/ISO stages after the XML read failure.")
            print("The working and published WIMs both contained partial registry, payload and license removal.")
            return

        assert APP in log and "AppxProvisioning.xml" in log and "cannot read" in log
        assert f"removed provisioned app {APP}" not in log
        saved_image = check_failed(output, job, APP)
        image = extract(job / "install-work.wim", case / "working")
        check_app(image, removed=False, xml_directory=True)
        assert not (job / "mount").exists()

        # Model an interrupted attempt with a marked native workspace and an old
        # AppX warning, while the verified WIM is still at the exported checkpoint.
        write(job / "mount/interrupted", b"leftover workspace")
        (job / ".mount.lean11-workspace").write_text(str(job / "install-work.wim"))
        interrupted = state(job)
        interrupted["warnings"].append(f"{OLD_WARNING} synthetic interrupted attempt")
        (job / "job.json").write_text(json.dumps(interrupted))
        retry = run(binary, "build", "--resume", job, expected=1)
        assert "removing a leftover workspace" in retry and "Saved progress verified" in retry
        assert "AppxProvisioning.xml" in retry and not (job / "mount").exists()
        assert check_failed(output, job, APP) == saved_image

        # A lost/failed discard or an interrupted commit must not make changed bytes resumable.
        working = job / "install-work.wim"
        working.write_bytes(saved_image + b"changed")
        retry = run(binary, "build", "--resume", job, expected=1)
        assert "SHA-256 differs" in retry and not output.exists()
        working.write_bytes(saved_image)

        legacy = state(job)
        legacy["stage"] = "serviced"
        legacy["warnings"].append(f"{OLD_WARNING} synthetic legacy error")
        (job / "job.json").write_text(json.dumps(legacy))
        retry = run(binary, "build", "--resume", job, expected=1)
        assert "saved servicing stage recorded an AppX removal failure" in retry and not output.exists()

        output, job, log = build(binary, root / "before-mutation", "no-store", 1)
        assert "image has no provisioned app store" in log
        check_failed(output, job, "image has no provisioned app store")
        image = extract(job / "install-work.wim", root / "before-working")
        assert (image / APPS / APP / "marker").read_text() == APP
        assert (image / SOFTWARE).read_bytes() == (root / "before-mutation/image" / SOFTWARE).read_bytes()

        output, job, log = build(binary, root / "payload-failure", "payload-file", 1)
        assert "cannot delete" in log and APP in log
        check_failed(output, job, "cannot delete")
        image = extract(job / "install-work.wim", root / "payload-working")
        assert (image / APPS / APP).read_text() == APP
        assert (image / SOFTWARE).read_bytes() == (root / "payload-failure/image" / SOFTWARE).read_bytes()

        output, job, _ = build(binary, root / "no-match", None, 0, option="xbox")
        assert output.is_file() and operations(job)["appx"]["State"] == "Skipped"
        assert not state(job)["removed"]
        check_app(extract(job / "install-work.wim", root / "unchanged"), removed=False)

        output, job, log = build(binary, root / "success", None, 0)
        assert output.is_file() and state(job)["removed"] == [f"app {APP}"]
        assert operations(job)[f"app:{APP}"]["State"] == "Completed"
        assert f"removed provisioned app {APP}" in log
        published = root / "published"
        run("7z", "x", f"-o{published}", output, "sources/install.wim")
        check_app(extract(published / "sources/install.wim", published / "applied"), removed=True)

        case = root / "usb-only"
        output, job, _ = build(binary, case, "xml-directory", 1, usb=True)
        check_failed(output, job, APP)
        assert not (case / "usb.img").exists()
        print("Passed: early and late failures, AppX reporting, exported resume, legacy rejection, no match, published WIM integrity, and no USB image on failure.")

        check_updated_resume(binary, root)


if __name__ == "__main__":
    main()
