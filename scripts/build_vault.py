"""Build the Vault desktop app with the fixed public profile and verified Tor runtime."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

PROJECT = Path(__file__).resolve().parents[1]
# Relative paths and SHA-256 values of the extracted, unmodified 16.0.3 Expert Bundle.
TOR_TREE = {"arm64": "c62f7f9ee5b7135410728f81856a6698296006293bcca9f1deaeec7033a40a85",
            "amd64": "2aa650e44b8053f719dbb2117643e410f07af60d0a351b48e75eaaf190f99cda"}
VERSION = "1.0.0"


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def archive(tree, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as tmp:
        result = Path(tmp.name)
    try:
        with ZipFile(result, "w", compression=ZIP_DEFLATED, compresslevel=6) as z:
            for entry in sorted(tree.rglob("*")):
                name = entry.relative_to(tree).as_posix()
                info = ZipInfo(name + "/" if entry.is_dir() else name)
                info.create_system = 3
                if entry.is_dir():
                    info.external_attr = ((stat.S_IFDIR | 0o755) << 16) | 0x10
                    z.writestr(info, b"")
                else:
                    mode = (0o755 if entry.stat().st_mode & 0o111 else 0o644)
                    info.external_attr = (stat.S_IFREG | mode) << 16
                    info.compress_type = ZIP_DEFLATED
                    with entry.open("rb") as source, z.open(info, "w") as target:
                        shutil.copyfileobj(source, target)
        result.chmod(0o644)
        os.replace(result, destination)
    finally:
        result.unlink(missing_ok=True)


def verify_tor(tor, arch):
    files = {}
    for child in sorted(tor.rglob("*")):
        if child.is_symlink() or not (child.is_dir() or child.is_file()):
            raise ValueError("Unexpected entry in Tor runtime")
        if child.is_file():
            files[child.relative_to(tor).as_posix()] = sha(child)
    manifest = "".join(f"{value}  {name}\n" for name, value in sorted(files.items()))
    if hashlib.sha256(manifest.encode()).hexdigest() != TOR_TREE[arch]:
        raise ValueError(f"Tor runtime differs from the pinned macOS {arch} Expert Bundle")


TOR_HASHES = {
    "windows/amd64": "9649d9d133af2c619f804cbf10bfa031c7cc5c083263d6a8b3105989274a7337",
    "linux/amd64": "ecf20f85eae3ff2651b1c0daa312b4933c7c63835841c66a45cc5069acfa13ea",
}


def copy_runtime(source, target, platform):
    if platform.startswith("darwin/"):
        verify_tor(source, platform.split("/")[1])
    else:
        paths = sorted(source.rglob("*"), key=lambda p: p.relative_to(source).as_posix())
        if any(p.is_symlink() or not (p.is_dir() or p.is_file()) for p in paths):
            raise ValueError("Unexpected entry in the Tor runtime")
        record = "".join(f"{sha(p)}  {p.relative_to(source).as_posix()}\n" for p in paths if p.is_file())
        if hashlib.sha256(record.encode()).hexdigest() != TOR_HASHES[platform]:
            raise ValueError("Tor runtime differs from the pinned Expert Bundle")
    shutil.copytree(source, target)
    for exe in (target / "tor").rglob("*"):
        if exe.is_file() and (exe.name in {"tor", "lyrebird", "conjure-client"} or exe.suffix == ".exe"):
            exe.chmod(0o755)


def mac_bundle(stage, version=VERSION, build="10000", bundle_id="org.brivacoin.vault"):
    contents = stage / "Brivacoin.app/Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "Resources").mkdir()
    png = (PROJECT / "build/appicon.png").read_bytes()
    (contents / "Resources/Brivacoin.icns").write_bytes(b"icns" + struct.pack(">I", len(png) + 16)
        + b"ic09" + struct.pack(">I", len(png) + 8) + png)
    plist = {"CFBundleExecutable": "Brivacoin", "CFBundleName": "Brivacoin", "CFBundleDisplayName": "Brivacoin",
             "CFBundleIdentifier": bundle_id, "CFBundleInfoDictionaryVersion": "6.0",
             "CFBundlePackageType": "APPL", "CFBundleShortVersionString": version.split("-")[0], "CFBundleVersion": build,
             "CFBundleIconFile": "Brivacoin.icns", "LSMinimumSystemVersion": "13.0",
             "NSHighResolutionCapable": True, "NSPrincipalClass": "NSApplication"}
    (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
    return contents / "MacOS/Brivacoin", contents / "Resources/tor-bundle"


def mac_sign_runtime(tor, rcodesign=None):
    # Seal nested code first. The upstream arm64 Tor has a stale load-command page signature.
    for path in sorted((tor / "tor").rglob("*")):
        if not path.is_file() or path.read_bytes()[:4] != bytes.fromhex("cffaedfe"):
            continue
        ident = "local.brivacoin.runtime." + path.name
        if rcodesign:
            subprocess.run([rcodesign, "-C", os.devnull, "sign", "--binary-identifier", ident, path], check=True)
        else:
            subprocess.run(["codesign", "--force", "--sign", "-", "--timestamp=none", "--identifier", ident, path], check=True)
            subprocess.run(["codesign", "--verify", "--strict", path], check=True)


def mac_sign(contents, rcodesign):
    mac_sign_runtime(contents / "Resources/tor-bundle", rcodesign)
    if rcodesign:
        subprocess.run([rcodesign, "-C", os.devnull, "sign", "--shallow", "--exclude", "**", contents.parent], check=True)
    else:
        subprocess.run(["codesign", "--force", "--sign", "-", "--timestamp=none", contents.parent], check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", contents.parent], check=True)


def build_windows(go, wails, destination, project=PROJECT, ldflags="-s -w -buildid="):
    # Wails creates temporary Windows manifest/icon resources in the source
    # folder. Isolate that work so parallel Mac and Linux builds see clean inputs.
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp)
        for name in ("internal", "pkg", "frontend", "build"):
            shutil.copytree(project / name, source / name, ignore=shutil.ignore_patterns(
                "bin", "tor-cache", "*.enc", "*.pem", "*.key", "*.dat", "private-*.json", "node.json"))
        for path in [*project.glob("*.go"), project / "go.mod", project / "go.sum", project / "wails.json"]:
            shutil.copyfile(path, source / path.name)
        subprocess.run([wails, "build", "-platform", "windows/amd64", "-o", "Brivacoin.exe", "-compiler", go,
                        "-m", "-nosyncgomod", "-s", "-skipbindings", "-skipembedcreate", "-trimpath",
                        "-ldflags", ldflags, "-webview2", "error"], cwd=source, check=True,
                       env={**os.environ, "PATH": str(Path(shutil.which(go) or go).resolve().parent)
                            + os.pathsep + os.environ["PATH"], "GOTOOLCHAIN": "local", "CGO_ENABLED": "0"})
        shutil.copyfile(source / "build/bin/Brivacoin.exe", destination)
        destination.chmod(0o755)



PROFILE_SHA256 = "d86a4d8e24246473717ef08b00f7bb0908fb2537fdb09ae73575ba9ca4978250"
TARGETS = {"linux/amd64": "Linux-x64", "darwin/arm64": "Mac-Apple-Silicon", "windows/amd64": "Windows-x64"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=TARGETS, required=True)
    parser.add_argument("--out", type=Path, default=PROJECT / "build/bin")
    args = parser.parse_args()
    platform = args.platform
    system, arch = platform.split("/")
    profile = PROJECT / "network/brivacoin-public.json"
    if sha(profile) != PROFILE_SHA256:
        raise ValueError("The signed Brivacoin profile has changed")
    genesis = json.loads(profile.read_bytes())["genesis_id"]
    if subprocess.check_output(["go", "env", "GOHOSTOS", "GOHOSTARCH"], text=True).split() != [system, arch]:
        raise ValueError("Build on the destination operating system and architecture")
    destination = args.out / f"Brivacoin-{VERSION}-Vault-{TARGETS[platform]}.zip"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        stage = root / "Vault"
        stage.mkdir()
        if system == "darwin":
            exe, tor = mac_bundle(stage)
        else:
            exe = stage / ("Brivacoin.exe" if system == "windows" else "Brivacoin")
            tor = stage / "tor-bundle"
        copy_runtime(PROJECT / "build/bin/tor-bundle", tor, platform)
        flags = "-s -w -buildid="
        if system == "windows":
            build_windows("go", "wails", exe, PROJECT, flags)
        else:
            tags = "desktop,production" + (",webkit2_41" if system == "linux" else "")
            subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-tags", tags,
                            "-ldflags", flags, "-o", exe, "."], cwd=PROJECT, check=True,
                           env={**os.environ, "GOTOOLCHAIN":"local", "CGO_ENABLED":"1"})
            exe.chmod(0o755)
        if system == "darwin":
            mac_sign(exe.parents[1], None)
            shutil.copyfile(PROJECT/"build/licenses/LLVM-compiler-rt.txt", stage/"LLVM-compiler-rt.txt")
        if genesis.encode("ascii") not in exe.read_bytes():
            raise ValueError("Application does not contain the official network fingerprint")
        shutil.copyfile(profile, stage/profile.name)
        shutil.copyfile(PROJECT/"LICENSE", stage/"LICENSE")
        shutil.copyfile(PROJECT/"USER-GUIDE.txt", stage/"README.txt")
        (stage/"THIRD-PARTY-NOTICES.txt").write_bytes(
            (PROJECT/"build/licenses/kilic-bls12-381.txt").read_bytes()+b"\n\n"+(PROJECT/"THIRD-PARTY-NOTICES.txt").read_bytes())
        (stage/"BUILDINFO.txt").write_text(
            f"Brivacoin Vault {VERSION}\nplatform={platform}\ngenesis_id={genesis}\ncreator=Ibram\n",encoding="ascii")
        files = {f.relative_to(stage).as_posix():sha(f) for f in stage.rglob("*") if f.is_file()}
        manifest = "".join(f"{files[n]}  {n}\n" for n in sorted(files))
        (stage/"SHA256SUMS.txt").write_bytes(manifest.encode("ascii"))
        archive(stage,destination)
        with ZipFile(destination) as z:
            entries = [item.filename for item in z.infolist() if not item.is_dir()]
            if len(entries) != len(files)+1 or set(entries) != set(files) | {"SHA256SUMS.txt"}:
                raise ValueError("Invalid package contents")
            if z.testzip() or any(hashlib.sha256(z.read(n)).hexdigest() != h for n,h in files.items()):
                raise ValueError("Invalid package checksum")
    digest = f"{sha(destination)}  {destination.name}\n"
    destination.with_suffix(".zip.sha256").write_bytes(digest.encode("ascii"))
    print(digest, end="")


if __name__ == "__main__":
    main()
