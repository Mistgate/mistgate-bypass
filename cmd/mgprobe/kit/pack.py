"""Packs the probe for people: pack.py <builds> <out>.

<builds> holds mgprobe-windows-amd64.exe, mgprobe-windows-arm64.exe, mgprobe-linux-amd64 and the signed bundle
«Проверка сети.app». <out> gets one archive per system, each with the program and «Инструкция.html», and SHA256SUMS.
The zip files are written here and not by a zip tool so that the Russian names carry the UTF-8 flag (Windows Explorer
reads nothing else) and the programs keep their executable bit.
"""
import hashlib, os, sys, tarfile, zipfile

builds, out = sys.argv[1], sys.argv[2]
here = os.path.dirname(os.path.abspath(__file__))
top = "Проверка сети Mistgate/"
guide = (os.path.join(here, "instruction.html"), top + "Инструкция.html", 0o644)
app = "Проверка сети.app"
kits = {
    "mistgate-proverka-seti-windows.zip": [
        (os.path.join(builds, "mgprobe-windows-amd64.exe"), top + "Проверка сети.exe", 0o755),
        (os.path.join(builds, "mgprobe-windows-arm64.exe"), top + "Для Windows на ARM/Проверка сети.exe", 0o755),
        guide,
    ],
    "mistgate-proverka-seti-macos.zip": [
        (os.path.join(d, f), top + app + os.path.join(d, f)[len(os.path.join(builds, app)):].replace(os.sep, "/"),
         0o755 if os.access(os.path.join(d, f), os.X_OK) else 0o644)
        for d, _, files in os.walk(os.path.join(builds, app)) for f in sorted(files)
    ] + [guide],
    "mistgate-proverka-seti-linux.tar.gz": [
        (os.path.join(builds, "mgprobe-linux-amd64"), top + "proverka-seti", 0o755),
        guide,
    ],
}
os.makedirs(out, exist_ok=True)
sums = []
for name, files in kits.items():
    path = os.path.join(out, name)
    if name.endswith(".zip"):
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for src, arc, mode in files:
                info = zipfile.ZipInfo(arc, (2026, 1, 1, 0, 0, 0))
                info.create_system, info.external_attr, info.compress_type = 3, (0o100000 | mode) << 16, zipfile.ZIP_DEFLATED
                with open(src, "rb") as f:
                    z.writestr(info, f.read())
    else:
        with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as t:
            for src, arc, mode in files:
                info = t.gettarinfo(src, arc)
                info.mode, info.uid, info.gid, info.uname, info.gname = mode, 0, 0, "", ""
                with open(src, "rb") as f:
                    t.addfile(info, f)
    with open(path, "rb") as f:
        sums.append(hashlib.sha256(f.read()).hexdigest() + "  " + name)
    print(name, os.path.getsize(path), "bytes,", len(files), "files")
with open(os.path.join(out, "SHA256SUMS"), "w", newline="\n") as f:
    f.write("\n".join(sums) + "\n")
