#!/usr/bin/env python3
"""Build the MC-01 / MC-01N fixture jars (qa:mac-minecraft) with stdlib only (no JDK, no downloads).
Deterministic: fixed zip timestamps so sha256 is stable across rebuilds.

Source: QA research drop (fixtures-sv-pl/build_fixtures.py, 2026-10-17). Only change for the repo:
each jar is written into its case directory under fixtures/minecraft-cases/<ID>/ (see DEST)
instead of next to this script. Jar bytes / sha256 are unchanged; verify with
`python3 build_fixtures.py && shasum -a 256 -c SHA256SUMS`.
The Paper FX-PL-03/04/05 jars moved with their cases to the qa:paper-minecraft work, which carries
them as build_paper_fixtures.py / SHA256SUMS.paper, so no file is in both trees."""
import struct, zipfile, hashlib, pathlib
OUT = pathlib.Path(__file__).parent
DEST = {  # jar -> path relative to fixtures/minecraft-cases/
    "jfx-cloth-dependent-1.0.0.jar": "MC-01/instance/mods/jfx-cloth-dependent-1.0.0.jar",
    "jfx-orphan-dependent-1.0.0.jar": "MC-01N/instance/mods/jfx-orphan-dependent-1.0.0.jar",
}
TS = (2026, 1, 1, 0, 0, 0)
MANIFEST = "Manifest-Version: 1.0\r\nCreated-By: jfx-fixture-builder\r\n\r\n"

def minimal_class(internal_name: str, major: int) -> bytes:
    """Smallest legal class file: public class <name> extends java/lang/Object, no members."""
    def utf8(s): b = s.encode(); return b"\x01" + struct.pack(">H", len(b)) + b
    cp = [utf8(internal_name), b"\x07" + struct.pack(">H", 1),
          utf8("java/lang/Object"), b"\x07" + struct.pack(">H", 3)]
    return (b"\xCA\xFE\xBA\xBE" + struct.pack(">HH", 0, major) +
            struct.pack(">H", len(cp) + 1) + b"".join(cp) +
            struct.pack(">HHHHHHH", 0x0021, 2, 4, 0, 0, 0, 0))

def jar(name, files):
    p = OUT / DEST[name]
    p.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        for arc, data in [("META-INF/MANIFEST.MF", MANIFEST.encode())] + files:
            zi = zipfile.ZipInfo(arc, TS); zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data if isinstance(data, bytes) else data.encode())
    print(f"{DEST[name]}  sha256={hashlib.sha256(p.read_bytes()).hexdigest()}  size={p.stat().st_size}")

# ---- MC-01 (Fabric client) fixture mods: see MC-01/case.json and MC-01N/case.json ----
import json
def fabric_mod(name, mod_id, display, depends):
    fmj = {"schemaVersion": 1, "id": mod_id, "version": "1.0.0", "name": display,
           "description": "JustFixIt fixture mod (no code, metadata only)",
           "environment": "*", "depends": depends}
    jar(name, [("fabric.mod.json", json.dumps(fmj, indent=2) + "\n")])
fabric_mod("jfx-cloth-dependent-1.0.0.jar", "jfx-cloth-dependent", "JFX Cloth Dependent Fixture",
           {"fabricloader": ">=0.15.0", "minecraft": "1.20.4", "cloth-config": ">=13.0.0"})
fabric_mod("jfx-orphan-dependent-1.0.0.jar", "jfx-orphan-dependent", "JFX Orphan Dependent Fixture",
           {"fabricloader": ">=0.15.0", "minecraft": "1.20.4", "jfx-no-such-dep-7f3a": "*"})
