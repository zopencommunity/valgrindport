#!/usr/bin/env python3
"""Zero-dependency VS Code .vsix packager for rewind/vscode/.

Produces a standard OPC ZIP (.vsix) installable via:
  code --install-extension valgrind-rewind-<version>.vsix
"""
import json
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))

CONTENT_TYPES_XML = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension=".vsixmanifest" ContentType="text/xml"/>
  <Default Extension=".json" ContentType="application/json"/>
  <Default Extension=".js" ContentType="application/javascript"/>
  <Default Extension=".md" ContentType="text/markdown"/>
</Types>
"""


def make_manifest(pkg: dict) -> str:
    pub = pkg.get("publisher", "zopencommunity")
    name = pkg["name"]
    ver = pkg["version"]
    display = pkg.get("displayName", name)
    desc = pkg.get("description", "")
    engine = pkg.get("engines", {}).get("vscode", "^1.75.0")
    cats = ",".join(pkg.get("categories", ["Debuggers"]))
    return f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="en-US" Id="{name}" Version="{ver}" Publisher="{pub}"/>
    <DisplayName>{display}</DisplayName>
    <Description xml:space="preserve">{desc}</Description>
    <Categories>{cats}</Categories>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{engine}"/>
    </Properties>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>
  </Installation>
  <Dependencies/>
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true"/>
  </Assets>
</PackageManifest>
"""


def main() -> int:
    with open(os.path.join(HERE, "package.json"), "r", encoding="utf-8") as f:
        pkg = json.load(f)
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        HERE, f"{pkg['name']}-{pkg['version']}.vsix"
    )
    files = ["package.json", "extension.js", "README.md"]
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES_XML)
        zf.writestr("extension.vsixmanifest", make_manifest(pkg))
        for rel in files:
            src = os.path.join(HERE, rel)
            if os.path.isfile(src):
                zf.write(src, f"extension/{rel}")
    print(f"Built {out} ({os.path.getsize(out)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
