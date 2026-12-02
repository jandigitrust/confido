"""Bind built Confido artifacts to the catalog, dependency inputs and source scopes."""
import argparse
import hashlib
import json
import platform
import subprocess
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from check_native import ROOT, source_digest
from prepare_veraison import REVISION, prepare
from source_fingerprint import fingerprint


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def package(directory, target):
    with ZipFile(target, "w") as archive:
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                info = ZipInfo(path.relative_to(directory).as_posix())
                info.compress_type = ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, path.read_bytes())


def native_notices(target):
    """Collect licence/notice files from the resolved modules and linked package directories."""
    query = "{{if .Module}}{{.Module.Path}}|{{.Module.Dir}}|{{.Dir}}{{end}}"
    rows = subprocess.check_output(["go","list","-mod=readonly","-deps","-f",query,"./cmd/..."],cwd=ROOT,text=True)
    files={"confido/LICENSE":ROOT/"LICENSE","confido/THIRD_PARTY_NOTICES.md":ROOT/"THIRD_PARTY_NOTICES.md"}
    goroot=Path(subprocess.check_output(["go","env","GOROOT"],text=True).strip())
    files["go/LICENSE"]=goroot/"LICENSE"
    for line in sorted(set(rows.splitlines())):
        if not line: continue
        module,base,package_dir=line.split("|")
        base=Path(base)
        for directory in (base,Path(package_dir)):
            for file in directory.iterdir():
                if file.is_file() and file.name.lower().startswith(("license","licence","copying","notice","copyright")):
                    files[module+"/"+file.relative_to(base).as_posix()]=file
    with ZipFile(target,"w") as archive:
        for name,file in sorted(files.items()):
            info=ZipInfo(name)
            info.compress_type=ZIP_DEFLATED
            archive.writestr(info,file.read_bytes())

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT/".artifacts/release/manifest.json")
    args = parser.parse_args()
    prepare(offline=True)
    folder = args.output.resolve().parent
    folder.mkdir(parents=True, exist_ok=True)
    wheel, = (ROOT/"sdk/python/dist").glob("*.whl")
    artifacts = [ROOT/".artifacts/native"/name for name in ("confido-verifier","libconfido.so","libconfido.h")]
    artifacts += [ROOT/"cli/target/debug/confido-cli",wheel]
    for name, source in (("javascript",ROOT/".artifacts/sdk"),("chromium",ROOT/"extension/dist/chromium"),("firefox",ROOT/"extension/dist/firefox"),("safari",ROOT/"extension/dist/safari")):
        required = "_native_bg.wasm" if name=="javascript" else "runtime-manifest.json"
        if not (source/required).is_file():
            raise SystemExit(f"Build {name} before creating the release manifest")
        target = folder/(name+".zip")
        package(source,target)
        artifacts.append(target)
    notices=folder/"native-notices.zip"
    native_notices(notices)
    artifacts.append(notices)
    catalog=ROOT/"contracts/capabilities.json"
    record=json.loads(catalog.read_text())
    paths = [ROOT/"go.mod",ROOT/"go.sum",ROOT/"LICENSE",ROOT/"THIRD_PARTY_NOTICES.md",catalog]
    paths += [ROOT/path for path in ("sdk/rust/core/Cargo.lock","sdk/rust/client/Cargo.lock","sdk/python/Cargo.lock","sdk/javascript/Cargo.lock","cli/Cargo.lock")]
    paths += sorted(ROOT.glob("internal/policy/modules/*.rego"))+sorted(ROOT.glob("internal/veraison/upstream/*.in"))
    preamble = ROOT/".deps/embedded-services/policy/opa.rego"
    linked = subprocess.check_output(["go","version","-m",str(artifacts[0])],text=True)
    deps = [line.strip().split()[1:] for line in linked.splitlines() if line.strip().startswith("dep\t")]
    result = {"schema_version":1, "source_revision":subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),
              "target":platform.system()+"/"+platform.machine(),"libc":platform.libc_ver(),"sdk":record["sdk_version"],
              "c_abi":record["c_abi_version"],"contexts":[item["context"] for item in record["contexts"]],
              "veraison_base":REVISION,"opa_rego_v0_preamble_sha256":sha(preamble),"linked_go_modules":deps,
              "inputs":{str(p.relative_to(ROOT)):sha(p) for p in paths},
              "source_scopes":{**{k:source_digest(k) for k in ("runtime","harness")},
                               **{k:fingerprint(ROOT,k) for k in ("core","client","python","wasm","cli")}},
              "artifacts":[{"file":p.name,"size":p.stat().st_size,"sha256":sha(p)} for p in artifacts]}
    args.output.write_text(json.dumps(result,indent=2)+"\n")

if __name__=="__main__":
    main()
