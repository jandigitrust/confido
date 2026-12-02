"""Qualify native snapshot appraisal and all relying-party consumer paths.

Requires Go/C toolchain, Rust/WASM target, wasm-bindgen 0.2.100, Node >=18,
and a CPython 3.15 interpreter with httpx 0.28.1. No live hardware is collected.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from source_fingerprint import fingerprint

ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    # Tool commands are static lists assembled by this local qualification script.
    # The optional wasm-bindgen executable is an explicit developer CLI choice.
    subprocess.run(args, cwd=ROOT, check=True, shell=False, **kwargs)  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python', default='python3.15')
    parser.add_argument('--wasm-bindgen', default='wasm-bindgen')
    parser.add_argument('--report', type=Path, default=ROOT/'.artifacts/snapshot.json')
    args = parser.parse_args()
    python = shutil.which(args.python)
    if not python:
        raise SystemExit('CPython 3.15 interpreter required')
    scopes = ("core", "client", "cli", "python", "wasm")
    identities = {scope: fingerprint(ROOT, scope) for scope in scopes}
    env = dict(os.environ, PYO3_PYTHON=python)
    for package in ['verifier', 'client', 'cli', 'bindings/python']:
        command = 'test' if package in ['verifier', 'client'] else 'build'
        run(['cargo', command, '--locked', '--manifest-path', package+'/Cargo.toml'], env=env)
    run([python, 'scripts/check_verifier_dependencies.py'])
    run(["node", "scripts/check_extension_runtime.mjs"])
    run([python, 'hosted/veraison/build.py'])
    output = ROOT/'.artifacts/snapshot-consumers'
    output.mkdir(parents=True, exist_ok=True)
    # Install the maintained package and compiled extension outside the checkout.
    with tempfile.TemporaryDirectory(prefix='confido-snapshot-') as directory:
        install = Path(directory)
        package = install/'confido_client'
        package.mkdir()
        shutil.copyfile(ROOT/'bindings/python/python/confido_client/__init__.py', package/'__init__.py')
        shutil.copyfile(ROOT/'bindings/python/target/debug/lib_native.so', package/'_native.so')
        run([python, 'bindings/wasm/build_sdk.py', '--out-dir', str(install/'sdk'), '--wasm-bindgen', args.wasm_bindgen])
        (install/'sdk/package.json').write_text('{"type":"module"}\n')
        env.update(PYTHONPATH=str(install), CONFIDO_SNAPSHOT_PYTHON=python,
                   CONFIDO_SNAPSHOT_PYTHON_TEST=str(ROOT/'scripts/check_snapshot_python.py'),
                   CONFIDO_SNAPSHOT_CLI=str(ROOT/'cli/target/debug/confido-cli'),
                   CONFIDO_SNAPSHOT_LIBRARY=str(ROOT/'hosted/veraison/.artifacts/native/libconfido.so'),
                   CONFIDO_SNAPSHOT_BROWSER_SDK=str(install/'sdk'),
                   CONFIDO_SNAPSHOT_BROWSER_TEST=str(ROOT/'scripts/check_snapshot_browser.mjs'))
        run([python, 'hosted/veraison/check.py', '--report', str(args.report.resolve())], env=env)
        run([python, '-m', 'unittest', 'discover', '-s', 'bindings/python/tests', '-v'], env=env)
        if identities != {scope: fingerprint(ROOT, scope) for scope in scopes}:
            raise RuntimeError('Consumer sources changed during qualification; rerun required')
        report=json.loads(args.report.read_text())
        report['consumer_sources_sha256'] = identities
        report['artifacts'] = [{'name': name, 'sha256': hashlib.sha256((ROOT/'hosted/veraison/.artifacts/native'/name).read_bytes()).hexdigest()} for name in ('confido-hosted', 'libconfido.so', 'libconfido.h')]
        report['consumer_paths']=['Rust/native C ABI 2','Rust/mTLS HTTP v4','Python/native C ABI 2','Python/mTLS HTTP v4','compiled WASM/original Go EAR','JS/real Node mTLS service and mocked fetch failure boundary']
        report['live_hardware_tested']=False
        report['live_browser_deployment_tested']=False
        args.report.write_text(json.dumps(report,indent=2)+'\n')


if __name__ == '__main__':
    main()
