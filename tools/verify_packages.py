#!/usr/bin/env python3
"""Check local crate artifacts with an isolated offline directory-source surrogate.
Never publishes, changes publish=false or contacts a registry.
Requires Python 3.11+ and cached dependencies for the tested host.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, tarfile, tempfile, tomllib
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
NAMES = ('kryptn-core', 'kryptn-sdk', 'kryptn-cli')
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def run(args, cwd, env): return subprocess.check_output(args, cwd=cwd, env=env, text=True, stderr=sys.stderr)
def vendor_local(archive, destination):
    with tarfile.open(archive, 'r:gz') as tar:
        for member in tar.getmembers():
            path = Path(member.name)
            if path.is_absolute() or '..' in path.parts or not (member.isdir() or member.isreg()): raise RuntimeError('unsafe crate member')
        tar.extractall(destination, filter='data')
    package = destination / archive.name.removesuffix('.crate')
    files = {p.relative_to(package).as_posix(): sha(p) for p in package.rglob('*') if p.is_file() and p.name != '.cargo-checksum.json'}
    (package / '.cargo-checksum.json').write_text(json.dumps(dict(files=files, package=sha(archive))))
    return package

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--report', required=True); ap.add_argument('--artifacts', required=True); ap.add_argument('--cache', action='append', default=[]); args = ap.parse_args()
    report, artifacts = Path(args.report).resolve(), Path(args.artifacts).resolve()
    if report.exists() or artifacts.exists(): ap.error('new report/artifact paths required; refusing overwrite')
    if any(path == ROOT or ROOT in path.parents for path in (report, artifacts)): ap.error('report and artifacts must be outside source')
    workspace = tomllib.loads((ROOT / 'Cargo.toml').read_text())['workspace']['package']; version = workspace['version']
    if workspace['publish'] is not False: raise RuntimeError('publication gate must remain closed')
    for name in NAMES:
        manifest = tomllib.loads((ROOT / 'crates' / name / 'Cargo.toml').read_text())
        for dep, config in manifest.get('dependencies', {}).items():
            if dep in NAMES and config.get('version') != '=' + version: raise RuntimeError('internal version drift')
    env = dict(os.environ, CARGO_NET_OFFLINE='true')
    host = next(s.split(': ', 1)[1] for s in run(['rustc', '-vV'], ROOT, env).splitlines() if s.startswith('host: '))
    graph = json.loads(run(['cargo', 'metadata', '--offline', '--locked', '--format-version', '1', '--filter-platform', host], ROOT, env))
    with tempfile.TemporaryDirectory(prefix='kryptn-local-packages-') as temporary:
        base = Path(temporary); source = base / 'source'; vendor = base / 'vendor'; vendor.mkdir()
        shutil.copytree(ROOT, source, ignore=shutil.ignore_patterns('.git', 'target', '__pycache__'))
        locked = [p for p in tomllib.loads((ROOT / 'Cargo.lock').read_text())['package'] if p.get('source')]
        caches = [Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')), *map(Path, args.cache)]
        for package in locked:
            name = package['name'] + '-' + package['version'] + '.crate'
            choices = [a for cache in caches for a in (cache / 'registry/cache').glob('*/' + name)]
            archive = next((a for a in choices if sha(a) == package['checksum']), None)
            if archive is None: raise RuntimeError('locked dependency archive not cached: ' + name)
            vendor_local(archive, vendor)
        config = base / 'config.toml'; config.write_text('[source.crates-io]\nreplace-with = "local-verification"\n[source.local-verification]\ndirectory = ' + json.dumps(str(vendor)) + '\n')
        env['CARGO_HOME'] = str(base / 'cargo-home'); env['CARGO_TARGET_DIR'] = str(base / 'target')
        # Validate original locked graph above; generate package-specific surrogate locks only
        # inside this private copy, without editing source lockfiles or licence/publication flags.
        artifacts.mkdir(parents=True); results = []
        for name in NAMES:
            run(['cargo', '--config', str(config), 'package', '--offline', '--no-verify', '--allow-dirty', '-p', name], source, env)
            archive = base / 'target/package' / (name + '-' + version + '.crate'); package = vendor_local(archive, vendor)
            normalized = tomllib.loads((package / 'Cargo.toml').read_text())
            if normalized['package'].get('publish') is not False or normalized['package'].get('license') != workspace['license']:
                raise RuntimeError('package publication/licence gate changed')
            for dep, value in normalized.get('dependencies', {}).items():
                if dep in NAMES and (value.get('version') != '=' + version or 'path' in value): raise RuntimeError('packaged dependency not registry-versioned')
            check = base / 'checks' / package.name
            shutil.copytree(package, check)
            run(['cargo', '--config', str(config), 'generate-lockfile', '--offline', '--manifest-path', str(check / 'Cargo.toml')], base, env)
            run(['cargo', '--config', str(config), 'check', '--offline', '--locked', '--all-targets', '--manifest-path', str(check / 'Cargo.toml')], base, env)
            shutil.copyfile(archive, artifacts / archive.name)
            results.append(dict(crate=name, version=version, sha256=sha(archive), registry_versions_normalized=True, unpacked_all_targets_check='passed'))
    result = dict(scope='local offline directory-source surrogate; NOT crates.io acceptance or independent assurance', host=host, publish_gate=False, licence=workspace['license'], packages=results)
    with report.open('x') as f: json.dump(result, f, indent=2); f.write('\n')
    print(json.dumps(result, indent=2))
if __name__ == '__main__': main()
