"""Install or select a verified SR environment for the native launcher."""

import argparse
import filecmp
import fcntl
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
MINIMUM = "925ec06681c7fa085edd5015f57663e85d735768"
INSTALL_REVISION = "073daee247069994a9001f9b71e17b6a2e3fc811"
MI_REVISION = "d65891668b7e79f7b666c021f02a1b4bf8c4ca9c"
MI_URL = "https://forgejo.creatidy.com/Creatidy/model-intelligence.git"
# git ls-tree -r <MI_REVISION>:src/model_intelligence | sha256sum
MI_MANIFEST = "da6281a5453fa6841ee9e5116f74dc8294dd6e137fb88e9dcd51f116686e4cdf"
RUNTIME_ID = f"{INSTALL_REVISION}-mi-{MI_REVISION}"
ACCEPTED = {MINIMUM, "c67900723cd6ec7430a36dd0357ee17061f811b6",
             "8fc4f91ff1aa4c52f4738d436fc2ac12d0b8acb1",
             "5bd4fa4d65028b46455f63726c2dda7b8e3ca341",
             "dc74c0f015551f075bc45ee15bdb0cf0705c91b5", "87bc785f4c55094b6e081e60b6c336d1f554753f",
             "4925274ece1842e20125e258b8591c2107239f61",
             "23f87e3b289256de213dcb27ae349d32313956d1", INSTALL_REVISION,
             "f23ac3569066e359bc0f7045631436a1eab64a6d"}
CANONICAL = "https://forgejo.creatidy.com/Creatidy/scarcity-router.git"
# Repository-local context (git rev-parse --local-env-vars) can override git -C.
GIT_LOCAL_ENV = frozenset("""
GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_CONFIG GIT_CONFIG_COUNT
GIT_CONFIG_PARAMETERS GIT_DIR GIT_GRAFT_FILE GIT_IMPLICIT_WORK_TREE GIT_INDEX_FILE
GIT_NAMESPACE GIT_NO_REPLACE_OBJECTS GIT_OBJECT_DIRECTORY GIT_PREFIX
GIT_QUARANTINE_PATH GIT_REPLACE_REF_BASE GIT_SHALLOW_FILE GIT_WORK_TREE
""".split())
PROBE = """
import importlib.metadata, importlib.util, json, sys
if sys.version_info < (3, 12):
    raise SystemExit('SR requires Python 3.12 or newer')
d = importlib.metadata.distribution('scarcity-router')
s = importlib.util.find_spec('scarcity_router.control_server')
print(json.dumps({'module': s.origin, 'prefix': sys.prefix,
                  'source': json.loads(d.read_text('direct_url.json') or '{}')}))
"""


def git_environment():
    return {key: value for key, value in os.environ.items() if key not in GIT_LOCAL_ENV}


def run(args, *, env=None):
    return subprocess.run(
        args, cwd=ROOT, env=env, check=True, text=True, capture_output=True, timeout=10,
    ).stdout.strip()


def verify(python):
    """Local Git evidence is trusted operator input, not publisher authentication."""
    evidence = json.loads(run([str(python), "-B", "-c", PROBE]))
    source = evidence["source"]
    url = urlsplit(source.get("url", ""))
    if url.scheme != "file" or url.netloc or "dir_info" not in source:
        raise ValueError("requires a retained inspected checkout (uv local-checkout install)")
    checkout = Path(unquote(url.path))
    if not checkout.is_absolute():
        raise ValueError("source checkout must be absolute")

    def git(*args):
        return run(["git", "--no-replace-objects", "-C", str(checkout), *args], env=git_environment())

    if git("remote", "get-url", "origin") != CANONICAL:
        raise ValueError("source origin is not the canonical SR HTTPS repository")
    revision = git("rev-parse", "HEAD")
    if revision not in ACCEPTED:
        raise ValueError("source revision is not in Foundry's inspected SR compatibility set")
    package = Path(evidence["module"]).parent
    if Path(evidence["module"]).name != "control_server.py":
        raise ValueError("unexpected control-server import resolution")
    entries = git("ls-tree", "-r", "-z", revision, "scarcity_router").split("\0")
    expected = {}
    for entry in filter(None, entries):
        metadata, name = entry.split("\t", 1)
        mode, kind, digest = metadata.split()
        if mode != "100644" or kind != "blob":
            raise ValueError("unsupported source package entry")
        expected[str(Path(name).relative_to("scarcity_router"))] = digest
    if not {"control_server.py", "server_ownership.py", "__init__.py"} <= expected.keys():
        raise ValueError("source lacks the composed startup/ownership contract")
    policy_digest = git("rev-parse", f"{revision}:examples/selector-policy.json")
    editable = source["dir_info"].get("editable", False)
    # Hatch must include this resource in every non-editable installation.
    if not editable or (package / "default-selector-policy.json").exists():
        expected["default-selector-policy.json"] = policy_digest
    actual = {
        str(path.relative_to(package)): path
        for path in package.rglob("*")
        if path.is_file() and "__pycache__" not in path.relative_to(package).parts
    }
    if actual.keys() != expected.keys():
        raise ValueError("imported SR package file set differs from source revision")
    # SR prefers the source-tree example when present, even beside an installed copy.
    policy_source = package.resolve().parent / "examples/selector-policy.json"
    if editable and not policy_source.is_file():
        raise ValueError("editable SR default selector-policy source is missing")
    if editable or policy_source.is_file():
        expected["../examples/selector-policy.json"] = policy_digest
        actual["../examples/selector-policy.json"] = policy_source
    for name, path in actual.items():
        data = path.read_bytes()
        digest = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if digest != expected[name]:
            raise ValueError(f"imported SR differs from source revision: {name}")
    return Path(evidence["prefix"]).resolve(), checkout, revision


def mi_installed(python):
    probe = '''
import importlib.metadata, importlib.util, json, sysconfig
spec = importlib.util.find_spec('model_intelligence')
try:
    dist = importlib.metadata.distribution('model-intelligence')
except importlib.metadata.PackageNotFoundError:
    if spec is not None:
        raise
    print('null')
else:
    print(json.dumps([sysconfig.get_path('purelib'), spec.origin,
                      json.loads(dist.read_text('direct_url.json'))]))
'''
    try:
        evidence = json.loads(run([str(python), '-B', '-c', probe]))
        if evidence is None:
            return False
        site, origin, source = evidence
        package = Path(site) / 'model_intelligence'
        vcs = source['vcs_info']
        if (source['url'] != MI_URL or vcs['vcs'] != 'git' or vcs['commit_id'] != MI_REVISION
                or not package.is_relative_to(python.parent.parent) or package.is_symlink()
                or Path(origin) != package / '__init__.py'):
            raise ValueError
        manifest = hashlib.sha256()
        for path in sorted(package.iterdir()):
            if path.name == '__pycache__':
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError
            data = path.read_bytes()
            blob = hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
            manifest.update(f'100644 blob {blob}\t{path.name}\n'.encode())
        if manifest.hexdigest() != MI_MANIFEST:
            raise ValueError
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        raise ValueError('Managed MI provenance or package mismatch; inspect the runtime before use') from exc
    return True


def check_import_environment():
    if os.environ.get("PYTHONPATH") or os.environ.get("PYTHONHOME"):
        raise ValueError("unset PYTHONPATH and PYTHONHOME; ordinary SR imports are required")


def managed_checkout():
    versions = ROOT / '.foundry-runtimes'
    active = versions / 'active'
    if not os.path.lexists(active):
        return ROOT / '.foundry-sr'
    revision = active.read_text().strip()
    if revision not in ACCEPTED and revision != RUNTIME_ID:
        raise ValueError('unknown active Foundry runtime; inspect .foundry-runtimes')
    return versions / revision


def verified_install(checkout, *, current=True, legacy=False):
    python = checkout / ".venv/bin/python"
    try:
        prefix, source, revision = verify(python)
        if prefix != (checkout / ".venv").resolve() or source != checkout:
            raise ValueError("Foundry-installed runtime does not match its pinned checkout")
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"local SR installation not verified; inspect and move aside {checkout} before retrying") from exc
    if current and revision != INSTALL_REVISION:
        raise ValueError(f'SR {revision[:7]} needs {INSTALL_REVISION[:7]}. Stop SR and run make update.')
    if current and not mi_installed(python):
        message = 'Managed SR lacks MI. Stop SR and run make update.'
        if not legacy or checkout.name == RUNTIME_ID:
            raise ValueError(message)
        print(message, file=sys.stderr)
    return python, source, revision


def install():
    """Prepare a new checkout-local environment; never replace another runtime."""
    check_import_environment()
    if os.environ.get("FOUNDRY_SR_CHECKOUT"):
        raise ValueError("unset FOUNDRY_SR_CHECKOUT to install a Foundry-local runtime")
    return prepare(managed_checkout())


def prepare(checkout):
    if os.path.lexists(checkout):
        return verified_install(checkout)
    git, uv = (shutil.which(name) for name in ("git", "uv"))
    if not git or not uv:
        raise ValueError("make install requires Git and uv on PATH")
    # Reserve the location without adopting an existing empty directory or link.
    checkout.mkdir(mode=0o700)
    python = checkout / ".venv/bin/python"
    git_env = {**git_environment(), "GIT_ATTR_NOSYSTEM": "1"}
    try:
        for command in (
            [git, "clone", "--origin=origin", "--template=", "--no-checkout", CANONICAL, str(checkout)],
            [git, "--no-replace-objects", "-C", str(checkout), "--git-dir=.git", "--work-tree=.",
             "-c", "core.autocrlf=false", "-c", "core.attributesFile=/dev/null", "-c", "core.hooksPath=/dev/null",
             "checkout", "--detach", INSTALL_REVISION],
        ):
            subprocess.run(command, cwd=ROOT, env=git_env, check=True, timeout=300)
        if run([git, "--no-replace-objects", "-C", str(checkout), "rev-parse", "HEAD"], env=git_env) != INSTALL_REVISION:
            raise ValueError("SR checkout did not resolve to the install pin")
        subprocess.run([uv, "--no-config", "venv", "--python", "3.12", str(python.parent.parent)],
                       cwd=ROOT, env=git_env, check=True, timeout=300)
        subprocess.run(
            [uv, "--no-config", "pip", "install", "--no-python-downloads", "--python", str(python), str(checkout) + '[mi]'],
            cwd=ROOT, env=git_env, check=True, timeout=300,
        )
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"local SR installation failed; inspect and move aside {checkout} before retrying") from exc
    return verified_install(checkout)


def server_data_dir():
    """Match the native launcher's XDG fallback in local-start.sh."""
    base = Path(os.getenv('XDG_DATA_HOME', ''))
    if not base.is_absolute():
        home = Path(os.getenv('HOME', ''))
        if not home.is_absolute():
            raise ValueError('An absolute HOME or XDG_DATA_HOME is required.')
        base = home / '.local/share'
    return base / 'scarcity-router/server'


def update():
    """Keep venv paths stable and publish only a verified offline upgrade."""
    check_import_environment()
    if os.getenv('FOUNDRY_SR_CHECKOUT'):
        raise ValueError('unset FOUNDRY_SR_CHECKOUT; make update only upgrades managed SR')
    checkout = managed_checkout()
    if not checkout.is_dir():
        raise ValueError('No managed SR installation. Use make install for a fresh installation.')
    existing = verified_install(checkout, current=False)
    if existing[2] == INSTALL_REVISION and mi_installed(existing[0]):
        return existing
    data = server_data_dir()
    if data.is_symlink() or not (data / 'server-state.sqlite3').is_file():
        raise ValueError('Expected existing native SR state; check HOME and XDG_DATA_HOME')
    fd = os.open(data, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Stop the running Router with Ctrl+C before make update') from None
        if any(p.is_symlink() for p in data.rglob('*')):
            raise ValueError('Refusing to back up linked SR state')
        backup = Path(tempfile.mkdtemp(prefix='server-backup-', dir=data.parent))
        shutil.copytree(data, backup / 'server', dirs_exist_ok=False)
        for path in data.rglob('*'):
            if path.is_file() and not filecmp.cmp(path, backup / 'server' / path.relative_to(data), shallow=False):
                raise ValueError('SR backup verification failed')
        print(f'Offline SR backup: {backup / "server"}', flush=True)
        versions = ROOT / '.foundry-runtimes'
        versions.mkdir(mode=0o700, exist_ok=True)
        candidate = prepare(versions / RUNTIME_ID)
        run(['git', '--no-replace-objects', '-C', str(candidate[1]), 'merge-base',
             '--is-ancestor', existing[2], INSTALL_REVISION], env=git_environment())
        with tempfile.TemporaryDirectory(dir=versions) as temp:
            marker = Path(temp) / 'active'
            marker.write_text(RUNTIME_ID + '\n')
            marker.replace(versions / 'active')
        print('Run make start in this environment. SR will migrate the store on startup.')
        return candidate
    finally:
        os.close(fd)


def discover():
    check_import_environment()
    override = os.environ.get("FOUNDRY_SR_CHECKOUT")
    if not override:
        installed = managed_checkout()
        if installed != ROOT / '.foundry-sr' or os.path.lexists(installed):
            return verified_install(installed, legacy=True)
    checkout = Path(override) if override else ROOT.parent / "scarcity-router"
    if not checkout.is_absolute():
        raise ValueError("FOUNDRY_SR_CHECKOUT must be an absolute checkout path")
    candidates = [checkout / ".venv/bin/python"]
    uv = shutil.which("uv")
    if not override and uv:
        tool_dir = Path(run([uv, "tool", "dir"]))
        if not tool_dir.is_absolute():
            raise ValueError("uv tool dir did not return an absolute directory")
        candidates.append(tool_dir / "scarcity-router/bin/python")
    compatible = {}
    for python in candidates:
        if not python.exists():
            continue
        try:
            prefix, source, revision = verify(python)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
            reason = str(exc) if isinstance(exc, ValueError) else "runtime probe/Git provenance check failed"
            print(f"Rejected SR runtime {python}: {reason}", file=sys.stderr)
            continue
        compatible[prefix] = (python, source, revision)
    if len(compatible) > 1:
        raise ValueError(
            "ambiguous SR runtimes; select an inspected checkout explicitly with "
            "FOUNDRY_SR_CHECKOUT=/absolute/checkout make start"
        )
    if not compatible:
        raise ValueError(
            "no verifiable compatible SR runtime. Run make install for a separate Foundry-local "
            "runtime; existing installations are never replaced automatically."
        )
    return next(iter(compatible.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--install", action="store_true", help="install the pinned checkout-local SR runtime")
    modes.add_argument("--update", action="store_true", help="back up offline native state and update managed SR")
    modes.add_argument("--bootstrap", action="store_true", help="issue a first administrator claim in a private terminal")
    modes.add_argument("--check", action="store_true", help="verify discovery without starting SR")
    modes.add_argument("--native-mi-check", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.native_mi_check:
        try:
            destination = os.environ.get("FOUNDRY_MI_DIR", "")
            expected = os.environ.get("FOUNDRY_MI_SHA256", "")
            if not destination or not expected or os.environ.get("FOUNDRY_MI_IMAGE_ID"):
                raise ValueError("native MI requires a directory and independent digest, not an image ID")
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from local_tls_up import validate_mi
            validate_mi(destination, expected, publication=destination + "/publication.json")
        except (ValueError, OSError, KeyError, TypeError, UnicodeError, RecursionError, OverflowError):
            print("Foundry: native MI input validation failed", file=sys.stderr)
            return 2
        try:
            available = importlib.util.find_spec("model_intelligence") is not None
        except (ImportError, ValueError, OSError):
            available = False
        if not available:
            print("Foundry: selected SR environment lacks the optional MI dependency", file=sys.stderr)
            return 2
        return 0
    try:
        action = update if args.update else install if args.install else discover
        python, checkout, revision = action()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"Foundry: {exc}", file=sys.stderr)
        return 2
    if not args.bootstrap:
        print(f"SR interpreter: {python}\nSR source: {checkout}\nSR revision: {revision}", flush=True)
    if not (args.check or args.install or args.update):
        launcher = str(ROOT / "scripts/local-start.sh")
        os.chdir(ROOT)
        os.execv(launcher, [launcher, str(python)] + (["--bootstrap"] if args.bootstrap else []))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
