"""Owner-operated setup for the existing native, single-host Router."""

import fcntl
import getpass
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import warnings
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import local_runtime
from local_model import choose_route
from model_task import run_task

ORIGIN = 'http://127.0.0.1:8787'
SESSION = '/control/session'


def check_listener(data, python, proc=Path('/proc')):
    """Match SR's directory lease to the actual IPv4 listener, not just a health URL."""
    info = data.stat()
    device = f'{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}'
    owners = [row[4] for row in map(str.split, (proc / 'locks').read_text().splitlines())
              if row[1:4] == ['FLOCK', 'ADVISORY', 'WRITE'] and row[5] == device]
    sockets = [row[9] for row in map(str.split, (proc / 'net/tcp').read_text().splitlines()[1:])
               if row[1] == f'0100007F:{8787:04X}' and row[3] == '0A']
    if len(owners) != 1 or len(sockets) != 1:
        raise ValueError
    process = proc / owners[0]
    args = (process / 'cmdline').read_bytes().split(b'\0')
    expected = [str(python), '-m', 'scarcity_router.control_server', '--host', '127.0.0.1',
                '--port', '8787', '--data-dir', str(data)]
    if (args[:len(expected)] != list(map(os.fsencode, expected)) or
            not (process / 'exe').samefile(python) or
            not (process / 'cwd').samefile(local_runtime.ROOT)):
        raise ValueError
    for fd in (process / 'fd').iterdir():
        try:
            if os.readlink(fd) == f'socket:[{sockets[0]}]':
                return
        except FileNotFoundError:
            continue
    raise ValueError


def request(port, path, body=None, headers=None, *, delete=False):
    # Direct loopback only. No proxy lookup, redirects or automatic retries.
    connection = HTTPConnection('127.0.0.1', port, timeout=120 if path == '/v1/chat/completions' else 15)
    try:
        method = 'DELETE' if delete else 'GET' if body is None else 'POST'
        payload = None if body is None else json.dumps(body).encode()
        connection.request(method, path, payload, {'Content-Type': 'application/json', **(headers or {})})
        response = connection.getresponse()
        if not 200 <= response.status < 300:
            print(f'Local API refused request (HTTP {response.status}).', file=sys.stderr)
            raise ValueError
        raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError
        return json.loads(raw), response.getheader('Set-Cookie', '')
    finally:
        connection.close()


class Admin:
    def __init__(self, cookie):
        self.headers = {'Cookie': cookie}
        csrf = self(SESSION)['csrf_token']
        if not isinstance(csrf, str) or not csrf:
            raise ValueError
        self.headers['X-Scarcity-CSRF'] = csrf

    def __call__(self, path, body=None):
        if not path.startswith('/control/'):
            raise ValueError
        return request(8787, path, body, self.headers)[0]

    @staticmethod
    def models():
        return request(8080, '/v1/models')[0]


@contextmanager
def login(python, data):
    choice = input('Router administrator: [enter] existing, type NEW only for first bootstrap: ')
    if choice not in ('', 'NEW'):
        raise ValueError
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        password = getpass.getpass('Router administrator password: ')
        if choice:
            confirm = getpass.getpass('Confirm new password (12-128 characters): ')
            if password != confirm or not 12 <= len(password) <= 128 or password != password.strip():
                raise ValueError
    if choice:
        if not (data / 'server-state.sqlite3').is_file():
            raise ValueError
        claim = local_runtime.run([str(python), '-m', 'scarcity_router.control_server',
                                   '--data-dir', str(data), '--issue-bootstrap-claim'])
        result, cookie = request(8787, '/control/bootstrap/admin',
                                 dict(password=password, confirm=True, claim=claim))
    else:
        result, cookie = request(8787, SESSION, {'password': password})
    cookie = cookie.partition(';')[0]
    if result['status'] != 'ok' or not re.fullmatch(r'scarcity-router-admin=[\w-]+', cookie):
        raise ValueError
    api = Admin(cookie)
    try:
        yield api
    finally:
        request(8787, SESSION, headers=api.headers, delete=True)


def load(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as stream:
        info = os.fstat(fd)
        if (info.st_uid != os.getuid() or info.st_nlink != 1 or
                info.st_mode != (stat.S_IFREG | 0o600) or info.st_size > 65536):
            raise ValueError
        record = json.load(stream)
        if not isinstance(record, dict) or not re.fullmatch('foundry-[0-9a-f]{20}', record['client']):
            raise ValueError
        return record


def save(path, directory, record):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(record, stream)
            stream.flush()
            os.fsync(fd)
        os.replace(name, path)
        os.fsync(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def issue(api, path, directory, binding):
    route = choose_route(api)
    identity = route['identity']
    print('Grant: inference only on this local resource; no alternative route or paid fallback.')
    print('Resource:', identity['resource_id'], '| Model:', identity['model'],
          '| Provider:', identity['provider'], '| Entitlement:', identity['entitlement'])
    if input('Issue and retain a private client key? Type YES: ') != 'YES':
        raise ValueError
    client = 'foundry-' + secrets.token_hex(10)
    record = dict(binding=binding, client=client, identity=identity)
    print('Router client ID:', client, flush=True)
    save(path, directory, record)
    result = api('/control/clients', dict(client_id=client, label='Foundry local model',
                 role='inference', route_resource_id=identity['resource_id'],
                 expected_resource=identity, route_revision=route['route_revision']))
    if result['status'] != 'ok' or result['client_id'] != client or not result['api_key']:
        raise ValueError
    record['key'] = result['api_key']
    save(path, directory, record)
    return record


def guide(root, directory, python, data, execute):
    path = root / 'client.json'
    info = data.stat()
    binding = [ORIGIN, str(data.resolve()), info.st_ino]
    record = load(path)
    if record is None:
        if execute:
            print('Run make setup-model first.')
            raise ValueError
        with login(python, data) as api:
            record = issue(api, path, directory, binding)
    if record['binding'] != binding:
        print('Router state changed. Inspect the original installation before continuing.')
        raise ValueError
    if 'key' not in record:
        print('Unresolved issuance. Reconcile this client in Router admin before recovery:',
              ascii(record['client']))
        raise ValueError

    def inference(path, body=None):
        if not path.startswith('/v1/'):
            raise ValueError
        return request(8787, path, body, {'Authorization': 'Bearer ' + record['key']})[0]

    run_task(inference, record['identity'], execute=execute)
    if not execute:
        print('Ready without inference. To send the example prompt, run: make first-task')


def main():
    step = 'Use a private Linux/WSL terminal and the default native Router origin.'
    try:
        if (not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)) or
                sys.argv[1:] not in (['setup-model'], ['first-task']) or
                (os.getenv('FOUNDRY_ROUTER_ORIGIN') or ORIGIN) != ORIGIN or
                os.getenv('FOUNDRY_NATIVE_HTTP_PORT', '8787') != '8787'):
            raise ValueError
        step = 'Check make runtime-check and the running make start in this checkout and environment.'
        python, _, revision = local_runtime.discover()
        home = Path.home()
        data = Path(os.getenv('XDG_DATA_HOME') or home / '.local/share') / 'scarcity-router/server'
        if not data.is_absolute() or not home.is_absolute() or revision != local_runtime.INSTALL_REVISION:
            raise ValueError
        check_listener(data, python)
        print(f'Router: {ORIGIN}/admin | SR {revision} | state: {ascii(str(data))}')
        step = 'Check private ~/.foundry-local-model permissions and concurrent use.'
        root = home / '.foundry-local-model'
        root.mkdir(mode=0o700, exist_ok=True)
        directory = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or info.st_mode != (stat.S_IFDIR | 0o700):
                raise ValueError
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            parent = os.open(home, os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
            step = ('Check Router login, client status and local Strata availability. '
                    'If issuance was interrupted, see README before recovery. No automatic retry.')
            guide(root, directory, python, data, sys.argv[1] == 'first-task')
        finally:
            os.close(directory)
    except (Exception, KeyboardInterrupt):
        # Never surface raw HTTP exceptions, subprocess output, credentials or model data.
        print('Foundry stopped.', step, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
