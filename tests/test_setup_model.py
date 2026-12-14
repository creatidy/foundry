import io
import os
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import setup_model as setup


@unittest.skipUnless(sys.platform == 'linux', 'native Linux profile')
class SetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fd = os.open(self.root, os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.path = self.root / 'client.json'
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch('builtins.input', side_effect=['', 'YES']))
        self.enterContext(patch.object(setup.getpass, 'getpass', return_value='private-password'))
        self.identity = {'resource_id': 'strata-compact', 'model': 'compact', 'provider': 'strata',
                         'entitlement': 'local_ungated'}
        self.enterContext(patch.object(setup, 'choose_route', return_value={
            'identity': self.identity, 'route_revision': 'rev1'}))
        self.task = self.enterContext(patch.object(setup, 'run_task'))
        self.request = self.enterContext(patch.object(setup, 'request', side_effect=self.router))
        self.lost = False
        self.issued = 0

    def router(self, port, path, body=None, headers=None, *, delete=False):
        self.assertEqual(port, 8787)
        if path == setup.SESSION and body:
            self.assertEqual(body, {'password': 'private-password'})
            return {'status': 'ok'}, 'scarcity-router-admin=cookie; Path=/; HttpOnly'
        if path == '/v1/route':
            self.assertEqual(headers, {'Authorization': 'Bearer private-key'})
            return {}, ''
        self.assertEqual(headers['Cookie'], 'scarcity-router-admin=cookie')
        if path == setup.SESSION and not delete:
            return {'csrf_token': 'private-token'}, ''
        self.assertEqual(headers['X-Scarcity-CSRF'], 'private-token')
        if delete:
            return {'status': 'ok'}, ''
        self.assertEqual(path, '/control/clients')
        self.assertEqual(body['route_resource_id'], 'strata-compact')
        self.assertEqual(body['expected_resource'], self.identity)
        self.assertEqual(body['route_revision'], 'rev1')
        self.assertNotIn('authorization', body)
        self.assertEqual(setup.load(self.path)['client'], body['client_id'])
        self.issued += 1
        if self.lost:
            raise TimeoutError
        return dict(client_id=body['client_id'], status='ok', api_key='private-key'), ''

    def guide(self, execute=False):
        setup.guide(self.root, self.fd, None, self.root, execute)

    def test_scoped_login_then_reuse_without_admin(self):
        self.task.side_effect = lambda api, identity, execute: api('/v1/route', {})
        self.guide()
        self.assertIn('make first-task', self.output.getvalue())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.guide(True)
        self.assertEqual(self.issued, 1)
        self.assertEqual([call.kwargs['execute'] for call in self.task.call_args_list], [False, True])
        self.assertNotIn('private-', self.output.getvalue())
        with self.assertRaises(ValueError):
            setup.guide(self.root, self.fd, None, self.root.parent, True)
        self.assertEqual(self.task.call_count, 2)

    def test_reuse_with_relative_xdg_uses_same_home_store(self):
        self.path = self.root / '.foundry-local-model/client.json'
        data = self.root / '.local/share/scarcity-router/server'
        data.mkdir(parents=True)
        with (patch.dict(os.environ, clear=True, HOME=str(self.root), XDG_DATA_HOME=str(self.root / '.local/share')),
              patch.object(setup.local_runtime, 'discover', return_value=(
                  'python', None, setup.local_runtime.INSTALL_REVISION)),
              patch.object(setup, 'check_listener') as listener,
              patch.object(sys, 'argv', ['setup_model.py', 'setup-model']),
              patch.object(sys.stdin, 'isatty', return_value=True),
              patch.object(sys.stdout, 'isatty', return_value=True),
              patch.object(sys.stderr, 'isatty', return_value=True)):
            self.assertEqual(setup.main(), 0)
            os.environ['XDG_DATA_HOME'] = 'relative'
            sys.argv[1] = 'first-task'
            self.assertEqual(setup.main(), 0)
            listener.assert_called_with(data, 'python')
            self.assertEqual(self.issued, 1)
            self.assertTrue(self.task.call_args.kwargs['execute'])

    def test_lost_response_stops_reissue(self):
        self.lost = True
        with self.assertRaises(TimeoutError):
            self.guide()
        with self.assertRaises(ValueError):
            self.guide()
        self.assertEqual(self.issued, 1)
        self.task.assert_not_called()
        self.assertIn(setup.load(self.path)['client'], self.output.getvalue())

    def test_owner_bootstrap_confirms_with_boolean_and_reuses_cookie(self):
        (self.root / 'server-state.sqlite3').touch()
        with patch('builtins.input', return_value='NEW'), patch.object(
                setup.local_runtime, 'run', return_value='private-claim'):
            self.request.side_effect = [({'status': 'ok'}, 'scarcity-router-admin=cookie; Path=/'),
                                        ({'csrf_token': 'private-token'}, ''), ({'status': 'ok'}, '')]
            with setup.login('test', self.root) as admin:
                self.assertEqual(admin.headers['Cookie'], 'scarcity-router-admin=cookie')
        _, path, payload = self.request.call_args_list[0].args
        self.assertEqual(path, '/control/bootstrap/admin')
        self.assertIs(payload['confirm'], True)
        self.assertEqual(payload['claim'], 'private-claim')
        self.assertNotIn('private-', self.output.getvalue())

    def test_unprotected_record_is_not_used_or_replaced(self):
        self.path.write_text('{}')
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.guide()
        self.request.assert_not_called()
        self.path.unlink()
        self.path.symlink_to('absent')
        with self.assertRaises(OSError):
            self.guide()
        self.request.assert_not_called()

    def test_data_owner_must_hold_listener(self):
        proc = self.root / 'proc'
        fd = proc / '123/fd/8'
        fd.parent.mkdir(parents=True)
        (proc / 'net').mkdir()
        info = self.root.stat()
        (proc / 'locks').write_text(f'1: FLOCK ADVISORY WRITE 123 {os.major(info.st_dev):02x}:'
                                    f'{os.minor(info.st_dev):02x}:{info.st_ino} 0 EOF\n')
        (proc / 'net/tcp').write_text('header\n0: 0100007F:2253 x 0A x x x x x 999\n')
        (proc / '123/cwd').symlink_to(setup.local_runtime.ROOT)
        (proc / '123/exe').symlink_to(sys.executable)
        (proc / '123/cmdline').write_bytes(b'\0'.join(map(os.fsencode, [sys.executable, '-m',
            'scarcity_router.control_server', '--host', '127.0.0.1', '--port', '8787',
            '--data-dir', self.root, ''])))
        fd.symlink_to('socket:[999]')
        setup.check_listener(self.root, sys.executable, proc)
        fd.unlink()
        fd.symlink_to('socket:[998]')
        with self.assertRaises(ValueError):
            setup.check_listener(self.root, sys.executable, proc)
