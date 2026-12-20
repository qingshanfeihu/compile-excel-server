"""Synthetic integration with the separately installed cell runner, when present."""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from gateway.agent.managed_provider import Account, SessionProvider, digest
from gateway.agent.verified_api import ApiReply, batch_cli

try:
    from managed_sessions import ManagedRun, ManagedUnavailable
    from managed_receipts import ReceiptStore
except ModuleNotFoundError as exc:
    if exc.name not in ('managed_sessions', 'managed_receipts'):
        raise
    ManagedRun = None


@unittest.skipIf(ManagedRun is None, 'requires the separate cell runner component')
class CellIntegration(unittest.TestCase):
    def run_cell(self, method, *, segment, restore=True, business=True):
        workbook, command = b'synthetic bytes', 'read example'
        expected = dict(segment=segment, identity='reader')
        step = dict(row=3, object='device', context='context', method=method,
                    command_sha256=digest(command), **expected)
        route = {'batch_cli':'api', 'array_config':'console'}.get(method)
        sender = 'cmd_config' if method == 'array_config' else method
        if method == 'batch_cli':
            step['observations'] = [dict(id='api@1',equals=dict(api_ok=True,command_ok=True,business_ok=True))]
        if route:
            step['channel'] = route
        groups = {'example': [step]}
        events, status, pins, steps = [], [], [], {}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve()
            store = ReceiptStore(path, task_id='task', request_id='req',
                                 sha256=sha256(workbook).hexdigest(), execution_contexts=groups)
            task = SimpleNamespace(execution_contexts=groups, task_id='task', request_id='req',
                                   sha256=store.sha256, active=lambda: True, configuration_restored=lambda: True,
                                   position=lambda device: dict(item='example', row=3, object='device'),
                                   resolve=lambda *_: dict(rendered=command, template=command),
                                   permits=lambda item, row, cmd: (item, row, cmd) == ('example', 3, command),
                                   correlation=lambda *_: 'correlation', record_api=lambda s: status.append(s) is None,
                                   commit_step=lambda row,phase,pin:steps.update({(row,phase):pin}) is None,
                                   commit_receipt=lambda pin: pins.append(pin) is None, stop_device=events.append)
            def send(line):
                events.append(method)
                self.assertEqual(line, command)
                return 'synthetic response'
            def send_api(line, *, correlation):
                output = send(line)
                return ApiReply(correlation, 'reader', segment, digest(line), 200, True, business, output)

            channel = SimpleNamespace(observe=lambda: expected, close=lambda: events.append('close'),
                                      last_execution=lambda: dict(identity=expected, method=sender, channel=route, sha256=digest(command)))
            if method == 'batch_cli':
                channel.authorize_batch = lambda binding: binding['identity'] == 'reader'
                channel.batch_cli = send_api
            else:
                setattr(channel, sender, send)
            def login(ref):
                self.assertEqual(ref, 'ref')
                events.append('login')
                return channel
            def restore_admin():
                events.append('restore')
                if not restore:
                    raise RuntimeError('synthetic interruption')
            device = SimpleNamespace(observe_admin=lambda: dict(segment=None, identity='operator'),
                                     login=login, restore_admin=restore_admin, release=lambda: events.append('release'))
            provider = SessionProvider(task=task, store=store, devices=SimpleNamespace(exclusive=lambda _: device, paired_console=lambda d: device),
                                       accounts={('device', 'context'): Account(segment, 'reader', 'ref', frozenset([method]), 'operator', route)},
                                       api=batch_cli)
            managed = ManagedRun(provider, workbook, {('device', method): ('cmd', 'positional_only')})
            args = (device, 'device', method, (command,), {'context': 'context'})
            if not restore:
                with self.assertRaises(ManagedUnavailable):
                    managed.invoke(*args)
                with self.assertRaises(ManagedUnavailable):
                    managed.invoke(*args)
                self.assertEqual(events, ['login', method, 'close', 'restore', 'device', 'release'])
                self.assertEqual(store.progress(3,'sent',digest=steps[(3,'sent')])['executed_sha256'], digest(command))
                self.assertEqual(len(list(path.glob('*.sent'))), 1)
                self.assertFalse(list(path.glob('*.restored')))
                self.assertFalse(pins)
                return
            self.assertEqual(managed.invoke(*args), 'synthetic response')
            managed.finish(workbook)
            row = store.read(digest=pins[0])['example']['rows'][0]
            self.assertEqual(row['executing'], expected)
            self.assertEqual(row['before'], row['restored'])
            self.assertEqual(events, ['login', method, 'close', 'restore', 'release'])
            if method == 'batch_cli':
                self.assertIs(status[0]['business_ok'], business)
                self.assertIs(row['observations'][0]['facts']['business_ok'], business)
            else:
                self.assertFalse(status)

    def test_independent_routes(self):
        self.run_cell('array_config', segment=None)
        with self.assertRaises(ManagedUnavailable):
            self.run_cell('array_config', segment='unit')
        for scope in [None, 'unit']:
            for method in ['cmd_config', 'cmd_enable', 'cmd_eng', 'batch_cli']:
                with self.subTest(method=method, scope=scope):
                    self.run_cell(method, segment=scope)

    def test_failure_paths(self):
        self.run_cell('cmd_config', segment='unit', restore=False)
        self.run_cell('cmd_eng', segment=None, restore=False)
        self.run_cell('batch_cli', segment='unit', business=False)
