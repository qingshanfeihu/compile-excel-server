import unittest
from types import SimpleNamespace

from gateway.agent.managed_provider import Account, Binding, Session, SessionProvider, Unverified, digest


STEP = dict(row=4, object='dut', context='session', segment='unit', identity='reader',
            method='cmd_enable', command_sha256=digest('read sample'))
ACCOUNT = Account('unit', 'reader', 'local-reference', frozenset(['cmd_enable']), 'operator')


class ProviderChecks(unittest.TestCase):
    def test_crossed_workbook_or_unapproved_method(self):
        task = SimpleNamespace(task_id='job', request_id='request', sha256='a' * 64, active=lambda: True,
                               execution_contexts={'item': [STEP]})
        provider = SessionProvider(task=task, accounts={}, devices=None, store=task)
        with self.assertRaises(Unverified):
            provider.bind(b'other workbook')
        with self.assertRaises(Unverified):
            Binding(task, {}, None, None, None)
        Binding(task, {('dut', 'session'): ACCOUNT}, None, None, None)

    def test_failed_restoration_stops_device_and_releases_handle(self):
        events = []
        handle = SimpleNamespace(restore_admin=lambda: events.append('restore'),
                                 observe_admin=lambda: {'identity': 'other', 'segment': None},
                                 release=lambda: events.append('release'))
        task = SimpleNamespace(stop_device=lambda name: events.append(('stop', name)))
        session = Session(task, handle, 'item', STEP, ACCOUNT, 'read sample', None)
        with self.assertRaises(Unverified):
            session.restore()
        session.close()
        self.assertEqual(events, ['restore', ('stop', 'dut'), 'release'])

    def test_receipts_are_not_published_before_configuration_is_verified(self):
        task = SimpleNamespace(request_id='request', sha256='b' * 64, active=lambda: True,
                               execution_contexts={'item': [STEP]}, configuration_restored=lambda: False)
        binding = Binding(task, {('dut', 'session'): ACCOUNT}, None, None, None)
        with self.assertRaises(Unverified):
            binding.publish({})

    def test_register_source_must_bind_the_actual_value(self):
        step = dict(STEP, row=8, input_register='previous', command_sha256=digest('read {}'))
        observation = dict(row=4, output='source', value='selected')
        evidence = dict(source_row=4, source_sha256=digest('source'), selected_sha256=digest('selected'),
                        consumed_sha256=digest('selected'), register='previous')
        position = dict(item='item', row=8, object='dut')
        task = SimpleNamespace(request_id='request', sha256='b' * 64, active=lambda: True,
                               position=lambda device: position, execution_contexts={'item': [step]},
                               register=lambda *_: observation,
                               resolve=lambda *_: dict(template='read {}', rendered='read selected', input=evidence))
        binding = Binding(task, {('dut', 'session'): ACCOUNT}, None, None, None)
        binding.current(None)
        self.assertEqual(binding.resolve('item', 8)['rendered'], 'read selected')
        observation['value'] = 'not-consumed'
        with self.assertRaises(Unverified):
            binding.resolve('item', 8)

    def test_carries_approved_timeout_and_observed_channel(self):
        sent = []
        expected = dict(segment=None,identity='reader')
        account = Account(None, 'reader','test',frozenset(['cmd_enable']),'operator','console')
        login = SimpleNamespace(observe=lambda:expected,
            cmd_enable=lambda line, **kw: sent.append((line,kw)) or 'response',
            last_execution=lambda:dict(method='cmd_enable',channel='console',identity=expected,sha256=digest('read'),timeout=120))
        handle = SimpleNamespace(login=lambda _:login)
        task = SimpleNamespace(active=lambda:True)
        session = Session(task,handle,'case',dict(STEP,timeout=120,channel='console',segment=None),
                          account,'read',None)
        session.enter()
        actual = session.execute('read')
        self.assertEqual(sent,[('read',{'timeout':120})])
        self.assertEqual(actual['timeout'],120)
        self.assertEqual(actual['channel'],'console')

    def test_prerequisite_batch_cli_without_observations_and_observed_api_check(self):
        api_account = Account('seg0', 'api', 'segment.api', frozenset(['batch_cli']), 'enable', 'api')
        prereq = dict(row=4, object='Seg0_tmp', context='segment.api', segment='seg0', identity='api',
                      method='batch_cli', channel='api', command_sha256=digest('show segment convertion internalip seg0 192.0.2.10'))
        obs_ok = dict(row=6, object='Seg0_tmp', context='segment.api', segment='seg0', identity='api',
                      method='batch_cli', channel='api', command_sha256=digest('curl "http://192.0.2.10:18080/b.txt"'),
                      observations=[{'id': 'api-transfer@1', 'resource': 'http-api',
                                     'equals': {'api_ok': True, 'command_ok': True, 'business_ok': True}}])
        task = SimpleNamespace(request_id='req', sha256='c' * 64, active=lambda: True,
                               execution_contexts={'item': [prereq, obs_ok]})
        Binding(task, {('Seg0_tmp', 'segment.api'): api_account}, None, None, lambda *a, **k: {})
        bad_obs = dict(obs_ok, observations=[{'id': 'api-transfer@1', 'resource': 'http-api', 'equals': {'api_ok': True}}])
        bad_task = SimpleNamespace(request_id='req', sha256='c' * 64, active=lambda: True,
                                   execution_contexts={'item': [bad_obs]})
        with self.assertRaises(Unverified):
            Binding(bad_task, {('Seg0_tmp', 'segment.api'): api_account}, None, None, lambda *a, **k: {})

    def test_cmd_eng_binding_dispatch_receipt_and_restore(self):
        events = []
        expected = dict(segment=None, identity='engineer')
        eng_account = Account(None, 'engineer', 'global.engineer', frozenset(['cmd_eng']), 'enable', 'cli')
        eng_step = dict(row=5, object='APV_0', context='global.engineer', segment=None, identity='engineer',
                        method='cmd_eng', channel='cli', timeout=30, command_sha256=digest('show diag'))
        task = SimpleNamespace(request_id='req-eng', sha256='d' * 64, active=lambda: True,
                               execution_contexts={'item': [eng_step]},
                               stop_device=lambda name: events.append(('stop', name)))
        Binding(task, {('APV_0', 'global.engineer'): eng_account}, None, None, None)

        # Reject cmd_eng if account.methods does not authorize cmd_eng
        wrong_account = Account(None, 'engineer', 'global.engineer', frozenset(['cmd_config']), 'enable', 'cli')
        with self.assertRaises(Unverified):
            Binding(task, {('APV_0', 'global.engineer'): wrong_account}, None, None, None)

        sent = []
        login = SimpleNamespace(
            observe=lambda: expected,
            cmd_eng=lambda line, **kw: sent.append((line, kw)) or 'diag ok',
            last_execution=lambda: dict(method='cmd_eng', channel='cli', identity=expected,
                                        sha256=digest('show diag'), timeout=30),
            close=lambda: events.append('login_close'),
        )
        handle = SimpleNamespace(
            observe_admin=lambda: {'segment': None, 'identity': 'enable'},
            login=lambda ref: events.append(('login', ref)) or login,
            restore_admin=lambda: events.append('restore_admin'),
            release=lambda: events.append('release'),
        )
        session = Session(task, handle, 'item', eng_step, eng_account, 'show diag', None)
        self.assertEqual(session.observe(), {'segment': None, 'identity': 'enable'})
        session.enter()
        actual = session.execute('show diag')
        self.assertEqual(sent, [('show diag', {'timeout': 30})])
        self.assertEqual(actual['output'], 'diag ok')
        self.assertEqual(actual['identity'], expected)
        self.assertEqual(actual['executed_sha256'], digest('show diag'))
        self.assertEqual(actual['channel'], 'cli')
        self.assertEqual(actual['timeout'], 30)
        session.restore()
        session.close()
        self.assertEqual(events, [('login', 'global.engineer'), 'login_close', 'restore_admin', 'release'])
