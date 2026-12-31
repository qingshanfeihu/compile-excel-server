import unittest
from dataclasses import replace
from hashlib import sha256

from gateway.agent.verified_api import ApiReply, ApiUnavailable, classify, batch_cli

COMMAND = 'show synthetic'
DIGEST = sha256(COMMAND.encode()).hexdigest()
BINDING = dict(request_id='request', workbook='a' * 64, item='c1', row=7, context='public-api',
               command_sha256=DIGEST, identity='reader', segment='s1', correlation='one')
REPLY = ApiReply('one', 'reader', 's1', DIGEST, 200, True, True, 'device text')


class ApiResults(unittest.TestCase):
    def test_outcomes_do_not_imply_each_other(self):
        for reply, expected in [
                (REPLY, (True, True, True)),
                (replace(REPLY, status=403), (False, None, None)),
                (replace(REPLY, command_ok=False), (True, False, None)),
                (replace(REPLY, command_ok=None), (True, None, None)),
                (replace(REPLY, business_ok=False), (True, True, False)),
                (replace(REPLY, business_ok=None), (True, True, None))]:
            evidence = classify(reply, **BINDING)
            self.assertEqual(tuple(evidence[k] for k in ('api_ok', 'command_ok', 'business_ok')), expected)
            self.assertNotIn('output', evidence)
            self.assertNotIn('correlation', evidence)

    def test_crossed_calls_and_identities(self):
        for change in [dict(correlation='two'), dict(identity='operator'), dict(segment=None),
                       dict(sent_sha256='b' * 64), dict(command_ok=1)]:
            with self.assertRaises(ApiUnavailable):
                classify(replace(REPLY, **change), **BINDING)

    def test_api_dispatch_rejects_another_command_before_authorization(self):
        calls = []
        class Session:
            def authorize_batch(self, binding):
                calls.append(binding)
                return False
        with self.assertRaises(ApiUnavailable):
            batch_cli(Session(), 'other', binding=BINDING, record=lambda _: True)
        self.assertEqual(calls, [])

    def test_both_identities_use_the_api_and_never_fall_back(self):
        for segment in (None, 'unit'):
            calls, records = [], []
            binding = dict(BINDING, segment=segment)
            class Session:
                def authorize_batch(self, actual):
                    return actual == binding

                def batch_cli(self, command, *, correlation):
                    calls.append((command, correlation))
                    return replace(REPLY, segment=segment, command_ok=False)

            batch_cli(Session(), COMMAND, binding=binding, record=lambda x: records.append(x) is None)
            self.assertEqual(calls, [(COMMAND, 'one')])
            self.assertIs(records[0]['command_ok'], False)
            self.assertIsNone(records[0]['business_ok'])
            self.assertEqual(records[0]['segment'], segment)

    def test_host_rest_call_has_no_cli_substitute(self):
        from types import SimpleNamespace
        from gateway.agent.verified_api import RestBatch

        requests = []
        def post_once(path, **kwargs):
            requests.append((path, kwargs))
            return REPLY
        session = SimpleNamespace(authorize_batch=lambda binding: binding == BINDING, post_once=post_once)
        codec = SimpleNamespace(encode=lambda text: {'line': text}, observe=lambda response, **_: response)
        actual = batch_cli(RestBatch(session, codec, path='/rest/synth/batch_cli'), COMMAND, binding=BINDING, record=lambda _: True)
        self.assertEqual(requests, [('/rest/synth/batch_cli', {'body':{'line':COMMAND}, 'correlation':'one'})])
        self.assertEqual(actual['channel'], 'api')
        self.assertTrue(actual['outcome']['business_ok'])
