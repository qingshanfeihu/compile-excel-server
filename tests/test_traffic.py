from dataclasses import replace
from types import SimpleNamespace

import pytest

from gateway.agent.traffic import Traffic, capture_request


def test_correlation_and_direction_must_match_on_the_same_flow():
    target = Traffic('192.0.2.11','192.0.2.42','tcp',8080,'out','192.0.2.25')
    assert target.matches(replace(target))
    for changed in [dict(protocol='udp'), dict(port=80), dict(direction='in'),
                    dict(source=target.destination), dict(destination=target.source),
                    dict(translated_source=target.source)]:
        assert not target.matches(replace(target, **changed))


def test_aborted_request_still_closes_capture_and_wrong_request_stops_the_device():
    calls = []
    binding = dict(item='case', row=10, correlation='request')
    saved = SimpleNamespace(**binding)
    capture = SimpleNamespace(start=lambda:calls.append('start'),stop_and_save=lambda:saved)
    provider = SimpleNamespace(open_capture=lambda **k:capture,record_capture=calls.append,stop_device=calls.append)
    with pytest.raises(TimeoutError):
        with capture_request(provider,device='device',**binding):
            raise TimeoutError()
    assert calls == ['start',saved]
    saved.correlation = 'different'
    with pytest.raises(ValueError):
        with capture_request(provider,device='device',**binding):
            pass
    assert calls[-1] == 'device'


def test_only_correlated_persisted_packets_can_support_a_flow():
    binding = dict(item='case',row=10,correlation='request')
    expected = Traffic('192.0.2.11','192.0.2.42','tcp',8080,'out','192.0.2.25')
    saved = SimpleNamespace(**binding,complete=True,packets=[replace(expected,port=123),expected])
    capture = SimpleNamespace(start=lambda:None,stop_and_save=lambda:saved)
    provider = SimpleNamespace(open_capture=lambda **k:capture,record_capture=lambda _:True,
                               target=lambda *_:expected,stop_device=pytest.fail)
    def probe():
        with capture_request(provider,device='device',expected_flow=expected.digest(),**binding) as facts:
            assert not facts
        return facts
    assert probe()=={'flow_found':True,'flow_sha256':expected.digest()}
    saved.packets=[replace(expected,direction='in')]
    assert probe()=={'flow_found':False}
    saved.complete=False
    assert probe()=={}
    saved.complete=True
    provider.record_capture=lambda _:False
    assert probe()=={}
    with pytest.raises(ValueError):
        with capture_request(provider,device='device',expected_flow='0'*64,**binding):
            pytest.fail('a different target must not start')
