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
