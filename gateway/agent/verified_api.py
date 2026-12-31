"""One authorised batch_cli operation on an independently authenticated API session.

The gateway owns the session, endpoint, lease and credential. No CLI substitution,
URL, account or clear-text login is accepted from a worksheet.
"""
from dataclasses import dataclass
from hashlib import sha256
from typing import Optional


@dataclass(frozen=True)
class ApiReply:
    """Fields an executor adapter must obtain from the actual API exchange."""
    correlation: str
    identity: str
    segment: Optional[str]
    sent_sha256: str
    status: int
    command_ok: Optional[bool]
    business_ok: Optional[bool]
    output: str


class ApiUnavailable(RuntimeError):
    def __init__(self):
        super().__init__('the API call or the execution identity has no receipt that can be checked')


def classify(reply, *, request_id, workbook, item, row, context, command_sha256,
             identity, segment, correlation):
    """Keep three outcomes. A failed outer layer gives no verdict for an inner layer."""
    if (not isinstance(reply, ApiReply) or not correlation or
            reply.correlation != correlation or reply.identity != identity or
            reply.segment != segment or reply.sent_sha256 != command_sha256 or
            type(reply.status) is not int or not 100 <= reply.status <= 599 or
            type(reply.command_ok) not in (bool, type(None)) or
            type(reply.business_ok) not in (bool, type(None)) or
            not isinstance(reply.output, str)):
        raise ApiUnavailable()
    api_ok = 200 <= reply.status < 300
    command = reply.command_ok if api_ok else None
    business = reply.business_ok if command is True else None
    return dict(request_id=request_id, sha256=workbook, item=item, row=row,
                context=context, segment=segment, identity=identity,
                correlation_sha256=sha256(correlation.encode()).hexdigest(),
                command_sha256=command_sha256, status=reply.status,
                api_ok=api_ok, command_ok=command, business_ok=business,
                output_sha256=sha256(reply.output.encode()).hexdigest())


def batch_cli(session, command, *, binding, record):
    """Send just the authorized row once. Only public fields reach the receipt sink."""
    try:
        command_hash = sha256(command.encode()).hexdigest()
        if (not command or any(ch in command for ch in ('\x00', '\r', '\n')) or
                command_hash != binding['command_sha256'] or
                session.authorize_batch(binding) is not True):
            raise ApiUnavailable()
        reply = session.batch_cli(command, correlation=binding['correlation'])
        outcome = classify(reply, **binding)
        if record(outcome) is not True:
            raise ApiUnavailable()
        return {'identity': {'identity': reply.identity, 'segment': reply.segment},
                'executed_sha256': reply.sent_sha256, 'output': reply.output, 'channel': 'api',
                'outcome': outcome}
    except Exception:
        pass
    raise ApiUnavailable()


class RestBatch:
    """A trusted HTTPS session supplies authentication and the certified request/response codec."""

    def __init__(self, session, codec, *, path=None):
        endpoint = path if path is not None else getattr(codec, 'batch_cli_path', None)
        if endpoint is None:
            endpoint = getattr(session, 'batch_cli_path', None)
        if not isinstance(endpoint, str) or not endpoint:
            raise ApiUnavailable()
        self.session = session
        self.codec = codec
        self.path = endpoint

    def authorize_batch(self, binding):
        return self.session.authorize_batch(binding)

    def batch_cli(self, command, *, correlation):
        body = self.codec.encode(command)
        # The host and account are established by the session. Never pass a URL or credentials from a cell.
        response = self.session.post_once(self.path, body=body, correlation=correlation)
        return self.codec.observe(response, correlation=correlation)
