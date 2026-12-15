"""Per-workbook binding for the cell executor's ManagedRun interface.

The executor injects a trusted task, a local account directory and a receipt
store. Neither a workbook nor a model can select an endpoint or login secret.
"""
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
from string import Formatter
from threading import Lock
from typing import FrozenSet, Optional


class Unverified(RuntimeError):
    def __init__(self):
        super().__init__('本次任务的执行身份或恢复结果未核实')


def require(condition):
    if not condition:
        raise Unverified()


def digest(value):
    return sha256(value.encode('utf-8')).hexdigest()


@dataclass(frozen=True)
class Account:
    segment: Optional[str]
    identity: str
    login_ref: str
    methods: FrozenSet[str]
    administrator: str


class SessionProvider:
    def __init__(self, *, task, accounts, devices, store, api=None):
        self._task, self._devices, self._store = task, devices, store
        self._accounts, self._api = dict(accounts), api
        self._once = Lock()

    def bind(self, workbook_bytes):
        require(self._once.acquire(blocking=False))
        task, store = self._task, self._store
        require(task.active() is True and task.task_id == store.task_id and
                task.request_id == store.request_id and
                task.sha256 == store.sha256 == sha256(workbook_bytes).hexdigest())
        return Binding(task, self._accounts, self._devices, store, self._api)


class Binding:
    def __init__(self, task, accounts, devices, store, api):
        self.request_id, self.sha256 = task.request_id, task.sha256
        self.execution_contexts = deepcopy(task.execution_contexts)
        self._task, self._devices, self._store = task, devices, store
        self._api = api
        self._rows, self._pending = {}, None
        for item, steps in self.execution_contexts.items():
            for step in steps:
                row, method = step['row'], step['method']
                account = accounts.get((step['object'], step['context']))
                require(row not in self._rows and account and account.login_ref and
                        account.segment == step['segment'] and account.identity == step['identity'] and
                        method in account.methods and method in ('cmd_config', 'cmd_enable', 'array_config', 'batch_cli'))
                require(method != 'batch_cli' or callable(api))
                self._rows[row] = item, step, account
        require(self._rows)

    def current(self, device):
        require(self._pending is None and self._task.active() is True)
        location = self._task.position(device)
        item, step, account = self._rows[location['row']]
        require(location['item'] == item and location['object'] == step['object'])
        self._pending = (item, step, account, device)
        return location

    def resolve(self, item, row):
        case, step, account, device = self._pending
        require(case == item and row == step['row'])
        # This port reads the approved sheet and the executor's own register values.
        result = self._task.resolve(item, row)
        require(digest(result['template']) == step['command_sha256'])
        if 'input_register' in step:
            evidence = result['input']
            source = self._task.register(item, step['input_register'])
            fields = [(key, spec, conversion) for _, key, spec, conversion in Formatter().parse(result['template'])
                      if key is not None]
            require(fields and (fields == [('', '', None)] or all(f == ('0', '', None) for f in fields)))
            require(0 < source['row'] == evidence['source_row'] < row and
                    digest(source['output']) == evidence['source_sha256'] and
                    digest(source['value']) == evidence['selected_sha256'] == evidence['consumed_sha256'] and
                    result['template'].format(source['value']) == result['rendered'])
        else:
            require('input' not in result and result['template'] == result['rendered'])
        self._command = result['rendered']
        return result

    def open(self, obj, method, context):
        item, step, account, device = self._pending
        require((obj, method, context) == (step['object'], step['method'], step['context']))
        require(self._task.active() is True and self._task.permits(item, step['row'], self._command) is True)
        handle = self._devices.exclusive(device)
        self._pending = None
        return Session(self._task, handle, item, step, account, self._command, self._api)

    def publish(self, receipts):
        require(self._task.active() is True and self._pending is None)
        require(self._task.configuration_restored() is True)
        require(self._store.publish(receipts) is True)
        return self._task.commit_receipt(self._store.digest) is True


class Session:
    def __init__(self, task, handle, item, step, account, command, api):
        self._task, self._handle, self._account = task, handle, account
        self._item, self._step, self._command, self._api = item, step, command, api
        self._entered = False
        self._login = None

    def observe(self):
        if self._entered:
            return self._login.observe()
        actual = self._handle.observe_admin()
        require(actual == {'segment': None, 'identity': self._account.administrator})
        return actual

    def enter(self):
        require(self._task.active() is True)
        self._login = self._handle.login(self._account.login_ref)
        self._entered = True

    def execute(self, command):
        step = self._step
        require(self._entered and command == self._command and self._task.active() is True)
        require(self.observe() == {'segment': self._account.segment, 'identity': self._account.identity})
        method = step['method']
        if method == 'batch_cli':
            binding = dict(request_id=self._task.request_id, workbook=self._task.sha256, item=self._item,
                           row=step['row'], context=step['context'], command_sha256=digest(command),
                           segment=step['segment'], identity=step['identity'],
                           correlation=self._task.correlation(self._item, step['row']))
            return self._api(self._login, command, binding=binding, record=self._task.record_api)
        output = getattr(self._login, method)(command)
        # The adapter records the actual send and the actor independently of the expected arguments.
        sent = self._login.last_execution()
        require(sent['method'] == method)
        return dict(output=output, identity=sent['identity'], executed_sha256=sent['sha256'])

    def restore(self):
        try:
            try:
                if self._login is not None:
                    self._login.close()
            finally:
                self._entered = False
                self._handle.restore_admin()
                self.observe()
        except Exception:
            self._task.stop_device(self._step['object'])
            raise Unverified() from None

    def close(self):
        try:
            self._handle.release()
        except Exception:
            self._task.stop_device(self._step['object'])
            raise Unverified() from None
