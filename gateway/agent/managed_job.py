"""One lease-bound task, with independent workbook and live framework positions."""
from __future__ import annotations

from hashlib import sha256
from .managed_provider import digest, require


class ManagedTask:
    def __init__(self, state, task_id, rows, groups, store, environment):
        self.state, self.store, self.env = state, store, environment
        self.task_id, self.request_id, self.sha256 = task_id, store.request_id, store.sha256
        self.execution_contexts = groups
        self.capture = getattr(environment, 'capture', None)
        self.rest_codec = getattr(environment, 'rest_codec', None)
        self.calls, self.sources, self.selectors = {}, {}, {}
        self._outputs, self._values = {}, {}
        for item, steps in groups.items():
            for step in steps:
                number = step['row']
                observed = rows[number]
                require(item == observed['item'])
                self.calls[item, number] = (step, observed)
                if 'selection' in step:
                    rule = step['selection']
                    self.sources[item, rule['source_row']] = True
                    self.selectors[item, rule['selector_row']] = step['input_register'], rule

    def initialize(self, index, obj, method, args, keywords):
        require(self.env.permits_initialization(index, obj, method, args, keywords) is True)
        require(self.active())
        self.env.initialize(index, obj, method, args, keywords)
        return self.env.initialization_observed(index) is True

    def active(self):
        return self.state.managed_active(self.task_id)

    def position(self, device):
        return self.env.position(device)

    def permits(self, item, row, command):
        step, _ = self.calls[item, row]
        return self.env.permits(item, row, step['object'], step['method'], step['context'], command)

    def record_return(self, item, row, output):
        if (item, row) in self.sources:
            require((item, row) not in self._outputs and isinstance(output, str))
            self._outputs[item,row] = output

    def selection(self, device, raw, value):
        position = self.position(device)
        item, row = position['item'], position['row']
        if (item,row) not in self.selectors:
            return
        register, rule = self.selectors[item,row]
        require(self.active() and (item,register) not in self._values)
        source = self.output(item,rule['source_row'])
        require(source == raw)
        self._values[item,register] = {'value':value, 'output':source, 'row':rule['source_row']}

    def output(self, item, row):
        return self._outputs[item,row]

    def record_output(self, item, name, raw):
        require(self.output(item,int(name)) == raw)
        return self.store.save_output(item, int(name), raw)

    def register(self, item, name):
        return self._values[item,name]

    def resolve(self, item, row):
        step, call = self.calls[item,row]
        command = call['args'][0] if call['args'] else call['keywords'][call['command_name']]
        require(digest(command) == step['command_sha256'])
        if 'input_register' not in step:
            return {'template':command, 'rendered':command}
        name = step['input_register']
        evidence = self.register(item,name)
        value = evidence['value']
        return {'template':command, 'rendered':command.format(value),
                'input':{'source_row':evidence['row'], 'register':name, 'source_sha256':digest(evidence['output']),
                         'selected_sha256':digest(value),'consumed_sha256':digest(value)}}

    def correlation(self, item, row):
        return sha256('\0'.join([self.task_id, self.request_id, self.sha256, item, str(row)]).encode()).hexdigest()

    def record_api(self, outcome):
        return self.env.record_api(outcome)

    def stop_device(self, device):
        self.env.stop_device(device)

    def configuration_restored(self):
        return self.env.configuration_restored()

    def commit_step(self, row, phase, pin):
        return self.state.record_managed_step(self.task_id, row, phase, pin)

    def commit_receipt(self, pin):
        skipped = sorted(getattr(self.store, '_skipped', ()) or ())
        if skipped:
            return self.state.finish_managed(self.task_id, pin, skipped_items=skipped)
        return self.state.finish_managed(self.task_id, pin)
