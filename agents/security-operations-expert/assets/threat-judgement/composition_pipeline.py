"""原生研判节点的进程内状态。只通过宿主提供的 SOC 和冻结模型回调通信。"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import signal
import sys
import time
from pathlib import Path
from threading import BoundedSemaphore, Condition

import evidence_collection as evidence
from forced_output_contract import observed_target_references
from incident_scope import extract_incident_entities
from judgement_validation import normalize_and_validate
from result_processing import _rule_gate_inputs, _rule_gate_settings, checkpoint, finish_delivery, read_json, render_completed
from mcp_gateway import McpGateway
from rule_response import RuleError
from rule_validation import validate_suggestions


class IncidentStages:
    def __init__(self, incident, run_id, root, request):
        self.output = Path(root) / run_id
        self.output.mkdir(mode=0o700)
        self.run = {'schema_version': '1.0', 'model': None, 'incident_id': incident,
                    'run_id': run_id, 'report_revision': 1, 'status': 'evidence_failed', 'llm_invoked': False}
        self.started = time.monotonic()
        self.args = evidence.EvidenceSettings(incident, self.output / 'fusion')
        self.gateway = McpGateway(raw_directory=self.output / 'fusion' / 'raw',
                                  transport=lambda payload, timeout: request('soc', payload, timeout))
        self.phase = 'bind'
        self.basic = None
        self.rendered = None

    def ledger(self):
        rows = read_json(self.output / 'fusion' / 'call-ledger.audit.json')
        self.run.update(mcp_calls=len(rows), mcp_failures=sum(row['status'] == 'failed' for row in rows))

    def plan_alerts(self):
        self.runner = evidence.AuditRunner(self.gateway)
        self.discovery = evidence.plan_alerts(self.args, self.runner)
        self.phase = 'basic'
        return {'alert_ids': self.discovery[2]}

    def collect_basic(self):
        self.basic = evidence.collect_basic(self.args, self.runner, self.discovery)
        self.discovery = None
        if self.basic is None:
            self.ledger()
            self.run.update(route='fast_classification', status='completed',
                            validation={'status': 'not_applicable_fast_classification'},
                            result=read_json(self.output / 'fusion' / 'fast-classification-output.json'))
            self.phase = 'write'
        else:
            self.phase = 'enrich'
            self.asset_candidates = extract_incident_entities(self.basic[1])
            return {'asset_ids': [int(asset_id) for asset_id in evidence.incident_asset_ids(self.asset_candidates)]}

    def enrich(self):
        evidence.complete_evidence(self.args, self.basic, self.runner, started=self.started,
                                   candidates=self.asset_candidates)
        self.basic = self.runner = None
        self.ledger()
        self.run['route'] = 'five_source'
        self.phase = 'full'

    def write(self):
        if self.run['status'] != 'completed':
            raise ValueError('incomplete judgement requires composition failure path')
        self.rendered = render_completed(self.run, self.output, self.gateway)
        self.phase = 'finish'
        return {'writeback': self.rendered.get('writeback')}

    def report(self):
        descriptor = self.run.get('delivery', {}).get('storage', {}).get('report', {})
        if descriptor.get('status') != 'saved':
            return None
        raw = (self.output / 'report.html').read_bytes()
        if (len(raw), hashlib.sha256(raw).hexdigest()) != (descriptor['size_bytes'], descriptor['sha256']):
            raise ValueError('report changed after save')
        return raw.decode('utf-8', errors='strict')

    def finish(self, value):
        if self.rendered:
            finish_delivery(self.run, self.output, self.rendered, value.get('summary'))
        self.phase = 'done'
        run = {**self.run, 'claim_status': 'claimed'}
        try:
            report = self.report()
        except (OSError, ValueError):
            # 文件校验出错不撤销已经得到的结论和 SOC 回执，也不重建原件。
            report = None
            run['report_status'] = 'not_saved'
        return {'phase': self.phase, 'result': run, 'report_html': report}

    def freeze(self):
        stage = {'full': 'full', 'write': 'fast' if self.run['status'] == 'completed' else 'failure'}[self.phase]
        files = {}
        if stage == 'full':
            for leaf in ('five-source-output.json', 'manifest.json'):
                path = self.output / 'fusion' / leaf
                if path.is_file():
                    files[leaf] = path.read_text(encoding='utf-8')
            self.run['input_sha256'] = hashlib.sha256(files['five-source-output.json'].encode()).hexdigest()
        self.phase = 'done'
        targets = observed_target_references(json.loads(files['five-source-output.json'])) if stage == 'full' else []
        return {'route': stage, 'run': self.run, 'files': files, 'targets': targets,
                'threshold': _rule_gate_settings()['low_confidence_threshold']}

    def restore(self, value):
        snapshot = value['snapshot']
        run = snapshot['run']
        if self.phase != 'bind' or any(run[key] != self.run[key] for key in ('incident_id', 'run_id')):
            raise ValueError('snapshot identity mismatch')
        self.run = run
        decision = value['outcome']
        kind = decision['kind']
        if kind == 'fast':
            if snapshot['route'] != 'fast':
                raise ValueError('snapshot has no deterministic verdict')
        elif kind in ('result', 'result_v2', 'repair_v2') and snapshot['route'] == 'full':
            fusion = self.output / 'fusion'
            fusion.mkdir()
            for leaf in ('five-source-output.json', 'manifest.json'):
                if leaf in snapshot['files']:
                    (fusion / leaf).write_text(snapshot['files'][leaf], encoding='utf-8')
            raw = (fusion / 'five-source-output.json').read_bytes()
            if hashlib.sha256(raw).hexdigest() != self.run['input_sha256']:
                raise ValueError('snapshot bytes do not match')
            self.native_verdict(decision, json.loads(raw))
        else:
            raise ValueError('outcome does not match the frozen path')
        self.phase = 'write'
        return {'phase': self.phase}

    def native_verdict(self, decision, five_source):
        incoming = decision['judgement']
        if incoming.get('rule_optimization_suggestions') != []:
            raise ValueError('baseline suggestions must be empty')
        audit = {}
        save = audit.__setitem__
        result, warnings, _, _ = normalize_and_validate(incoming, five_source, strict_evidence=True, audit=save)
        validation = {'status': 'passed_with_warnings' if warnings else 'passed', 'warnings': warnings}
        self.run.update(status='completed', result=result, validation=validation,
                        reasoning='business_agent', llm_invoked=True)
        suggestions = decision.get('suggestions')
        if suggestions is None:
            return
        _, _, gate = _rule_gate_inputs(self.run, self.output)
        if gate['gate_status'] != 'collect':
            self.run['rule_suggestions'] = {'status': 'rejected', 'reason': 'rule_gate_closed'}
            return
        audit = {}
        try:
            result['rule_optimization_suggestions'] = validate_suggestions(
                json.dumps(suggestions, ensure_ascii=False), {'incident_id': self.run['incident_id'], 'five_source': five_source}, audit)
            self.run['rule_suggestions'] = audit['projection']
        except RuleError as error:
            self.run['rule_suggestions'] = {'status': 'rejected', **error.record()}

    def step(self, phase, value=None):
        if phase == 'freeze':
            return self.freeze()
        if phase == 'restore':
            return self.restore(value)
        if phase != self.phase or phase == 'done':
            raise ValueError('stage does not follow the bound incident state')
        rendered = None
        if phase == 'bind':
            self.run['judgement_id'] = value['judgement_id']
            self.phase = 'plan_alerts'
        elif phase == 'finish':
            return self.finish(value or {})
        else:
            rendered = self.process(phase)
        checkpoint(self.output, self.run)
        return {'phase': self.phase, 'identity': {k: self.run[k] for k in ('incident_id', 'run_id', 'judgement_id') if k in self.run},
                **(rendered or {})}

    def process(self, phase):
        handler = {'plan_alerts': self.plan_alerts, 'basic': self.collect_basic, 'enrich': self.enrich, 'write': self.write}[phase]
        try:
            with contextlib.redirect_stdout(sys.stderr):
                if phase in ('plan_alerts', 'basic', 'enrich'):
                    remaining = int(1800 - (time.monotonic() - self.started))
                    if remaining <= 0:
                        raise TimeoutError('analysis deadline exceeded')
                    signal.alarm(remaining)
                return handler()
        except Exception as error:
            if phase not in ('plan_alerts', 'basic', 'enrich'):
                raise
            self.run['error_type'] = type(error).__name__
            self.phase = 'write'
        finally:
            signal.alarm(0)


def deadline(_sig, _frame):
    raise TimeoutError('analysis deadline exceeded')


class HostRequests:
    def __init__(self, emit, receive, concurrency):
        self.emit = emit
        self.receive = receive
        self.slots = BoundedSemaphore(concurrency)
        self.ready = Condition()
        self.pending = {}
        self.sequence = 0
        self.reading = False
        self.failed = False

    def __call__(self, kind, payload, timeout):
        with self.slots, self.ready:
            self.check()
            self.sequence += 1
            request_id = self.sequence
            self.pending[request_id] = None
            try:
                self.emit(kind, {'id': request_id, 'payload': payload, 'timeout': timeout})
                while self.pending[request_id] is None:
                    self.check()
                    if self.reading:
                        self.ready.wait()
                    else:
                        self.read_reply()
                value = self.pending[request_id]
                if 'error' in value:
                    raise RuntimeError('host callback failed')
                return value['response']
            finally:
                del self.pending[request_id]

    def check(self):
        if self.failed:
            raise RuntimeError('host callback channel failed')

    def read_reply(self):
        # Only one caller reads stdin. Other callers can still emit and receive their matched replies.
        self.reading = True
        self.ready.release()
        try:
            reply = self.receive()
        except BaseException:
            self.ready.acquire()
            self.failed = True
            raise
        else:
            self.ready.acquire()
            request_id = reply.get('id') if isinstance(reply, dict) else None
            if (type(request_id) is not int or request_id not in self.pending or self.pending[request_id] is not None
                    or ('response' in reply) == ('error' in reply)):
                self.failed = True
                self.check()
            self.pending[request_id] = reply
        finally:
            self.reading = False
            self.ready.notify_all()


def main():
    # 只解析固定节点消息，不从请求接收程序、路径、连接或凭据。
    os.umask(0o077)
    signal.signal(signal.SIGALRM, deadline)
    output = sys.stdout

    def emit(kind, payload):
        output.write(json.dumps({'kind': kind, 'value': payload}, ensure_ascii=False, allow_nan=False) + '\n')
        output.flush()

    def receive():
        line = sys.stdin.buffer.readline(16 * 1024 * 1024)
        if not line or not line.endswith(b'\n'):
            raise EOFError('missing bounded host message')
        return json.loads(line)

    options = receive()
    concurrency = options['read_concurrency']
    request = HostRequests(emit, receive, concurrency)
    stages = IncidentStages(options['incident_id'], options['run_id'], options['directory'], request)
    while stages.phase != 'done':
        message = receive()
        try:
            result = stages.step(message['phase'], message.get('value'))
        except ValueError as error:
            if message['phase'] != 'restore':
                raise
            emit('stage', {'error': str(error)[:600]})
            break
        request.check()
        emit('stage', result)


if __name__ == '__main__':
    main()
