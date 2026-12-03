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
from dsh_runner import (_attach_rule_stage, _finish_completed, _rule_gate_inputs, _rule_gate_settings,
                        checkpoint, infer_complete, read_json)
from model_inference import normalize_and_validate
from mcp_gateway import McpGateway
from result_delivery import failure_markdown
from result_storage import (SocJudgementClient, SocWriteError, build_failure_writeback)
from rule_response import RuleError
from rule_validation import validate_suggestions


def judgement_code(error):
    if not isinstance(error, SocWriteError):
        return None
    code = str(error.code)
    return int(code) if code in ('400', '401', '403', '404', '409', '422') else None


class CompositionJudgementClient(SocJudgementClient):
    """终态请求只发一次；传输异常不能转成业务拒绝或再次写入。"""

    def invoke(self, operation, arguments):
        if operation != 'claim':
            for terminal in ('result', 'fail'):
                if (self.output / f'soc-{terminal}-request.json').exists():
                    raise SocWriteError(error_type='TerminalRequestAlreadyStarted')
        return super().invoke(operation, arguments)

    def write(self, operation, judgement_id, body):
        try:
            data = self.invoke(operation, {'judgementId': judgement_id, 'body': body})
            return {'status': 'saved', 'judgement_id': judgement_id, 'attempts': 1,
                    'replayed': isinstance(data, dict) and data.get('replayed') is True}
        except Exception as error:
            code = error.code if isinstance(error, SocWriteError) else None
            return {'status': 'failed' if code in (400, 401, 403, 404, 409, 422) else 'unknown',
                    'error_type': error.error_type or 'SocWriteError' if isinstance(error, SocWriteError) else type(error).__name__,
                    'judgement_id': judgement_id, 'attempts': 1,
                    **({'code': code} if isinstance(code, int) else {})}


class IncidentStages:
    def __init__(self, incident, run_id, root, model, request, read_concurrency=1):
        self.output = Path(root) / run_id
        self.output.mkdir(mode=0o700)
        self.run = {'schema_version': '1.0', 'model': None, 'incident_id': incident,
                    'run_id': run_id, 'report_revision': 1, 'status': 'claim_failed', 'llm_invoked': False}
        self.disposition = {}
        self.config = {'analysisModel': {'baseURL': 'native-model', 'model': model}}
        self.started = time.monotonic()
        self.read_concurrency = read_concurrency
        self.args = evidence.parse_args(['--incident-id', incident, '--output-dir', str(self.output / 'fusion'),
                                         '--list-timezone', 'Asia/Shanghai'], require_bridge=False)
        self.gateway = McpGateway(bridge_url='native-soc', bridge_key='in-process-only',
                                  raw_directory=self.output / 'fusion' / 'raw',
                                  transport=lambda _url, payload, timeout: request('soc', payload, timeout))
        self.client = CompositionJudgementClient(self.gateway, self.output)
        self.model = lambda _url, payload, _key, timeout: request('model', payload, timeout)
        self.phase = 'claim'
        self.basic = None

    def claim(self):
        self.disposition['claim_status'] = 'unknown'
        try:
            claim = self.client.claim(self.run['incident_id'])
            if claim.get('incidentId', self.run['incident_id']) != self.run['incident_id']:
                raise ValueError('claim incident mismatch')
            judgement = claim['judgementId']
            if not judgement.strip() or len(judgement) > 160 or any(ord(c) < 32 or c in '/\\' for c in judgement):
                raise ValueError('invalid judgement identity')
            self.run.update(judgement_id=judgement, status='evidence_failed')
            self.disposition['claim_status'] = 'claimed'
        except SocWriteError as error:
            code = judgement_code(error)
            if code is not None:
                self.disposition.update(claim_status='rejected', error_code=code, skip_pending_candidate=code == 409)
                self.run['business_message'] = error.business_message
        except Exception as error:
            self.disposition['error_type'] = type(error).__name__
        self.phase = 'basic' if self.disposition['claim_status'] == 'claimed' else 'finish'
        return self.phase

    def ledger(self):
        rows = read_json(self.output / 'fusion' / 'call-ledger.audit.json')
        self.run.update(mcp_calls=len(rows), mcp_failures=sum(row['status'] == 'failed' for row in rows))

    def collect_basic(self):
        self.basic, self.runner = evidence.collect_basic(self.args, gateway=self.gateway)
        if self.basic is None:
            self.ledger()
            self.run.update(route='fast_classification', status='completed',
                            validation={'status': 'not_applicable_fast_classification'},
                            result=read_json(self.output / 'fusion' / 'fast-classification-output.json'))
            self.phase = 'write'
        else:
            self.phase = 'enrich'

    def enrich(self):
        evidence.complete_evidence(self.args, self.basic, self.runner, started=self.started,
                                   asset_workers=self.read_concurrency)
        self.basic = self.runner = None
        self.ledger()
        self.run['route'] = 'five_source'
        self.phase = 'infer'

    def infer(self):
        infer_complete(self.run, self.output, self.config, transport=self.model)
        self.phase = 'rules'

    def rules(self):
        _attach_rule_stage(self.run, self.output, self.config, transport=self.model)
        self.phase = 'write'

    def write(self):
        if self.run['status'] == 'completed':
            _finish_completed(self.run, self.output, self.client, self.gateway)
        else:
            delivery = {'status': 'not_generated', 'markdown': failure_markdown(self.run)}
            state = self.client.write('fail', self.run['judgement_id'], build_failure_writeback(self.run))
            message = {'saved': '已保存', 'failed': '保存失败', 'unknown': '结果未知，待核验'}[state['status']]
            delivery.update(storage={'summary': state}, markdown=delivery['markdown'] + '\nSOC 失败状态回写：' + message + '\n')
            self.run['delivery'] = delivery
        self.phase = 'finish'

    def report(self):
        descriptor = self.run.get('delivery', {}).get('storage', {}).get('report', {})
        if descriptor.get('status') != 'saved':
            return None
        raw = (self.output / 'report.html').read_bytes()
        if (len(raw), hashlib.sha256(raw).hexdigest()) != (descriptor['size_bytes'], descriptor['sha256']):
            raise ValueError('report changed after save')
        return raw.decode('utf-8', errors='strict')

    def finish(self):
        if self.disposition['claim_status'] != 'claimed':
            markdown = failure_markdown({**self.run, **self.disposition}) if self.disposition['claim_status'] == 'rejected' else (
                '认领结果未知，未继续取证或回写。请按本次运行核验，不重新认领。\n')
            self.run['delivery'] = {'status': 'not_generated', 'markdown': markdown}
        self.phase = 'done'
        run = {**self.run, **self.disposition}
        run.pop('business_message', None)  # 仅交付已渲染的业务说明，不透传上游正文。
        try:
            report = self.report()
        except (OSError, ValueError):
            # 文件校验出错不撤销已经得到的结论和 SOC 回执，也不重建原件。
            report = None
            run['report_status'] = 'not_saved'
        return {'phase': self.phase, 'result': run, 'report_html': report}

    def freeze(self):
        stage = {'infer': 'full', 'write': 'fast' if self.run['status'] == 'completed' else 'failure'}[self.phase]
        files = {}
        if stage == 'full':
            for leaf in ('five-source-output.json', 'manifest.json'):
                path = self.output / 'fusion' / leaf
                if path.is_file():
                    files[leaf] = path.read_text(encoding='utf-8')
            self.run['input_sha256'] = hashlib.sha256(files['five-source-output.json'].encode()).hexdigest()
        self.phase = 'done'
        return {'route': stage, 'run': self.run, 'files': files,
                'threshold': _rule_gate_settings()['low_confidence_threshold']}

    def restore(self, value):
        snapshot = value['snapshot']
        run = snapshot['run']
        if self.phase != 'claim' or any(run[key] != self.run[key] for key in ('incident_id', 'run_id')):
            raise ValueError('snapshot identity mismatch')
        self.run, self.disposition = run, {'claim_status': 'claimed'}
        decision = value['outcome']
        kind = decision['kind']
        if kind == 'fast':
            if snapshot['route'] != 'fast':
                raise ValueError('snapshot has no deterministic verdict')
        elif kind == 'failure':
            if snapshot['route'] not in ('failure', 'full'):
                raise ValueError('snapshot already has a deterministic verdict')
            self.run.update(status='model_failed' if snapshot['route'] == 'full' else 'evidence_failed',
                            error_type=decision['reason'])
        elif kind == 'result' and snapshot['route'] == 'full':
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
        if phase == 'claim':
            self.claim()
        elif phase == 'finish':
            return self.finish()
        else:
            self.process(phase)
        checkpoint(self.output, self.run)
        return {'phase': self.phase, 'identity': {k: self.run[k] for k in ('incident_id', 'run_id', 'judgement_id') if k in self.run},
                'claim_status': self.disposition['claim_status']}

    def process(self, phase):
        handler = {'basic': self.collect_basic, 'enrich': self.enrich, 'infer': self.infer,
                   'rules': self.rules, 'write': self.write}[phase]
        try:
            with contextlib.redirect_stdout(sys.stderr):
                if phase in ('basic', 'enrich', 'infer'):
                    remaining = int(1800 - (time.monotonic() - self.started))
                    if remaining <= 0:
                        raise TimeoutError('analysis deadline exceeded')
                    signal.alarm(remaining)
                handler()
        except Exception as error:
            if phase not in ('basic', 'enrich', 'infer'):
                raise
            self.run['error_type'] = type(error).__name__
            self.phase = 'rules' if phase == 'infer' else 'write'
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
    stages = IncidentStages(options['incident_id'], options['run_id'], options['directory'], options['model'],
                            request, concurrency)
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
