"""Offline parity against the actual pre-composition runner, not a second stage implementation."""
from __future__ import annotations

import hashlib
import importlib
import io
import json
import math
import os
import socket
import subprocess
import sys
import urllib.request
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest


REPO = Path(__file__).resolve().parents[3]
RELATIVE_SOURCE = Path(__file__).resolve().parents[1].relative_to(REPO) / 'dsh/managed/threat-analysis'
SOURCE = REPO / RELATIVE_SOURCE
BASELINE = 'baa76d8c4aa443d098f4994b70468ebd96b86dad'
# SHA-256 of sorted (relative path + NUL + binary blob SHA-256) records.
BASELINE_DIGEST = 'd877ec99ad84390110c2b95606069bb102b5a898d9307473b237b4d899912f9f'
CLOSURE = (
    'domain_projection.py', 'dsh_runner.py', 'entity_references.py', 'evidence_collection.py',
    'fact_attributes.py', 'fast_classification.py', 'forced_output_contract.py', 'fusion_contract.py',
    'fusion_pipeline.py', 'incident_scope.py', 'mcp_gateway.py', 'model_inference.py',
    'model_input_compaction.py', 'prompts/threat-analysis-system.txt', 'report.css',
    'result_delivery.py', 'result_storage.py', 'rule-review-policy.json', 'rule_gate.py',
    'rule_optimization.py', 'rule_report.py', 'rule_response.py', 'rule_validation.py',
)
MODULES = tuple(Path(name).stem for name in CLOSURE if name.endswith('.py'))
INCIDENT = 'INC-20261010-000001'
JUDGEMENT = 'judgement-1'
RUN = 'run-11111111-1111-4111-8111-111111111111'
MODEL = 'fixture-model'
UTC = datetime(2026, 10, 10, 3, 4, 5, tzinfo=timezone.utc)
# Reuse the synthetic target ID/address from fault-report-wording.test.mjs.
ASSET, ADDRESS, HOST = 2, '198.51.100.10', 'inventory.example.test'
ALERT = 'fixture-status-1'
CLAIM_TYPE = '资产状态异常提醒'
CLAIM = 'ai_soc_correlate__create_incident_judgement_claim'
RESULT = 'ai_soc_correlate__update_incident_judgement_result'
FAIL = 'ai_soc_correlate__create_correlate_incident_judgement_fail'
SOC_URL = 'http://soc-fixture.invalid'
MODEL_URL = 'http://model-fixture.invalid'
SUGGESTION = {
    'rule_level': '检测规则',
    'suggestion': '本案仅有资产盘点主机的状态记录，可先复核盘点提醒和异常状态提醒是否需要分开标注。',
    'impact_scope': '仅供盘点资产状态提醒的维护复核；如误用到其他主机可能漏标，未评估实际影响。',
}


def read_json(path):
    return json.loads(path.read_bytes())


@pytest.fixture(scope='module')
def frozen_source(tmp_path_factory):
    root = tmp_path_factory.mktemp('fixed-threat-analysis')
    digest = hashlib.sha256()
    for name in sorted(CLOSURE):
        blob = subprocess.check_output(
            ['git', '--no-replace-objects', '-c', 'protocol.allow=never', 'cat-file', 'blob',
             f'{BASELINE}:{RELATIVE_SOURCE.as_posix()}/{name}'],
            cwd=REPO, env={**os.environ, 'GIT_NO_LAZY_FETCH': '1'},
        )
        path = root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(blob)
        digest.update(name.encode('ascii') + b'\0' + hashlib.sha256(blob).digest())
    assert digest.hexdigest() == BASELINE_DIGEST
    return root


class FrozenDateTime(datetime):
    @classmethod
    def now(cls, tz=None):
        return UTC.astimezone(tz) if tz is not None else UTC.replace(tzinfo=None)


@contextmanager
def isolated_algorithm(root, *, composition):
    # Both versions use absolute, unqualified sibling imports. Never reuse cached
    # modules from the other version (or from the existing automation tests).
    names = (*MODULES, 'composition_pipeline')
    previous_modules = {name: sys.modules.pop(name) for name in names if name in sys.modules}
    try:
        with patch.object(sys, 'path', [str(root), *(p for p in sys.path if Path(p).resolve() != SOURCE)]):
            modules = {name: importlib.import_module(name) for name in (names if composition else MODULES)}
            assert all(Path(module.__file__).resolve() == root / f'{name}.py'
                       for name, module in modules.items())
            for name in ('dsh_runner', 'evidence_collection', 'fast_classification', 'model_inference'):
                modules[name].datetime = FrozenDateTime
            for name in ('evidence_collection', 'mcp_gateway', 'rule_optimization', 'composition_pipeline'):
                if name in modules:
                    modules[name].time = SimpleNamespace(monotonic=lambda: 100.0)
            yield modules['composition_pipeline' if composition else 'dsh_runner']
    finally:
        for name in names:
            sys.modules.pop(name, None)
        sys.modules.update(previous_modules)


def success(data):
    # Same outer/inner envelopes as the existing automation bridge fixture.
    return {'status': 'success', 'status_code': 200, 'result': {'code': 200, 'data': data}}


def base_output(score):
    fact = '台账记录了用于例行盘点的主机。'
    return {
        'unified_event_id': INCIDENT, 'verdict': '误报', 'confidence_score': score,
        'primary_claim': {'type': CLAIM_TYPE, 'result': '证据不足'}, 'secondary_findings': None,
        'attack_stage': None, 'technique': None, 'technique_name': None,
        'verified_facts': [{'id': 'F01', 'fact': fact, 'source': 'asset'}],
        'key_claims': [{'claim': fact, 'result': '支持', 'weight': 0.5, 'evidence': [
            {'source': 'asset', 'field': 'entities[0].hostname', 'value': HOST},
        ]}],
        'counter_evidence': [], 'uncertainty_notes': '没有取得当班人员对状态提醒的说明。',
        'attack_chain_speculation': {'current_stage': None, 'observed_path': [],
                                     'possible_next_steps': [], 'supporting_evidence': []},
        'rule_optimization_suggestions': [],
        'recommended_actions': [{'action': '核对例行盘点记录', 'target': {'ip': ADDRESS},
                                 'priority': 'P3', 'reason': '确认台账与本次状态提醒是否一致。'}],
        'reasoning_summary': '现有状态提醒与例行资产盘点主机有关，未见足以确认异常的证据。',
    }


class Replay:
    def __init__(self, scenario, threshold):
        self.soc_calls, self.model_calls, self.unexpected = [], [], []
        self.responses = {
            CLAIM: success({'judgementId': JUDGEMENT, 'incidentId': INCIDENT}),
            RESULT: success({'replayed': False}), FAIL: success({'replayed': False}),
            'ai_soc_correlate__get_correlate_incident_by_incident_id': success({
                'incidentId': INCIDENT, 'incidentType': CLAIM_TYPE, 'affectedAssetId': ASSET,
                'contributingAlertsJson': json.dumps([{'alertId': ALERT}]),
            }),
            'ai_soc_detect__get_detect_alert_by_alert_id': success({
                'alert_id': ALERT, 'source': 'EDR', 'affected_asset_id': ASSET,
                'created_at': '2026-10-10T03:00:00Z', 'alert_type': '例行资产盘点记录',
                'ocsf': {'device': {'hostname': HOST, 'ip': ADDRESS, 'asset': {'uid': str(ASSET)}}},
            }),
            'ai_soc_detect__list_detect_whitelist': success([
                {'whitelistId': 'inventory-list-1', 'type': 'ASSET_ID', 'value': str(ASSET),
                 'enabled': True, 'expiresAt': '2026-10-11T00:00:00+00:00'},
            ] if scenario in ('fast', 'terminal_unknown') else []),
            'ai_soc_correlate__get_correlate_threat_intel': success({'rows': [], 'total': 0}),
            'ai_soc_master__get_soc_asset_by_asset_id': success({
                'assetId': ASSET, 'ip': ADDRESS, 'hostname': HOST, 'assetType': 'server',
            }),
            'ai_soc_master__get_soc_asset_importance': success({'importance': 'normal'}),
            'ai_soc_master__get_soc_asset_biz_systems': success([{'name': '例行盘点'}]),
            'ai_soc_ingest__get_ingest_devices_by_asset_by_asset_id': success([]),
            'ai_soc_graph__get_graph_enrich_topology_by_asset_id': success({
                'assetInGraph': True, 'neighbors': [], 'neighborCount': 0,
            }),
            'ai_soc_graph__get_graph_identity_asset_accounts': success([]),
            'ai_soc_event__search_event': success({'hits': [], 'total': 0}),
            'ai_soc_correlate__get_correlate_intel_check': success({'hit': False}),
        }
        if scenario == 'rejected':
            self.responses[CLAIM] = {'status': 'error', 'status_code': 409,
                                     'result': {'code': '409', 'msg': 'COVERED'}}
        elif scenario == 'permission_denied':
            self.responses[CLAIM] = {'status': 'error', 'status_code': 403, 'result': {'code': 403}}
        elif scenario == 'claim_unknown':
            self.responses[CLAIM] = {'status': 'error', 'status_code': None, 'error_type': 'TimeoutError'}
        elif scenario == 'terminal_unknown':
            self.responses[RESULT] = {'status': 'error', 'status_code': None, 'error_type': 'TimeoutError'}
        score = math.nextafter(threshold, 0) if scenario in ('below_gate', 'rule_parse_failed') else threshold
        base = base_output(score)
        if scenario == 'validation_failed':
            base['primary_claim']['type'] = '未对应本次主张的测试标签'
        suggestions = {'incident_id': INCIDENT, 'items': [
            {**SUGGESTION, 'evidence_refs': ['/five_source/enriched_context/asset/entities/0/hostname']},
        ]}
        self.model_responses = {
            300: '{' if scenario == 'parse_failed' else json.dumps(base, ensure_ascii=False),
            120: '{' if scenario == 'rule_parse_failed' else json.dumps(suggestions, ensure_ascii=False),
        }

    def request(self, kind, payload, timeout):
        if kind == 'soc':
            self.soc_calls.append((timeout, deepcopy(payload)))
            tool = payload['tool']
            if tool in self.responses and payload['resource'] == tool.split('__', 1)[0]:
                return deepcopy(self.responses[tool])
        elif kind == 'model':
            self.model_calls.append((timeout, deepcopy(payload)))
            if timeout in self.model_responses:
                return {'model': MODEL, 'choices': [{'message': {'content': self.model_responses[timeout]}}]}
        self.unexpected.append((kind, timeout, payload))
        raise AssertionError('call outside the frozen replay')

    def legacy_urlopen(self, request, *, timeout):
        # Mock the original urllib edge; the pinned gateway, parser and client run unchanged.
        if request.full_url == f'{SOC_URL}/invoke':
            kind = 'soc'
        elif request.full_url == f'{MODEL_URL}/chat/completions':
            kind = 'model'
        else:
            self.unexpected.append(request.full_url)
            raise AssertionError('no outbound requests allowed')
        response = self.request(kind, json.loads(request.data), timeout)
        return io.BytesIO(json.dumps(response, ensure_ascii=False).encode('utf-8'))


def exercise(frozen_source, tmp_path, scenario):
    threshold = read_json(frozen_source / 'rule-review-policy.json')['low_confidence_threshold']
    previous, candidate = Replay(scenario, threshold), Replay(scenario, threshold)
    old_root, new_root = tmp_path / 'previous', tmp_path / 'candidate'
    new_root.mkdir()
    config = {'connections': {'runtime': {'bridgeUrl': SOC_URL, 'bridgeKey': 'fixture-only'}},
              'analysisModel': {'baseURL': MODEL_URL, 'model': MODEL}}
    network = Mock(side_effect=AssertionError('network forbidden'))
    with (patch.object(socket, 'socket', network), patch.object(socket, 'getaddrinfo', network),
          patch.object(socket, 'create_connection', network)):
        with (patch.object(urllib.request, 'urlopen', previous.legacy_urlopen),
              isolated_algorithm(frozen_source, composition=False) as legacy):
            old = legacy.analyze(INCIDENT, old_root, config, run_id=RUN)
        with (patch.object(urllib.request, 'urlopen', network),
              isolated_algorithm(SOURCE, composition=True) as native):
            stages = native.IncidentStages(INCIDENT, RUN, new_root, MODEL, candidate.request)
            phase, phases = 'claim', []
            while phase != 'done':
                assert phase not in phases, f'reentered stage {phase}'
                phases.append(phase)
                step = stages.step(phase)
                phase = step['phase']
    network.assert_not_called()
    assert previous.unexpected == candidate.unexpected == []
    assert previous.model_calls == candidate.model_calls
    return SimpleNamespace(previous=previous, candidate=candidate, old=old, new=step['result'],
                           disposition=stages.disposition, report=step['report_html'], phases=phases,
                           threshold=threshold, old_path=old_root / RUN, new_path=new_root / RUN)


def request_bag(replay):
    # White/other list reads can complete in either order; retain timeout, payload and multiplicity.
    return Counter((timeout, json.dumps(call, ensure_ascii=False, sort_keys=True))
                   for timeout, call in replay.soc_calls)


def terminal(replay, tool):
    return [call['args'] for _, call in replay.soc_calls if call['tool'] == tool]


def assert_business_body(pair, tool, filename):
    old, = terminal(pair.previous, tool)
    new, = terminal(pair.candidate, tool)
    assert old['judgementId'] == new['judgementId'] == JUDGEMENT
    assert old['body']['runId'] == new['body']['runId'] == RUN
    # Compare the actual on-wire body and its resultJson independently of the stage
    # coordinator's receipt, without filtering ANY fields from the SOC business JSON.
    assert old['body']['resultJson'] == new['body']['resultJson']
    assert {'disposition', 'claim_status', 'skip_pending_candidate'}.isdisjoint(new['body']['resultJson'])
    assert old == new
    assert old == read_json(pair.old_path / filename) == read_json(pair.new_path / filename)
    assert request_bag(pair.previous) == request_bag(pair.candidate)
    return new['body']


@pytest.mark.parametrize('scenario, model_count', [('fast', 0), ('at_gate', 1), ('below_gate', 2),
                                                  ('validation_failed', 1), ('rule_parse_failed', 2)])
def test_completed_composition_matches_pinned_algorithm(frozen_source, tmp_path, scenario, model_count):
    pair = exercise(frozen_source, tmp_path, scenario)
    fast = scenario == 'fast'
    assert pair.phases == (['claim', 'basic', 'write', 'finish'] if fast else
                           ['claim', 'basic', 'enrich', 'infer', 'rules', 'write', 'finish'])
    assert pair.disposition == {'claim_status': 'claimed'}
    assert len(pair.candidate.model_calls) == model_count
    assert pair.old['status'] == pair.new['status'] == 'completed'
    assert pair.old['route'] == pair.new['route'] == ('fast_classification' if fast else 'five_source')
    assert pair.old['llm_invoked'] == pair.new['llm_invoked'] == (not fast)
    assert pair.old['result'] == pair.new['result']
    assert pair.old['delivery'] == pair.new['delivery']
    body = assert_business_body(pair, RESULT, 'soc-result-request.json')
    assert terminal(pair.candidate, FAIL) == []
    assert body == read_json(pair.new_path / 'writeback.json')
    for name in ('summary.json', 'summary.md', 'report.html', 'fusion/manifest.json',
                 'fusion/fast-classification.audit.json', 'fusion/call-ledger.json'):
        assert (pair.old_path / name).read_bytes() == (pair.new_path / name).read_bytes(), name
    html = (pair.new_path / 'report.html').read_bytes()
    report = pair.new['delivery']['storage']['report']
    assert body['reportHtml'] == pair.report == html.decode('utf-8')
    assert (report['status'], report['size_bytes'], report['sha256']) == ('saved', len(html), hashlib.sha256(html).hexdigest())
    assert pair.new['delivery']['analyzed_at'] == UTC.isoformat()
    if fast:
        assert body['validationStatus'] == 'not_applicable_fast_classification'
        assert body['verdict'] == '误报'
        assert 'confidence' not in body
        assert pair.new['result']['matches'][0]['entity_value'] == str(ASSET)
        assert not (pair.new_path / 'fusion/five-source-output.json').exists()
        assert not (pair.new_path / 'model').exists()
        return
    assert_five_source(pair)
    status = 'failed' if scenario == 'validation_failed' else 'passed'
    assert pair.new['validation']['status'] == body['validationStatus'] == status
    assert '2026-10-10 03:04:05 UTC' in pair.report
    expected_gate = 'collect' if model_count == 2 else 'skipped'
    gate = read_json(pair.new_path / 'rules/business-gate.json')['gate']
    assert gate['gate_status'] == expected_gate and gate['low_confidence_threshold'] == pair.threshold
    assert body['confidence'] == (math.nextafter(pair.threshold, 0) if model_count == 2 else pair.threshold)
    assert body['resultJson']['result']['rule_optimization_suggestions'] == ([SUGGESTION] if scenario == 'below_gate' else [])
    if scenario == 'rule_parse_failed':
        state = read_json(pair.new_path / 'rules/runner-state.json')['runtime']
        assert state['status'] == 'failed' and state['json_validation']['status'] == 'fail'
    if scenario == 'validation_failed':
        assert '需人工复核' in body['summary']


def assert_five_source(pair):
    for name in ('fusion/five-source-output.json', 'fusion/five-source-audit.json',
                 'fusion/data-completeness.audit.json', 'model/raw-response.json',
                 'model/validation.json', 'rules/business-gate.json', 'rules/runner-state.json'):
        assert (pair.old_path / name).read_bytes() == (pair.new_path / name).read_bytes(), name
    frozen = pair.new_path / 'fusion/five-source-output.json'
    evidence = read_json(frozen)
    assert evidence['unified_event_id'] == INCIDENT
    assert evidence['enriched_context']['asset']['entities'][0]['hostname'] == HOST
    assert pair.new['input_sha256'] == hashlib.sha256(frozen.read_bytes()).hexdigest()


def test_unparseable_base_keeps_failure_result_json(frozen_source, tmp_path):
    pair = exercise(frozen_source, tmp_path, 'parse_failed')
    assert pair.phases == ['claim', 'basic', 'enrich', 'infer', 'rules', 'write', 'finish']
    assert pair.disposition == {'claim_status': 'claimed'}
    assert len(pair.candidate.model_calls) == 1
    assert pair.old['status'] == pair.new['status'] == 'contract_failed'
    assert pair.old['validation'] == pair.new['validation']
    assert pair.new['validation']['error_type'] == 'JSONDecodeError'
    assert 'result' not in pair.new and pair.report is None
    assert pair.new['delivery'] == pair.old['delivery']
    assert terminal(pair.candidate, RESULT) == []
    body = assert_business_body(pair, FAIL, 'soc-fail-request.json')
    assert body['errorType'] == 'JSONDecodeError'
    assert not (pair.new_path / 'report.html').exists()
    assert_five_source(pair)


@pytest.mark.parametrize('scenario, old_code, disposition', [
    ('rejected', '409', {'claim_status': 'rejected', 'error_code': 409, 'skip_pending_candidate': True}),
    ('permission_denied', 403, {'claim_status': 'rejected', 'error_code': 403, 'skip_pending_candidate': False}),
    ('claim_unknown', None, {'claim_status': 'unknown'}),
])
def test_claim_disposition_stops_before_evidence_and_write(frozen_source, tmp_path, scenario, old_code, disposition):
    pair = exercise(frozen_source, tmp_path, scenario)
    expected = (30, {'resource': 'ai_soc_correlate', 'tool': CLAIM, 'args': {'incidentId': INCIDENT}})
    assert pair.previous.soc_calls == pair.candidate.soc_calls == [expected]
    assert pair.candidate.model_calls == [] and pair.phases == ['claim', 'finish']
    assert pair.old['status'] == pair.new['status'] == 'claim_failed'
    assert not pair.new['llm_invoked'] and pair.report is None
    assert 'judgement_id' not in pair.new and 'business_message' not in pair.new
    assert pair.new['delivery']['status'] == pair.old['delivery']['status'] == 'not_generated'
    assert not (pair.new_path / 'fusion').exists()
    assert pair.old['error_code'] == old_code
    assert pair.disposition == disposition
    if old_code is not None:
        assert pair.new['delivery'] == pair.old['delivery']
    else:
        assert '认领结果未知' in pair.new['delivery']['markdown']
        assert '不重新认领' in pair.new['delivery']['markdown']


def test_terminal_unknown_is_not_retried_and_does_not_change_result_json(frozen_source, tmp_path):
    pair = exercise(frozen_source, tmp_path, 'terminal_unknown')
    old, repeated = terminal(pair.previous, RESULT)
    new, = terminal(pair.candidate, RESULT)
    assert old == repeated == new
    extra_write = (30, json.dumps({'resource': 'ai_soc_correlate', 'tool': RESULT, 'args': new},
                                  ensure_ascii=False, sort_keys=True))
    assert request_bag(pair.previous) == request_bag(pair.candidate) + Counter([extra_write])
    assert new['judgementId'] == JUDGEMENT and new['body']['runId'] == RUN
    assert 'claim_status' not in new['body']['resultJson']
    assert pair.disposition == {'claim_status': 'claimed'}
    assert pair.old['status'] == pair.new['status'] == 'completed'
    assert pair.candidate.model_calls == [] and terminal(pair.candidate, FAIL) == []
    assert pair.old['delivery']['storage']['summary']['attempts'] == 2
    summary = pair.new['delivery']['storage']['summary']
    assert summary['status'] == 'unknown' and summary['attempts'] == 1
    assert '结果未知，待核验' in pair.new['delivery']['markdown']
