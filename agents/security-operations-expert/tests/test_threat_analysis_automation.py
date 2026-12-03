from __future__ import annotations
import pytest

import hashlib
import json
import sys
import tempfile

from pathlib import Path
from unittest.mock import MagicMock, call, patch


ROOT = Path(__file__).resolve().parents[1] / "dsh/managed/threat-judgement"
sys.path.insert(0, str(ROOT))

from mcp_gateway import FIXED_RUNTIME_TOOLS, McpGateway  # noqa: E402
from forced_output_contract import _is_primary_scoped_behavior, _is_stable_relation_evidence, _require_observed_target, _require_structured_target, _resolve_path, _validate_evidence_reference, observed_target_references  # noqa: E402
from result_delivery import build_delivery, priority_pill  # noqa: E402
from result_storage import SocJudgementClient, SocWriteError, build_writeback, persist  # noqa: E402


class TestThreatAnalysisAutomation:
    @pytest.mark.parametrize('case_index_1', range(5))
    def test_evidence_array_paths_resolve_both_model_notations(self, case_index_1) -> None:
        payload = {'enriched_context': {'edr_detail': {'entities': [{'activity_segments': [{'processes': [{'cmdline': 'first'}, {'cmdline': 'observed'}]}]}]}}}
        for field in ('entities.0.activity_segments.0.processes.1.cmdline', 'entities[0].activity_segments[0].processes[1].cmdline'):
            warnings = []
            evidence = {'source': 'edr_detail', 'field': field, 'value': 'observed'}
            assert _validate_evidence_reference(evidence, payload, 'claim evidence', warnings) == 'observed'
            assert warnings == []
        field = tuple(('entities.-1', 'entities.1', 'entities.zero', 'entities.0.missing', 'entities.0.activity_segments.0.processes.1.cmdline.0'))[case_index_1]
        with pytest.raises(ValueError):
            _validate_evidence_reference({'source': 'edr_detail', 'field': field, 'value': 'invented'}, payload, 'claim evidence', [])
        assert _resolve_path({'0': 'mapping key'}, '0') == 'mapping key'
        with pytest.raises(KeyError):
            _resolve_path({'0': 'mapping key'}, '[0]')

    @pytest.mark.parametrize('case_index_1', range(3))
    def test_evidence_scope_and_relation_accept_both_array_notations(self, case_index_1) -> None:
        payload = {'event_snapshot': {'judgement_target': {'primary_entity': {'asset_id': 'A-1'}}, 'entities': []}, 'enriched_context': {'graph': {'path_hints': [{'relation': 'connection', 'basis': 'observed'}]}, 'edr_detail': {'entities': [{'asset_id': 'A-1', 'activity_segments': [{'scope': 'linked', 'relation_basis': 'observed', 'processes': [{'cmdline': 'observed'}]}]}]}}}
        prefix = tuple(('entities[0].activity_segments[0]', 'entities.0.activity_segments.0', 'entities[0].activity_segments.0'))[case_index_1]
        evidence = {'source': 'edr_detail', 'field': prefix + '.processes.0.cmdline', 'value': 'observed'}
        _validate_evidence_reference(evidence, payload, 'evidence', [])
        assert _is_primary_scoped_behavior(evidence, payload)
        assert _is_stable_relation_evidence({'source': 'edr_detail', 'field': prefix + '.relation_basis'}, payload)
        for field in ('path_hints[0].relation', 'path_hints.0.relation'):
            assert _is_stable_relation_evidence({'source': 'graph', 'field': field}, payload)
        payload['enriched_context']['edr_detail']['entities'][0]['activity_segments'][0]['scope'] = 'unrelated'
        assert not _is_primary_scoped_behavior(evidence, payload)
        assert not _is_stable_relation_evidence({'source': 'graph', 'field': 'path_hints.1.relation'}, payload)

    @pytest.mark.parametrize('case_index_1', range(2))
    def test_unknown_action_priority_is_not_rendered_as_p3(self, case_index_1) -> None:
        value = tuple(('P0', None))[case_index_1]
        pill = priority_pill(value)
        assert 'class="priority unknown"' in pill
        assert 'class="priority p3"' not in pill

    @pytest.mark.parametrize('case_index_1', range(6))
    def test_structured_action_target_and_report_keep_source_identity(self, case_index_1) -> None:
        target = {'host_name': 'web<script>', 'ip': '203.0.113.10', 'port': 443, 'asset_id': 'A-10'}
        _require_structured_target(target, 'recommended_actions[0].target')
        invalid = tuple(('203.0.113.10', {'host_name': 'web'}, {'ip': '203.0.113.10', 'host_name': 'E1'}, {'ip': '203.0.113.10', 'port': 0}, {'ip': '203.0.113.10', 'port': True}, {'ip': '203.0.113.10', 'unknown': 'x'}))[case_index_1]
        with pytest.raises(ValueError):
            _require_structured_target(invalid, 'recommended_actions[0].target')
        run = {'status': 'completed', 'route': 'full_analysis', 'incident_id': 'INC-20261021-000001', 'run_id': 'run-11111111-1111-4111-8111-111111111111', 'llm_invoked': True, 'validation': {'status': 'passed'}, 'result': {'verdict': '可疑', 'confidence_score': 0.62, 'primary_claim': {'type': '可疑连接', 'result': '证据不足'}, 'secondary_findings': None, 'reasoning_summary': '观察到连接，尚无执行结果。', 'verified_facts': [{'id': 'F01', 'fact': '连接到目标端点', 'source': 'graph'}], 'key_claims': [{'claim': '发生连接', 'result': '支持', 'weight': 0.5, 'evidence': [{'source': 'graph', 'field': 'connections[0]', 'value': {'dst': '203.0.113.10'}}]}], 'counter_evidence': [], 'attack_chain_speculation': {'observed_path': [{'description': '连接到端点', 'fact_refs': ['F01']}], 'possible_next_steps': [], 'supporting_evidence': ['F01']}, 'recommended_actions': [{'action': '核验连接', 'target': target, 'priority': 'P2', 'reason': '观察到连接，需核验其用途。'}], 'rule_optimization_suggestions': []}}
        delivery = build_delivery(run, analyzed_at='2026-10-21T03:04:05+00:00')
        report = delivery['report_html']
        assert '2026-10-21 03:04:05 UTC' in report
        assert '203.0.113.10:443' in report
        assert '证据引用 1' in report
        assert '攻击链依据 · F01' in report
        assert '连接到目标端点' in report
        assert '尚未执行任何处置' in report
        assert run['run_id'] in report
        assert '<script>' not in report
        assert target == delivery['summary']['recommended_actions'][0]['target']
        assert target == build_writeback(run, report)['resultJson']['result']['recommended_actions'][0]['target']

    @pytest.mark.parametrize('case_index_1', range(4))
    @pytest.mark.parametrize('case_index_2', range(6))
    def test_action_target_must_identify_one_observed_endpoint_and_its_port(self, case_index_1, case_index_2) -> None:
        five_source = {'event_snapshot': {'entities': [{'entity_type': 'asset', 'asset_id': 'A-10', 'aliases': [{'type': 'ip', 'value': '203.0.113.10'}, {'type': 'hostname', 'value': 'web-a'}]}, {'entity_type': 'asset', 'asset_id': 'A-11', 'aliases': [{'type': 'ip', 'value': '203.0.113.11'}, {'type': 'ip', 'value': '203.0.113.12'}, {'type': 'hostname', 'value': 'web-b'}]}]}, 'enriched_context': {'graph': {'path_hints': [{'src_ip': '203.0.113.10', 'dst_ip': '203.0.113.11', 'dst_ports': [443]}]}, 'edr_detail': {'assets': [{'activity_segments': [{'network_details': [{'source_ip': '203.0.113.10', 'source_port': 53123, 'destination_ip': '203.0.113.11', 'destination_port': 443}]}]}]}}}
        field = 'recommended_actions[0].target'
        target = tuple(({'ip': '203.0.113.11', 'port': 443}, {'asset_id': 'A-11', 'ip': '203.0.113.11', 'host_name': 'web-b', 'port': 443}, {'asset_id': 'A-11', 'ip': '203.0.113.12', 'host_name': 'web-b'}, {'asset_id': 'A-10', 'ip': '203.0.113.10', 'port': 53123}))[case_index_1]
        _require_observed_target(target, five_source, field)
        target = tuple(({'ip': '203.0.113.99'}, {'asset_id': 'A-99'}, {'asset_id': 'A-10', 'ip': '203.0.113.11'}, {'asset_id': 'A-11', 'host_name': 'web-a'}, {'asset_id': 'A-11', 'ip': '203.0.113.12', 'port': 443}, {'ip': '203.0.113.10', 'port': 443}))[case_index_2]
        with pytest.raises(ValueError, match='observed|same target'):
            _require_observed_target(target, five_source, field)

    def test_frozen_target_references_keep_port_on_the_observed_endpoint(self) -> None:
        five_source = {'enriched_context': {'graph': {'path_hints': [
            {'src_ip': '192.0.2.1', 'src_asset_id': 12, 'dst_ip': '192.0.2.2', 'dst_ports': [443]},
        ]}}}
        targets = observed_target_references(five_source)
        assert any(row.get('asset_id') == '12' for row in targets)
        assert [row['ip'] for row in targets if row.get('port') == 443] == ['192.0.2.2']
        for row in targets:
            target = {key: value for key, value in row.items() if key != 'ref'}
            _require_structured_target(target, row['ref'])
            _require_observed_target(target, five_source, row['ref'])

    def test_fixed_runtime_contract_contains_soc_tools_without_remote_report_storage(self) -> None:
        assert (("ai_soc_correlate", "ai_soc_correlate__get_correlate_incident_judge_pending")) in (FIXED_RUNTIME_TOOLS)
        assert (("report-write", "save_persistence_result")) not in (FIXED_RUNTIME_TOOLS)

    def test_gateway_sends_legacy_contract_to_authorized_run_bridge(self) -> None:
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return json.dumps({
                    "status": "success", "status_code": 200,
                    "result": {"data": {"incidentId": "INC-20261010-000001"}},
                }).encode()

        with tempfile.TemporaryDirectory() as directory:
            gateway = McpGateway(
                bridge_url="http://127.0.0.1:3000/run-bridge",
                bridge_key="test-run-key",
                raw_directory=Path(directory),
            )
            with patch("mcp_gateway.urllib.request.urlopen", return_value=Response()) as urlopen:
                result = gateway.invoke(
                    call_id="C000001",
                    resource="ai_soc_correlate",
                    tool_name="ai_soc_correlate__get_correlate_incident_by_incident_id",
                    arguments={"incidentId": "INC-20261010-000001"},
                )

        request = urlopen.call_args.args[0]
        assert ("http://127.0.0.1:3000/run-bridge/invoke") == (request.full_url)
        assert ("Bearer test-run-key") == (request.get_header("Authorization"))
        assert ({
                "resource": "ai_soc_correlate",
                "tool": "ai_soc_correlate__get_correlate_incident_by_incident_id",
                "args": {"incidentId": "INC-20261010-000001"},
            }) == (json.loads(request.data))
        assert ("INC-20261010-000001") == (result.data["incidentId"])

    def test_gateway_keeps_fixed_runtime_gate(self) -> None:
        gateway = McpGateway(
            bridge_url="http://127.0.0.1:3000/run-bridge",
            bridge_key="test-run-key",
            raw_directory=Path("/unused"),
            transport=MagicMock(return_value={
                "status": "success", "status_code": 200, "result": {"data": {}},
            }),
        )
        with pytest.raises(PermissionError):
            gateway.invoke(
                call_id="C000001",
                resource="ai_soc_correlate",
                tool_name="ai_soc_correlate__create_incident_judgement_claim",
                arguments={"incidentId": "INC-20261010-000001"},
            )
        with pytest.raises(PermissionError):
            gateway.invoke_trusted(
                resource="report-write", tool_name="unselected_write", arguments={},
            )

    def test_claim_conflict_preserves_409_for_batch_skip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            gateway = MagicMock()
            client = SocJudgementClient(gateway, directory)
            response = {
                "status": "error",
                "status_code": 409,
                "result": {"code": "409", "msg": "claim conflict"},
            }
            gateway.invoke_trusted.return_value = response
            with pytest.raises(SocWriteError) as raised:
                client.claim("INC-20261010-000001")
        assert ("409") == (raised.value.code)
        gateway.invoke_trusted.assert_called_once_with(
            resource="ai_soc_correlate",
            tool_name="ai_soc_correlate__create_incident_judgement_claim",
            arguments={"incidentId": "INC-20261010-000001"},
        )

    def test_soc_write_retries_once_with_same_judgement_and_body(self) -> None:
        client = SocJudgementClient.__new__(SocJudgementClient)
        body = {"runId": "run-test"}
        with patch.object(
            client, "invoke", side_effect=[TimeoutError(), {"replayed": True}]
        ) as invoke:
            state = client.write("result", "judgement-test", body)

        assert ("saved") == (state["status"])
        assert (2) == (state["attempts"])
        assert (state["replayed"])
        assert ([
                call(
                    "result", {"judgementId": "judgement-test", "body": body}
                ),
                call(
                    "result", {"judgementId": "judgement-test", "body": body}
                ),
            ]) == (invoke.call_args_list)

    def test_report_retains_local_bytes_and_failure_is_non_blocking(self) -> None:
        run = {"run_id": "run-11111111-1111-4111-8111-111111111111",
               "incident_id": "INC-20261010-000001", "report_revision": 1}
        html = "<html>研判报告</html>"
        gateway = MagicMock()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / run["run_id"]
            output.mkdir()
            gateway.raw_directory = output / "fusion/raw"
            report = output / "report.html"
            report.write_text(html, encoding="utf-8")
            state = persist(run, html, gateway)["report"]
            assert ("saved") == (state["status"])
            assert ("local") == (state["storage"])
            assert (run["run_id"]) == (state["id"])
            assert (hashlib.sha256(html.encode()).hexdigest()) == (state["sha256"])
            assert (len(html.encode())) == (state["size_bytes"])
            assert (0o600) == (report.stat().st_mode & 0o777)
            assert (html) == (report.read_text(encoding="utf-8"))
            assert ("download_url") not in (state)
            failed = persist(run, "different report", gateway)["report"]
            assert ("failed") == (failed["status"])
            assert ("ValueError") == (failed["error_type"])
            assert (html) == (report.read_text(encoding="utf-8"))
            report.unlink()
            assert ("FileNotFoundError") == (persist(run, html, gateway)["report"]["error_type"])
        gateway.invoke_trusted.assert_not_called()
