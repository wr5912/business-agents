import hashlib
import re
from pathlib import Path

from rule_response import RuleError, strict_json

DOMAINS = ('graph', 'edr_detail', 'asset', 'threat_intel', 'history')


def _source_error(code, message, **details):
    return RuleError('frozen_source', code, message, **details)

def load_frozen_five_source(incident_id, fusion_dir, expected_input_sha256):
    """只读同轮固定文件，以实际原字节摘要及事件/路由绑定确认来源。"""
    if not isinstance(incident_id, str) or re.fullmatch(r'INC-\d{8}-\d{6}', incident_id) is None:
        raise _source_error('INVALID_INCIDENT_ID', '缺少合法本案身份，未补造事件ID。')
    if not isinstance(expected_input_sha256, str) or re.fullmatch(r'[a-f0-9]{64}', expected_input_sha256) is None:
        raise _source_error('INPUT_DIGEST_UNAVAILABLE', '未取得本次基础冻结输入的原字节SHA256。')
    try:
        root = Path(fusion_dir)
        manifest_bytes = (root / 'manifest.json').read_bytes()
        input_bytes = (root / 'five-source-output.json').read_bytes()
        manifest = strict_json(manifest_bytes.decode('utf-8'))
        frozen = strict_json(input_bytes.decode('utf-8'))
    except (OSError, TypeError, ValueError, UnicodeError) as error:
        raise _source_error('FROZEN_SOURCE_UNREADABLE', '同轮冻结五源或manifest无法完整读取为唯一标准JSON。',
                            error_type=type(error).__name__) from error
    actual_sha256 = hashlib.sha256(input_bytes).hexdigest()
    if actual_sha256 != expected_input_sha256:
        raise _source_error('INPUT_DIGEST_MISMATCH', '冻结五源原字节摘要与本次基础输入摘要不一致。')
    if (not isinstance(manifest, dict) or manifest.get('route') != 'five_source'
            or manifest.get('incident_id') != incident_id):
        raise _source_error('MANIFEST_BINDING_MISMATCH', 'manifest未确认本案五源完整研判来源。')
    if manifest.get('five_source_file') not in (None, 'five-source-output.json'):
        raise _source_error('UNEXPECTED_INPUT_FILE', 'manifest所声明的输入文件与实际固定文件不符。')
    if (not isinstance(frozen, dict) or frozen.get('unified_event_id') != incident_id
            or not isinstance(frozen.get('event_snapshot'), dict)
            or not isinstance(frozen.get('enriched_context'), dict)
            or any(domain not in frozen['enriched_context'] for domain in DOMAINS)):
        raise _source_error('FIVE_SOURCE_BINDING_MISMATCH', '实际五源身份、event_snapshot或五个组织域不完整。')
    audit = {'schema_version': 'rule-frozen-source/1', 'incident_id': incident_id,
             'route': 'five_source', 'source_confirmed': True,
             'input_file': 'five-source-output.json', 'input_sha256': actual_sha256,
             'manifest_file': 'manifest.json', 'manifest_sha256': hashlib.sha256(manifest_bytes).hexdigest(),
             'domain_states': {domain: ('empty' if frozen['enriched_context'][domain] in (None, '', [], {})
                                        else 'present_nonempty') for domain in DOMAINS},
             'empty_domain_is_not_absence_proof': True}
    return frozen, audit
