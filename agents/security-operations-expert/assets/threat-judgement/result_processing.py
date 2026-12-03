import json
from datetime import datetime, timezone
from pathlib import Path

from result_delivery import build_delivery
from result_storage import build_writeback, persist

ROOT = Path(__file__).resolve().parent


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))

def checkpoint(output, result):
    temporary = output / 'result.json.tmp'
    temporary.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    temporary.replace(output / 'result.json')

def _rule_gate_settings():
    import math
    try:
        policy = read_json(ROOT / 'rule-review-policy.json')
        if not isinstance(policy, dict) or set(policy) != {'low_confidence_threshold'}:
            raise ValueError('invalid rule review policy')
        threshold = policy['low_confidence_threshold']
        if type(threshold) not in (int, float) or not 0 <= threshold <= 1 or not math.isfinite(threshold):
            raise ValueError('invalid finite rule review threshold')
        return {'route': 'five_source', 'low_confidence_threshold': threshold}
    except (OSError, ValueError, TypeError):
        return {'route': 'five_source', 'low_confidence_threshold': None,
                'policy_error': '规则门槛policy不可读或结构错误；未使用替代阈值。'}

def _rule_gate_inputs(result, output):
    from rule_gate import evaluate_gate
    settings = _rule_gate_settings()
    settings['route'] = result.get('route')
    source, confirmed = {'status': 'not_applicable'}, False
    if settings['route'] == 'five_source':
        try:
            from frozen_evidence import load_frozen_five_source
            _frozen, source = load_frozen_five_source(
                result['incident_id'], output / 'fusion', result.get('input_sha256'))
            confirmed = True
        except Exception as error:
            from rule_response import RuleError
            source = {'status': 'unconfirmed', 'reason': str(error) if isinstance(error, RuleError)
                      else '冻结五源来源核验失败（' + type(error).__name__ + '）。'}
    gate = evaluate_gate(result.get('result'), route=settings['route'],
                         threshold=settings['low_confidence_threshold'],
                         incident_id=result['incident_id'], source_confirmed=confirmed,
                         source_gap=source.get('reason'))
    return settings, source, gate

def render_completed(result, output, gateway):
    analyzed_at = datetime.now(timezone.utc).isoformat(timespec='seconds')
    try:
        html = build_delivery(result, analyzed_at=analyzed_at)['report_html']
        (output / 'report.html').write_text(html, encoding='utf-8')
        rendered = {'analyzed_at': analyzed_at, 'storage': {'report': persist(result, html, gateway)['report']}}
        try:
            writeback = build_writeback(result, html)
            (output / 'writeback.json').write_text(json.dumps(writeback, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            rendered['writeback'] = writeback
        except Exception as error:
            state = {'status': 'failed', 'error_type': type(error).__name__}
            if isinstance(error, ValueError):
                state['error'] = str(error)
            (output / 'writeback-error.json').write_text(json.dumps(state, ensure_ascii=False), encoding='utf-8')
            rendered['storage']['summary'] = state
        return rendered
    except Exception as error:
        result['delivery'] = {'status': 'failed', 'error_type': type(error).__name__,
                              'markdown': '研判已完成，但阅读内容生成失败。\n\n运行 ID：' + result['run_id']}
        return {}


def finish_delivery(result, output, rendered, summary):
    storage = rendered['storage']
    if summary is not None:
        storage['summary'] = summary
    try:
        delivery = build_delivery(result, storage=storage, analyzed_at=rendered['analyzed_at'])
        (output / 'summary.json').write_text(json.dumps(delivery['summary'], ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        (output / 'summary.md').write_text(delivery['markdown'], encoding='utf-8')
        delivery.pop('report_html')
        result['delivery'] = delivery
    except Exception as error:
        result['delivery'] = {'status': 'failed', 'error_type': type(error).__name__,
                              'storage': storage,
                              'markdown': '研判已完成，但阅读内容生成失败。\n\n运行 ID：' + result['run_id']}
