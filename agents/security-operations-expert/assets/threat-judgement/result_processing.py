import contextlib
import json
from datetime import datetime, timezone
from pathlib import Path

from result_delivery import build_delivery
from result_storage import SocWriteError, build_writeback, persist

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

@contextlib.contextmanager
def _terminal_guard(output):
    """Linux业务实例内共享锁；进程结束自动释放，不用遗留锁目录猜测存活。"""
    import fcntl
    with (output / '.terminal-delivery.lock').open('a', encoding='utf-8') as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

def _terminal_started(output):
    return any((output / f'soc-{operation}-request.json').exists() for operation in ('result', 'fail'))

def _reuse_terminal_result(result, output):
    """只读已有终态制品，不重发、不迁移或清洗历史Run。"""
    try:
        saved = read_json(output / 'result.json')
        if (saved.get('run_id') == result['run_id']
                and saved.get('judgement_id') == result['judgement_id']):
            result.clear()
            result.update(saved)
    except (OSError, ValueError, AttributeError):
        pass
    result.setdefault('delivery', {'status': 'unknown',
                      'markdown': '研判已中止；SOC终态请求已发出，请按原运行核验结果。\n\n运行 ID：' + result['run_id']})

def _write_summary(client, result, body):
    if result.get('route') != 'five_source':
        return client.write('result', result['judgement_id'], body)
    if _terminal_started(client.output):
        return {'status': 'unknown', 'judgement_id': result['judgement_id'], 'attempts': 1,
                'error_type': 'TerminalRequestAlreadyStarted'}
    try:
        data = client.invoke('result', {'judgementId': result['judgement_id'], 'body': body})
        return {'status': 'saved', 'judgement_id': result['judgement_id'], 'attempts': 1,
                'replayed': isinstance(data, dict) and data.get('replayed') is True}
    except Exception as error:
        code = error.code if isinstance(error, SocWriteError) else None
        state = {'status': 'failed' if code in (400, 401, 403, 404, 409, 422) else 'unknown',
                 'error_type': type(error).__name__, 'attempts': 1, 'judgement_id': result['judgement_id']}
        if code is not None:
            state['code'] = code
        return state

def _finish_completed(result, output, client, gateway, *, _terminal_locked=False):
    if result.get('route') == 'five_source' and not _terminal_locked:
        try:
            with _terminal_guard(output):
                if _terminal_started(output):
                    _reuse_terminal_result(result, output)
                    return
                _finish_completed(result, output, client, gateway, _terminal_locked=True)
                checkpoint(output, result)
        except Exception as error:
            result['delivery'] = {'status': 'failed', 'error_type': type(error).__name__,
                                  'markdown': '研判已完成，但交付内容未完成。\n\n运行 ID：' + result['run_id']}
        return
    analyzed_at = datetime.now(timezone.utc).isoformat(timespec='seconds')
    try:
        delivery = build_delivery(result, analyzed_at=analyzed_at)
        (output / 'report.html').write_text(delivery['report_html'], encoding='utf-8')
        storage = {}
        try:
            writeback = build_writeback(result, delivery['report_html'])
            (output / 'writeback.json').write_text(json.dumps(writeback, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            storage['summary'] = _write_summary(client, result, writeback)
        except Exception as error:
            state = {'status': 'failed', 'error_type': type(error).__name__}
            if isinstance(error, ValueError):
                state['error'] = str(error)
            (output / 'writeback-error.json').write_text(json.dumps(state, ensure_ascii=False), encoding='utf-8')
            storage['summary'] = state
        storage['report'] = persist(result, delivery['report_html'], gateway)['report']
        delivery = build_delivery(result, storage=storage, analyzed_at=analyzed_at)
        (output / 'summary.json').write_text(json.dumps(delivery['summary'], ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        (output / 'summary.md').write_text(delivery['markdown'], encoding='utf-8')
        (output / 'report.html').write_text(delivery.pop('report_html'), encoding='utf-8')
        result['delivery'] = delivery
    except Exception as error:
        result['delivery'] = {'status': 'failed', 'error_type': type(error).__name__,
                              'markdown': '研判已完成，但阅读内容生成失败。\n\n运行 ID：' + result['run_id']}
