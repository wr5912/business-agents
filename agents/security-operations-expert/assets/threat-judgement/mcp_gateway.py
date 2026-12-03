"""归档编排宿主返回的本案 SOC 回执。"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from fusion_contract import CallOutcome


STATE_TOOLS = frozenset({
    "ai_soc_correlate__create_incident_judgement_claim",
    "ai_soc_correlate__update_incident_judgement_result",
    "ai_soc_correlate__create_correlate_incident_judgement_fail",
})


@dataclass(frozen=True)
class McpCallResult:
    outcome: CallOutcome
    data: Any
    result_count: int | None
    latency_ms: int
    raw_response_file: str
    response: Mapping[str, Any]


def extract_result_data(response: Mapping[str, Any]) -> Any:
    result = response.get("result")
    if isinstance(result, Mapping) and "data" in result:
        return result.get("data")
    return result


def _is_empty_data(data: Any) -> bool:
    if data is None or data == [] or data == {} or data == "":
        return True
    if isinstance(data, Mapping) and isinstance(data.get("items"), list):
        if data["items"]:
            return False
        total = data.get("total")
        return total in (None, 0, "0")
    if isinstance(data, Mapping) and "total" in data:
        total = data.get("total")
        if total in (0, "0"):
            hits = data.get("hits")
            return hits in (None, [])
    return False


def classify_response(response: Mapping[str, Any]) -> CallOutcome:
    status = str(response.get("status", "")).lower()
    status_code = response.get("status_code")
    result = response.get("result")
    inner_code = result.get("code") if isinstance(result, Mapping) else None
    if status not in {"success", "ok"}:
        return CallOutcome.FAILED
    if status_code not in (None, 200, "200") or inner_code not in (None, 200, "200"):
        return CallOutcome.FAILED
    if isinstance(result, Mapping) and result.get("_truncated") is True:
        return CallOutcome.TRUNCATED
    return (
        CallOutcome.SUCCESS_EMPTY
        if _is_empty_data(extract_result_data(response))
        else CallOutcome.SUCCESS_WITH_DATA
    )


def result_count(data: Any) -> int | None:
    if data is None:
        return 0
    if isinstance(data, list):
        return len(data)
    if isinstance(data, Mapping):
        total = data.get("total")
        if isinstance(total, int):
            return total
        if isinstance(total, str) and total.isdigit():
            return int(total)
        items = data.get("items")
        if isinstance(items, list):
            return len(items)
        return 0 if not data else 1
    return 1


class McpGateway:
    def __init__(
        self,
        *,
        raw_directory: Path,
        transport: Callable[[Mapping[str, Any], int], Any],
        timeout: int = 120,
    ) -> None:
        self.raw_directory = raw_directory
        self.transport = transport
        self.timeout = timeout

    def _invoke_host(
        self,
        resource: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        response = self.transport(
            {"resource": resource, "tool": tool_name, "args": dict(arguments)},
            self.timeout,
        )
        if isinstance(response, Mapping):
            return response
        return {
            "status": "error",
            "status_code": None,
            "error_type": "NON_OBJECT_RESPONSE",
        }

    def invoke(
        self,
        *,
        call_id: str,
        resource: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> McpCallResult:
        if tool_name in STATE_TOOLS:
            raise PermissionError(f"SOC state is owned by the composition: {tool_name}")
        started = time.monotonic()
        response = dict(self._invoke_host(resource, tool_name, arguments))
        host_latency = response.pop("_host_latency_ms", None)
        latency_ms = host_latency if type(host_latency) is int and host_latency >= 0 else round(
            (time.monotonic() - started) * 1000
        )
        self.raw_directory.mkdir(parents=True, exist_ok=True)
        raw_path = self.raw_directory / f"{call_id}.json"
        raw_path.write_text(
            json.dumps(response, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        outcome = classify_response(response)
        data = extract_result_data(response)
        return McpCallResult(
            outcome=outcome,
            data=data,
            result_count=(
                result_count(data)
                if outcome not in (CallOutcome.FAILED, CallOutcome.TRUNCATED)
                else None
            ),
            latency_ms=latency_ms,
            raw_response_file=str(raw_path),
            response=response,
        )
