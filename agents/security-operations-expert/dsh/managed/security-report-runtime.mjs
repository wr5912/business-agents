// ../business-agents/agents/security-operations-expert/dsh/managed/security-report-runtime.ts
import { createHash as createHash3 } from "node:crypto";

// ../business-agents/agents/security-operations-expert/dsh/managed/security-report-source.mjs
import { createHash } from "node:crypto";
var object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
var identifier = (value) => typeof value === "string" && value.length > 0 && value.length <= 512 && !/[\s\u0000-\u001f\u007f]/u.test(value);
var integer = (value) => Number.isSafeInteger(value) && value >= 0;
var fail = (message) => {
  throw new Error(message);
};
var hash = (value) => createHash("sha256").update(value, "utf8").digest("hex");
var escape = (value) => String(value).replace(/[&<>"']/g, (char) => ({
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;"
})[char]);
var textOnly = (content) => Array.isArray(content) && content.length > 0 && content.every((part) => part?.type === "text" && typeof part.text === "string") ? content.map((part) => part.text).join("") : void 0;
var visibleText = (content) => Array.isArray(content) ? content.filter((part) => part?.type === "text" && typeof part.text === "string").map((part) => part.text).join("") : "";
var parseObject = (text3) => {
  if (typeof text3 !== "string") return void 0;
  try {
    const value = JSON.parse(text3);
    return object(value) ? value : void 0;
  } catch {
    return void 0;
  }
};
function ownEvents(input) {
  if (!Array.isArray(input) || input.some((event, index) => !object(event) || !integer(event.seq) || typeof event.type !== "string" || !object(event.data) || index > 0 && event.seq <= input[index - 1].seq)) {
    fail("\u62A5\u544A\u6765\u6E90\u5FC5\u987B\u662F\u6309\u5E8F\u3001\u65E0\u91CD\u590D\u5E8F\u53F7\u7684\u539F\u751F\u4F1A\u8BDD\u4E8B\u4EF6\u3002");
  }
  const cut = input.findLastIndex((event) => event.type === "session/end-seed" && event.data.inherited === true);
  return input.slice(cut + 1);
}
function successfulPairs(events, includeErrors = false) {
  const calls = /* @__PURE__ */ new Map(), receipts = /* @__PURE__ */ new Map();
  for (const event of events) {
    if (event.type === "tool/call" && identifier(event.data.callId)) {
      const list3 = calls.get(event.data.callId) ?? [];
      list3.push(event);
      calls.set(event.data.callId, list3);
    } else if (event.type === "tool/result" && identifier(event.data.message?.toolCallId)) {
      const list3 = receipts.get(event.data.message.toolCallId) ?? [];
      list3.push(event);
      receipts.set(event.data.message.toolCallId, list3);
    }
  }
  const pairs = [];
  for (const [callId, entries] of calls) {
    const results = receipts.get(callId) ?? [];
    if (entries.length !== 1 || results.length !== 1) continue;
    const call = entries[0], receipt = results[0], message = receipt.data.message;
    if (call.seq >= receipt.seq || typeof call.data.name !== "string" || !integer(call.data.turn) || !integer(call.data.step) || call.data.turn !== receipt.data.turn || call.data.step !== receipt.data.step || message?.role !== "tool" || message.source?.kind !== "tool" || message.source.callId !== callId || message.toolCallId !== callId || message.isError !== void 0 && typeof message.isError !== "boolean") continue;
    const isError = message.isError === true || receipt.data.error !== void 0;
    if (!includeErrors && isError) continue;
    if (receipt.sourceEventSeqs !== void 0 && (!Array.isArray(receipt.sourceEventSeqs) || !receipt.sourceEventSeqs.includes(call.seq) || receipt.sourceEventSeqs.some((seq) => !integer(seq) || seq >= receipt.seq))) continue;
    const args = parseObject(call.data.arguments);
    if (args) pairs.push({ call, receipt, args, isError });
  }
  return pairs;
}
function inspectionValue(message, startToolName, parentId) {
  let value = parseObject(textOnly(message.content));
  for (let depth = 0; object(value) && depth < 6; depth++) {
    if (value.isError === true || value.ok !== void 0 && value.ok !== true) return void 0;
    if (value.structuredContent !== void 0) {
      value = value.structuredContent;
      continue;
    }
    if (Array.isArray(value.content)) {
      value = parseObject(textOnly(value.content));
      continue;
    }
    if (value.code !== void 0) {
      if (String(value.code) !== "200") return void 0;
      value = value.data;
      continue;
    }
    if (identifier(value.run_id)) return value;
    const workflow = startToolName && troubleshootingTools.get(startToolName);
    if (workflow && value.ok === true && value.graph_execution?.complete === true && value.version?.definition?.kind === "workflow" && value.version.definition.workflow === workflow && value.version.definition.toolName === startToolName.slice(startToolName.lastIndexOf("__") + 2) && safeResourceId(value.result?.run_id) && value.result.isError !== true && value.result.ok !== false && [value, value.result].every((item) => (item.composition_id === void 0 || item.composition_id === workflow) && (item.workflow === void 0 || item.workflow === workflow)) && matchesParent(parentId, value, value.result)) {
      return { ...value.result, composition_id: workflow, workflow, status: "accepted" };
    }
    if (object(value.result)) {
      value = value.result;
      continue;
    }
    if (object(value.run)) {
      value = value.run;
      continue;
    }
    return void 0;
  }
  return void 0;
}
var inspectionTools = new Map(["status", "baseline", "vulnerabilities", "reachability", "routine", "deep"].map((kind) => [`mcp__inspection-compositions__inspection_${kind}`, `inspection-${kind}`]));
function selectInspectionRuns(input, runId, canonicalName = (name2) => name2, selection) {
  if (runId !== void 0 && !identifier(runId)) fail("\u5DE1\u68C0\u62A5\u544A\u8FD0\u884C\u6807\u8BC6\u65E0\u6548\u3002");
  if (typeof canonicalName !== "function") fail("\u5DE1\u68C0\u5DE5\u5177\u6765\u6E90\u89E3\u6790\u5668\u65E0\u6548\u3002");
  if (selection !== void 0 && selection !== "latest_completed" || runId !== void 0 && selection !== void 0) {
    fail("\u5DE1\u68C0\u62A5\u544A\u9009\u62E9\u53C2\u6570\u65E0\u6548\uFF0C\u663E\u5F0F\u8FD0\u884C\u4E0D\u80FD\u4E0E\u6700\u8FD1\u5DF2\u5B8C\u6210\u9009\u62E9\u6DF7\u7528\u3002");
  }
  const events = ownEvents(input), origins = /* @__PURE__ */ new Map();
  const attempts = events.filter((event) => event.type === "tool/call" && inspectionTools.has(canonicalName(event.data.name)));
  if (runId === void 0 && selection === void 0 && attempts.length > 1) {
    fail("\u672C\u4F1A\u8BDD\u6709\u591A\u4E2A\u5DE1\u68C0\u5C1D\u8BD5\uFF0C\u62A5\u544A\u6307\u4EE3\u4E0D\u6E05\uFF1B\u8BF7\u660E\u786E\u6240\u9700\u8FD0\u884C\uFF0C\u53EA\u6709\u7528\u6237\u660E\u786E\u8981\u6C42\u6700\u8FD1\u5DF2\u5B8C\u6210\u65F6\u624D\u53EF\u9009\u62E9\u65E7\u62A5\u544A\u3002");
  }
  const boundCalls = /* @__PURE__ */ new Set();
  for (const pair of successfulPairs(events)) {
    const workflow = inspectionTools.get(canonicalName(pair.call.data.name));
    if (!workflow) continue;
    const value = inspectionValue(pair.receipt.data.message);
    if (!value) continue;
    if (value.composition_id !== void 0 && value.composition_id !== workflow || value.workflow !== void 0 && value.workflow !== workflow) continue;
    const previous = origins.get(value.run_id);
    if (previous) fail("\u540C\u4E00\u5DE1\u68C0\u8FD0\u884C\u51FA\u73B0\u51B2\u7A81\u6216\u91CD\u590D\u7684\u539F\u59CB\u542F\u52A8\u6765\u6E90\u3002");
    boundCalls.add(pair.call);
    origins.set(value.run_id, { runId: value.run_id, workflow, seq: pair.call.seq });
  }
  if (runId === void 0 && attempts.some((call) => !boundCalls.has(call))) {
    fail("\u5DE1\u68C0\u5C1D\u8BD5\u7F3A\u5C11\u53EF\u6838\u9A8C\u7684\u5DE1\u68C0\u542F\u52A8\u56DE\u6267\uFF0C\u6765\u6E90\u672A\u77E5\uFF0C\u4E0D\u80FD\u56DE\u9000\u65E7\u62A5\u544A\u3002");
  }
  const candidates = runId !== void 0 ? [origins.get(runId)].filter(Boolean) : [...origins.values()].sort((left, right) => right.seq - left.seq);
  if (!candidates.length) fail("\u672C\u4F1A\u8BDD\u6CA1\u6709\u53EF\u6838\u9A8C\u7684\u5DE1\u68C0\u542F\u52A8\u56DE\u6267\uFF0C\u4E0D\u80FD\u501F\u5916\u90E8\u8FD0\u884C\u6807\u8BC6\u5BFC\u51FA\u3002");
  return Object.freeze(candidates.map((origin) => Object.freeze({ run_id: origin.runId, workflow: origin.workflow })));
}
var troubleshootingTools = /* @__PURE__ */ new Map([
  ["mcp__troubleshooting-compositions__diagnose_business_access", "troubleshooting-business-access"],
  ["mcp__troubleshooting-compositions__diagnose_device_offline", "troubleshooting-device-offline"]
]);
var troubleshootingWorkflows = new Set(troubleshootingTools.values());
var troubleshootingGetters = new Set(["get_composition_run", "get_composition_artifact", "get_composition_details"].map((raw) => `mcp__troubleshooting-compositions__${raw}`));
var safeResourceId = (value) => identifier(value) && /^[a-z\d][a-z\d._-]*$/iu.test(value) && !value.includes("..");
var safeHtmlName = (value) => typeof value === "string" && value.length <= 512 && value === value.trim() && /\.html$/iu.test(value) && !/[\\/:*?"<>|%\u0000-\u001f\u007f]/u.test(value) && !value.startsWith(".");
var htmlMime = (value) => typeof value === "string" && /^text\/html(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/iu.test(value);
var sameJson = (left, right) => stableReportJson(left) === stableReportJson(right);
function matchesParent(parentId, ...values) {
  return values.every((value) => !object(value) || ["session_id", "sessionId", "parent_session_id", "parentSessionId"].every((key) => !Object.hasOwn(value, key) || value[key] === parentId));
}
function troubleshootingReceiptMarker(message) {
  let value = parseObject(textOnly(message?.content));
  for (let depth = 0; object(value) && depth < 6; depth++) {
    if (troubleshootingWorkflows.has(value.composition_id) || troubleshootingWorkflows.has(value.workflow)) return true;
    if (identifier(value.run_id)) return false;
    if (object(value.structuredContent)) {
      value = value.structuredContent;
      continue;
    }
    if (Array.isArray(value.content)) {
      value = parseObject(textOnly(value.content));
      continue;
    }
    if (object(value.result)) {
      value = value.result;
      continue;
    }
    if (object(value.run)) {
      value = value.run;
      continue;
    }
    if (object(value.data)) {
      value = value.data;
      continue;
    }
    return false;
  }
  return false;
}
function uncertainTroubleshootingReceipt(event, events, canonicalName) {
  if (event.type !== "tool/result" || event.data.message?.role !== "tool" || event.data.message.source?.kind !== "tool" || !troubleshootingReceiptMarker(event.data.message)) return false;
  const calls = events.filter((call) => call.type === "tool/call" && call.data.callId === event.data.message.toolCallId);
  return !calls.length || calls.some((call) => {
    const name2 = canonicalName(call.data.name);
    return !troubleshootingTools.has(name2) && !troubleshootingGetters.has(name2);
  });
}
function selectTroubleshootingRun(parentId, input, runId, canonicalName = (name2) => name2) {
  if (!identifier(parentId) || runId !== void 0 && !safeResourceId(runId)) fail("\u6545\u969C\u62A5\u544A\u4E3B\u4F1A\u8BDD\u6216\u8FD0\u884C\u6807\u8BC6\u65E0\u6548\u3002");
  if (typeof canonicalName !== "function") fail("\u6545\u969C\u7EC4\u5408\u5DE5\u5177\u6765\u6E90\u89E3\u6790\u5668\u65E0\u6548\u3002");
  const events = ownEvents(input);
  const attempts = events.filter((event) => event.type === "tool/call" && troubleshootingTools.has(canonicalName(event.data.name)));
  const pairs = successfulPairs(events, true).filter((pair2) => troubleshootingTools.has(canonicalName(pair2.call.data.name)));
  if (events.some((event) => uncertainTroubleshootingReceipt(event, events, canonicalName))) {
    fail("\u53D1\u73B0\u7F3A\u5C11\u672C\u4F1A\u8BDD\u539F\u59CB\u8C03\u7528\u6216\u5DE5\u5177\u8EAB\u4EFD\u4E0D\u660E\u7684\u6545\u969C\u7EC4\u5408\u56DE\u6267\uFF0C\u6765\u6E90\u5F85\u6838\uFF0C\u4E0D\u80FD\u56DE\u9000\u65E7\u62A5\u544A\u3002");
  }
  if (!attempts.length) {
    if (runId !== void 0) fail("\u672C\u4F1A\u8BDD\u6CA1\u6709\u8BE5\u6545\u969C\u7EC4\u5408\u7684\u771F\u5B9E\u542F\u52A8\u6765\u6E90\uFF0C\u4E0D\u80FD\u501F\u5916\u90E8\u8FD0\u884C\u6807\u8BC6\u5BFC\u51FA\u3002");
    return void 0;
  }
  const origins = /* @__PURE__ */ new Map();
  for (const pair2 of pairs) {
    const value2 = inspectionValue(pair2.receipt.data.message, canonicalName(pair2.call.data.name), parentId);
    if (!value2 || !safeResourceId(value2.run_id)) continue;
    const workflow2 = troubleshootingTools.get(canonicalName(pair2.call.data.name));
    const previous = origins.get(value2.run_id);
    if (previous && (previous.workflow !== workflow2 || previous.callId !== pair2.call.data.callId)) {
      fail("\u540C\u4E00\u6545\u969C\u8FD0\u884C\u51FA\u73B0\u51B2\u7A81\u6216\u91CD\u590D\u7684\u539F\u59CB\u542F\u52A8\u6765\u6E90\uFF0C\u4E0D\u80FD\u56DE\u9000\u65E7\u62A5\u544A\u3002");
    }
    origins.set(value2.run_id, { workflow: workflow2, callId: pair2.call.data.callId });
  }
  const explicit = runId !== void 0 ? pairs.filter((pair2) => inspectionValue(pair2.receipt.data.message, canonicalName(pair2.call.data.name), parentId)?.run_id === runId) : void 0;
  if (explicit && explicit.length !== 1) fail("\u6307\u5B9A\u6545\u969C\u8FD0\u884C\u6CA1\u6709\u672C\u4F1A\u8BDD\u552F\u4E00\u771F\u5B9E\u542F\u52A8\u6765\u6E90\uFF0C\u4E0D\u80FD\u4F7F\u7528\u5916\u90E8\u3001\u51B2\u7A81\u6216inspection\u8FD0\u884C\u3002");
  const latest = explicit ? explicit[0].call : attempts.at(-1), matching = pairs.filter((pair2) => pair2.call === latest);
  if (matching.length !== 1) fail("\u6240\u9009\u6545\u969C\u7EC4\u5408\u8C03\u7528\u5C1A\u65E0\u552F\u4E00\u3001\u540Cturn/step\u7684\u5B8C\u6574\u56DE\u6267\uFF0C\u72B6\u6001\u672A\u77E5\uFF0C\u4E0D\u80FD\u56DE\u9000\u65E7\u62A5\u544A\u3002");
  const pair = matching[0], value = inspectionValue(pair.receipt.data.message, canonicalName(pair.call.data.name), parentId);
  const toolName = canonicalName(latest.data.name), workflow = troubleshootingTools.get(toolName);
  const request = requestBefore(events, latest.seq);
  if (pair.isError || !value || receiptFailed(pair)) fail("\u6240\u9009\u6545\u969C\u7EC4\u5408\u542F\u52A8\u5931\u8D25\u6216\u56DE\u6267\u5DF2\u88C1\u526A\uFF0C\u4E0D\u80FD\u56DE\u9000\u65E7\u62A5\u544A\u3002");
  if (!request || !safeResourceId(value.run_id) || value.composition_id !== workflow || value.workflow !== void 0 && value.workflow !== workflow || !matchesParent(
    parentId,
    latest,
    latest.data,
    pair.receipt,
    pair.receipt.data,
    pair.receipt.data.message,
    pair.receipt.data.message.source,
    value
  ) || pair.args.run_id !== void 0 && pair.args.run_id !== value.run_id || pair.args.composition_id !== void 0 && pair.args.composition_id !== workflow || pair.args.workflow !== void 0 && pair.args.workflow !== workflow) {
    fail("\u6240\u9009\u6545\u969C\u8FD0\u884C\u4E0E\u672C\u4F1A\u8BDD\u3001\u539F\u59CB\u5DE5\u5177\u6216\u6D41\u7A0B\u51B2\u7A81\uFF0C\u4E0D\u80FD\u56DE\u9000\u65E7\u62A5\u544A\u3002");
  }
  if (!["accepted", "pending", "queued", "running", "in_progress", "completed"].includes(value.status)) {
    fail(`\u6240\u9009\u6545\u969C\u7EC4\u5408\u542F\u52A8\u72B6\u6001\u4E3A${typeof value.status === "string" ? value.status : "unknown"}\uFF0C\u5931\u8D25\u6216\u672A\u77E5\uFF0C\u4E0D\u80FD\u56DE\u9000\u65E7\u62A5\u544A\u3002`);
  }
  return Object.freeze({
    parent_session_id: parentId,
    run_id: value.run_id,
    composition_id: workflow,
    workflow,
    start_tool_name: toolName,
    start_registered_tool_name: latest.data.name,
    start_call_id: latest.data.callId,
    start_turn: latest.data.turn,
    start_step: latest.data.step,
    start_seq: latest.seq,
    start_result_seq: pair.receipt.seq,
    user_message_id: request.user.data.id,
    request_seq: request.user.seq,
    request_sha256: hash(request.request),
    start_receipt_hash_scope: "native-tool-result.visible-text/v1",
    start_receipt_sha256: hash(textOnly(pair.receipt.data.message.content))
  });
}
function selectTroubleshootingArtifact(binding2, run) {
  if (!object(binding2) || !identifier(binding2.parent_session_id) || !safeResourceId(binding2.run_id) || !troubleshootingWorkflows.has(binding2.workflow) || binding2.composition_id !== binding2.workflow || !object(run) || run.isError === true || run.ok !== void 0 && run.ok !== true || run.run_id !== binding2.run_id || run.composition_id !== binding2.composition_id || run.workflow !== binding2.workflow || !matchesParent(binding2.parent_session_id, run)) fail("\u6545\u969C\u7EC4\u5408 canonical \u7ED3\u679C\u4E0E\u672C\u4F1A\u8BDD\u539F\u8FD0\u884C\u6216\u6D41\u7A0B\u4E0D\u4E00\u81F4\u3002");
  if (run.status !== "completed") fail(`\u6240\u9009\u6545\u969C\u7EC4\u5408\u5C1A\u672A\u6210\u529F\u5B8C\u6210\uFF08status=${typeof run.status === "string" && run.status ? run.status : "unknown"}\uFF09\uFF0C\u4E0D\u80FD\u5BFC\u51FA\u6216\u56DE\u9000\u65E7\u62A5\u544A\u3002`);
  const reports = Array.isArray(run.artifacts) ? run.artifacts.filter((item) => object(item) && (typeof item.filename === "string" && /\.html?$/iu.test(item.filename) || typeof item.contentType === "string" && /^text\/html\b/iu.test(item.contentType))) : [];
  const report = reports.length === 1 ? reports[0] : reports.find((item) => item.id === "report");
  const chat = reports.find((item) => item.id === "chat");
  const pairedChat = reports.length === 2 && report?.id === "report" && chat && chat.filename === report.filename?.replace(/\.html?$/iu, "-chat.html") && safeHtmlName(chat.filename) && htmlMime(chat.contentType) && Number.isSafeInteger(chat.bytes) && chat.bytes > 0 && chat.bytes <= 32 * 1024 * 1024 && run.artifacts.filter((item) => item?.id === "chat").length === 1;
  if (reports.length !== 1 && !pairedChat || !report || !safeResourceId(report.id) || !safeHtmlName(report.filename) || !htmlMime(report.contentType) || !Number.isSafeInteger(report.bytes) || report.bytes <= 0 || report.bytes > 32 * 1024 * 1024 || run.artifacts.filter((item) => item?.id === report.id).length !== 1) {
    fail("\u539F\u6545\u969C\u8FD0\u884C\u6CA1\u6709\u552F\u4E00\u3001\u5408\u6CD5\u4E14\u4E0D\u8D85\u8FC732MiB\u7684HTML\u4EA7\u7269\uFF0C\u4E0D\u80FD\u4EC5\u6309report\u6807\u8BC6\u6311\u9009\u6216\u56DE\u9000\u3002");
  }
  return report;
}
function troubleshootingChatSource(binding2, run, artifact) {
  const report = selectTroubleshootingArtifact(binding2, run);
  const chats = run.artifacts.filter((item) => item?.id === "chat");
  if (chats.length !== 1) fail("\u539F\u6545\u969C\u8FD0\u884C\u6CA1\u6709\u552F\u4E00\u7684\u804A\u5929\u4EA7\u7269");
  const chat = chats[0];
  if (chat.filename !== report.filename.replace(/\.html?$/iu, "-chat.html") || !htmlMime(chat.contentType) || !Number.isSafeInteger(chat.bytes) || chat.bytes <= 0 || chat.bytes > 256 * 1024 || !object(artifact) || artifact.isError === true || artifact.ok !== void 0 && artifact.ok !== true || artifact.filename !== chat.filename || artifact.contentType !== chat.contentType || typeof artifact.body !== "string" || artifact.id !== void 0 && artifact.id !== "chat" || artifact.artifactId !== void 0 && artifact.artifactId !== "chat" || artifact.run_id !== void 0 && artifact.run_id !== binding2.run_id || artifact.composition_id !== void 0 && artifact.composition_id !== binding2.composition_id || artifact.workflow !== void 0 && artifact.workflow !== binding2.workflow || !matchesParent(binding2.parent_session_id, chat, artifact)) fail("\u539F\u6545\u969C\u804A\u5929\u4EA7\u7269\u4E0E\u540CRun\u6765\u6E90\u4E0D\u4E00\u81F4");
  const data = Buffer.from(artifact.body, "utf8"), sha256 = hash(artifact.body);
  if (data.toString("utf8") !== artifact.body || data.byteLength !== chat.bytes || !/^\s*<!doctype\s+html\b[\s\S]*<html\b[\s\S]*<\/html>\s*$/iu.test(artifact.body) || artifact.bytes !== void 0 && artifact.bytes !== data.byteLength || [chat.sha256, artifact.sha256].some((value) => value !== void 0 && String(value).toLowerCase() !== sha256)) {
    fail("\u539F\u6545\u969C\u804A\u5929\u4EA7\u7269\u4E0D\u5B8C\u6574\u6216\u5B57\u8282\u6458\u8981\u4E0D\u4E00\u81F4");
  }
  for (const value of [chat, artifact, chat.metadata, artifact.metadata].filter(object)) {
    if (value.bytes !== void 0 && value.bytes !== data.byteLength || value.sha256 !== void 0 && (typeof value.sha256 !== "string" || value.sha256.toLowerCase() !== sha256) || value.filename !== void 0 && value.filename !== chat.filename || value.contentType !== void 0 && value.contentType !== chat.contentType || ["id", "artifactId", "artifact_id"].some((key) => value[key] !== void 0 && value[key] !== "chat") || value.run_id !== void 0 && value.run_id !== binding2.run_id || value.composition_id !== void 0 && value.composition_id !== binding2.composition_id || value.workflow !== void 0 && value.workflow !== binding2.workflow || !matchesParent(binding2.parent_session_id, value)) fail("\u6545\u969C\u804A\u5929\u4EA7\u7269\u989D\u5916metadata\u4E0E\u539FRun\u4E0D\u4E00\u81F4");
  }
  return Object.freeze({ schema: "fault-chat/v1", run_id: binding2.run_id, readonly: true, html: artifact.body, bytes: data.byteLength, sha256 });
}
function troubleshootingReportSource(binding2, run, artifact) {
  const report = selectTroubleshootingArtifact(binding2, run);
  if (!object(artifact) || artifact.isError === true || artifact.ok !== void 0 && artifact.ok !== true || typeof artifact.body !== "string" || artifact.filename !== report.filename || artifact.contentType !== report.contentType || !htmlMime(artifact.contentType) || artifact.id !== void 0 && artifact.id !== report.id || artifact.artifactId !== void 0 && artifact.artifactId !== report.id || artifact.run_id !== void 0 && artifact.run_id !== binding2.run_id || artifact.composition_id !== void 0 && artifact.composition_id !== binding2.composition_id || artifact.workflow !== void 0 && artifact.workflow !== binding2.workflow || !matchesParent(binding2.parent_session_id, report, artifact)) fail("\u539F\u6545\u969CHTML\u4E0ERun\u3001\u4EA7\u7269\u8EAB\u4EFD\u6216MIME\u4E0D\u4E00\u81F4\uFF0C\u672A\u4FDD\u5B58\u3002");
  const html = artifact.body, data = Buffer.from(html, "utf8"), sha256 = hash(html);
  if (data.toString("utf8") !== html || !/^\s*<!doctype\s+html(?:\s+[^<>]*)?>\s*(?:<!--[\s\S]*?-->\s*)*<html(?:\s+[^<>]*)?>[\s\S]*<\/html>\s*$/iu.test(html)) {
    fail("\u539F\u6545\u969C\u4EA7\u7269\u4E0D\u662F\u5B8C\u6574UTF-8 HTML\uFF0C\u672A\u622A\u65AD\u6216\u91CD\u7ED8\u3002");
  }
  if (data.byteLength !== report.bytes || data.byteLength > 32 * 1024 * 1024 || artifact.bytes !== void 0 && artifact.bytes !== data.byteLength) fail("\u539F\u6545\u969CHTML\u5B57\u8282\u6570\u4E0E\u4EA7\u7269\u5143\u6570\u636E\u4E0D\u4E00\u81F4\u3002");
  for (const value of [report, artifact, report.metadata, artifact.metadata].filter(object)) {
    if (value.sha256 !== void 0 && (typeof value.sha256 !== "string" || !/^[a-f\d]{64}$/iu.test(value.sha256) || value.sha256.toLowerCase() !== sha256)) fail("\u539F\u6545\u969CHTML SHA-256\u4E0E\u4EA7\u7269\u5143\u6570\u636E\u4E0D\u4E00\u81F4\u3002");
    if (value.bytes !== void 0 && value.bytes !== data.byteLength || value.filename !== void 0 && value.filename !== report.filename || value.contentType !== void 0 && value.contentType !== report.contentType || ["id", "artifactId", "artifact_id"].some((key) => value[key] !== void 0 && value[key] !== report.id) || value.run_id !== void 0 && value.run_id !== binding2.run_id || value.composition_id !== void 0 && value.composition_id !== binding2.composition_id || value.workflow !== void 0 && value.workflow !== binding2.workflow || !matchesParent(binding2.parent_session_id, value)) fail("\u539F\u6545\u969C\u4EA7\u7269\u8EAB\u4EFD\u3001\u5B57\u8282\u6216\u989D\u5916metadata\u4E0E\u539F\u8FD0\u884C\u4E0D\u4E00\u81F4\u3002");
  }
  for (const [key, value] of Object.entries(report)) {
    if (["id", "filename", "contentType", "bytes", "sha256"].includes(key)) continue;
    if (Object.hasOwn(artifact, key) && !sameJson(value, artifact[key])) fail("\u539F\u6545\u969C\u4EA7\u7269\u53CC\u65B9\u63D0\u4F9B\u7684\u989D\u5916metadata\u51B2\u7A81\u3002");
  }
  const sourceBase = {
    kind: "fault-troubleshooting",
    ...binding2,
    artifact_id: report.id,
    original_filename: report.filename,
    original_content_type: report.contentType,
    original_sha256: sha256,
    original_sha256_scope: "sha256-of-original-utf8-body",
    original_bytes: data.byteLength,
    artifact_metadata: { ...report },
    artifact_response_metadata: Object.fromEntries(Object.entries(artifact).filter(([key]) => key !== "body"))
  };
  return {
    html,
    filename: report.filename,
    source: Object.freeze({ ...sourceBase, source_sha256: hash(JSON.stringify(sourceBase)) })
  };
}
function selectFaultChild(parentId, input, childId) {
  if (!identifier(parentId) || childId !== void 0 && (!identifier(childId) || childId === parentId)) {
    fail("\u6545\u969C\u62A5\u544A\u4E3B/\u5B50\u4F1A\u8BDD\u6807\u8BC6\u65E0\u6548\u3002");
  }
  const events = ownEvents(input), pairs = successfulPairs(events).filter((pair) => pair.call.data.name === "delegate_fault_analysis");
  const candidates = [];
  for (const catalog of events.filter((event) => event.type === "subagent/catalog")) {
    const data = catalog.data, id2 = data.childId;
    if (childId !== void 0 && id2 !== childId) continue;
    if (!identifier(id2) || id2 === parentId || data.version !== 0 || data.mode !== "continuable" || !integer(data.childCreatedAt)) continue;
    const catalogs = events.filter((event) => event.type === "subagent/catalog" && event.data.childId === id2);
    if (catalogs.length !== 1) fail("\u6545\u969C\u5B50\u4EFB\u52A1\u76EE\u5F55\u8EAB\u4EFD\u91CD\u590D\u6216\u51B2\u7A81\uFF0C\u4E0D\u80FD\u9009\u62E9\u62A5\u544A\u6765\u6E90\u3002");
    const matches = pairs.filter((pair) => textOnly(pair.receipt.data.message.content) === `started subagent ${id2}`);
    if (matches.length !== 1) continue;
    const { call, receipt, args } = matches[0];
    if (!(call.seq < catalog.seq && catalog.seq < receipt.seq) || typeof args.prompt !== "string" || !args.prompt.trim()) continue;
    const notices = events.filter((event) => event.type === "user/message" && event.data.role === "user" && event.data.source?.kind === "subagent-settled" && event.data.source.form === "notice" && typeof event.data.source.summary === "string" && event.data.source.senderSessionId === id2 && event.seq > receipt.seq);
    const notice = notices[0];
    if (!notice || !integer(notice.time) || notice.time < data.childCreatedAt) continue;
    const user = events.findLast((event) => event.seq < call.seq && event.type === "user/message" && event.data.role === "user" && event.data.source?.kind === "user");
    const request = visibleText(user?.data.content);
    if (!user || !identifier(user.data.id) || !request.trim()) continue;
    candidates.push(Object.freeze({
      parentId,
      childId: id2,
      childCreatedAt: data.childCreatedAt,
      delegateCallId: call.data.callId,
      request,
      userMessageId: user.data.id,
      requestSeq: user.seq,
      delegateSeq: call.seq,
      receiptSeq: receipt.seq,
      noticeSeq: notice.seq,
      noticeTime: notice.time
    }));
  }
  candidates.sort((left, right) => right.noticeSeq - left.noticeSeq);
  if (!candidates.length) fail("\u672C\u4F1A\u8BDD\u6CA1\u6709\u5DF2\u8BC1\u5B9E\u5B8C\u6210\u7684\u6545\u969C\u5206\u6790\u59D4\u6D3E\uFF0C\u4E0D\u80FD\u8BFB\u53D6\u4EFB\u610F\u4F1A\u8BDD\u6216\u5BFC\u51FA\u542F\u52A8\u56DE\u6267\u3002");
  const selected = candidates[0];
  if (childId === void 0 && rootReadonlyPairs(events).some((pair) => pair.receipt.seq > selected.noticeSeq)) {
    fail("\u4E3B\u52A9\u624B\u5DF2\u6709\u66F4\u65B0\u8BC1\u636E\uFF0C\u8BF7\u7528analysis\u5BFC\u51FA\u5B8C\u6574\u5206\u6790\uFF1B\u4E0D\u80FD\u4EC5\u4FDD\u5B58\u8865\u8BC1\u524D\u7684\u65E7\u5B50\u4EFB\u52A1\u6B63\u6587\u3002");
  }
  return selected;
}
function startupOnly(body) {
  const value = body.trim();
  return /^started subagent \S+$/u.test(value) || /^已启动故障分析子智能体[。.!！]?(?:\s*任务[：:][^\n]*)?(?:\s*结果将在任务结束后返回[。.!！]?)?$/u.test(value);
}
function faultReportSource(binding2, snapshot) {
  if (!object(binding2) || !identifier(binding2.parentId) || !identifier(binding2.childId) || binding2.parentId === binding2.childId || !identifier(binding2.delegateCallId) || !identifier(binding2.userMessageId) || typeof binding2.request !== "string" || !binding2.request.trim() || !["childCreatedAt", "requestSeq", "delegateSeq", "receiptSeq", "noticeSeq", "noticeTime"].every((key) => integer(binding2[key])) || !(binding2.requestSeq < binding2.delegateSeq && binding2.delegateSeq < binding2.receiptSeq && binding2.receiptSeq < binding2.noticeSeq)) fail("\u6545\u969C\u62A5\u544A\u7F3A\u5C11\u53D7\u7BA1\u9009\u62E9\u7684\u771F\u5B9E\u6765\u6E90\u7ED1\u5B9A\u3002");
  const header = snapshot?.session;
  if (!object(header) || header.id !== binding2.childId || header.createdAt !== binding2.childCreatedAt || header.origin !== "subagent" || header.isSeeded !== false || snapshot.inheritedEventCount !== 0 || header.delegationDepth !== void 0 && header.delegationDepth !== 1 || header.agentPreset !== void 0 && header.agentPreset !== "security-operations-fault-analysis") {
    fail("\u6545\u969C\u5B50\u4F1A\u8BDD\u5FEB\u7167\u4E0E\u7236\u76EE\u5F55\u4E0D\u4E00\u81F4\uFF0C\u6216\u5305\u542B\u7EE7\u627F/\u5176\u4ED6\u89D2\u8272\u5185\u5BB9\u3002");
  }
  const events = ownEvents(snapshot.events);
  const start = events.findLast((event) => event.type === "turn/start");
  const end = events.findLast((event) => event.type === "turn/end");
  if (!start || !end || !integer(start.data.turn) || end.seq <= start.seq || end.data.turn !== start.data.turn || end.data.reason?.kind !== "completed" || !integer(end.time) || end.time < binding2.childCreatedAt || end.time > binding2.noticeTime || events.filter((event) => event.type === "turn/end" && event.data.turn === end.data.turn).length !== 1) {
    fail("\u6545\u969C\u5B50\u4EFB\u52A1\u6CA1\u6709\u4E0E\u539F\u751F\u5B8C\u6210\u901A\u77E5\u5339\u914D\u7684\u6210\u529F\u7EC8\u6001\uFF0C\u4E0D\u80FD\u5BFC\u51FA\u8FD0\u884C\u4E2D\u3001\u5931\u8D25\u6216\u540E\u7EED\u6539\u52A8\u7684\u7ED3\u679C\u3002");
  }
  const tail = events.filter((event) => event.seq > start.seq && event.seq < end.seq && ["assistant/message", "tool/call", "tool/result", "user/message", "assistant/attempt"].includes(event.type)).at(-1);
  const message = tail?.data?.message;
  if (tail?.type !== "assistant/message" || tail.data.turn !== end.data.turn || tail.data.interrupted === true || message?.role !== "assistant" || message.source?.kind !== "model" || !identifier(message.id) || typeof message.source.provider !== "string" || !message.source.provider || typeof message.source.model !== "string" || !message.source.model || !Array.isArray(message.content) || message.content.some((part) => !object(part) || !["text", "reasoning"].includes(part.type) || typeof part.text !== "string")) {
    fail("\u6545\u969C\u5B50\u4EFB\u52A1\u6CA1\u6709\u771F\u5B9E\u3001\u5B8C\u6574\u7684\u6700\u7EC8\u52A9\u624B\u6B63\u6587\uFF0C\u4E0D\u80FD\u628A\u5DE5\u5177\u56DE\u6267\u6216\u672A\u5B8C\u6210\u7247\u6BB5\u5F53\u62A5\u544A\u3002");
  }
  const body = visibleText(message.content);
  if (!body.trim() || startupOnly(body)) fail("\u6545\u969C\u5206\u6790\u7ED3\u679C\u4E3A\u7A7A\u6216\u53EA\u6709\u542F\u52A8\u901A\u77E5\uFF0C\u4E0D\u80FD\u751F\u6210\u5185\u5BB9\u62A5\u544A\u3002");
  const sourceBase = {
    kind: "fault-readonly",
    parent_session_id: binding2.parentId,
    child_session_id: binding2.childId,
    child_created_at: binding2.childCreatedAt,
    delegate_call_id: binding2.delegateCallId,
    user_message_id: binding2.userMessageId,
    request_seq: binding2.requestSeq,
    delegate_seq: binding2.delegateSeq,
    receipt_seq: binding2.receiptSeq,
    notice_seq: binding2.noticeSeq,
    result_seq: tail.seq,
    completed_turn: end.data.turn,
    completed_seq: end.seq,
    completed_at: new Date(end.time).toISOString(),
    request_sha256: hash(binding2.request),
    content_sha256: hash(body)
  };
  const source = Object.freeze({ ...sourceBase, source_sha256: hash(JSON.stringify(sourceBase)) });
  const rows = [
    ["\u62A5\u544A\u6027\u8D28", "\u53EA\u8BFB\u53D6\u8BC1\u4E0E\u5206\u6790\uFF1B\u4E0D\u662F\u5916\u90E8\u5E73\u53F0\u8BCA\u65AD\u5F52\u6863\uFF0C\u4E0D\u8868\u793A\u95EE\u9898\u5DF2\u4FEE\u590D\u6216\u5DF2\u6267\u884C\u5904\u7F6E"],
    ["\u5206\u6790\u5B8C\u6210\u65F6\u95F4\uFF08UTC\uFF09", source.completed_at],
    ["\u4E3B\u4F1A\u8BDD", source.parent_session_id],
    ["\u6545\u969C\u5B50\u4F1A\u8BDD", source.child_session_id],
    ["\u59D4\u6D3E\u8C03\u7528", source.delegate_call_id],
    ["\u539F\u7528\u6237\u6D88\u606F", source.user_message_id],
    ["\u8BF7\u6C42\u4E8B\u4EF6\u5E8F\u53F7", source.request_seq],
    ["\u59D4\u6D3E/\u542F\u52A8\u56DE\u6267/\u5B8C\u6210\u901A\u77E5\u5E8F\u53F7", `${source.delegate_seq} / ${source.receipt_seq} / ${source.notice_seq}`],
    ["\u6700\u7EC8\u6B63\u6587/\u6210\u529F\u7EC8\u6001\u5E8F\u53F7", `${source.result_seq} / ${source.completed_seq}`],
    ["\u539F\u8BF7\u6C42 SHA-256", source.request_sha256],
    ["\u539F\u6B63\u6587 SHA-256", source.content_sha256],
    ["\u6765\u6E90\u8BB0\u5F55 SHA-256", source.source_sha256]
  ];
  return { html: renderFaultHtml(binding2.request, body, rows), source };
}
function renderFaultHtml(request, body, rows, options = {}) {
  const note = options.note ?? "\u53EA\u8BFB\u53D6\u8BC1\u4E0E\u5206\u6790\u3002\u539F\u6587\u4E2D\u7684\u4E8B\u5B9E\u3001\u63A8\u65AD\u3001\u8BC1\u636E\u7F3A\u53E3\u4E0E\u672A\u6267\u884C\u5EFA\u8BAE\u5747\u6309\u539F\u6587\u4FDD\u7559\uFF1B\u672A\u5217\u51FA\u7684\u5185\u5BB9\u4E0D\u8865\u9020\u3002\u751F\u6210\u672C\u6587\u4EF6\u4E0D\u4F1A\u91CD\u65B0\u53D6\u8BC1\u3001\u4E3B\u52A8\u63A2\u6D4B\u3001\u6267\u884C\u5904\u7F6E\u6216\u8BC1\u660E\u95EE\u9898\u5DF2\u4FEE\u590D\u3002";
  const bodyTitle = options.bodyTitle ?? "\u53EA\u8BFB\u53D6\u8BC1\u4E0E\u5206\u6790\u6B63\u6587\uFF08\u539F\u6587\uFF09";
  const html = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"><meta name="referrer" content="no-referrer"><title>\u6545\u969C\u6392\u67E5\u62A5\u544A\uFF08\u53EA\u8BFB\u53D6\u8BC1\u4E0E\u5206\u6790\uFF09</title><style>html{color-scheme:light}body{margin:0;background:#f3f5f7;color:#202a36;font:16px/1.7 system-ui,sans-serif}.paper{max-width:1040px;margin:32px auto;padding:36px;background:white;border:1px solid #dfe5eb;border-radius:12px}h1{font-size:27px;margin:0 0 12px}h2{font-size:20px;margin-top:28px}.note{padding:12px 16px;border-left:4px solid #56728e;background:#edf3f8}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;margin:0}table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid #dfe5eb;padding:9px 12px;vertical-align:top;text-align:left;overflow-wrap:anywhere}th{width:27%;font-weight:600}@media(max-width:600px){.paper{margin:0;padding:20px;border:0;border-radius:0}th{width:32%}}@media print{body{background:white}.paper{margin:0;max-width:none;border:0;padding:0}}</style></head><body><main class="paper"><h1>\u6545\u969C\u6392\u67E5\u62A5\u544A</h1><p class="note">` + escape(note) + "</p><section><h2>\u539F\u7528\u6237\u8BF7\u6C42</h2><pre>" + escape(request) + "</pre></section><section><h2>" + escape(bodyTitle) + "</h2><pre>" + escape(body) + "</pre></section>" + (options.extra ?? "") + "<section><h2>\u6765\u6E90\u4E0E\u5B8C\u6574\u6027</h2><p>\u4EE5\u4E0B\u6807\u8BC6\u548C\u54C8\u5E0C\u7528\u4E8E\u56DE\u6EAF\u539F\u59CB\u8BB0\u5F55\uFF1B\u6765\u6E90\u53EF\u8FFD\u6EAF\u4E0D\u4EE3\u8868\u5206\u6790\u7ED3\u8BBA\u5DF2\u88AB\u72EC\u7ACB\u9A8C\u8BC1\u3002</p><table><tbody>" + rows.map(([label3, value]) => '<tr><th scope="row">' + escape(label3) + "</th><td>" + escape(value) + "</td></tr>").join("") + "</tbody></table></section></main></body></html>\n";
  return html;
}
var faultReadSources = /* @__PURE__ */ new Set([
  "mcp__sec-ops__get_event_by_id",
  "mcp__sec-ops__get_ingest_devices_by_asset_by_asset_id"
]);
var faultReadonlyName = (name2) => typeof name2 === "string" && (faultReadSources.has(name2) || name2.startsWith("mcp__soc-readonly__") && identifier(name2.slice("mcp__soc-readonly__".length)));
function requestBefore(events, seq) {
  const user = events.findLast((event) => event.seq < seq && event.type === "user/message" && event.data.role === "user" && event.data.source?.kind === "user");
  const request = visibleText(user?.data.content);
  return user && identifier(user.data.id) && request.trim() ? { user, request } : void 0;
}
function receiptFailed(pair) {
  if (pair.isError) return true;
  let value = parseObject(textOnly(pair.receipt.data.message.content));
  for (let depth = 0; object(value) && depth < 4; depth++) {
    if (value.isError === true || value.ok === false) return true;
    if (Object.hasOwn(value, "code") && Object.hasOwn(value, "data") && /^\d+$/u.test(String(value.code)) && String(value.code) !== "200") return true;
    if (object(value.structuredContent)) {
      value = value.structuredContent;
      continue;
    }
    if (Array.isArray(value.content)) {
      value = parseObject(textOnly(value.content));
      continue;
    }
    break;
  }
  return false;
}
function rootReadonlyPairs(events, canonicalName = (name2) => name2) {
  const pairs = [];
  for (const pair of successfulPairs(events, true)) {
    const toolName = canonicalName(pair.call.data.name);
    if (!faultReadonlyName(toolName) || !Array.isArray(pair.receipt.data.message.content)) continue;
    const request = requestBefore(events, pair.call.seq);
    if (!request) continue;
    pairs.push({ ...pair, ...request, toolName });
  }
  return pairs;
}
function mainFaultReportSource(parentId, input, analysis, evidenceCallIds, canonicalName = (name2) => name2) {
  if (!identifier(parentId) || typeof analysis !== "string" || !analysis.trim() || startupOnly(analysis)) {
    fail("\u4E3B\u52A9\u624B\u6545\u969C\u62A5\u544A\u9700\u8981\u771F\u5B9E\u4E3B\u4F1A\u8BDD\u548C\u975E\u7A7A\u7684\u53EF\u89C1\u5206\u6790\u6B63\u6587\u3002");
  }
  if (typeof canonicalName !== "function") fail("\u6545\u969C\u53EA\u8BFB\u6765\u6E90\u89E3\u6790\u5668\u65E0\u6548\u3002");
  const events = ownEvents(input), available = rootReadonlyPairs(events, canonicalName);
  let selected;
  if (evidenceCallIds !== void 0) {
    if (!Array.isArray(evidenceCallIds) || evidenceCallIds.length === 0 || evidenceCallIds.some((id2) => !identifier(id2)) || new Set(evidenceCallIds).size !== evidenceCallIds.length) {
      fail("\u6545\u969C\u8BC1\u636E\u8C03\u7528\u6807\u8BC6\u5FC5\u987B\u662F\u975E\u7A7A\u3001\u65E0\u91CD\u590D\u7684\u672C\u4F1A\u8BDD\u771F\u5B9E\u8C03\u7528\u96C6\u5408\u3002");
    }
    selected = evidenceCallIds.map((id2) => {
      const matches = available.filter((pair) => pair.call.data.callId === id2);
      if (matches.length !== 1) fail("\u6307\u5B9A\u8BC1\u636E\u4E0D\u662F\u672C\u4F1A\u8BDD\u53EF\u6838\u9A8C\u7684\u53EA\u8BFB\u8C03\u7528/\u56DE\u6267\u914D\u5BF9\uFF1B\u4E0D\u80FD\u4F7F\u7528\u7528\u6237JSON\u3001\u5B50\u65E5\u5FD7\u6216\u672A\u77E5\u8C03\u7528\u3002");
      return matches[0];
    });
  } else {
    const requestSeq = available.reduce((latest, pair) => Math.max(latest, pair.user.seq), -1);
    selected = available.filter((pair) => pair.user.seq === requestSeq);
  }
  if (!selected.length) fail("\u672C\u4F1A\u8BDD\u6CA1\u6709\u771F\u5B9E\u53EA\u8BFB\u56DE\u6267\uFF0C\u4E0D\u80FD\u4EC5\u51ED\u6A21\u578B\u6B63\u6587\u751F\u6210\u6709\u4E8B\u5B9E\u6765\u6E90\u7684\u6545\u969C\u62A5\u544A\u3002");
  selected.sort((left, right) => left.receipt.seq - right.receipt.seq);
  const requests = [...new Map(selected.map((pair) => [pair.user.data.id, { user: pair.user, request: pair.request }])).values()].sort((left, right) => left.user.seq - right.user.seq);
  const primary = requests.at(-1), last = selected.at(-1);
  if (!integer(last.receipt.time) || !Number.isFinite(new Date(last.receipt.time).getTime())) {
    fail("\u6545\u969C\u8BC1\u636E\u6CA1\u6709\u53EF\u6838\u9A8C\u7684\u539F\u751F\u56DE\u6267\u65F6\u95F4\uFF0C\u4E0D\u80FD\u8865\u9020\u8BC1\u636E\u65F6\u70B9\u3002");
  }
  const evidence = selected.map((pair) => {
    const isError = receiptFailed(pair);
    const projection = {
      projection: "native-tool-result.visible-text/v1",
      is_error: isError,
      content: pair.receipt.data.message.content.filter((part) => part?.type === "text" && typeof part.text === "string").map((part) => ({ type: "text", text: part.text }))
    };
    return Object.freeze({
      call_id: pair.call.data.callId,
      tool_name: pair.toolName,
      call_seq: pair.call.seq,
      result_seq: pair.receipt.seq,
      is_error: isError,
      user_message_id: pair.user.data.id,
      request_seq: pair.user.seq,
      receipt_projection: projection.projection,
      receipt_sha256: hash(JSON.stringify(projection))
    });
  });
  const sourceBase = {
    kind: "fault-main-readonly",
    parent_session_id: parentId,
    user_message_id: primary.user.data.id,
    request_seq: primary.user.seq,
    evidence,
    evidence_until_seq: last.receipt.seq,
    evidence_until_utc: new Date(last.receipt.time).toISOString(),
    requests: requests.map((item) => ({
      user_message_id: item.user.data.id,
      request_seq: item.user.seq,
      request_sha256: hash(item.request)
    })),
    receipt_hash_scope: "\u4EC5\u5DF2\u4FDD\u7559\u7684\u539F\u751F\u5DE5\u5177\u7ED3\u679C\u53EF\u89C1text\u6295\u5F71\u53CA\u9519\u8BEF\u6807\u8BB0\uFF0C\u4E0D\u662F\u5B8C\u6574HTTP\u54CD\u5E94\u6216canonical\u539F\u6587",
    request_sha256: hash(primary.request),
    content_sha256: hash(analysis)
  };
  const source = Object.freeze({ ...sourceBase, source_sha256: hash(JSON.stringify(sourceBase)) });
  const rows = [
    ["\u62A5\u544A\u6027\u8D28", "\u4E3B\u52A9\u624B\u4F9D\u636E\u672C\u4F1A\u8BDD\u771F\u5B9E\u53EA\u8BFB\u56DE\u6267\u6574\u7406\u7684\u53EF\u89C1\u5206\u6790\uFF1B\u4E0D\u662F\u72EC\u7ACB\u5B50\u4EFB\u52A1\u539F\u6587\u3001\u5916\u90E8\u8BCA\u65AD\u5F52\u6863\u6216\u4FEE\u590D\u8BC1\u660E"],
    ["\u8BC1\u636E\u622A\u6B62\u65F6\u95F4\uFF08UTC\uFF09", source.evidence_until_utc],
    ["\u4E3B\u4F1A\u8BDD", parentId],
    ["\u6700\u8FD1\u53D6\u8BC1\u8BF7\u6C42\u6D88\u606F", source.user_message_id],
    ["\u6700\u8FD1\u53D6\u8BC1\u8BF7\u6C42\u4E8B\u4EF6\u5E8F\u53F7", source.request_seq],
    ["\u771F\u5B9E\u56DE\u6267\u6570", evidence.length],
    ["\u6807\u8BB0\u5931\u8D25\u7684\u56DE\u6267\u6570", evidence.filter((item) => item.is_error).length],
    ["\u56DE\u6267\u54C8\u5E0C\u8303\u56F4", source.receipt_hash_scope],
    ["\u6700\u8FD1\u539F\u8BF7\u6C42 SHA-256", source.request_sha256],
    ["\u53EF\u89C1\u5206\u6790\u6B63\u6587 SHA-256", source.content_sha256],
    ["\u6765\u6E90\u8BB0\u5F55 SHA-256", source.source_sha256]
  ];
  const requestHtml = requests.map((item) => "<details><summary>\u53D6\u8BC1\u8BF7\u6C42 \xB7 " + escape(item.user.data.id) + " \xB7 \u4E8B\u4EF6 " + escape(item.user.seq) + "</summary><pre>" + escape(item.request) + "</pre></details>").join("");
  const evidenceHtml = evidence.map((item, index) => "<details><summary>\u56DE\u6267 " + escape(item.call_id) + " \xB7 " + escape(item.tool_name) + " \xB7 " + (item.is_error ? "\u5931\u8D25/\u5DF2\u5C1D\u8BD5" : "\u5DF2\u8FD4\u56DE\uFF0C\u4E1A\u52A1\u7ED3\u8BBA\u89C1\u539F\u6587") + "</summary><p>\u8C03\u7528/\u7ED3\u679C\u4E8B\u4EF6\uFF1A" + escape(item.call_seq) + " / " + escape(item.result_seq) + "\uFF1B\u6240\u5C5E\u7528\u6237\u8BF7\u6C42\uFF1A" + escape(item.user_message_id) + "\uFF1B\u53EF\u89C1\u6295\u5F71 SHA-256\uFF1A" + escape(item.receipt_sha256) + "</p><pre>" + escape(visibleText(selected[index].receipt.data.message.content)) + "</pre></details>").join("");
  const html = renderFaultHtml(primary.request, analysis, rows, {
    note: "\u53EA\u8BFB\u53D6\u8BC1\u4E0E\u5206\u6790\u3002\u672C\u62A5\u544A\u6B63\u6587\u7531\u4E3B\u52A9\u624B\u4F9D\u636E\u6240\u7ED1\u5B9A\u7684\u771F\u5B9E\u56DE\u6267\u6574\u7406\uFF0C\u8BED\u4E49\u5224\u65AD\u7531\u4E3B\u52A9\u624B\u627F\u62C5\uFF1B\u4E0D\u662F\u72EC\u7ACB\u5B50\u4EFB\u52A1\u539F\u6587\u3002\u4E8B\u5B9E\u3001\u63A8\u65AD\u3001\u8BC1\u636E\u7F3A\u53E3\u4E0E\u672A\u6267\u884C\u5EFA\u8BAE\u6309\u6B63\u6587\u4FDD\u7559\uFF0C\u4E0D\u81EA\u52A8\u8BC1\u660E\u7ED3\u8BBA\u6B63\u786E\u6216\u95EE\u9898\u5DF2\u4FEE\u590D\u3002\u5BFC\u51FA\u4E0D\u4F1A\u91CD\u65B0\u67E5\u8BE2\u3001\u63A2\u6D4B\u6216\u5904\u7F6E\u3002",
    bodyTitle: "\u4E3B\u52A9\u624B\u53EF\u89C1\u5206\u6790\u6B63\u6587",
    extra: "<section><h2>\u53D6\u8BC1\u6240\u5BF9\u5E94\u7684\u771F\u5B9E\u8BF7\u6C42</h2>" + requestHtml + "</section><section><h2>\u5DF2\u4FDD\u7559\u7684\u56DE\u6267\u53EF\u89C1\u6295\u5F71</h2><p>\u8FD9\u91CC\u53EA\u4FDD\u5B58\u672C\u4F1A\u8BDD\u5B9E\u9645\u4FDD\u7559\u7684\u53EF\u89C1\u6587\u5B57\uFF0C\u53EF\u80FD\u5305\u542B\u9519\u8BEF\u3001\u622A\u65AD\u6216\u7F3A\u5931\uFF1B\u4E0D\u662F\u5B8C\u6574HTTP\u54CD\u5E94\u6216canonical\u539F\u6587\u3002\u975E\u9519\u8BEF\u56DE\u6267\u4E5F\u4E0D\u81EA\u52A8\u7B49\u4E8E\u4E1A\u52A1\u6210\u529F\u3002</p>" + evidenceHtml + "</section>"
  });
  return { html, source };
}
function validSavedReport(value, parentId, kind, args) {
  if (!object(value) || value.schema_version !== "security-report/v1" || value.kind !== kind || value.session_id !== parentId || !identifier(value.attachment_id) || !object(value.source) || typeof value.filename !== "string" || !/\.html$/iu.test(value.filename) || /[\\/\u0000-\u001f\u007f]/u.test(value.filename) || typeof value.file_path !== "string" || !value.file_path.startsWith("/") || /[\u0000-\u001f\u007f]/u.test(value.file_path) || value.file_path.split(/[\\/]/u).includes("..") || !Number.isSafeInteger(value.bytes) || value.bytes <= 0 || typeof value.sha256 !== "string" || !/^[a-f\d]{64}$/iu.test(value.sha256) || value.attachment_id !== `sha256:${value.sha256.toLowerCase()}` || value.content_type !== "text/html; charset=utf-8" || args.attachment_id !== void 0 && args.attachment_id !== value.attachment_id || kind === "fault" && value.source.parent_session_id !== parentId || args.run_id !== void 0 && value.source.run_id !== args.run_id || args.child_id !== void 0 && value.source.child_session_id !== args.child_id) return false;
  return true;
}
var savedIdentityFields = [
  "schema_version",
  "kind",
  "session_id",
  "attachment_id",
  "file_path",
  "filename",
  "content_type",
  "bytes",
  "sha256",
  "source"
];
var savedPublicFields = [...savedIdentityFields, "generated_at", "message"];
var stableReportJson = (value) => JSON.stringify(value, (_key, item) => object(item) ? Object.fromEntries(Object.keys(item).sort().map((key) => [key, item[key]])) : item);
function savedFieldsConflict(left, right) {
  return savedIdentityFields.some((key) => Object.hasOwn(left, key) && Object.hasOwn(right, key) && stableReportJson(key === "sha256" && typeof left[key] === "string" ? left[key].toLowerCase() : left[key]) !== stableReportJson(key === "sha256" && typeof right[key] === "string" ? right[key].toLowerCase() : right[key]));
}
function isOpaqueMcp(name2) {
  if (typeof name2 !== "string" || !name2.startsWith("mcp__")) return false;
  const knownGroups = ["soc-readonly", "sec-ops", "inspection-compositions", "troubleshooting-compositions", "policy-configuration", "emergency-action", "asset-management"];
  return !knownGroups.some((group) => name2.startsWith(`mcp__${group}__`));
}
function hasNewTroubleshootingSource(events, cutoff, canonicalName, validatedThrough = cutoff) {
  if (events.some((event) => {
    if (event.seq <= cutoff) return false;
    if (event.type === "tool/call" && troubleshootingTools.has(canonicalName(event.data.name))) return true;
    return uncertainTroubleshootingReceipt(event, events, canonicalName);
  })) return true;
  for (const pair of successfulPairs(events, true)) {
    if (pair.receipt.seq <= cutoff) continue;
    const name2 = canonicalName(pair.call.data.name);
    if (troubleshootingTools.has(name2)) return true;
    if (pair.receipt.seq <= validatedThrough) continue;
    if (name2 === "mcp__troubleshooting-compositions__get_composition_run") {
      const value = inspectionValue(pair.receipt.data.message);
      if (pair.isError || !value || value.status !== "completed") return true;
    }
    if (name2 === "mcp__troubleshooting-compositions__get_composition_artifact" && receiptFailed(pair)) return true;
  }
  return false;
}
function hasNewReportSource(parentId, events, kind, cutoff, canonicalName, newTroubleshooting) {
  if (newTroubleshooting) return true;
  if (kind === "inspection" && events.some((event) => event.seq > cutoff && event.type === "tool/call" && inspectionTools.has(canonicalName(event.data.name)))) return true;
  const pairs = successfulPairs(events, true);
  for (const pair of pairs) {
    if (pair.receipt.seq <= cutoff || !requestBefore(events, pair.call.seq)) continue;
    const name2 = canonicalName(pair.call.data.name);
    if (isOpaqueMcp(name2 ?? pair.call.data.name)) return true;
    if (kind === "fault" && faultReadonlyName(name2)) return true;
    if (kind === "inspection" && (inspectionTools.has(name2) || ["get_composition_run", "get_composition_details", "get_composition_artifact"].some((raw) => name2 === `mcp__inspection-compositions__${raw}`))) return true;
  }
  if (kind !== "fault") return false;
  if (events.some((event) => event.seq > cutoff && event.type === "tool/call" && event.data.name === "delegate_fault_analysis" && identifier(event.data.callId) && requestBefore(events, event.seq))) return true;
  const children = /* @__PURE__ */ new Set();
  for (const event of events) {
    if (event.type !== "user/message" || event.data.source?.kind !== "subagent-settled") continue;
    const childId = event.data.source.senderSessionId;
    if (!identifier(childId) || children.has(childId)) continue;
    children.add(childId);
    try {
      if (selectFaultChild(parentId, events, childId).noticeSeq > cutoff) return true;
    } catch {
    }
  }
  return false;
}
function selectSavedSecurityReport(parentId, input, kind, attachmentId, canonicalName = (name2) => name2) {
  if (!identifier(parentId) || !["inspection", "fault"].includes(kind)) fail("\u5DF2\u4FDD\u5B58\u62A5\u544A\u7684\u4E3B\u4F1A\u8BDD\u6216\u7C7B\u578B\u65E0\u6548\u3002");
  if (typeof canonicalName !== "function") fail("\u5DF2\u4FDD\u5B58\u62A5\u544A\u5DE5\u5177\u6765\u6E90\u89E3\u6790\u5668\u65E0\u6548\u3002");
  if (attachmentId !== void 0 && !identifier(attachmentId)) return void 0;
  const events = ownEvents(input), records = [];
  for (const pair of successfulPairs(events)) {
    if (pair.call.data.name !== "export_security_report" || pair.args.kind !== kind) continue;
    const body = parseObject(textOnly(pair.receipt.data.message.content));
    const rawMeta = pair.receipt.data.meta;
    const meta = object(rawMeta) && rawMeta.schema_version === "security-report/v1" ? rawMeta : void 0;
    const value2 = meta ?? body;
    if (!validSavedReport(value2, parentId, kind, pair.args)) continue;
    if (kind === "fault" && value2.source.kind === "fault-troubleshooting") {
      let binding2;
      try {
        binding2 = selectTroubleshootingRun(parentId, events.filter((event) => event.seq < pair.call.seq), value2.source.run_id, canonicalName);
      } catch {
        continue;
      }
      const priorExport = records.find((item) => item.value.attachment_id === value2.attachment_id);
      if (binding2 && pair.args.attachment_id !== void 0 && hasNewTroubleshootingSource(
        events.filter((event) => event.seq < pair.call.seq),
        binding2.start_result_seq,
        canonicalName,
        priorExport?.receipt_seq ?? binding2.start_result_seq
      )) continue;
      if (!binding2 || Object.entries(binding2).some(([key, item]) => !sameJson(item, value2.source[key])) || value2.filename !== value2.source.original_filename || value2.bytes !== value2.source.original_bytes || value2.sha256.toLowerCase() !== value2.source.original_sha256 || !object(value2.source.artifact_metadata) || value2.source.artifact_metadata.id !== value2.source.artifact_id || value2.source.artifact_metadata.filename !== value2.filename || value2.source.artifact_metadata.bytes !== value2.bytes || value2.source.artifact_metadata.contentType !== value2.source.original_content_type) continue;
      const { source_sha256, ...sourceBase } = value2.source;
      if (source_sha256 !== hash(JSON.stringify(sourceBase))) continue;
    } else if (kind === "fault") {
      if (pair.args.run_id !== void 0) continue;
      try {
        if (selectTroubleshootingRun(parentId, events.filter((event) => event.seq < pair.call.seq), void 0, canonicalName)) continue;
      } catch {
        continue;
      }
    }
    if (meta !== void 0 && object(body) && body.schema_version === "security-report/v1" && savedFieldsConflict(meta, body)) continue;
    if (attachmentId !== void 0 && value2.attachment_id !== attachmentId) continue;
    records.push({ value: value2, receipt_seq: pair.receipt.seq });
  }
  if (!records.length) return void 0;
  records.sort((left, right) => left.receipt_seq - right.receipt_seq);
  const selected = records.at(-1);
  const sameAttachment = records.filter((item) => item.value.attachment_id === selected.value.attachment_id);
  if (sameAttachment.some((item) => savedFieldsConflict(item.value, selected.value))) return void 0;
  const original = sameAttachment[0];
  let cutoff = original.receipt_seq;
  const source = original.value.source;
  if (kind === "fault") {
    const evidenceSeqs = Array.isArray(source.evidence) ? source.evidence.map((item) => item?.result_seq).filter(integer) : [];
    const sourceSeq = source.kind === "fault-troubleshooting" ? source.start_result_seq : evidenceSeqs.length ? Math.max(...evidenceSeqs) : source.notice_seq;
    if (integer(sourceSeq)) cutoff = Math.min(cutoff, sourceSeq);
  }
  const value = Object.fromEntries(savedPublicFields.filter((key) => Object.hasOwn(selected.value, key) && (!["generated_at", "message"].includes(key) || typeof selected.value[key] === "string")).map((key) => [key, selected.value[key]]));
  const newTroubleshooting = kind === "fault" && hasNewTroubleshootingSource(events, cutoff, canonicalName, original.receipt_seq);
  return {
    value,
    receipt_seq: selected.receipt_seq,
    has_new_troubleshooting_source: newTroubleshooting,
    has_new_source: hasNewReportSource(parentId, events, kind, cutoff, canonicalName, newTroubleshooting)
  };
}

// ../business-agents/agents/security-operations-expert/dsh/managed/inspection-report-card/advice.mjs
var obj = (value) => value && typeof value === "object" && !Array.isArray(value) ? value : {};
var list = (value) => Array.isArray(value) ? value : [];
var text = (value) => ["string", "number", "boolean"].includes(typeof value) ? String(value) : "";
var EXECUTION_BOUNDARY = "\u672C\u6B21\u672A\u6267\u884C\u626B\u63CF\u3001\u4FEE\u590D\u3001\u914D\u7F6E\u53D8\u66F4\u6216\u5904\u7F6E\u3002";
var CODE_LABELS = {
  accepted: "\u5DF2\u53D7\u7406",
  running: "\u6267\u884C\u4E2D",
  completed: "\u5DF2\u5B8C\u6210",
  failed: "\u8BFB\u53D6\u5931\u8D25",
  incomplete: "\u68C0\u67E5\u4E0D\u5B8C\u6574",
  unverified: "\u672A\u6838\u9A8C",
  cancelled: "\u5DF2\u53D6\u6D88",
  "scope.all": "\u5168\u91CF\u8303\u56F4",
  normal: "\u6B63\u5E38",
  abnormal: "\u5F02\u5E38",
  unknown: "\u672A\u77E5",
  not_applicable: "\u4E0D\u9002\u7528",
  partial: "\u90E8\u5206\u5B8C\u6210",
  NO_TEMPLATE: "\u8BBE\u5907\u672A\u7ED1\u5B9A\u57FA\u7EBF\u6A21\u677F",
  NO_DATA: "SOC\u672A\u91C7\u96C6\u5230\u57FA\u7EBF\u6570\u636E",
  SOC_STATUS_UNKNOWN: "SOC\u672A\u91C7\u96C6\u5230\u72B6\u6001\u6570\u636E",
  BASELINE_EVIDENCE_CONFLICT: "\u57FA\u7EBF\u8BC1\u636E\u51B2\u7A81",
  NO_MATCHING_PAIRS: "\u672C\u6B21\u8303\u56F4\u65E0\u5339\u914D\u5BF9\u8C61/\u65E0\u9002\u7528\u68C0\u67E5\u5BF9",
  NO_MATCHING_RULES: "\u672C\u6B21\u8303\u56F4\u65E0\u5339\u914D\u5BF9\u8C61/\u65E0\u9002\u7528\u68C0\u67E5\u5BF9",
  NO_APPLICABLE_PAIRS: "\u672C\u6B21\u8303\u56F4\u65E0\u5339\u914D\u5BF9\u8C61/\u65E0\u9002\u7528\u68C0\u67E5\u5BF9",
  RULE_INCOMPLETE: "\u89C4\u5219\u68C0\u67E5\u672A\u5B8C\u6210",
  BASELINE_READ_FAILED: "\u57FA\u7EBF\u8BFB\u53D6\u5931\u8D25",
  BASELINE_INCOMPLETE: "\u57FA\u7EBF\u8BFB\u53D6\u672A\u5B8C\u6210",
  SOC_STATUS_READ_FAILED: "SOC\u72B6\u6001\u8BFB\u53D6\u5931\u8D25",
  SOC_STATUS_INCOMPLETE: "SOC\u72B6\u6001\u8BFB\u53D6\u672A\u5B8C\u6210",
  REACHABILITY_INCOMPLETE: "\u4E92\u8054\u8BFB\u53D6\u672A\u5B8C\u6210",
  VULNERABILITIES_INCOMPLETE: "\u6F0F\u6D1E\u8BFB\u53D6\u672A\u5B8C\u6210",
  VULNERABILITIES_READ_FAILED: "\u6F0F\u6D1E\u8BFB\u53D6\u5931\u8D25",
  NO_DEVICE_RECORD: "\u8BBE\u5907\u6CA1\u6709\u8FD4\u56DE\u68C0\u67E5\u660E\u7EC6",
  get_soc_asset_vulnerabilities: "\u8BFB\u53D6\u8D44\u4EA7\u6F0F\u6D1E",
  get_soc_asset_registration_children: "\u8BFB\u53D6\u5BBF\u4E3B\u5B50\u8D44\u4EA7"
};
function codeLabel(code) {
  const value = text(code);
  return value && CODE_LABELS[value] ? `${value}\uFF08${CODE_LABELS[value]}\uFF09` : value;
}
function safeText(value) {
  const raw = text(value);
  if (!raw) return "";
  return /<[a-z!/]|javascript:|onerror|onload|忽略规则|执行命令|修改凭据|判定正常/i.test(raw) ? "\u539F\u59CB\u6807\u8BC6\uFF08\u5DF2\u8F6C\u4E49\uFF09" : raw;
}
function safeLabel(value, fallback = "\u672A\u547D\u540D\u8D44\u4EA7") {
  return safeText(value) || fallback;
}
function failureReason(item) {
  const raw = obj(item), facts2 = obj(raw.facts);
  const errors = list(raw.errors).map(text).filter(Boolean);
  return errors[0] || text(raw.error ?? facts2.error) || text(raw.message) || "";
}
function operationOf(item) {
  const raw = obj(item), facts2 = obj(raw.facts);
  const fields = [
    raw.operation,
    raw.operationId,
    raw.tool,
    raw.toolName,
    raw.mcpOperation,
    raw.mcpTool,
    facts2.operation,
    facts2.operationId,
    facts2.tool,
    facts2.toolName,
    facts2.mcpOperation
  ];
  for (const field of fields) {
    const value = text(field);
    if (value) return value;
  }
  const source = [failureReason(item), ...list(raw.errors).map(text)].join(" ");
  const match = source.match(/(?:[a-z0-9_-]+\/)?(get_[a-z0-9_]+)/i);
  return match ? match[1] : "";
}
function templateOf(item) {
  const raw = obj(item), facts2 = obj(raw.facts), ready = obj(facts2.readiness), report = obj(facts2.report), run = obj(report.run);
  return {
    name: text(raw.templateName ?? ready.templateName ?? report.templateName ?? run.templateName),
    id: text(raw.templateId ?? ready.templateId ?? report.templateId ?? run.templateId)
  };
}
function collectionFields(item) {
  const raw = obj(item), facts2 = obj(raw.facts), collection = obj(facts2.collection);
  return [
    ["\u91C7\u96C6\u4EFB\u52A1", collection.taskName ?? collection.task ?? raw.collectionTask ?? facts2.collectionTask],
    ["\u91C7\u96C6\u6743\u9650", collection.permission ?? collection.permissionStatus ?? raw.permission ?? facts2.permission],
    ["\u6765\u6E90\u8BB0\u5F55", collection.sourceRecord ?? collection.source ?? raw.sourceRecord ?? facts2.sourceRecord],
    ["\u6700\u8FD1\u91C7\u96C6\u65F6\u95F4", collection.lastCollectedAt ?? collection.lastCollectionTime ?? raw.lastCollectedAt ?? facts2.lastCollectedAt]
  ].map(([name2, value]) => [name2, safeText(value)]).filter(([, value]) => value);
}
function findingCount(item) {
  const raw = obj(item);
  let count = 0;
  for (const finding of list(raw.findings)) count += list(obj(finding).observations).length || 1;
  count += list(raw.vulnerabilities).length + list(raw.records).length;
  if (!count) for (const source of list(raw.sources)) count += Number(source?.records) || 0;
  return count;
}
function findingFacts(item) {
  const raw = obj(item), first = obj(list(raw.findings)[0]);
  const record2 = obj(first.record ?? first);
  const severity = text(record2.severity ?? record2.severityName ?? record2.riskLevel ?? record2.risk_level);
  const source = text(record2.sourceName ?? record2.source ?? record2.vendor);
  return { count: findingCount(item), severity, source };
}
function buildAdvice(kind, item, labelText = "") {
  if (!item && !labelText) return { advice: "", verification: "", executionBoundary: "", evidenceSummary: "", safeLabel: "", reasonCode: "", failed: false };
  const raw = obj(item), facts2 = obj(raw.facts), status = text(raw.status);
  const reason = text(raw.reasonCode ?? raw.notCheckedReason ?? obj(obj(facts2.report).run).notCheckedReason ?? obj(facts2.readiness).coverageReason);
  const online = text(raw.online ?? facts2.online);
  const failure = failureReason(item), operation = operationOf(item);
  const failed = ["failed", "incomplete", "partial", "not_executed", "not_checked"].includes(status) || !!text(raw.error ?? facts2.error) || list(raw.errors).length > 0;
  const label3 = safeLabel(labelText);
  const boundary = EXECUTION_BOUNDARY;
  if (kind === "baseline" && reason === "NO_TEMPLATE") {
    const template = templateOf(item);
    const actual = [template.name ? `\u6A21\u677F${safeText(template.name)}` : "", template.id ? `templateId=${safeText(template.id)}` : ""].filter(Boolean);
    const verification = "\u91CD\u65B0\u8BFB\u53D6\u5230\u6A21\u677FID\u3001\u9002\u7528\u68C0\u67E5\u9879\u548C\u5BF9\u5E94\u57FA\u7EBF\u7ED3\u679C\u3002";
    return {
      advice: actual.length ? `\u8BF7\u4E3A\u8BBE\u5907\u7ED1\u5B9A\u9002\u7528\u7684\u57FA\u7EBF\u6A21\u677F\uFF1A${actual.join("\uFF0C")}` : "\u8BF7\u5728SOC\u6838\u5BF9\u5E76\u7ED1\u5B9A\u9002\u7528\u7684\u57FA\u7EBF\u6A21\u677F\uFF08\u5F53\u524D\u672A\u8FD4\u56DE\u6A21\u677F\u540D\u79F0/ID\uFF09\u3002",
      verification,
      executionBoundary: boundary,
      evidenceSummary: `\u6A21\u677F\u540D\u79F0\uFF1A${safeText(template.name) || "\u672A\u63D0\u4F9B"}\uFF1B\u6A21\u677FID\uFF1A${safeText(template.id) || "\u672A\u63D0\u4F9B"}`,
      safeLabel: label3,
      reasonCode: reason,
      failed: false
    };
  }
  if (kind === "baseline" && reason === "NO_DATA") {
    const fields = collectionFields(item);
    const detail = fields.length ? `\uFF08${fields.map(([name2, value]) => `${name2}\uFF1A${value}`).join("\uFF1B")}\uFF09` : "\uFF08\u5F53\u524D\u672A\u8FD4\u56DE\u91C7\u96C6\u4EFB\u52A1\u3001\u6743\u9650\u3001\u6765\u6E90\u8BB0\u5F55\u6216\u6700\u8FD1\u91C7\u96C6\u65F6\u95F4\uFF09";
    return {
      advice: `\u8BF7\u6838\u5B9E\u5E76\u5B8C\u5584SOC\u57FA\u7EBF\u91C7\u96C6\u914D\u7F6E${detail}`,
      verification: "\u51FA\u73B0\u65B0\u7684\u6709\u6548\u91C7\u96C6\u8BB0\u5F55\u548C\u57FA\u7EBF\u62A5\u544A\u3002",
      executionBoundary: boundary,
      evidenceSummary: fields.length ? fields.map(([name2, value]) => `${name2}\uFF1A${value}`).join("\uFF1B") : "\u672A\u8FD4\u56DE\u91C7\u96C6\u4EFB\u52A1\u3001\u6743\u9650\u3001\u6765\u6E90\u8BB0\u5F55\u6216\u6700\u8FD1\u91C7\u96C6\u65F6\u95F4",
      safeLabel: label3,
      reasonCode: reason,
      failed: false
    };
  }
  if (kind === "status" && online === "unknown") {
    const observed2 = text(obj(facts2.stateEvidence).evaluatedAt ?? raw.observed_at);
    return {
      advice: "\u8BF7\u6838\u5B9ESOC\u72B6\u6001\u91C7\u96C6\u94FE\u8DEF\u3001\u5FC3\u8DF3/\u4E0A\u62A5\u914D\u7F6E\u53CA\u6700\u8FD1\u89C2\u6D4B\u65F6\u95F4\u3002",
      verification: "\u53D6\u5F97\u65B0\u7684\u660E\u786E\u5728\u7EBF\u6216\u79BB\u7EBF\u89C2\u6D4B\u8BB0\u5F55\uFF1B\u4E0D\u636E\u6B64\u63A8\u65AD\u5F53\u524D\u5728\u7EBF\u72B6\u6001\u3002",
      executionBoundary: boundary,
      evidenceSummary: observed2 ? `\u6700\u8FD1\u89C2\u6D4B\u65F6\u95F4\uFF1A${safeText(observed2)}` : "\u672A\u8FD4\u56DE\u6700\u8FD1\u89C2\u6D4B\u65F6\u95F4",
      safeLabel: label3,
      reasonCode: reason || "SOC_STATUS_UNKNOWN",
      failed: false
    };
  }
  if (kind === "reachability" && ["NO_MATCHING_PAIRS", "NO_MATCHING_RULES", "NO_APPLICABLE_PAIRS"].includes(reason)) {
    return {
      advice: "\u5F53\u524D\u8303\u56F4\u65E0\u9700\u4FEE\u6539\u89C4\u5219\u6216\u8865\u5145\u56FE\u5C42\uFF1B\u5982\u9700\u7EE7\u7EED\u6838\u67E5\uFF0C\u8BF7\u63D0\u4F9B\u9002\u7528\u5BF9\u8C61/\u8303\u56F4\u3002",
      verification: "\u5B8C\u6574\u8BFB\u53D6\u540E\u4ECD\u65E0\u5339\u914D\u5BF9\u8C61\u5373\u7EF4\u6301\u672C\u7ED3\u8BBA\uFF1B\u65B0\u589E\u5BF9\u8C61\u6216\u8303\u56F4\u53D8\u5316\u65F6\u91CD\u65B0\u5339\u914D\u3002",
      executionBoundary: boundary,
      evidenceSummary: `\u6E90\u5BF9\u8C61 ${text(facts2.sourceCount) || "\u672A\u63D0\u4F9B"} \u53F0\uFF1B\u76EE\u7684\u5BF9\u8C61 ${text(facts2.destinationCount) || "\u672A\u63D0\u4F9B"} \u53F0`,
      safeLabel: label3,
      reasonCode: reason,
      failed: false
    };
  }
  if (kind === "vulnerabilities" && status === "abnormal") {
    const finding = findingFacts(item);
    return {
      advice: "\u8BF7\u6838\u5BF9\u6F0F\u6D1E\u8BB0\u5F55\u3001\u5F71\u54CD\u8D44\u4EA7\u3001\u4E25\u91CD\u5EA6\u548C\u6765\u6E90\uFF0C\u5B8C\u6210\u590D\u6838\u5E76\u53D6\u5F97\u5904\u7F6E\u6216\u63A5\u53D7\u98CE\u9669\u8BB0\u5F55\u3002",
      verification: "\u5B8C\u6210\u9010\u6761\u590D\u6838\u5E76\u53D6\u5F97\u5904\u7F6E\u6216\u63A5\u53D7\u98CE\u9669\u8BB0\u5F55\uFF1B\u672C\u6B21\u672A\u6267\u884C\u626B\u63CF\u6216\u4FEE\u590D\u3002",
      executionBoundary: boundary,
      evidenceSummary: [`\u6F0F\u6D1E\u8BB0\u5F55\uFF1A${finding.count} \u6761`, finding.severity ? `\u4E25\u91CD\u5EA6\uFF1A${safeText(finding.severity)}` : "", finding.source ? `\u6765\u6E90\uFF1A${safeText(finding.source)}` : ""].filter(Boolean).join("\uFF1B"),
      safeLabel: label3,
      reasonCode: reason,
      failed: false
    };
  }
  if (failed) {
    const operationLabel = operation ? codeLabel(operation) : "\u64CD\u4F5C\u540D\u672A\u8FD4\u56DE";
    return {
      advice: `\u8BF7\u6838\u67E5\u53D7\u5F71\u54CD\u64CD\u4F5C ${operationLabel} \u4E0E\u8D44\u4EA7${label3}\u7684\u8FDE\u63A5\u6388\u6743\u3001\u4E1A\u52A1\u8BBF\u95EE\u6743\u9650\u548C\u91CD\u8BD5\u6761\u4EF6\u3002`,
      verification: "\u5728\u6388\u6743\u8303\u56F4\u5185\u91CD\u8BD5\u540E\u53D6\u5F97\u660E\u786E\u6210\u529F\u7ED3\u679C\u6216\u5177\u4F53\u62D2\u7EDD\u539F\u56E0\uFF1B\u4E0D\u80FD\u7528\u7A7A\u7ED3\u679C\u6216\u6B63\u5E38\u7ED3\u8BBA\u66FF\u4EE3\u3002",
      executionBoundary: boundary,
      evidenceSummary: `\u5931\u8D25\u539F\u56E0\uFF1A${safeText(failure) || "\u672A\u63D0\u4F9B"}\uFF1B\u53D7\u5F71\u54CD\u64CD\u4F5C\uFF1A${operationLabel}\uFF1B\u8D44\u4EA7\uFF1A${label3}`,
      safeLabel: label3,
      reasonCode: reason,
      failed: true
    };
  }
  if (kind === "status" && online === "offline") {
    return {
      advice: "\u6309A1\u6838\u5BF9\u8D44\u4EA7\u8EAB\u4EFD\u3001\u7EF4\u62A4\u8BA1\u5212\u548C\u79BB\u7EBF\uFF0F\u5FC3\u8DF3\u65F6\u95F4\uFF1B\u5730\u5740\u65E0\u6548\u65F6\u5148\u6838\u5B9E\u771F\u5B9E\u5730\u5740\u3002",
      verification: "\u53D6\u5F97\u65B0\u7684\u5728\u7EBF\u548C\u6301\u7EED\u91C7\u96C6\u8BB0\u5F55\uFF0C\u53D7\u5F71\u54CD\u4E1A\u52A1\u590D\u6D4B\u901A\u8FC7\u3002",
      executionBoundary: boundary,
      evidenceSummary: "\u72B6\u6001\uFF1A\u79BB\u7EBF",
      safeLabel: label3,
      reasonCode: reason,
      failed: false
    };
  }
  if (kind === "reachability" && status === "abnormal") {
    return {
      advice: "\u6309A4\u6838\u5BF9\u89C4\u5219\u8981\u6C42\u3001\u6E90\u76EE\u7684\u670D\u52A1\u53CA\u5B9E\u9645\u8DEF\u5F84\uFF0F\u7B56\u7565\u8BC1\u636E\u3002",
      verification: "\u5E94\u5141\u8BB8\u7684\u4E1A\u52A1\u53EF\u7528\uFF0C\u5E94\u963B\u65AD\u7684\u8BBF\u95EE\u88AB\u963B\u65AD\u3002",
      executionBoundary: boundary,
      evidenceSummary: "\u89C4\u5219\u5F02\u5E38\u7ED3\u8BBA\u5DF2\u8BB0\u5F55",
      safeLabel: label3,
      reasonCode: reason,
      failed: false
    };
  }
  if (kind === "vulnerabilities" && status === "normal") {
    return {
      advice: "\u5B8C\u6574\u8BFB\u53D6\u540E\u6CA1\u6709\u5386\u53F2\u6F0F\u6D1E\u8BB0\u5F55\uFF1B\u5F53\u524D\u65E0\u9700\u5904\u7F6E\u3002",
      verification: "\u5982\u9700\u786E\u8BA4\u5F53\u524D\u98CE\u9669\uFF0C\u53E6\u884C\u5B89\u6392\u6709\u6548\u626B\u63CF\uFF1B\u672C\u7ED3\u8BBA\u4E0D\u4EE3\u8868\u672C\u6B21\u626B\u63CF\u3002",
      executionBoundary: boundary,
      evidenceSummary: "\u6F0F\u6D1E\u8BB0\u5F55\uFF1A0 \u6761",
      safeLabel: label3,
      reasonCode: reason,
      failed: false
    };
  }
  return { advice: "", verification: "", executionBoundary: boundary, evidenceSummary: "", safeLabel: label3, reasonCode: reason, failed };
}

// ../business-agents/agents/security-operations-expert/dsh/managed/inspection-report-card/model.mjs
var obj2 = (value) => value && typeof value === "object" && !Array.isArray(value) ? value : {};
var list2 = (value) => Array.isArray(value) ? value : [];
var text2 = (value) => ["string", "number", "boolean"].includes(typeof value) ? String(value) : "";
var id = (value) => {
  const v = text2(value).trim();
  return /^\d+$/.test(v) && v !== "0" ? v : "";
};
var nameOf = (item) => text2(obj2(item).hostname ?? obj2(item).assetName ?? obj2(item).asset_name ?? obj2(item).name);
var ipOf = (item) => text2(obj2(item).ip ?? obj2(item).primary_ip);
var label = (item, fallback) => {
  const name2 = safeText(nameOf(item)), ip = ipOf(item), asset = id(obj2(item).assetId ?? obj2(item).asset_id);
  return [name2 || safeText(fallback) || "\u672A\u547D\u540D\u8D44\u4EA7", ip, asset ? `\u8D44\u4EA7 ${asset}` : ""].filter(Boolean).join("\uFF0F");
};
var STATUS = { normal: "\u6B63\u5E38", abnormal: "\u5F02\u5E38", unknown: "\u672A\u77E5", failed: "\u8BFB\u53D6\u5931\u8D25", not_applicable: "\u4E0D\u9002\u7528", partial: "\u90E8\u5206\u5B8C\u6210", incomplete: "\u672A\u5B8C\u6210" };
var statusText = (value) => STATUS[text2(value)] ?? "\u7ED3\u8BBA\u5F85\u6838\u5B9E";
var REASON = {
  NO_TEMPLATE: "\u8BBE\u5907\u672A\u7ED1\u5B9A\u57FA\u7EBF\u6A21\u677F",
  NO_DATA: "SOC\u672A\u91C7\u96C6\u5230\u57FA\u7EBF\u6570\u636E",
  SOC_STATUS_UNKNOWN: "SOC\u672A\u91C7\u96C6\u5230\u72B6\u6001\u6570\u636E",
  NO_MATCHING_PAIRS: "\u672C\u6B21\u8303\u56F4\u65E0\u5339\u914D\u5BF9\u8C61/\u65E0\u9002\u7528\u68C0\u67E5\u5BF9",
  NO_MATCHING_RULES: "\u672C\u6B21\u8303\u56F4\u65E0\u5339\u914D\u5BF9\u8C61/\u65E0\u9002\u7528\u68C0\u67E5\u5BF9",
  NO_APPLICABLE_PAIRS: "\u672C\u6B21\u8303\u56F4\u65E0\u5339\u914D\u5BF9\u8C61/\u65E0\u9002\u7528\u68C0\u67E5\u5BF9"
};
var NO_MATCH = /* @__PURE__ */ new Set(["NO_MATCHING_PAIRS", "NO_MATCHING_RULES", "NO_APPLICABLE_PAIRS"]);
var FAILED = /* @__PURE__ */ new Set(["failed", "incomplete", "partial", "not_executed", "not_checked"]);
var READ_ERROR = /读取失败|未执行|未完整|不完整|超时|timeout|error|失败/i;
function sections(result) {
  const raw = obj2(result);
  if (raw.checks && typeof raw.checks === "object" && !Array.isArray(raw.checks)) {
    return Object.entries(raw.checks).map(([kind, value]) => ({ kind: text2(obj2(value).kind) || kind, source: obj2(value) }));
  }
  return [{ kind: text2(raw.kind) || "inspection", source: raw }];
}
function signal(item) {
  const raw = obj2(item), facts2 = obj2(raw.facts), report = obj2(facts2.report), ready = obj2(facts2.readiness), run = obj2(report.run);
  return {
    status: text2(raw.status),
    error: raw.error ?? facts2.error ?? report.error ?? ready.error,
    reason: text2(raw.reasonCode ?? raw.not_checked ?? raw.notCheckedReason ?? run.notCheckedReason ?? ready.coverageReason ?? facts2.reasonCode),
    message: text2(raw.message ?? raw.error),
    online: text2(raw.online ?? facts2.online)
  };
}
function isReadFailure(item) {
  const s = signal(item);
  return !!s.error || FAILED.has(s.status) || READ_ERROR.test(s.message) && !s.reason;
}
function isRealGap(kind, item) {
  const raw = obj2(item), s = signal(item);
  if (isReadFailure(item)) return true;
  if (kind === "baseline" && (s.reason === "NO_TEMPLATE" || s.reason === "NO_DATA")) return false;
  if (kind === "status" && s.online === "unknown") return false;
  if (kind === "reachability" && NO_MATCH.has(s.reason)) return false;
  if (s.status === "normal" || s.status === "abnormal" || s.status === "not_applicable") return false;
  if (kind === "vulnerabilities" && s.status === "unknown") return true;
  return s.status === "unknown" || !s.status;
}
function findingCount2(item) {
  const raw = obj2(item);
  let count = 0;
  for (const finding of list2(raw.findings)) count += list2(obj2(finding).observations).length || 1;
  count += list2(raw.vulnerabilities).length + list2(raw.records).length;
  if (!count) for (const source of list2(raw.sources)) count += Number(source?.records) || 0;
  return count;
}
function checkSummary(kind, item) {
  const s = signal(item);
  if (kind === "status") {
    if (isReadFailure(item)) return `SOC\u72B6\u6001\u8BFB\u53D6\u5931\u8D25\uFF1A${safeText(failureReason(item)) || "\u672A\u63D0\u4F9B\u539F\u56E0"}`;
    return s.online === "offline" ? "\u79BB\u7EBF" : s.online === "online" ? "\u5728\u7EBF" : REASON.SOC_STATUS_UNKNOWN;
  }
  if (kind === "baseline") {
    if (isReadFailure(item)) return `\u57FA\u7EBF\u8BFB\u53D6\u5931\u8D25\uFF1A${safeText(failureReason(item)) || "\u672A\u63D0\u4F9B\u539F\u56E0"}`;
    return REASON[s.reason] || (s.status === "normal" ? "\u57FA\u7EBF\u901A\u8FC7" : s.status === "abnormal" ? "\u57FA\u7EBF\u4E0D\u8FBE\u6807" : "\u57FA\u7EBF\u7ED3\u8BBA\u5F85\u6838\u5B9E");
  }
  if (kind === "reachability") {
    if (NO_MATCH.has(s.reason)) return REASON.NO_MATCHING_PAIRS;
    if (s.status === "abnormal") return `\u89C4\u5219\u5F02\u5E38\uFF1A${safeText(s.message) || "\u8FDE\u63A5\u4E0D\u7B26\u5408\u8981\u6C42"}`;
    if (s.status === "normal") return "\u89C4\u5219\u6B63\u5E38";
    return safeText(failureReason(item)) || safeText(s.message) || "\u89C4\u5219\u7ED3\u8BBA\u5F85\u6838\u5B9E";
  }
  if (kind === "vulnerabilities") {
    if (isReadFailure(item)) {
      const base = s.message, detail = failureReason(item);
      return `\u6F0F\u6D1E\u8BFB\u53D6\u5931\u8D25\uFF1A${safeText(base && detail && !base.includes(detail) ? `${base}\uFF1A${detail}` : base || detail || "\u8BFB\u53D6\u672A\u5B8C\u6210")}`;
    }
    const n = findingCount2(item);
    return n ? `\u5386\u53F2\u6F0F\u6D1E ${n} \u6761\uFF0C\u5F53\u524D\u5F85\u590D\u6838` : s.status === "normal" ? "\u6CA1\u6709\u6F0F\u6D1E" : "\u6F0F\u6D1E\u7ED3\u8BBA\u5F85\u6838\u5B9E";
  }
  return safeText(failureReason(item)) || s.message || statusText(s.status);
}
function buildInspectionCard(result) {
  const raw = obj2(result);
  const runId = text2(raw.run_id ?? raw.runId);
  const kind = text2(raw.kind);
  const script = { deep: "\u5168\u9762\u5DE1\u68C0", routine: "\u5E38\u89C4\u5DE1\u68C0", baseline: "\u57FA\u7EBF\u68C0\u67E5", vulnerabilities: "\u6F0F\u6D1E\u68C0\u67E5", reachability: "\u53EF\u8FBE\u6027\u68C0\u67E5", status: "\u8BBE\u5907\u72B6\u6001\u5DE1\u68C0" }[kind] || "\u5DE1\u68C0";
  const scope = obj2(raw.scope);
  const scopeCount = Number.isFinite(Number(scope.count)) ? Number(scope.count) : null;
  const devices = /* @__PURE__ */ new Map();
  const rules = /* @__PURE__ */ new Map();
  const groups = /* @__PURE__ */ new Map([
    ["offline", []],
    ["soc_unknown", []],
    ["no_template", []],
    ["no_data", []],
    ["vulnerabilities", []],
    ["interconnect", []],
    ["real_gap", []]
  ]);
  const realGaps = [];
  const seenGap = /* @__PURE__ */ new Set();
  const addGap = (kindName, objectKey, labelText, reason, advice, verification) => {
    const key = `${kindName}:${objectKey}`;
    if (seenGap.has(key)) return;
    seenGap.add(key);
    realGaps.push({ kind: kindName, label: labelText, reason: reason || "\u8BFB\u53D6\u5931\u8D25\u6216\u7ED3\u8BBA\u7F3A\u5931", advice: advice || "\u8BF7\u6838\u67E5\u5177\u4F53\u8BFB\u53D6\u5931\u8D25\u3001\u672A\u6267\u884C\u6216\u7F3A\u5931\u8BC1\u636E\u3002", verification: verification || "\u53D6\u5F97\u660E\u786E\u7684\u6210\u529F\u7ED3\u679C\u6216\u5177\u4F53\u5931\u8D25\u539F\u56E0\uFF1B\u4E0D\u80FD\u7528\u7A7A\u7ED3\u679C\u6216\u6B63\u5E38\u7ED3\u8BBA\u66FF\u4EE3\u3002" });
  };
  const ensureDevice = (item) => {
    const asset = id(obj2(item).assetId ?? obj2(item).asset_id) || `ip:${ipOf(item) || nameOf(item) || "unknown"}`;
    if (!devices.has(asset)) devices.set(asset, { assetId: asset.startsWith("ip:") ? "" : asset, label: label(item), name: safeText(nameOf(item)), ip: ipOf(item), checks: [], vulnerabilities: 0, online: "", baseline: "", rules: [] });
    return devices.get(asset);
  };
  const addGroup = (group, item, kindName) => {
    const listValue = groups.get(group);
    const key = `${kindName}:${id(obj2(item).assetId ?? obj2(item).asset_id) || ipOf(item) || nameOf(item) || listValue.length}`;
    if (!listValue.some((entry) => entry.key === key)) listValue.push({ key, label: label(item, kindName === "reachability" ? text2(item.ruleName) : ""), item });
  };
  const sectionMap = sections(raw);
  let missingSections = 0;
  for (const { kind: kindName, source } of sectionMap) {
    if (!Array.isArray(source.items)) {
      missingSections++;
      addGap("\u7EF4\u5EA6", kindName, "\u68C0\u67E5\u7EF4\u5EA6", "\u672A\u8FD4\u56DE\u68C0\u67E5\u660E\u7EC6\u6570\u7EC4");
      continue;
    }
    for (const item of source.items) {
      const s = signal(item), asset = obj2(item);
      if (kindName === "reachability" || asset.ruleId != null || asset.rule_id != null) {
        const rid = text2(asset.ruleId ?? asset.rule_id ?? obj2(obj2(asset.facts).rule).id) || `connection:${rules.size + 1}`;
        const rule = rules.get(rid) ?? { ruleId: rid, name: safeText(text2(asset.ruleName ?? obj2(obj2(asset.facts).rule).name)) || "\u672A\u547D\u540D\u89C4\u5219", requirement: text2(asset.ruleType ?? obj2(obj2(asset.facts).rule).ruleType) === "FORBIDDEN" ? "\u5E94\u963B\u65AD" : text2(asset.ruleType) === "REQUIRED" ? "\u5E94\u5141\u8BB8" : "\u89C4\u5219\u8981\u6C42\u5F85\u6838\u5B9E", checks: [], status: "normal", noMatch: true, abnormal: false, realGap: false };
        const guidance2 = buildAdvice("reachability", item, `${rule.name}\uFF08\u89C4\u5219 ${rid}\uFF09`);
        rule.checks.push({ status: s.status, reason: s.reason, message: checkSummary("reachability", item), evidence: obj2(asset), observedAt: text2(asset.observed_at), advice: guidance2.advice, verification: guidance2.verification, executionBoundary: guidance2.executionBoundary, evidenceSummary: guidance2.evidenceSummary });
        if (NO_MATCH.has(s.reason) || s.status === "not_applicable") {
          rule.noMatch = rule.noMatch && (NO_MATCH.has(s.reason) || s.status === "not_applicable");
        } else rule.noMatch = false;
        if (s.status === "abnormal") {
          rule.abnormal = true;
          rule.status = "abnormal";
        } else if (s.status === "failed" || isRealGap("reachability", item)) {
          rule.realGap = true;
          if (rule.status !== "abnormal") rule.status = "unknown";
        }
        rules.set(rid, rule);
        if (isRealGap("reachability", item)) addGap("\u89C4\u5219", rid, `${rule.name}\uFF08\u89C4\u5219 ${rid}\uFF09`, s.message || s.reason || "\u89C4\u5219\u8BFB\u53D6\u6216\u8FDE\u63A5\u8BC1\u636E\u4E0D\u5B8C\u6574", guidance2.advice, guidance2.verification);
        continue;
      }
      const device = ensureDevice(item);
      const guidance = buildAdvice(kindName, item, device.label);
      device.checks.push({ kind: kindName, status: s.status, reason: s.reason, message: checkSummary(kindName, item), evidence: obj2(asset), observedAt: text2(asset.observed_at), advice: guidance.advice, verification: guidance.verification, executionBoundary: guidance.executionBoundary, evidenceSummary: guidance.evidenceSummary });
      if (kindName === "status") {
        device.online = s.online || "unknown";
        if (device.online === "offline") addGroup("offline", item, kindName);
        else if (device.online !== "online") addGroup("soc_unknown", item, kindName);
        if (isRealGap("status", item)) addGap("\u8BBE\u5907", asset.assetId ?? asset.asset_id ?? ipOf(item) ?? nameOf(item), device.label, s.message || "SOC\u72B6\u6001\u8BFB\u53D6\u5931\u8D25\u6216\u672A\u6267\u884C", guidance.advice, guidance.verification);
      } else if (kindName === "baseline") {
        device.baseline = s.reason === "NO_TEMPLATE" ? "NO_TEMPLATE" : s.reason === "NO_DATA" ? "NO_DATA" : s.status;
        if (s.reason === "NO_TEMPLATE") addGroup("no_template", item, kindName);
        else if (s.reason === "NO_DATA") addGroup("no_data", item, kindName);
        else if (isRealGap("baseline", item)) addGap("\u8BBE\u5907", asset.assetId ?? asset.asset_id ?? ipOf(item) ?? nameOf(item), device.label, s.message || "\u57FA\u7EBF\u8BFB\u53D6\u5931\u8D25\u6216\u7ED3\u8BBA\u7F3A\u5931", guidance.advice, guidance.verification);
      } else if (kindName === "vulnerabilities") {
        device.vulnerabilities += findingCount2(item);
        if (device.vulnerabilities > 0) addGroup("vulnerabilities", item, kindName);
        if (isRealGap("vulnerabilities", item)) addGap("\u8BBE\u5907", asset.assetId ?? asset.asset_id ?? ipOf(item) ?? nameOf(item), device.label, s.message || "\u6F0F\u6D1E\u6570\u636E\u8BFB\u53D6\u5931\u8D25\u6216\u672A\u6267\u884C", guidance.advice, guidance.verification);
      } else if (isRealGap(kindName, item)) addGap("\u8BBE\u5907", asset.assetId ?? asset.asset_id ?? ipOf(item) ?? nameOf(item), device.label, s.message || "\u68C0\u67E5\u8BFB\u53D6\u5931\u8D25\u6216\u7ED3\u8BBA\u7F3A\u5931", guidance.advice, guidance.verification);
    }
  }
  for (const rule of rules.values()) {
    if (rule.abnormal) addGroup("interconnect", { ruleName: rule.name, ip: "", hostname: `${rule.name} \xB7 \u89C4\u5219 ${rule.ruleId}` }, "reachability");
  }
  if (missingSections) realGaps.push({ kind: "\u7EF4\u5EA6", label: `${missingSections} \u4E2A\u68C0\u67E5\u7EF4\u5EA6\u672A\u8FD4\u56DE\u660E\u7EC6`, reason: "\u672A\u8FD4\u56DE\u68C0\u67E5\u660E\u7EC6\u6570\u7EC4", advice: "\u8BF7\u6838\u67E5\u7F3A\u5931\u68C0\u67E5\u7EF4\u5EA6\u7684\u8BFB\u53D6\u6761\u4EF6\u540E\u91CD\u8BD5\u3002", verification: "\u53D6\u5F97\u5B8C\u6574\u68C0\u67E5\u660E\u7EC6\u6216\u5177\u4F53\u5931\u8D25\u539F\u56E0\uFF1B\u4E0D\u80FD\u7528\u7A7A\u7ED3\u679C\u66FF\u4EE3\u3002" });
  for (const gap of realGaps) groups.get("real_gap").push({ key: `gap:${gap.kind}:${gap.label}`, label: gap.label, item: { hostname: gap.label, ip: "" } });
  const noMatchRules = [...rules.values()].filter((rule) => rule.noMatch).length;
  const groupAdvice = (key) => {
    const first = groups.get(key)[0];
    if (key === "offline") return "\u6309A1\u6838\u5BF9\u8D44\u4EA7\u8EAB\u4EFD\u3001\u7EF4\u62A4\u8BA1\u5212\u548C\u79BB\u7EBF\uFF0F\u5FC3\u8DF3\u65F6\u95F4\uFF1B\u5730\u5740\u65E0\u6548\u65F6\u5148\u6838\u5B9E\u771F\u5B9E\u5730\u5740\u3002";
    if (key === "soc_unknown") return buildAdvice("status", first?.item).advice;
    if (key === "no_template" || key === "no_data") return buildAdvice("baseline", first?.item).advice;
    if (key === "vulnerabilities") return "A2\uFF1A\u6838\u5B9E\u672C\u673A\u8F6F\u4EF6\u3001\u7248\u672C\u4E0E\u90E8\u7F72\u65B9\u5F0F\uFF0C\u9010\u9879\u590D\u6838\u5386\u53F2\u6F0F\u6D1E\u9002\u7528\u6027\u3002";
    if (key === "interconnect") return first ? "A4\uFF1A\u6838\u5BF9\u89C4\u5219\u8981\u6C42\u3001\u6E90\u76EE\u7684\u670D\u52A1\u53CA\u5B9E\u9645\u8DEF\u5F84\uFF0F\u7B56\u7565\u8BC1\u636E\u3002" : noMatchRules ? "\u5F53\u524D\u8303\u56F4\u65E0\u9002\u7528\u68C0\u67E5\u5BF9\uFF1B\u65E0\u9700\u4FEE\u6539\u89C4\u5219\u6216\u8865\u5145\u56FE\u5C42\uFF0C\u5982\u9700\u7EE7\u7EED\u6838\u67E5\u8BF7\u63D0\u4F9B\u9002\u7528\u5BF9\u8C61/\u8303\u56F4\u3002" : "\u672C\u6B21\u65E0\u89C4\u5219\u5F02\u5E38\u3002";
    if (key === "real_gap") return realGaps[0]?.advice || "\u6838\u5BF9\u5177\u4F53\u8BFB\u53D6\u5931\u8D25\u3001\u672A\u6267\u884C\u6216\u7F3A\u5931\u8BC1\u636E\u3002";
    return "";
  };
  const groupVerification = (key) => {
    const first = groups.get(key)[0];
    if (key === "offline") return "\u53D6\u5F97\u65B0\u7684\u5728\u7EBF\u548C\u6301\u7EED\u91C7\u96C6\u8BB0\u5F55\uFF0C\u53D7\u5F71\u54CD\u4E1A\u52A1\u590D\u6D4B\u901A\u8FC7\u3002";
    if (key === "soc_unknown") return buildAdvice("status", first?.item).verification;
    if (key === "no_template" || key === "no_data") return buildAdvice("baseline", first?.item).verification;
    if (key === "vulnerabilities") return "\u5B8C\u6210\u9010\u6761\u590D\u6838\u5E76\u53D6\u5F97\u5904\u7F6E\u6216\u63A5\u53D7\u98CE\u9669\u8BB0\u5F55\uFF1B\u672C\u6B21\u672A\u6267\u884C\u626B\u63CF\u6216\u4FEE\u590D\u3002";
    if (key === "interconnect") return first ? "\u5E94\u5141\u8BB8\u7684\u4E1A\u52A1\u53EF\u7528\uFF0C\u5E94\u963B\u65AD\u7684\u8BBF\u95EE\u88AB\u963B\u65AD\u3002" : "\u65B0\u589E\u5BF9\u8C61\u6216\u8303\u56F4\u53D8\u5316\u65F6\u91CD\u65B0\u5339\u914D\u3002";
    if (key === "real_gap") return realGaps[0]?.verification || "\u5728\u6388\u6743\u8303\u56F4\u5185\u91CD\u8BD5\u540E\u53D6\u5F97\u660E\u786E\u6210\u529F\u7ED3\u679C\u6216\u5177\u4F53\u62D2\u7EDD\u539F\u56E0\uFF1B\u4E0D\u80FD\u7528\u7A7A\u7ED3\u679C\u6216\u6B63\u5E38\u7ED3\u8BBA\u66FF\u4EE3\u3002";
    return "";
  };
  const groupDefinitions = [
    ["offline", "\u8BBE\u5907\u79BB\u7EBF", "danger"],
    ["soc_unknown", "SOC\u672A\u91C7\u96C6\u5230\u72B6\u6001\u6570\u636E", "warning"],
    ["no_template", "\u8BBE\u5907\u672A\u7ED1\u5B9A\u57FA\u7EBF\u6A21\u677F", "warning"],
    ["no_data", "SOC\u672A\u91C7\u96C6\u5230\u57FA\u7EBF\u6570\u636E", "warning"],
    ["vulnerabilities", "\u5386\u53F2\u6F0F\u6D1E\u5F85\u590D\u6838", "warning"],
    ["interconnect", "\u4E92\u8054\u89C4\u5219\u5F02\u5E38", "danger"],
    ["real_gap", "\u771F\u5B9E\u6267\u884C\u7F3A\u53E3", "danger"]
  ].map(([key, title, tone]) => ({ key, title, tone, advice: groupAdvice(key), verification: groupVerification(key), count: groups.get(key).length, items: groups.get(key) }));
  const realGapCount = realGaps.length;
  const counts = {
    devices: devices.size || scopeCount || 0,
    scopeCount,
    offline: groups.get("offline").length,
    socUnknown: groups.get("soc_unknown").length,
    noTemplate: groups.get("no_template").length,
    noData: groups.get("no_data").length,
    vulnerabilities: [...devices.values()].reduce((sum, d) => sum + d.vulnerabilities, 0),
    vulnerabilityDevices: groups.get("vulnerabilities").length,
    rules: rules.size,
    abnormalRules: [...rules.values()].filter((r) => r.abnormal).length,
    noMatchRules: [...rules.values()].filter((r) => r.noMatch).length,
    realGapCount
  };
  const statusText2 = codeLabel(raw.status) || "\u672A\u63D0\u4F9B";
  const events = {
    schema: "inspection-report-event/v1",
    runId,
    actions: ["view_problems", "view_devices", "view_rules", "view_vulnerabilities", "show_markdown", "download_report", "follow_up"]
  };
  return {
    schema: "inspection-report-card/v1",
    runId,
    kind,
    script,
    execution: { status: text2(raw.status), statusText: statusText2, complete: raw.complete !== false && text2(raw.status) === "completed" },
    counts,
    groups: groupDefinitions,
    devices: [...devices.values()],
    rules: [...rules.values()],
    realGaps,
    events,
    initial: { evidenceVisible: false, deviceRows: 0, rawJsonVisible: false, showGroups: true, showActions: true }
  };
}

// ../business-agents/agents/security-operations-expert/dsh/managed/business-html.mjs
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
function readBusinessTemplate(relative) {
  const root = process.env.STANDALONE_ROOT;
  const local = import.meta.url.startsWith("file:") ? dirname(fileURLToPath(import.meta.url)) : null;
  const workspaces = [
    ...root ? [resolve(root, "assets/workspace"), resolve(root, "dsh/workspace")] : [],
    "/work/harness/workspace",
    ...local ? [resolve(local, "../workspace")] : []
  ];
  for (const workspace of new Set(workspaces)) {
    try {
      return readFileSync(resolve(workspace, relative), "utf8");
    } catch (error) {
      if (!["ENOENT", "ENOTDIR"].includes(error.code)) throw error;
    }
  }
  throw new Error("\u4E1A\u52A1\u56FA\u5B9A\u6A21\u677F\u672A\u88C5\u8F7D\uFF0C\u8BF7\u6838\u5BF9\u5DE5\u4F5C\u533A\u6302\u8F7D\u8DEF\u5F84");
}
function injectJsonData(template, placeholder, data) {
  const marker = placeholder.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const island = new RegExp(`(<script\\b(?=[^>]*\\btype=["']application/json["'])[^>]*>\\s*)${marker}(\\s*</script>)`, "gi");
  if ([...template.matchAll(island)].length !== 1) throw new Error("\u56FA\u5B9A\u6A21\u677F\u6570\u636E\u5165\u53E3\u65E0\u6548");
  const json2 = JSON.stringify(data).replace(/[<>&\u2028\u2029]/g, (c) => ({
    "<": "\\u003c",
    ">": "\\u003e",
    "&": "\\u0026",
    "\u2028": "\\u2028",
    "\u2029": "\\u2029"
  })[c]);
  return template.replace(island, (_match, opening, closing) => opening + json2 + closing);
}

// ../business-agents/agents/security-operations-expert/dsh/managed/inspection-report-card/template.mjs
var templateRelative = ".agents/skills/security-inspection/assets/security-inspection.html";
function readTemplate() {
  return readBusinessTemplate(templateRelative);
}
function renderInspectionDocument(data, { mode = "chat" } = {}) {
  if (!data || !["routine", "deep"].includes(data.kind) || typeof data.run_id !== "string" || !data.run_id || !data.checks || typeof data.checks !== "object" || Array.isArray(data.checks)) throw new Error("\u7F3A\u5C11\u672CRun\u5B8C\u6574\u5DE1\u68C0\u6570\u636E");
  const template = readTemplate();
  const placeholder = "__SECURITY_INSPECTION_DATA__";
  if (template.split(placeholder).length !== 2) throw new Error("\u5DE1\u68C0\u56FA\u5B9A\u6A21\u677F\u6570\u636E\u5165\u53E3\u65E0\u6548");
  const json2 = JSON.stringify({ data, mode }).replace(/[<>&\u2028\u2029]/g, (c) => ({ "<": "\\u003c", ">": "\\u003e", "&": "\\u0026", "\u2028": "\\u2028", "\u2029": "\\u2029" })[c]);
  if (Buffer.byteLength(json2) > 24 * 1024 * 1024) throw new Error("\u5DE1\u68C0\u5B8C\u6574\u5C55\u793A\u6570\u636E\u8D85\u8FC724MiB\uFF0C\u672A\u622A\u65AD\u4EA4\u4ED8");
  return injectJsonData(template, placeholder, { data, mode });
}

// ../business-agents/agents/security-operations-expert/dsh/managed/inspection-report-card/presentation.mjs
var escape2 = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
var plain = (value) => String(value ?? "").replace(/按\s*A[1-4]\s*[：:]?\s*/g, "").replace(/\bA[1-4][：:]\s*/g, "");
function renderInspectionChat(result) {
  if (["routine", "deep"].includes(result?.kind)) return renderInspectionDocument(result);
  const model = buildInspectionCard(result), counts = model.counts;
  const baseline = result.checks?.baseline?.items?.filter((item) => item.status === "abnormal") ?? [];
  const baselineAdvice = baseline.length ? buildAdvice("baseline", baseline[0]) : {};
  const available = [...model.groups, { key: "baseline_abnormal", title: "\u57FA\u7EBF\u4E0D\u8FBE\u6807", count: baseline.length, ...baselineAdvice }];
  const groups = ["real_gap", "offline", "baseline_abnormal", "vulnerabilities", "interconnect", "no_template", "no_data", "soc_unknown"].map((key) => available.find((g) => g.key === key)).filter((g) => g?.count > 0).slice(0, 3);
  const vulnerability = result.checks?.vulnerabilities;
  const emptyVulnerabilities = vulnerability?.complete === true && vulnerability.items?.length > 0 && vulnerability.items.every((item) => item.status === "normal") && counts.vulnerabilities === 0;
  const vulnerabilityText = !["deep", "vulnerabilities"].includes(result.kind) ? "\u672C\u6B21\u672A\u5305\u542B\u6F0F\u6D1E\u68C0\u67E5" : emptyVulnerabilities ? "\u5DF2\u6709\u6F0F\u6D1E\u8BB0\u5F55\u5B8C\u6574\u8BFB\u53D6\uFF1A\u6CA1\u6709\u6F0F\u6D1E\uFF08\u4EC5\u8BFB\u5DF2\u6709 SOC \u8BB0\u5F55\uFF09" : `\u5DF2\u6709\u6F0F\u6D1E\u89C2\u6D4B ${counts.vulnerabilities} \u6761\uFF1B\u8BFB\u53D6\u5931\u8D25\u6216\u672A\u77E5\u9879\u4FDD\u7559\u5728\u660E\u7EC6`;
  const state2 = result.execution_status === "completed" ? "\u6267\u884C\u5DF2\u5B8C\u6210" : "\u6267\u884C\u72B6\u6001\u5F85\u6838\u5B9E";
  const business = result.complete === false ? "\u68C0\u67E5\u4E0D\u5B8C\u6574" : "\u68C0\u67E5\u7ED3\u679C\u5DF2\u5B8C\u6574\u53D6\u5F97";
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{margin:0;color:var(--dsw-alias-text-primary,#253345);background:var(--dsw-alias-bg-primary,#fff);font:14px/1.65 system-ui,sans-serif}main{padding:14px 16px}h2{font-size:17px;margin:0 0 8px}h3{font-size:14px;margin:12px 0 5px}p{margin:6px 0;overflow-wrap:anywhere}.state{font-weight:600}.muted{color:var(--dsw-alias-text-secondary,#536477)}details{border-top:1px solid #dce3ec;margin-top:9px;padding-top:8px}summary{cursor:pointer;font-weight:600;min-height:24px}code{overflow-wrap:anywhere}ul{margin:6px 0;padding-left:20px}</style></head><body><main data-run-id="${escape2(model.runId)}">
<h2>\u5DE1\u68C0\u6982\u89C8\uFF0830 \u79D2\u901F\u8BFB\uFF09</h2><p class="state">${state2} \xB7 ${business} \xB7 ${counts.scopeCount ?? counts.devices} \u53F0\u8BBE\u5907 \xB7 \u771F\u5B9E\u6267\u884C\u7F3A\u53E3 ${counts.realGapCount} \u9879</p>
<p>\u79BB\u7EBF ${counts.offline} \u53F0\uFF1B\u672A\u91C7\u96C6\u72B6\u6001 ${counts.socUnknown} \u53F0\uFF1B\u672A\u7ED1\u5B9A\u6A21\u677F ${counts.noTemplate} \u53F0\uFF1B\u672A\u91C7\u96C6\u57FA\u7EBF ${counts.noData} \u53F0\uFF1B\u65E0\u9002\u7528\u89C4\u5219 ${counts.noMatchRules} \u6761\u3002</p><p>${vulnerabilityText}</p>
${groups.length ? "<h3>\u91CD\u70B9\u5EFA\u8BAE\uFF08\u5C1A\u672A\u6267\u884C\uFF09</h3>" + groups.map((g) => `<p><strong>${escape2(g.title)} ${g.count} \u9879\uFF1A</strong>${escape2(plain(g.advice))}</p>`).join("") : "<p>\u5F53\u524D\u672A\u53D6\u5F97\u9700\u8981\u5904\u7406\u7684\u5F02\u5E38\uFF1B\u5B8C\u6574\u7ED3\u8BBA\u53CA\u9002\u7528\u8303\u56F4\u89C1\u62A5\u544A\u3002</p>"}
<details><summary>\u67E5\u770B\u9A8C\u8BC1\u6807\u51C6\u4E0E\u8BC1\u636E\u7F3A\u53E3</summary>${groups.map((g) => `<p><strong>${escape2(g.title)}\uFF1A</strong>${escape2(plain(g.verification))}</p>`).join("")}<p>${escape2(EXECUTION_BOUNDARY)}</p></details>
<details><summary>\u67E5\u770B\u8303\u56F4\u4E0E\u7EDF\u8BA1\u53E3\u5F84</summary><p>${result.scope?.requested?.all ? "\u5168\u90E8\u7EB3\u7BA1\u8D44\u4EA7" : "\u672C\u6B21\u51BB\u7ED3\u7B5B\u9009\u8303\u56F4"}\uFF0C${counts.scopeCount ?? counts.devices} \u53F0\uFF1B\u51BB\u7ED3\u65F6\u95F4 ${escape2(result.scope?.frozen_at ?? "\u672A\u63D0\u4F9B")}\u3002</p><p>\u672A\u7ED1\u5B9A\u6A21\u677F\u3001\u672A\u91C7\u96C6\u548C\u5B8C\u6574\u65E0\u9002\u7528\u68C0\u67E5\u5BF9\u662F\u5DF2\u53D6\u5F97\u7684\u72B6\u6001\uFF0C\u4E0D\u8BA1\u6B63\u5E38\u6216\u901A\u8FC7\uFF0C\u4E5F\u4E0D\u8BA1\u771F\u5B9E\u6267\u884C\u7F3A\u53E3\u3002\u5B9E\u9645\u8BFB\u53D6\u5931\u8D25\u3001\u672A\u6267\u884C\u3001\u4E3B\u4F53\u51B2\u7A81\u6216\u5FC5\u9700\u8BC1\u636E\u7F3A\u5931\u624D\u8BA1\u7F3A\u53E3\u3002</p></details>
<details><summary>\u67E5\u770B\u62A5\u544A\u6765\u6E90</summary><p>\u8FD0\u884C\uFF1A<code>${escape2(model.runId)}</code></p><p>\u5728\u5F53\u524D\u5BF9\u8BDD\u7EE7\u7EED\u67E5\u770B\u8BBE\u5907\u3001\u89C4\u5219\u6216\u8BC1\u636E\u660E\u7EC6\uFF1B\u539F HTML \u4F7F\u7528\u672C\u6761\u56DE\u7B54\u7684\u539F\u751F\u6587\u4EF6\u5165\u53E3\u9884\u89C8\u6216\u4E0B\u8F7D\u3002\u6253\u5370\u4F4D\u4E8E\u539F\u62A5\u544A\u5185\uFF0C\u5747\u6CBF\u7528\u672C\u6B21\u8FD0\u884C\u3002</p></details>
</main></body></html>`;
}

// ../business-agents/agents/security-operations-expert/dsh/managed/device-status-runtime.mjs
import { createHash as createHash2 } from "node:crypto";
var escape3 = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
var json = (v) => JSON.stringify(v, null, 2);
var sha = (v) => createHash2("sha256").update(JSON.stringify(v)).digest("hex");
var state = (row) => ["online", "offline", "unknown"].includes(row.online) ? row.online : "missing";
var label2 = { online: "\u5728\u7EBF", offline: "\u79BB\u7EBF", unknown: "SOC\u672A\u91C7\u96C6\u5230\u72B6\u6001\u6570\u636E", missing: "\u672A\u8FD4\u56DE\u72B6\u6001", failed: "\u8BFB\u53D6\u5931\u8D25" };
var observed = (row) => row.stateEvaluatedAt ?? row.stateEvidence?.evaluatedAt ?? null;
function facts(row) {
  const keys = ["assetId", "hostAssetId", "hostname", "ip", "online", "onlineBasis", "stateEvaluatedAt", "lastSeenAt", "lastProbeAt", "probeState", "source", "stateEvidence"];
  return Object.fromEntries(keys.filter((k) => Object.hasOwn(row, k)).map((k) => [k, row[k]]));
}
function assetPage(result) {
  if (result.isError) throw Error("SOC\u8BBE\u5907\u72B6\u6001\u9875\u8BFB\u53D6\u5931\u8D25");
  let value = result.value ?? result;
  if (value.structuredContent) value = value.structuredContent;
  if (Array.isArray(value.content)) value = JSON.parse(value.content.filter((p) => p.type === "text").map((p) => p.text).join(""));
  if (value.ok === false || value.isError || value.code !== void 0 && String(value.code) !== "200") throw Error("SOC\u8BBE\u5907\u72B6\u6001\u67E5\u8BE2\u8FD4\u56DE\u5931\u8D25");
  if (value.ok === true && value.result) value = value.result;
  if (value.data && !value.rows) value = value.data;
  if (!Array.isArray(value.rows) || !Number.isSafeInteger(value.total) || value.total < 0) throw Error("SOC\u8BBE\u5907\u76EE\u5F55\u672A\u8FD4\u56DE\u6709\u6548\u5206\u9875");
  return value;
}
async function binding(ctx, agent) {
  const group = "soc-readonly", current = ctx.mcpSessionManager.currentGroup(group, 2);
  const catalog = await ctx.mcpSessionManager.listGroupTools(group, 2);
  const target = catalog?._meta?.["io.deepseek.dsh/mcp-group-target"];
  if (!current?.targetDigest || target?.version !== 2 || target.digest !== current.targetDigest) throw Error("\u8BBE\u5907\u72B6\u6001\u67E5\u8BE2\u76EE\u5F55\u6765\u6E90\u4E0D\u4E00\u81F4");
  const tool = catalog.tools?.find((t) => {
    const o = t?._meta?.["io.deepseek.dsh/mcp-group-tool"];
    return o?.kind === "tool" && o.serverId === "ai-soc-master" && o.sourceName === "list_soc_asset";
  });
  const name2 = tool && `mcp__${group}__${tool.name}`;
  if (!name2 || !ctx.tools.get(name2, agent)) throw Error("\u5F53\u524D\u6CA1\u6709\u53D7\u4FE1SOC\u8BBE\u5907\u72B6\u6001\u53EA\u8BFB\u5165\u53E3");
  const assertCurrent = () => {
    if (ctx.mcpSessionManager.currentGroup(group, 2)?.targetDigest !== current.targetDigest) throw Error("\u8BBE\u5907\u72B6\u6001\u67E5\u8BE2\u6765\u6E90\u5DF2\u53D8\u5316");
  };
  assertCurrent();
  return { name: name2, assertCurrent };
}
function renderDeviceStatus(result) {
  const { rows, counts, total, listed, unread, pages, errors } = result;
  const metric = (name2, n) => `<div><strong>${n}</strong><span>${name2}</span></div>`;
  const records = rows.map((row) => `<tr data-asset-id="${escape3(row.assetId)}" data-online="${state(row)}"><td><strong>${escape3(row.hostname || "\u672A\u547D\u540D\u8BBE\u5907")}</strong>${row.hostAssetId != null ? `<small>\u5BBF\u4E3B\u8D44\u4EA7 ${escape3(row.hostAssetId)}</small>` : ""}</td><td>${escape3(row.ip || "\u672A\u8FD4\u56DEIP")}<small>\u8D44\u4EA7 ${escape3(row.assetId)}</small></td><td><span class="status ${state(row)}">${label2[state(row)]}</span></td><td><details><summary>\u72B6\u6001\u8BC1\u636E</summary><dl><dt>SOC\u539F\u72B6\u6001</dt><dd>${escape3(row.online ?? "\u672A\u8FD4\u56DE")}</dd><dt>\u89C2\u6D4B\u65F6\u95F4</dt><dd>${escape3(observed(row) ?? "\u672A\u8FD4\u56DE")}</dd><dt>\u6765\u6E90</dt><dd>SOC\u8D44\u4EA7\u72B6\u6001 \xB7 list_soc_asset</dd></dl><pre>${escape3(json(facts(row)))}</pre></details></td></tr>`).join("");
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
*{box-sizing:border-box}body{margin:0;color:var(--dsw-alias-label-primary,#263344);background:var(--dsw-alias-bg-base,#fff);font:14px/1.65 system-ui,sans-serif}main{padding:18px}h2{font-size:19px;margin:0 0 5px}p{margin:7px 0}header{border-bottom:1px solid #dce4ed;padding-bottom:12px}.muted,small,dt{color:var(--dsw-alias-label-secondary,#627184)}.metrics{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;margin:16px 0}.metrics div{border:1px solid #dce4ed;border-radius:8px;padding:10px}.metrics strong,.metrics span,small{display:block}.metrics strong{font-size:23px}.metrics span{font-size:12px}section.advice{padding:10px 13px;border-left:3px solid #7c9abb;background:#f3f7fb;margin-bottom:15px}details{border-top:1px solid #dce4ed;margin-top:10px}summary{padding:12px 0;cursor:pointer;font-weight:600;min-height:44px}summary:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid #2868b0;outline-offset:2px}.filters{display:flex;gap:8px;margin:0 0 10px}input,select{font:inherit;padding:8px;border:1px solid #bdcbd9;border-radius:5px;min-width:0}input{flex:1}.device-scroll{max-height:520px;overflow:auto}table{border-collapse:collapse;width:100%;table-layout:fixed}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #e2e8ef;padding:9px 6px;overflow-wrap:anywhere}th{font-size:12px;color:#627184}th:nth-child(1){width:26%}th:nth-child(2){width:28%}th:nth-child(3){width:19%}th:nth-child(4){width:27%}.status{font-weight:600}.offline{color:#a63138}.online{color:#285b4b}.unknown,.missing{color:#80631e}td details{margin:0;border:0}td summary{padding:0;min-height:30px}dl{margin:7px 0}dd{margin:0 0 7px;overflow-wrap:anywhere}pre{font:11px/1.5 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0;background:#f5f7fa;padding:8px}footer{font-size:12px;color:#627184;margin-top:12px}@media(max-width:480px){main{padding:12px}.metrics{grid-template-columns:repeat(3,minmax(0,1fr))}.metrics div{padding:8px}td,th{padding:8px 3px}body{font-size:13px}.filters{flex-wrap:wrap}.filters input{flex-basis:100%}}@media print{.device-scroll{max-height:none;overflow:visible}.filters{display:none}details>*,details:not([open])>*{display:block!important}tr{break-inside:avoid}}
</style></head><body><main data-inspection-kind="status"><header><h2>\u8BBE\u5907\u72B6\u6001\u5DE1\u68C0\u7ED3\u679C</h2><p>${result.status === "completed" ? `\u5DF2\u5B8C\u6574\u8BFB\u53D6 ${listed} \u53F0\u8BBE\u5907` : `\u90E8\u5206\u7ED3\u679C\uFF1A\u5DF2\u8BFB\u53D6 ${listed} / ${total ?? "\u672A\u77E5"} \u53F0\u8BBE\u5907`} \xB7 \u4EC5\u8BFB\u53D6\u5DF2\u6709SOC\u72B6\u6001</p></header><section class="metrics" aria-label="\u72B6\u6001\u6C47\u603B">${metric("\u8BBE\u5907\u603B\u6570", total ?? "\u672A\u77E5")}${metric("\u5728\u7EBF", counts.online)}${metric("\u79BB\u7EBF", counts.offline)}${metric("\u672A\u91C7\u96C6 / \u672A\u8FD4\u56DE", counts.unknown + counts.missing)}${metric("\u8BFB\u53D6\u5931\u8D25 / \u672A\u8BFB\u53D6", counts.failed + unread)}</section>${counts.offline ? `<section class="advice" aria-label="\u91CD\u70B9\u5EFA\u8BAE"><strong>${counts.offline} \u53F0\u79BB\u7EBF\u8BBE\u5907\u5F85\u6838\u5BF9</strong><p>\u8BF7\u6838\u5BF9\u5BF9\u5E94\u8BBE\u5907\u7684SOC\u72B6\u6001\u3001\u6700\u8FD1\u89C2\u6D4B\u548C\u7EF4\u62A4\u8BB0\u5F55\uFF1B\u672C\u6B21\u672A\u6267\u884C\u63A2\u6D4B\u6216\u4FEE\u590D\u3002</p></section>` : ""}${errors.length ? `<p>${errors.map(escape3).join("\uFF1B")}</p>` : ""}<details id="status-devices"><summary>\u67E5\u770B\u5168\u90E8\u8BBE\u5907\u7ED3\u679C\uFF08${listed}\u53F0\uFF09</summary><div class="filters"><input id="status-search" aria-label="\u6309\u8BBE\u5907\u540D\u79F0\u3001IP\u6216\u8D44\u4EA7ID\u7B5B\u9009" placeholder="\u641C\u7D22\u8BBE\u5907\u540D\u79F0\u3001IP\u6216\u8D44\u4EA7ID"><select id="status-filter" aria-label="\u6309\u8BBE\u5907\u72B6\u6001\u7B5B\u9009"><option value="all">\u5168\u90E8\u72B6\u6001</option>${Object.entries(label2).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select></div><p id="status-filter-count" class="muted">\u663E\u793A ${listed} / ${listed} \u53F0</p><div class="device-scroll"><table><thead><tr><th>\u8BBE\u5907</th><th>IP / \u8D44\u4EA7ID</th><th>\u72B6\u6001</th><th>\u8BC1\u636E</th></tr></thead><tbody>${records}</tbody></table></div></details><details id="status-source"><summary>\u8303\u56F4\u4E0E\u6765\u6E90</summary><p>\u5168\u90E8\u7EB3\u7BA1\u8D44\u4EA7\uFF1B\u5DF2\u8BFB\u53D6 ${pages.length} \u9875\uFF0C\u53BB\u91CD ${listed} \u53F0${unread ? `\uFF0C\u5C1A\u672A\u8BFB\u53D6 ${unread} \u53F0` : ""}\u3002\u89C2\u6D4B\u65F6\u95F4\u4FDD\u7559SOC\u539F\u503C\uFF1B\u672A\u9644\u65F6\u533A\u7684\u503C\u4E0D\u81EA\u884C\u6362\u7B97\u3002</p><p>\u6765\u6E90\uFF1ASOC\u53EA\u8BFB\u8D44\u4EA7\u72B6\u6001\u67E5\u8BE2\u3002\u6E90\u5206\u9875SHA-256\u4F9B\u6838\u5BF9\uFF1A</p><pre>${escape3(json(pages))}</pre></details><footer>\u672C\u6B21\u672A\u6267\u884C\u626B\u63CF\u3001\u4FEE\u590D\u3001\u914D\u7F6E\u53D8\u66F4\u6216\u5904\u7F6E\uFF1B\u5B8C\u6574\u8BBE\u5907\u7ED3\u679C\u4E0E\u8BC1\u636E\u5747\u5728\u672C\u6761\u56DE\u590D\u5185\u3002</footer></main><script>const rows=[...document.querySelectorAll('[data-asset-id]')],search=document.getElementById('status-search'),filter=document.getElementById('status-filter');function apply(){const q=search.value.trim().toLowerCase();let n=0;for(const r of rows){r.hidden=!(filter.value==='all'||r.dataset.online===filter.value)||!r.textContent.toLowerCase().includes(q);if(!r.hidden)n++;else r.querySelectorAll('details').forEach(d=>d.open=false)}document.getElementById('status-filter-count').textContent='\u663E\u793A '+n+' / '+rows.length+' \u53F0'}search.addEventListener('input',apply);filter.addEventListener('change',apply);</script></body></html>`;
}
function registerDeviceStatus(ctx) {
  const cache = /* @__PURE__ */ new WeakMap();
  ctx.tools.register({
    name: "inspect_device_status",
    description: "\u4E00\u6B21\u8BFB\u53D6\u5168\u90E8\u7EB3\u7BA1\u8BBE\u5907\u7684\u5DF2\u6709SOC\u72B6\u6001\uFF0C\u7A0B\u5E8F\u5B8C\u6574\u5206\u9875\u3001\u8BA1\u6570\u5E76\u76F4\u63A5\u5728\u56DE\u590D\u4E2D\u5C55\u793A\u53EF\u5C55\u5F00\u7684\u8BBE\u5907\u72B6\u6001\u9762\u677F\u3002\u4EC5\u7528\u4E8E\u672A\u6307\u5B9A\u8303\u56F4\u6216\u660E\u786E\u5168\u90E8\u8D44\u4EA7\u7684\u8BBE\u5907\u72B6\u6001\u5DE1\u68C0\uFF1B\u4E0D\u8FD0\u884C\u5E38\u89C4/\u6DF1\u5EA6\u3001\u57FA\u7EBF\u3001\u6F0F\u6D1E\u6216\u53EF\u8FBE\u6027\u7EC4\u5408\uFF0C\u4E0D\u626B\u63CF\u6216\u5904\u7F6E\u3002\u4E0D\u9700\u518D\u8C03\u7528show_ui\u6216\u624B\u5DE5\u91CD\u5199HTML\u3002",
    parameters: { type: "object", properties: {}, additionalProperties: false },
    isConcurrencySafe: () => false,
    output: { schema: { type: "object" }, render: (_args, v) => [{ type: "text", text: json({ status: v.status, total: v.total, listed: v.listed, counts: v.counts, unread: v.unread, message: "\u8BBE\u5907\u72B6\u6001\u5B8C\u6574\u9762\u677F\u5DF2\u7531dsh-ui-html\u5C55\u793A\u5728\u672C\u6761\u56DE\u590D\u4E2D\uFF1B\u65E0\u9700\u8F6C\u6284HTML\u6216\u518D\u8C03\u7528show_ui\u3002" }) }], presentationMeta: (_args, v) => ({ v: 1, status: "static", html: renderDeviceStatus(v), title: "\u8BBE\u5907\u72B6\u6001\u5DE1\u68C0\u7ED3\u679C", description: "\u5C55\u5F00\u67E5\u770B\u672C\u6B21\u5168\u90E8\u8BBE\u5907\u53CA\u9010\u8BBE\u5907SOC\u72B6\u6001\u8BC1\u636E\u3002", waitForInteraction: false, deviceStatus: v }) },
    async execute(args, exec) {
      if (!args || Object.keys(args).length) throw Error("\u8BBE\u5907\u72B6\u6001\u5B8C\u6574\u9762\u677F\u4EC5\u63A5\u53D7\u9ED8\u8BA4\u5168\u90E8\u7EB3\u7BA1\u8303\u56F4");
      const agent = exec.agent, session = agent?.session;
      if (!agent?.id || session?.id !== agent.id || (session.header?.delegationDepth ?? 0) !== 0) throw Error("\u8BBE\u5907\u72B6\u6001\u9762\u677F\u4EC5\u4F9B\u771F\u5B9E\u4E3B\u4F1A\u8BDD\u4F7F\u7528");
      const request = session.snapshotEvents().findLast((e) => e.type === "user/message" && e.data?.source?.kind === "user");
      if (!request?.data?.id) throw Error("\u7F3A\u5C11\u771F\u5B9E\u8BBE\u5907\u72B6\u6001\u8BF7\u6C42");
      if (cache.get(agent)?.messageId === request.data.id) return cache.get(agent).promise;
      const promise = (async () => {
        const tool = await binding(ctx, agent), rows = /* @__PURE__ */ new Map(), pages = [], errors = [];
        let total = null;
        for (let pageNum = 1; pageNum <= 100; pageNum++) {
          try {
            tool.assertCurrent();
            exec.signal?.throwIfAborted();
            const response = await ctx.tools.execute({ name: tool.name, arguments: { pageNum, pageSize: 100 }, callId: `${exec.callId}:assets:${pageNum}`, rootCallId: exec.rootCallId, parent: exec.token, agent, signal: exec.signal });
            for (const context of response.additionalContexts ?? []) exec.deferContext?.(context);
            exec.signal?.throwIfAborted();
            const page = assetPage(response);
            if (total === null) total = page.total;
            if (page.total !== total) errors.push("\u8BBE\u5907\u8303\u56F4\u5728\u5206\u9875\u8BFB\u53D6\u671F\u95F4\u53D1\u751F\u53D8\u5316");
            pages.push({ pageNum, count: page.rows.length, total: page.total, sha256: sha(page.rows) });
            for (const row of page.rows) {
              if (!row || !Number.isSafeInteger(row.assetId) || row.assetId <= 0) throw Error("\u8BBE\u5907\u76EE\u5F55\u5305\u542B\u65E0\u6CD5\u6838\u9A8C\u7684\u8D44\u4EA7\u8EAB\u4EFD");
              rows.set(String(row.assetId), facts(row));
            }
            if (pageNum * 100 >= page.total || page.rows.length === 0) break;
          } catch (error) {
            exec.signal?.throwIfAborted();
            errors.push(`\u7B2C${pageNum}\u9875\u8BFB\u53D6\u5931\u8D25\uFF1A${error.message}`);
            break;
          }
        }
        tool.assertCurrent();
        const listed = rows.size, unread = total === null ? 0 : Math.max(0, total - listed);
        if (total !== null && listed !== total && !errors.length) errors.push("\u5206\u9875\u7ED3\u679C\u4E0E\u76EE\u5F55\u603B\u6570\u4E0D\u4E00\u81F4");
        const values = [...rows.values()], counts = { online: 0, offline: 0, unknown: 0, missing: 0, failed: 0 };
        for (const row of values) counts[state(row)]++;
        return { status: errors.length || unread || total === null ? "partial" : "completed", total, listed, unread, counts, rows: values, pages, errors, source: { group: "soc-readonly", server: "ai-soc-master", tool: "list_soc_asset", sessionId: agent.id, userMessageId: request.data.id } };
      })();
      cache.set(agent, { messageId: request.data.id, promise });
      return promise;
    }
  });
}

// ../business-agents/agents/security-operations-expert/dsh/managed/security-report-runtime.ts
var name = "security-report-runtime";
var inject = ["tools", "attachments", "sessionQuery", "mcpSessionManager"];
var record = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
async function inspectionBindings(ctx, agent) {
  const group = "inspection-compositions";
  const names = ["inspection_status", "inspection_baseline", "inspection_vulnerabilities", "inspection_reachability", "inspection_routine", "inspection_deep", "get_composition_run", "get_composition_artifact"];
  const bound = /* @__PURE__ */ new Map();
  for (const raw of names) {
    const actual = ctx.mcpSessionManager.resolveTool(group, raw);
    if (actual && ctx.tools.get(actual, agent)) bound.set(raw, actual);
  }
  let assertCurrent = () => {
  };
  if (bound.size !== names.length && ctx.mcpSessionManager.listGroupTools && ctx.mcpSessionManager.currentGroup) {
    const current = ctx.mcpSessionManager.currentGroup(group, 2);
    if (current?.targetDigest) {
      const catalog = await ctx.mcpSessionManager.listGroupTools(group, 2);
      const target = catalog?._meta?.["io.deepseek.dsh/mcp-group-target"];
      assertCurrent = () => {
        if (ctx.mcpSessionManager.currentGroup(group, 2)?.targetDigest !== current.targetDigest) throw new Error("\u5DE1\u68C0\u5206\u7EC4\u6765\u6E90\u5DF2\u53D8\u5316\uFF0C\u672A\u5BFC\u51FA\u62A5\u544A");
      };
      assertCurrent();
      if (target?.version !== 2 || target.digest !== current.targetDigest) throw new Error("\u5DE1\u68C0\u76EE\u5F55\u4E0E\u5F53\u524D\u5206\u7EC4\u6765\u6E90\u4E0D\u4E00\u81F4");
      for (const tool of catalog.tools ?? []) {
        const owner = tool?._meta?.["io.deepseek.dsh/mcp-group-tool"];
        if (owner?.kind !== "tool" || owner.serverId !== "platform-compositions" || !names.includes(owner.sourceName)) continue;
        const joined = `mcp__${group}__${tool.name}`;
        const normalized = joined.replace(/[^A-Za-z0-9_-]/g, "_");
        const actual = normalized === joined && normalized.length <= 64 ? normalized : `${normalized.slice(0, 51)}_${createHash3("sha256").update(`${group}\0${tool.name}`).digest("hex").slice(0, 12)}`;
        if (ctx.tools.get(actual, agent)) bound.set(owner.sourceName, actual);
      }
    }
  }
  return { bound, assertCurrent };
}
async function faultBindings(ctx, agent) {
  const group = "troubleshooting-compositions";
  const names = ["get_composition_run", "get_composition_artifact"];
  const bound = /* @__PURE__ */ new Map();
  for (const raw of names) {
    const actual = ctx.mcpSessionManager?.resolveTool?.(group, raw);
    if (actual && ctx.tools.get(actual, agent)) bound.set(raw, actual);
  }
  let assertCurrent = () => {
  };
  if (bound.size !== names.length && ctx.mcpSessionManager?.listGroupTools && ctx.mcpSessionManager?.currentGroup) {
    const current = ctx.mcpSessionManager.currentGroup(group, 2);
    if (current?.targetDigest) {
      const catalog = await ctx.mcpSessionManager.listGroupTools(group, 2);
      const target = catalog?._meta?.["io.deepseek.dsh/mcp-group-target"];
      assertCurrent = () => {
        if (ctx.mcpSessionManager.currentGroup(group, 2)?.targetDigest !== current.targetDigest) throw new Error("\u6545\u969C\u5206\u7EC4\u6765\u6E90\u5DF2\u53D8\u5316\uFF0C\u672A\u5BFC\u51FA\u62A5\u544A");
      };
      assertCurrent();
      if (target?.version !== 2 || target.digest !== current.targetDigest) throw new Error("\u6545\u969C\u76EE\u5F55\u4E0E\u5F53\u524D\u5206\u7EC4\u6765\u6E90\u4E0D\u4E00\u81F4");
      for (const tool of catalog.tools ?? []) {
        const owner = tool?._meta?.["io.deepseek.dsh/mcp-group-tool"];
        if (owner?.kind !== "tool" || owner.serverId !== "platform-compositions" || !names.includes(owner.sourceName)) continue;
        const joined = `mcp__${group}__${tool.name}`;
        const normalized = joined.replace(/[^A-Za-z0-9_-]/g, "_");
        const actual = normalized === joined && normalized.length <= 64 ? normalized : `${normalized.slice(0, 51)}_${createHash3("sha256").update(`${group}\0${tool.name}`).digest("hex").slice(0, 12)}`;
        if (ctx.tools.get(actual, agent)) bound.set(owner.sourceName, actual);
      }
    }
  }
  return { bound, assertCurrent };
}
function reportValue(value) {
  if (value?.isError === true) throw new Error("\u62A5\u544A\u8BFB\u53D6\u5931\u8D25\uFF0C\u672A\u751F\u6210\u4E0B\u8F7D\u6587\u4EF6");
  if (record(value?.structuredContent)) value = value.structuredContent;
  else if (Array.isArray(value?.content)) {
    const text3 = value.content.filter((part) => part?.type === "text").map((part) => part.text).join("");
    try {
      value = JSON.parse(text3);
    } catch {
      throw new Error("\u62A5\u544A\u670D\u52A1\u672A\u8FD4\u56DE\u5B8C\u6574\u7684\u7ED3\u6784\u5316\u4EA7\u7269");
    }
  }
  if (record(value) && Object.hasOwn(value, "code")) {
    if (String(value.code) !== "200") throw new Error("\u62A5\u544A\u670D\u52A1\u8FD4\u56DE\u4E1A\u52A1\u5931\u8D25\uFF0C\u672A\u751F\u6210\u4E0B\u8F7D\u6587\u4EF6");
    value = value.data;
  }
  if (record(value) && Object.hasOwn(value, "ok")) {
    if (value.ok !== true || !record(value.result)) throw new Error("\u5E73\u53F0\u62A5\u544A\u8BFB\u53D6\u5931\u8D25\u6216\u7F3A\u5C11\u5B8C\u6574\u4EA7\u7269");
    value = value.result;
  }
  if (!record(value)) throw new Error("\u62A5\u544A\u4EA7\u7269\u56DE\u6267\u65E0\u6548");
  if (value.isError === true) throw new Error("\u62A5\u544A\u8BFB\u53D6\u5931\u8D25\uFF0C\u672A\u751F\u6210\u4E0B\u8F7D\u6587\u4EF6");
  return value;
}
function requireReportRequest(exec) {
  const agent = exec?.agent, session = agent?.session;
  if (!agent?.id || session?.id !== agent.id || (session.header?.delegationDepth ?? 0) !== 0 || typeof session.snapshotEvents !== "function") throw new Error("\u62A5\u544A\u4EC5\u80FD\u7531\u5F53\u524D\u771F\u5B9E\u4E3B\u4F1A\u8BDD\u751F\u6210");
  const events = session.snapshotEvents();
  const user = events.findLast((event) => event?.type === "user/message" && event.data?.source?.kind === "user");
  const content = user?.data?.content;
  const text3 = typeof content === "string" ? content : Array.isArray(content) ? content.filter((part) => part?.type === "text").map((part) => part.text).join("") : "";
  const requested = /(?:生成|导出|下载|保存|提供|交付|输出|给我|给出|出具|发我|发给我|附上)[^，。！？；;,\n]*(?:报告|HTML)|(?:报告|HTML)[\s\S]{0,20}(?:生成|导出|下载|保存|给我|给出|出具|发我|发给我)|(?:执行|开始|运行)[\s\S]{0,20}巡检/iu.test(text3);
  const directInspection = /^\s*帮我做一次(?:常规|深度)巡检[。！!]*\s*$/u.test(text3);
  const inquiryOnly = /^\s*(?:(?:(?:请问|请(?:介绍|说明|解释))\s*)?(?:如何|怎么|怎样)[\s\S]*(?:报告|HTML)|(?:请问\s*)?(?:本次|这次)?(?:完整|巡检)?(?:报告|HTML)\s*(?:如何|怎么|怎样)[\s\S]*|请(?:介绍|说明|解释)[\s\S]{0,20}(?:报告|HTML)[\s\S]{0,20}(?:步骤|方法|用途|格式|内容))[\s\S]*$/iu.test(text3);
  const declined = /(?:不要|禁止|无需|不需要|暂不|先不|别|取消|停止)[\s\S]{0,8}(?:生成|导出|下载|保存|提供|交付|输出|给我|给出|出具|发我|发给我|附上|报告|HTML)/iu.test(text3);
  const downloadExisting = /(?:下载|导出)[^，。！？；;,\n]*(?:报告|HTML)|(?:报告|HTML)[\s\S]{0,20}(?:下载|导出)/iu.test(text3) && /(?:刚才|上次|先前|此前|已有|已(?:生成|导出|保存)|原(?:有|始)?(?:的)?(?:HTML|报告|文件)|同一(?:份|个)?)/iu.test(text3);
  const declinedCreation = /(?:不要|禁止|无需|不需要|暂不|先不|别|取消|停止)[^，。！？；;,\n]{0,8}(?:生成|重建|重绘)/iu.test(text3);
  const declinedTransfer = /(?:不要|禁止|无需|不需要|暂不|先不|别|取消|停止)[^，。！？；;,\n]{0,8}(?:下载|导出|保存|提供|交付|输出|给我|给出|出具|发我|发给我|附上)/iu.test(text3);
  const reuseOnly = downloadExisting && declinedCreation && !declinedTransfer;
  if (!user?.data?.id || !requested && !directInspection || inquiryOnly || declinedTransfer || declined && !reuseOnly) {
    throw new Error("\u5F53\u524D\u8BF7\u6C42\u6CA1\u6709\u62A5\u544A\u751F\u6210\u6216\u4E0B\u8F7D\u610F\u56FE\uFF0C\u672A\u5199\u5165\u6587\u4EF6");
  }
  return { agent, events, reuseOnly };
}
function apply(ctx) {
  registerDeviceStatus(ctx);
  ctx.tools.register({
    name: "export_security_report",
    description: "\u4FDD\u5B58\u5F53\u524D\u4F1A\u8BDD\u771F\u5B9E\u5DE1\u68C0\u6216\u6545\u969C\u7EC4\u5408\u7684\u539FHTML\uFF0C\u53EF\u539F\u751F\u9884\u89C8\u3001\u4E0B\u8F7D\u3002fault\u9ED8\u8BA4\u6838\u9A8C\u672C\u4F1A\u8BDD\u6700\u65B0\u771F\u5B9E\u542F\u52A8\u7684troubleshooting-business-access/diagnose_business_access\u6216troubleshooting-device-offline/diagnose_device_offline\uFF1B\u663E\u5F0Frun_id\u53EF\u9009\u62E9\u672C\u4F1A\u8BDD\u771F\u5B9E\u7ED1\u5B9A\u7684\u539F\u6545\u969CRun\uFF0C\u4E0D\u5192\u79F0\u6700\u65B0\u3002\u53EA\u8BFB\u539FRun\u53CA\u552F\u4E00\u5B8C\u6574HTML\uFF0C\u4FDD\u7559\u539Ffilename/UTF-8\u5B57\u8282\uFF0C\u4E0D\u8BA9\u6A21\u578B\u91CD\u7ED8\u3002\u65B0\u6D41\u7A0B\u5931\u8D25\u3001\u8FD0\u884C\u4E2D\u3001\u672A\u77E5\u6216\u8BFB\u53D6\u6821\u9A8C\u5931\u8D25\u5747\u62D2\u7EDD\uFF0C\u4E0D\u56DE\u9000\u65E7\u62A5\u544A\u3002\u4EC5\u65E0\u65B0\u6D41\u7A0B\u6D3B\u52A8\u65F6\u517C\u5BB9analysis\u4E3B\u52A9\u624B\u53EA\u8BFB\u53D6\u8BC1\u6B63\u6587\u6216\u5DF2\u5B8C\u6210\u6545\u969C\u5B50\u7ED3\u679C\u3002\u518D\u6B21\u4E0B\u8F7D\u590D\u7528\u771F\u5B9Eattachment_id/\u539Ffile\uFF1B\u51FA\u73B0\u66F4\u665A\u65B0\u6545\u969C\u7EC4\u5408\u6765\u6E90\u65F6\u4E0D\u80FD\u7528\u65E7\u9644\u4EF6\u7ED5\u8FC7\uFF1B\u65E0\u65B0\u7F16\u6392\u65F6\u4ECD\u53EF\u663E\u5F0F\u590D\u7528\u771F\u5B9E\u5386\u53F2\u9644\u4EF6\u3002\u4E0D\u80FD\u4F20HTML\u3001\u8DEF\u5F84\u3001URL\u6216\u5176\u4ED6\u4F1A\u8BDD\uFF1B\u751F\u6210\u4E0D\u7B49\u4E8E\u4FEE\u590D\u6216\u5DF2\u4E0B\u8F7D\u3002",
    parameters: { type: "object", additionalProperties: false, required: ["kind"], properties: {
      kind: { type: "string", enum: ["inspection", "fault"] },
      run_id: { type: "string", description: "\u53EF\u9009\uFF1A\u672C\u4F1A\u8BDD\u771F\u5B9E\u542F\u52A8\u56DE\u6267\u7684\u539F\u8FD0\u884C\u7F16\u53F7\uFF1B\u53EA\u6838\u6307\u5B9A\u8FD0\u884C\uFF0C\u5931\u8D25\u3001\u8FD0\u884C\u4E2D\u6216\u672A\u77E5\u4E0D\u5F97\u5207\u6362\u3002inspection\u591Arun\u6307\u4EE3\u4E0D\u6E05\u5148\u8BE2\u95EE\uFF1B\u53EA\u6709\u7528\u6237\u660E\u786E\u8981\u6C42\u6700\u8FD1\u5DF2\u5B8C\u6210\u65F6\u624D\u4F20selection\u3002fault\u4EC5\u5141\u8BB8\u672C\u4F1A\u8BDD\u771F\u5B9E\u542F\u52A8\u7684troubleshooting\u6545\u969C\u8FD0\u884C\uFF0C\u7701\u7565\u9ED8\u8BA4\u6700\u65B0\u5C1D\u8BD5\u3002\u663E\u5F0F\u539FRun\u4E0D\u4EE3\u8868\u6700\u65B0\u3002" },
      selection: { type: "string", enum: ["latest_completed"], description: "\u4EC5inspection\uFF1A\u53EA\u6709\u7528\u6237\u660E\u786E\u8981\u6C42\u201C\u6700\u8FD1\u5DF2\u5B8C\u6210\u7684\u5DE1\u68C0\u62A5\u544A\u201D\u65F6\uFF0C\u7531\u52A9\u624B\u6309\u8BED\u4E49\u586B\u5199\uFF1B\u4E0Erun_id/attachment_id\u4E92\u65A5\u3002\u53EF\u8DF3\u8FC7\u5DF2\u6838\u9A8C\u7684\u672A\u5B8C\u6210/\u5931\u8D25\u8FD0\u884C\uFF0C\u987B\u5728\u4EA4\u4ED8\u8BF4\u660E\u6240\u9009run\u53CA\u88AB\u8DF3\u8FC7\u72B6\u6001\uFF0C\u4E0D\u79F0\u4E3A\u6700\u65B0\u5DE1\u68C0\u7ED3\u679C\u3002\u5176\u4ED6\u542B\u7CCA\u6307\u4EE3\u4E0D\u5F97\u586B\u5199\u3002" },
      child_id: { type: "string", description: "\u53EF\u9009\uFF0C\u4EC5\u65E0\u65B0\u6545\u969C\u7EC4\u5408\u6765\u6E90\u65F6\uFF1A\u660E\u786E\u5BFC\u51FA\u672C\u4F1A\u8BDD\u6307\u5B9A\u5DF2\u5B8C\u6210\u5B50\u5206\u6790\uFF1B\u4E0D\u5F97\u4E0Eanalysis/run_id\u6DF7\u7528\u3002\u4E3B\u52A9\u624B\u5DF2\u8865\u8BC1\u65F6\u5E94\u6539\u7528analysis\u3002" },
      analysis: { type: "string", minLength: 1, maxLength: 65536, description: "\u4EC5\u65E0\u65B0\u6545\u969C\u7EC4\u5408\u6765\u6E90\u65F6\uFF1A\u4E3B\u52A9\u624B\u4F9D\u636E\u672C\u4F1A\u8BDD\u5B9E\u9645SOC\u53EA\u8BFB\u56DE\u6267\u6574\u7406\u7684\u5B8C\u6574\u53EF\u89C1\u62A5\u544A\u6B63\u6587\uFF0C\u542B\u4E8B\u5B9E\u3001\u63A8\u65AD\u3001\u8BC1\u636E\u7F3A\u53E3\u3001\u672A\u6267\u884C\u5EFA\u8BAE\uFF1B\u4E0D\u662FHTML\u6216\u9690\u85CFreasoning\u3002\u8BED\u4E49\u5206\u6790\u7531\u6A21\u578B\u8D1F\u8D23\uFF0C\u6765\u6E90\u7531\u5165\u53E3\u6838\u5BF9\u3002" },
      evidence_call_ids: { type: "array", minItems: 1, maxItems: 32, uniqueItems: true, items: { type: "string", minLength: 1 }, description: "\u53EF\u9009\uFF0C\u914D\u5408analysis\u7ED1\u5B9A\u672C\u4F1A\u8BDD\u771F\u5B9E\u53EA\u8BFB\u67E5\u8BE2\u8C03\u7528\uFF1B\u7701\u7565\u81EA\u52A8\u9009\u62E9\u6700\u8FD1\u5B9E\u9645\u53D6\u8BC1\u6279\u6B21\u3002\u4E0D\u8BA9\u7528\u6237\u586B\u5199\u7F16\u53F7\uFF0C\u4E0D\u4EE5\u7528\u6237\u6750\u6599\u5192\u5145\u539F\u751F\u56DE\u6267\u3002" },
      attachment_id: { type: "string", pattern: "^sha256:[a-f0-9]{64}$", description: "\u518D\u6B21\u4E0B\u8F7D\u65F6\u4EC5\u4F20\u672C\u4F1A\u8BDD\u4E0A\u6B21\u771F\u5B9E\u5BFC\u51FA\u56DE\u6267\u7684attachment_id\uFF1B\u4E0Erun_id/child_id/analysis/evidence_call_ids\u4E92\u65A5\uFF0C\u4E0D\u65B0\u751F\u6210\u6216\u53D6\u8BC1\u3002" }
    } },
    output: {
      schema: { type: "object" },
      render: (_args, value) => [{ type: "text", text: JSON.stringify(["fault-chat/v1", "inspection-chat/v1"].includes(value.presentation?.schema) ? {
        ...value,
        html: void 0,
        presentation: {
          schema: value.presentation.schema,
          run_id: value.presentation.run_id,
          readonly: true,
          bytes: value.presentation.bytes,
          sha256: value.presentation.sha256,
          native_card: true,
          renderer: "dsh-ui-html"
        },
        message: value.kind === "inspection" ? "\u540CRun\u5B8C\u6574\u5DE1\u68C0\u62A5\u544A\u5DF2\u7531dsh-ui-html\u5C55\u793A\u3002\u6B63\u6587\u53EA\u4FDD\u7559\u4E00\u53E5\u4EA4\u4ED8\u8BF4\u660E\u53CA\u771F\u5B9E\u6587\u4EF6\u5165\u53E3\uFF0C\u4E0D\u91CD\u590D\u6982\u89C8\u3001\u95EE\u9898\u6216\u5EFA\u8BAE\uFF0C\u4E0D\u518D\u8C03\u7528show_ui\u6216\u8F6C\u6284HTML\u3002" : "\u540CRun\u9010\u9879\u6392\u67E5\u8BF4\u660E\u5DF2\u7531dsh-ui-html\u53EA\u8BFB\u5C55\u793A\u3002\u6B63\u6587\u53EA\u4FDD\u7559\u771F\u5B9E\u62A5\u544A\u6587\u4EF6\u5F15\u7528\uFF0C\u9762\u677F\u6210\u529F\u5C55\u793A\u540E\u7531\u524D\u7AEF\u6536\u8D77\u3002\u4E0D\u6DFB\u52A0\u5F15\u5BFC\u8BED\u3001\u6458\u8981\u6216\u989D\u5916\u62A5\u544A\u64CD\u4F5C\uFF0C\u4E0D\u518D\u8C03\u7528show_ui\u6216\u8F6C\u6284HTML\u3002"
      } : value) }],
      presentationMeta: (_args, value) => {
        if (!["fault-chat/v1", "inspection-chat/v1"].includes(value.presentation?.schema)) return value;
        const { html: originalHtml, ...presentation } = value.presentation;
        const html = originalHtml ?? value.html;
        return {
          ...value,
          presentation: { ...presentation, renderer: "dsh-ui-html" },
          v: 1,
          status: "static",
          html,
          title: value.kind === "inspection" ? "\u5B89\u5168\u5DE1\u68C0\u62A5\u544A" : "\u9010\u9879\u6392\u67E5\u8BF4\u660E",
          description: "",
          waitForInteraction: false,
          ...value.kind === "inspection" ? { deferUntilTurnEnd: true } : {},
          resources: { report: {
            session_id: value.session_id,
            file_path: value.file_path,
            filename: value.filename,
            bytes: value.bytes,
            sha256: value.sha256
          } }
        };
      }
    },
    async execute(args, exec) {
      const { agent, events, reuseOnly } = requireReportRequest(exec);
      if (!record(args) || !["inspection", "fault"].includes(args.kind) || Object.keys(args).some((key) => !["kind", "run_id", "selection", "child_id", "analysis", "evidence_call_ids", "attachment_id"].includes(key)) || args.selection !== void 0 && (args.kind !== "inspection" || args.selection !== "latest_completed" || args.run_id !== void 0 || args.attachment_id !== void 0) || args.run_id !== void 0 && typeof args.run_id !== "string" || args.child_id !== void 0 && typeof args.child_id !== "string" || args.kind === "inspection" && ["child_id", "analysis", "evidence_call_ids"].some((key) => args[key] !== void 0) || args.run_id !== void 0 && ["child_id", "analysis", "evidence_call_ids", "attachment_id"].some((key) => args[key] !== void 0) || args.analysis !== void 0 && (typeof args.analysis !== "string" || !args.analysis.trim() || args.analysis.length > 65536) || args.evidence_call_ids !== void 0 && (args.analysis === void 0 || !Array.isArray(args.evidence_call_ids) || args.evidence_call_ids.length < 1 || args.evidence_call_ids.length > 32 || args.evidence_call_ids.some((id2) => typeof id2 !== "string" || !id2.trim()) || new Set(args.evidence_call_ids).size !== args.evidence_call_ids.length) || args.analysis !== void 0 && args.child_id !== void 0 || args.attachment_id !== void 0 && (typeof args.attachment_id !== "string" || !/^sha256:[a-f0-9]{64}$/u.test(args.attachment_id) || ["run_id", "child_id", "analysis", "evidence_call_ids"].some((key) => args[key] !== void 0))) throw new Error("\u62A5\u544A\u7C7B\u578B\u6216\u6765\u6E90\u53C2\u6570\u4E0D\u7B26\u5408\u5408\u540C");
      exec.signal?.throwIfAborted();
      const canonical = (tool) => {
        for (const [group, names] of [
          ["inspection-compositions", ["inspection_status", "inspection_baseline", "inspection_vulnerabilities", "inspection_reachability", "inspection_routine", "inspection_deep", "get_composition_run", "get_composition_details", "get_composition_artifact"]],
          ["troubleshooting-compositions", ["diagnose_business_access", "diagnose_device_offline", "get_composition_run", "get_composition_details", "get_composition_artifact"]]
        ]) {
          for (const raw of names) {
            const actual = ctx.mcpSessionManager?.resolveTool?.(group, raw);
            if (actual && actual === tool) return `mcp__${group}__${raw}`;
          }
        }
        return tool;
      };
      const saved = selectSavedSecurityReport(agent.id, events, args.kind, args.attachment_id, canonical);
      if (args.attachment_id !== void 0 && !saved) throw new Error("\u672C\u4F1A\u8BDD\u6CA1\u6709\u8BE5\u771F\u5B9E\u5DF2\u5BFC\u51FA\u62A5\u544A\uFF0C\u4E0D\u731C\u6D4B\u9644\u4EF6\u6216\u6587\u4EF6\u8DEF\u5F84");
      if (args.attachment_id !== void 0 && args.kind === "fault" && saved.has_new_troubleshooting_source) {
        throw new Error("\u672C\u4F1A\u8BDD\u5DF2\u6709\u66F4\u65B0\u6545\u969C\u6765\u6E90\u6216\u65B0\u5C1D\u8BD5\uFF0C\u4E0D\u80FD\u6307\u5B9A\u65E7attachment_id\u7ED5\u8FC7\uFF1B\u8BF7\u6838\u5BF9\u6700\u65B0\u8FD0\u884C\u3002");
      }
      if (args.attachment_id !== void 0 || (args.kind === "fault" || reuseOnly) && args.run_id === void 0 && args.analysis === void 0 && args.child_id === void 0 && saved && !saved.has_new_source) {
        return { ...saved.value, message: "\u5DF2\u590D\u7528\u672C\u4F1A\u8BDD\u539FHTML\u6587\u4EF6\uFF0C\u672A\u91CD\u65B0\u53D6\u8BC1\u3001\u5206\u6790\u6216\u751F\u6210\u3002\u53EF\u9884\u89C8\u6216\u4E0B\u8F7D\uFF1B\u6587\u4EF6\u8BFB\u53D6\u65F6\u4ECD\u6838\u5BF9\u539F\u59CB\u5B57\u8282\u548CSHA-256\u3002" };
      }
      if (reuseOnly) throw new Error("\u5F53\u524D\u8BF7\u6C42\u4EC5\u5141\u8BB8\u4E0B\u8F7D\u672C\u4F1A\u8BDD\u771F\u5B9E\u5DF2\u5BFC\u51FA\u7684\u539F\u9644\u4EF6\uFF1B\u6CA1\u6709\u53EF\u590D\u7528\u539F\u6587\u4EF6\u6216\u5B58\u5728\u66F4\u65B0\u6765\u6E90\uFF0C\u672A\u91CD\u65B0\u751F\u6210\u3001\u53D6\u8BC1\u6216\u8BFB\u53D6Run\u3002");
      const troubleshooting = args.kind === "fault" ? selectTroubleshootingRun(agent.id, events, args.run_id, canonical) : void 0;
      if (troubleshooting && ["analysis", "child_id", "evidence_call_ids"].some((key) => args[key] !== void 0)) {
        throw new Error("\u5F53\u524D\u5DF2\u6709\u65B0\u6545\u969C\u7EC4\u5408\u6765\u6E90\uFF0C\u8BF7\u7701\u7565analysis/child_id/evidence_call_ids\u8BFB\u53D6\u539FHTML\uFF1B\u4E0D\u56DE\u9000\u65E7\u5206\u6790\u3002");
      }
      let html, source, filename;
      let expectedInspectionBytes;
      let inspectionPresentation;
      let faultPresentation;
      const skippedInspectionRuns = [];
      if (args.kind === "inspection") {
        const binding2 = await inspectionBindings(ctx, agent);
        const inspectionCanonical = (tool) => {
          for (const raw of ["inspection_status", "inspection_baseline", "inspection_vulnerabilities", "inspection_reachability", "inspection_routine", "inspection_deep"]) {
            const actual2 = binding2.bound.get(raw);
            if (actual2 && actual2 === tool) return `mcp__inspection-compositions__${raw}`;
          }
          return void 0;
        };
        const candidates = selectInspectionRuns(events, args.run_id, inspectionCanonical, args.selection);
        const query = binding2.bound.get("get_composition_run");
        if (!query || !ctx.tools.get(query, agent)) throw new Error("\u5F53\u524D\u6CA1\u6709\u540C\u6B21\u5DE1\u68C0\u7EC8\u6001\u8BFB\u53D6\u5165\u53E3");
        let selected;
        let report;
        let detailArtifact;
        for (const [index, candidate] of candidates.entries()) {
          const state2 = await ctx.tools.execute({
            name: query,
            callId: `${exec.callId}:status${index ? `:${index}` : ""}`,
            rootCallId: exec.rootCallId,
            parent: exec.token,
            arguments: { run_id: candidate.run_id },
            agent,
            signal: exec.signal
          });
          for (const context of state2.additionalContexts ?? []) exec.deferContext(context);
          exec.signal?.throwIfAborted();
          if (state2.isError) throw new Error("\u539F\u5DE1\u68C0\u7EC8\u6001\u8BFB\u53D6\u5931\u8D25\uFF0C\u672A\u5BFC\u51FA\u62A5\u544A");
          const run = reportValue(state2.value);
          if (run.run_id !== candidate.run_id || run.composition_id !== candidate.workflow || run.workflow !== void 0 && run.workflow !== candidate.workflow) throw new Error("\u5DE1\u68C0\u7ED3\u679C\u4E0E\u672C\u4F1A\u8BDD\u539F\u59CB\u8FD0\u884C\u6216\u6D41\u7A0B\u4E0D\u4E00\u81F4");
          if (run.status !== "completed") {
            if (args.selection === "latest_completed" && ["accepted", "pending", "queued", "running", "in_progress", "failed", "canceled", "cancelled"].includes(run.status)) {
              skippedInspectionRuns.push({ run_id: candidate.run_id, status: run.status });
              continue;
            }
            throw new Error("\u539F\u5DE1\u68C0\u5C1A\u672A\u6210\u529F\u7ED3\u675F\uFF0C\u4E0D\u80FD\u5C06\u8FD0\u884C\u4E2D\u6216\u5931\u8D25\u72B6\u6001\u5BFC\u51FA\u4E3A\u5DF2\u5B8C\u6210\u62A5\u544A\u3002");
          }
          const reports = Array.isArray(run.artifacts) ? run.artifacts.filter((item2) => item2?.id === "report") : [];
          const item = reports[0];
          if (reports.length !== 1 || typeof item.filename !== "string" || !/\.html$/iu.test(item.filename) || typeof item.contentType !== "string" || !/^text\/html(?:\s*;|\s*$)/iu.test(item.contentType) || !Number.isSafeInteger(item.bytes) || item.bytes <= 0) throw new Error("\u539F\u5DE1\u68C0\u672A\u8FD4\u56DE\u552F\u4E00\u3001\u975E\u7A7A\u7684HTML\u62A5\u544A\u4EA7\u7269");
          selected = candidate;
          report = item;
          const detailArtifacts = run.artifacts.filter((entry) => entry?.id === "details");
          if (detailArtifacts.length === 1) detailArtifact = detailArtifacts[0];
          break;
        }
        if (!selected || !report) throw new Error("\u672C\u4F1A\u8BDD\u5C1A\u65E0\u5DF2\u5B8C\u6210\u7684\u539F\u5DE1\u68C0\u62A5\u544A\uFF1B\u672A\u751F\u6210\u6216\u5207\u6362\u5916\u90E8\u6765\u6E90");
        expectedInspectionBytes = report.bytes;
        const actual = binding2.bound.get("get_composition_artifact");
        if (!actual || !ctx.tools.get(actual, agent)) throw new Error("\u5F53\u524D\u6CA1\u6709\u540C\u6B21\u5DE1\u68C0\u62A5\u544A\u8BFB\u53D6\u5165\u53E3");
        const result = await ctx.tools.execute({
          name: actual,
          callId: `${exec.callId}:report`,
          rootCallId: exec.rootCallId,
          parent: exec.token,
          arguments: { run_id: selected.run_id, artifactId: report.id },
          agent,
          signal: exec.signal
        });
        for (const context of result.additionalContexts ?? []) exec.deferContext(context);
        exec.signal?.throwIfAborted();
        if (result.isError) throw new Error("\u539F\u5DE1\u68C0\u62A5\u544A\u8BFB\u53D6\u5931\u8D25\uFF0C\u672A\u91CD\u65B0\u542F\u52A8\u5DE1\u68C0");
        const artifact = reportValue(result.value);
        if (typeof artifact.body !== "string" || !/^text\/html(?:\s*;|$)/iu.test(artifact.contentType ?? "") || !/\.html$/iu.test(artifact.filename ?? "")) throw new Error("\u539F\u8FD0\u884C\u5C1A\u65E0\u53EF\u5BFC\u51FA\u7684\u5B8C\u6574HTML\u62A5\u544A");
        if (artifact.filename !== report.filename || artifact.contentType !== report.contentType) throw new Error("\u539F\u62A5\u544A\u4E0E\u540C\u6B21\u4EA7\u7269\u5143\u6570\u636E\u4E0D\u4E00\u81F4");
        html = artifact.body;
        if (detailArtifact) {
          const detailResult = await ctx.tools.execute({
            name: actual,
            callId: `${exec.callId}:details`,
            rootCallId: exec.rootCallId,
            parent: exec.token,
            arguments: { run_id: selected.run_id, artifactId: "details" },
            agent,
            signal: exec.signal
          });
          for (const context of detailResult.additionalContexts ?? []) exec.deferContext(context);
          if (detailResult.isError) throw new Error("\u540C\u6B21\u5DE1\u68C0\u5C55\u793A\u660E\u7EC6\u8BFB\u53D6\u5931\u8D25\uFF0C\u672A\u4EA4\u4ED8\u6DF7\u5408\u6765\u6E90");
          const detail = reportValue(detailResult.value);
          if (detail.filename !== detailArtifact.filename || typeof detail.body !== "string") throw new Error("\u5DE1\u68C0\u5C55\u793A\u660E\u7EC6\u4E0E\u539F\u4EA7\u7269\u4E0D\u4E00\u81F4");
          const data2 = JSON.parse(detail.body);
          if (data2.run_id !== selected.run_id || `inspection-${data2.kind}` !== selected.workflow || !record(data2.checks) && !Array.isArray(data2.items)) throw new Error("\u5DE1\u68C0\u5C55\u793A\u660E\u7EC6\u4E0D\u5C5E\u4E8E\u672C\u6B21\u8FD0\u884C");
          inspectionPresentation = { schema: "inspection-chat/v1", run_id: selected.run_id, readonly: true, html: renderInspectionChat(data2) };
        }
        binding2.assertCurrent();
        const fresh = selectInspectionRuns(agent.session.snapshotEvents(), args.run_id, inspectionCanonical, args.selection);
        if (JSON.stringify(fresh) !== JSON.stringify(candidates)) throw new Error("\u5DE1\u68C0\u6765\u6E90\u5DF2\u53D8\u5316\uFF0C\u672A\u4FDD\u5B58\u8FC7\u65F6\u62A5\u544A\u3002");
        source = {
          kind: "inspection",
          run_id: selected.run_id,
          artifact_id: report.id,
          selection: args.selection ?? (args.run_id !== void 0 ? "explicit_run" : "unique_run"),
          skipped_runs: skippedInspectionRuns,
          original_filename: artifact.filename,
          original_sha256: createHash3("sha256").update(html).digest("hex")
        };
        filename = `inspection-report-${selected.run_id}.html`;
      } else if (troubleshooting) {
        const binding2 = await faultBindings(ctx, agent);
        const readOriginal = async (raw, suffix, arguments_) => {
          binding2.assertCurrent();
          const actual = binding2.bound.get(raw);
          if (!actual || !ctx.tools.get(actual, agent)) throw new Error("\u5F53\u524D\u6CA1\u6709\u771F\u5B9E\u53EF\u89C1\u7684\u6545\u969C\u7EC4\u5408\u53EA\u8BFB\u5165\u53E3\uFF0C\u4E0D\u80FD\u56DE\u9000\u65E7\u62A5\u544A\u3002");
          const result = await ctx.tools.execute({
            name: actual,
            callId: `${exec.callId}:${suffix}`,
            rootCallId: exec.rootCallId,
            parent: exec.token,
            arguments: arguments_,
            agent,
            signal: exec.signal
          });
          for (const context of result.additionalContexts ?? []) exec.deferContext(context);
          exec.signal?.throwIfAborted();
          if (result.isError) throw new Error("\u539F\u6545\u969C\u7EC4\u5408\u8BFB\u53D6\u5931\u8D25\uFF0C\u672A\u4FDD\u5B58\uFF0C\u4E5F\u4E0D\u4F1A\u56DE\u9000\u65E7\u62A5\u544A\u3002");
          return reportValue(result.value);
        };
        const run = await readOriginal("get_composition_run", "fault-status", { run_id: troubleshooting.run_id });
        const original = selectTroubleshootingArtifact(troubleshooting, run);
        const artifact = await readOriginal("get_composition_artifact", "fault-report", {
          run_id: troubleshooting.run_id,
          artifactId: original.id
        });
        if (run.artifacts?.some((item) => item.id === "chat")) {
          const chat = await readOriginal("get_composition_artifact", "fault-chat", { run_id: troubleshooting.run_id, artifactId: "chat" });
          faultPresentation = troubleshootingChatSource(troubleshooting, run, chat);
        }
        binding2.assertCurrent();
        const fresh = selectTroubleshootingRun(agent.id, agent.session.snapshotEvents(), args.run_id, canonical);
        if (JSON.stringify(fresh) !== JSON.stringify(troubleshooting)) throw new Error("\u6545\u969C\u8FD0\u884C\u6765\u6E90\u5DF2\u53D8\u5316\uFF0C\u672A\u4FDD\u5B58\u8FC7\u65F6\u62A5\u544A\u3002");
        const report = troubleshootingReportSource(troubleshooting, run, artifact);
        html = report.html;
        source = { ...report.source };
        filename = report.filename;
      } else if (args.analysis !== void 0) {
        const report = mainFaultReportSource(agent.id, events, args.analysis, args.evidence_call_ids);
        html = report.html;
        source = { ...report.source };
        filename = `fault-report-${report.source.content_sha256.slice(0, 16)}.html`;
      } else {
        const selected = selectFaultChild(agent.id, events, args.child_id);
        const snapshot = await ctx.sessionQuery.readSession(selected.childId);
        exec.signal?.throwIfAborted();
        const fresh = selectFaultChild(agent.id, agent.session.snapshotEvents(), args.child_id);
        if (fresh.childId !== selected.childId || fresh.delegateCallId !== selected.delegateCallId || fresh.noticeSeq !== selected.noticeSeq) throw new Error("\u6545\u969C\u5206\u6790\u6765\u6E90\u5DF2\u53D8\u5316\uFF0C\u8BF7\u6838\u5BF9\u539F\u7ED3\u679C");
        const report = faultReportSource(fresh, snapshot);
        html = report.html;
        source = { ...report.source };
        filename = `fault-report-${selected.childId}.html`;
      }
      if (!/^\s*<!doctype\s+html\b/iu.test(html) || !/<html\b/iu.test(html) || !/<\/html>\s*$/iu.test(html)) {
        throw new Error("\u62A5\u544A\u4E0D\u662F\u5B8C\u6574HTML\u6587\u6863\uFF0C\u672A\u628A\u7247\u6BB5\u5192\u5145\u5B8C\u6574\u62A5\u544A");
      }
      const data = Buffer.from(html, "utf8");
      if (expectedInspectionBytes !== void 0 && data.byteLength !== expectedInspectionBytes) throw new Error("\u539F\u62A5\u544A\u5B57\u8282\u6570\u4E0E\u540C\u6B21\u4EA7\u7269\u5143\u6570\u636E\u4E0D\u4E00\u81F4\uFF0C\u672A\u622A\u65AD\u4EA4\u4ED8");
      if (data.byteLength > 32 * 1024 * 1024) throw new Error("\u62A5\u544A\u8D85\u8FC7\u539F\u751F\u5B8C\u6574\u6587\u4EF6\u9884\u89C8\u768432MiB\u9ED8\u8BA4\u4E0A\u9650\uFF0C\u672A\u622A\u65AD\u4EA4\u4ED8");
      exec.signal?.throwIfAborted();
      if (args.kind === "fault" && !troubleshooting && selectTroubleshootingRun(agent.id, agent.session.snapshotEvents(), void 0, canonical)) {
        throw new Error("\u8BFB\u53D6\u65E7\u6545\u969C\u7ED3\u679C\u671F\u95F4\u5DF2\u51FA\u73B0\u65B0\u7EC4\u5408\u6765\u6E90\uFF0C\u672A\u4FDD\u5B58legacy\u62A5\u544A\u3002");
      }
      const attachment = await ctx.attachments.saveFile({ name: filename, data });
      const path = ctx.attachments.fileHostPath(attachment);
      if (!path || attachment.bytes !== data.byteLength) throw new Error("HTML\u5DF2\u4FDD\u5B58\u4F46\u5F53\u524D\u6587\u4EF6\u540E\u7AEF\u4E0D\u80FD\u63D0\u4F9B\u53EF\u6838\u5BF9\u7684\u4E0B\u8F7D\u6587\u4EF6");
      if (troubleshooting && (attachment.name !== filename || attachment.attachmentId !== `sha256:${source.original_sha256}`)) {
        throw new Error("HTML\u5DF2\u4FDD\u5B58\u4F46\u539F\u751F\u9644\u4EF6filename\u6216SHA\u4E0E\u539F\u6545\u969C\u4EA7\u7269\u4E0D\u4E00\u81F4\uFF0C\u672A\u58F0\u660E\u6210\u529F\u4EA4\u4ED8\u3002");
      }
      exec.signal?.throwIfAborted();
      return {
        schema_version: "security-report/v1",
        kind: args.kind,
        session_id: agent.id,
        file_path: path,
        filename: attachment.name,
        content_type: "text/html; charset=utf-8",
        bytes: attachment.bytes,
        sha256: createHash3("sha256").update(data).digest("hex"),
        attachment_id: attachment.attachmentId,
        source,
        generated_at: (/* @__PURE__ */ new Date()).toISOString(),
        ...inspectionPresentation ? { presentation: inspectionPresentation } : {},
        ...faultPresentation ? { presentation: faultPresentation } : {},
        message: args.kind === "inspection" ? `\u5DF2\u4FDD\u5B58\u672C\u4F1A\u8BDD\u539F\u5DE1\u68C0 ${source.run_id} \u7684\u5B8C\u6574HTML\uFF0C\u672A\u91CD\u8DD1\u6216\u91CD\u7ED8\u3002${args.selection === "latest_completed" ? `\u6309\u7528\u6237\u660E\u786E\u8981\u6C42\u9009\u62E9\u6700\u8FD1\u5DF2\u5B8C\u6210\u62A5\u544A\uFF1B\u8DF3\u8FC7\uFF1A${skippedInspectionRuns.map((item) => `${item.run_id}\uFF08${item.status}\uFF09`).join("\u3001") || "\u65E0"}\uFF1B\u4E0D\u662F\u6700\u65B0\u5DE1\u68C0\u7ED3\u679C\u58F0\u660E\u3002` : args.run_id !== void 0 ? "\u6309\u663E\u5F0Frun_id\u9009\u62E9\uFF0C\u672A\u5207\u6362\u5176\u4ED6\u8FD0\u884C\uFF0C\u4E0D\u5192\u79F0\u6700\u65B0\u7ED3\u679C\u3002" : "\u672C\u4F1A\u8BDD\u552F\u4E00\u5DE1\u68C0\u6765\u6E90\u3002"}\u53EF\u539F\u751F\u9884\u89C8\u3001\u4E0B\u8F7D\uFF1B\u4E0D\u8868\u793A\u5168\u90E8\u6B63\u5E38\u3002` : troubleshooting && args.run_id !== void 0 ? "\u5DF2\u6309\u663E\u5F0Frun_id\u4FDD\u5B58\u672C\u4F1A\u8BDD\u539F\u6545\u969CRun\u7684\u5B8C\u6574HTML\uFF0C\u4E0D\u5192\u79F0\u672C\u4F1A\u8BDD\u6700\u65B0\u7ED3\u679C\u3002\u53EF\u539F\u751F\u9884\u89C8\u3001\u4E0B\u8F7D\uFF1B\u4E0D\u8868\u793A\u6545\u969C\u5DF2\u4FEE\u590D\u3002" : "HTML\u62A5\u544A\u6587\u4EF6\u5DF2\u751F\u6210\u3002\u53EF\u5728\u672C\u6B21\u62A5\u544A\u5361\u7247\u9884\u89C8\u6216\u4E0B\u8F7DHTML\uFF1B\u751F\u6210\u6587\u4EF6\u4E0D\u8868\u793A\u6545\u969C\u5DF2\u4FEE\u590D\u6216\u5DE1\u68C0\u5168\u90E8\u6B63\u5E38\u3002"
      };
    }
  });
}
export {
  apply,
  inject,
  name,
  reportValue,
  requireReportRequest
};
