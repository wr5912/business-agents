// notification-actions.ts
function notificationIncidentIds(item) {
  const values = [item.incidentId, ...Array.isArray(item.incidentIds) ? item.incidentIds : []];
  return [...new Set(values.filter((id) => typeof id === "string" && !!id.trim()).map((id) => id.trim()))];
}

// notification-feed.ts
var incidentCardKey = (id) => `incident:${id}`;
function projectNotificationCards(rows, activity = /* @__PURE__ */ new Map(), readAt = /* @__PURE__ */ new Map()) {
  const cards = /* @__PURE__ */ new Map();
  for (const row of [...rows].sort((a, b) => b.receivedAt - a.receivedAt || a.eventKey.localeCompare(b.eventKey))) {
    const ids = notificationIncidentIds(row);
    if (!ids.length) {
      cards.set(row.eventKey, { ...row, updatedAt: row.receivedAt });
      continue;
    }
    for (const id of ids) {
      const key = incidentCardKey(id);
      const previous = cards.get(key);
      const incidentName = ids.length === 1 ? row.incidentName : "";
      const incidentDescription = ids.length === 1 ? row.incidentDescription : "";
      if (previous) {
        cards.set(key, {
          ...previous,
          incidentName: previous.incidentName || incidentName,
          incidentDescription: previous.incidentDescription || incidentDescription,
          severity: previous.severity || row.severity,
          links: [.../* @__PURE__ */ new Set([...previous.links, ...row.links])]
        });
        continue;
      }
      const stateAt = activity.get(id) ?? 0;
      const updatedAt = Math.max(row.receivedAt, stateAt);
      cards.set(key, {
        ...row,
        eventKey: key,
        incidentId: id,
        incidentIds: [id],
        incidentName,
        incidentDescription,
        updatedAt,
        isRead: (readAt.get(key) ?? -Infinity) >= updatedAt || row.isRead && stateAt <= row.receivedAt
      });
    }
  }
  return [...cards.values()].sort((a, b) => b.updatedAt - a.updatedAt || b.receivedAt - a.receivedAt || a.eventKey.localeCompare(b.eventKey));
}
function nextIncidentActivity(previous, userKey, state, now, hash) {
  if (!state.fresh || state.error) return previous;
  if (previous?.stateVersion != null && state.stateVersion != null && state.stateVersion < previous.stateVersion) return previous;
  const { checkedAt, fresh, error, attemptedAt, updatedAt, ...semantic } = state;
  const signature = hash(JSON.stringify(semantic));
  if (previous?.signature === signature) return previous;
  return {
    userKey,
    incidentId: state.incidentId,
    signature,
    stateVersion: state.stateVersion,
    updatedAt: previous ? Math.max(now, previous.updatedAt + 1) : 0
  };
}
export {
  incidentCardKey,
  nextIncidentActivity,
  projectNotificationCards
};
