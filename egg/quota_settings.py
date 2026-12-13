# SPDX-License-Identifier: Apache-2.0
"""Member quota selection, reserve configuration and manual expenses."""
import json
import re

from .storage import encoded

MONTH = re.compile(r"[1-9][0-9]{3}-(?:0[1-9]|1[0-2])")
TASK_UNKNOWN_LIMIT = 2
UNKNOWN_WINDOW_SECONDS = 3600


ANTIGRAVITY_GROUPS = {
    "gemini": "Gemini Models",
    "claude": "Claude and GPT models",
    "gpt": "Claude and GPT models",
}
ANTIGRAVITY_QUOTA_UNKNOWN = "Antigravity 會員派發缺少有效的官方額度觀測"


def allows_unknown_quota(provider, state):
    return (provider != "antigravity" and state.get("ready") and state.get("quota") is None
            and state.get("quota_applicable", True))


def quota_for_model(state, model):
    """Keep a missing Antigravity model-group observation unknown."""
    if state.get("id") != "antigravity":
        return state
    models = state.get("models", ())
    if model and model not in models:
        return state
    windows = state.get("quota_windows") or {}
    known_groups = {name.casefold() for name in ANTIGRAVITY_GROUPS.values()}
    grouped = {key: str(window.get("group") or "").casefold() for key, window in windows.items()}
    observed = set(grouped.values()) & known_groups
    if not observed:
        return state

    def model_group(name):
        return ANTIGRAVITY_GROUPS.get(name.split("-", 1)[0])

    group = model_group(model) if model else None
    expected = {group} if model else {model_group(name) for name in models}
    required = {name.casefold() for name in expected if name}
    if not required or not required.issubset(observed):
        unknown = {**state, "quota": None, "quota_source": "unknown", "quota_windows": {}}
        if group:
            unknown["quota_group"] = group
        return unknown
    if not group:
        return state
    selected = group.casefold()
    applicable = {key: window for key, window in windows.items()
                  if grouped[key] == selected or grouped[key] not in known_groups}
    return {**state, "quota_group": group, "quota_windows": applicable,
            "quota": min(window["remaining"] for window in applicable.values())}


def snapshot(store, providers):
    entries = store.rows("SELECT key,value FROM settings WHERE key LIKE 'reserve-%' OR key LIKE 'billing-%'")
    values = {row["key"]: json.loads(row["value"]) for row in entries}
    return {agent: {"reserve": values.get("reserve-" + agent, 20),
                    "billing": values.get("billing-" + agent, {"subscription": None, "api": None})}
            for agent in providers}


def api_months(store, providers):
    rows = store.rows("SELECT key,value FROM settings WHERE key LIKE 'billing-%' OR key LIKE 'api-expenses-%'")
    values = {row["key"]: json.loads(row["value"]) for row in rows}
    return {agent: sorted(api_records(values.get("api-expenses-" + agent, {}),
                                      values.get("billing-" + agent, {})).values(),
                          key=lambda entry: entry["month"], reverse=True)
            for agent in providers}


def api_records(history, billing):
    records = dict(history)
    if prior := billing.get("api"):
        records[prior["month"]] = prior
    return records


def amount_record(record, api=False):
    if record is None:
        return None
    if not isinstance(record, dict):
        raise ValueError("費用資料格式無效")
    amount = record.get("amount")
    currency = record.get("currency")
    if (not isinstance(amount, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,7})(?:\.[0-9]{1,4})?", amount)
            or not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency)):
        raise ValueError("請輸入有效金額與三碼幣別")
    value = {"amount": amount, "currency": currency}
    if api:
        month = record.get("month")
        if not isinstance(month, str) or not MONTH.fullmatch(month):
            raise ValueError("請選擇 API 費用所屬月份")
        value["month"] = month
    return value


def configure(store, providers, agent, data):
    if agent not in providers:
        raise ValueError("無效的成員")
    reserve = data.get("reserve")
    if type(reserve) is not int or not 0 <= reserve <= 100:
        raise ValueError("保留額度需為 0 至 100 的整數")
    changes = [("reserve-" + agent, reserve)]
    billing = None
    if "billing" in data:
        billing = data["billing"]
        if not isinstance(billing, dict) or billing.keys() != {"subscription", "api"}:
            raise ValueError("訂閱及 API 費用需要分開填寫")
        billing = {"subscription": amount_record(billing["subscription"]),
                   "api": amount_record(billing["api"], api=True)}
        remove_month = data.get("api_month")
        if remove_month is not None and (not isinstance(remove_month, str) or not MONTH.fullmatch(remove_month)):
            raise ValueError("請選擇有效的 API 費用月份")
    with store.db() as db:
        if billing is not None:
            db.execute("BEGIN IMMEDIATE")
            billing_key, history_key = "billing-" + agent, "api-expenses-" + agent
            stored = {key: json.loads(value) for key, value in db.execute(
                "SELECT key,value FROM settings WHERE key IN (?,?)", (billing_key, history_key))}
            prior = stored.get(billing_key, {})
            records = api_records(stored.get(history_key, {}), prior)
            previous = prior.get("api")
            if expense := billing["api"]:
                records[expense["month"]] = expense
            else:
                current_month = previous["month"] if previous else None
                target = remove_month or current_month
                records.pop(target, None)
                if target != current_month:
                    billing["api"] = previous
            changes += [(billing_key, billing), (history_key, records)]
        db.executemany("INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                       [(key, encoded(value)) for key, value in changes])
    return snapshot(store, [agent])[agent]
