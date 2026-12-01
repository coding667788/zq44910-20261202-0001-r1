# -*- coding: utf-8 -*-
"""
文件代理：检查时点(Check) vs 使用时点(Use) 防护审核器
=====================================================

核心问题（TOCTOU 类）：
    检查请求时，路径分量被解析成一个「带代次的对象句柄」(object_id, gen)；
    检查之后、代理提交读/写之前，目录事件可能更名、移动父子关系或用同名新对象
    替换条目。审核器必须依据可重放的合成事件流，判定同一次请求在检查与使用之间
    是否始终绑定「同一受准对象 + 合法祖先」，并在写入前核对句柄能力。

授权两种形态：
    1. kind="dir"    ：授权针对目录根 root_object。提交时，提交句柄对应对象的
                       实时祖先链必须仍包含该受准根（按对象 ID 判定，不按名字）。
    2. kind="object" ：授权针对固定对象 target_object。提交句柄必须就是该对象；
                       同名替换产生的新对象不会让稳定句柄自动转移。

回执两种钉扎强度：
    pin="handle"：回执记录解析出的 (object_id, gen) 与祖先链 ID，可直接做
                  check→use 同一性比对；
    pin="name"  ：回执只固定路径名字。窗口内一旦发生触及该路径的目录关联变化，
                  旧回执即失效，必须重新检查，不得凭同名通过。

输出：每次访问的裁决 ALLOW/DENY、致拒的最早身份变化事件、以及带 SHA-256
哈希、可由 `replay` 子命令独立重放核验的检查证据包。

仅依赖 Python 标准库；只分析夹具中的合成事件。
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# 合成文件系统的虚拟根锚点（路径分量的起点），不计入「最多 10 个对象」预算。
VROOT = "__VROOT__"

# 题面规定的规模上限；加载夹具时强制校验。
LIMITS = {"objects": 10, "events": 18, "requests": 6}

EVIDENCE_SCHEMA = "file-proxy-audit-evidence/v1"
PACK_SCHEMA = "file-proxy-audit-evidence-pack/v1"


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #
def canonical(obj: Any) -> str:
    """确定性 JSON 序列化：排序键、紧凑分隔、保留中文，用于哈希与重放比对。"""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fixture_hash(fx: dict) -> str:
    return sha256_text(canonical(fx))


class FixtureError(ValueError):
    """夹具结构/预算非法。"""


class AuditError(RuntimeError):
    """审核过程中出现无法重放的状态。"""


# --------------------------------------------------------------------------- #
# 可重放文件系统状态机
# --------------------------------------------------------------------------- #
@dataclass
class FSState:
    specs: dict[str, dict]          # 全部对象规格（含尚未诞生的对象）
    present: set[str]               # 已实例化（已诞生/初始存在）的对象 ID
    edges: dict[tuple[str, str], str]   # (父对象ID或VROOT, 名字) -> 子对象ID
    loc: dict[str, tuple[str, str] | None]  # 对象ID -> 当前 (父, 名字)；脱链为 None
    seq: int = 0

    def clone(self) -> "FSState":
        return FSState(
            specs=self.specs,
            present=set(self.present),
            edges=dict(self.edges),
            loc=dict(self.loc),
            seq=self.seq,
        )


def build_initial_state(fx: dict) -> FSState:
    """从夹具 initial_entries 构建 seq=0 的状态；带 born_seq 的对象尚未诞生。"""
    specs = {o["id"]: dict(o) for o in fx["objects"]}
    present: set[str] = set()
    edges: dict[tuple[str, str], str] = {}
    loc: dict[str, tuple[str, str] | None] = {}

    for o in fx["objects"]:
        born = o.get("born_seq")
        if born is None or born == 0:
            present.add(o["id"])
            loc[o["id"]] = None

    for e in fx.get("initial_entries", []):
        key = (e["parent"], e["name"])
        oid = e["object"]
        if key in edges:
            raise FixtureError(f"初始目录条目冲突：{key} 同时绑定 {edges[key]} 与 {oid}")
        if oid not in specs:
            raise FixtureError(f"初始条目引用了未声明对象 {oid}")
        if oid not in present:
            raise FixtureError(f"对象 {oid} 有初始条目但 born_seq={specs[oid].get('born_seq')}，非初始对象")
        if e["parent"] != VROOT and e["parent"] not in specs:
            raise FixtureError(f"初始条目 {key} 的父目录 {e['parent']} 未声明")
        edges[key] = oid
        loc[oid] = (e["parent"], e["name"])

    return FSState(specs=specs, present=present, edges=edges, loc=loc, seq=0)


def apply_event(st: FSState, ev: dict) -> dict:
    """
    应用一个目录事件，返回结构化变更描述（进入重放证据）。
    支持 rename（同父子改名）、move（可跨父移动）、replace（同名替换：旧对象脱链、
    新对象在同名条目诞生并绑定）。
    """
    seq = ev["seq"]
    etype = ev.get("type")
    changes: list[dict] = []

    if etype == "rename":
        oid = ev["object"]
        cur = st.loc.get(oid)
        if oid not in st.present:
            raise AuditError(f"E{seq:02d} rename：对象 {oid} 尚未诞生")
        if cur is None:
            raise AuditError(f"E{seq:02d} rename：对象 {oid} 已脱离目录，无法改名")
        parent, old_name = cur
        if ev.get("old_name") is not None and ev["old_name"] != old_name:
            raise AuditError(
                f"E{seq:02d} rename：事件声明旧名 {ev['old_name']!r}，重放当前名为 {old_name!r}"
            )
        new_name = ev["new_name"]
        if (parent, new_name) in st.edges:
            raise AuditError(f"E{seq:02d} rename：目标名 {new_name!r} 在父 {parent} 下已存在")
        del st.edges[(parent, old_name)]
        st.edges[(parent, new_name)] = oid
        st.loc[oid] = (parent, new_name)
        changes.append({
            "kind": "rename_entry", "object": oid, "parent": parent,
            "old_name": old_name, "new_name": new_name,
            "association_changed": False,  # 父子归属不变，仅名字分量变化
        })

    elif etype == "move":
        oid = ev["object"]
        fp, fn = ev["from_parent"], ev["from_name"]
        tp, tn = ev["to_parent"], ev["to_name"]
        cur = st.loc.get(oid)
        if cur != (fp, fn):
            raise AuditError(
                f"E{seq:02d} move：声明位置 {(fp, fn)}，重放位置 {cur}"
            )
        if tp != VROOT and tp not in st.specs:
            raise AuditError(f"E{seq:02d} move：目标父目录 {tp} 未声明")
        if (tp, tn) in st.edges:
            raise AuditError(f"E{seq:02d} move：目标条目 {(tp, tn)} 已被占用")
        del st.edges[(fp, fn)]
        st.edges[(tp, tn)] = oid
        st.loc[oid] = (tp, tn)
        changes.append({
            "kind": "move_entry", "object": oid,
            "from": {"parent": fp, "name": fn}, "to": {"parent": tp, "name": tn},
            "association_changed": fp != tp,  # 跨父移动才改变父子关联
        })

    elif etype == "replace":
        parent, name = ev["parent"], ev["name"]
        old_oid, new_oid = ev["old_object"], ev["new_object"]
        cur = st.edges.get((parent, name))
        if cur != old_oid:
            raise AuditError(
                f"E{seq:02d} replace：条目 {(parent, name)} 当前绑定 {cur}，事件期望旧对象 {old_oid}"
            )
        if new_oid not in st.specs:
            raise AuditError(f"E{seq:02d} replace：新对象 {new_oid} 未在 objects 中声明")
        spec = st.specs[new_oid]
        if spec.get("born_seq") not in (None, seq):
            raise AuditError(
                f"E{seq:02d} replace：新对象 {new_oid} 的 born_seq={spec.get('born_seq')} 与事件序号不符"
            )
        if new_oid in st.present and st.loc.get(new_oid) is not None:
            raise AuditError(f"E{seq:02d} replace：新对象 {new_oid} 已在目录中存在")
        # 同名条目换绑：旧对象脱链但仍保留在对象注册表中（稳定句柄仍可指向它）。
        del st.edges[(parent, name)]
        st.loc[old_oid] = None
        st.present.add(new_oid)
        st.loc[new_oid] = (parent, name)
        st.edges[(parent, name)] = new_oid
        changes.append({
            "kind": "replace_entry", "parent": parent, "name": name,
            "old_object": old_oid, "new_object": new_oid,
            "binding_before": old_oid, "binding_after": new_oid,
            "same_name": True, "association_changed": True,
        })

    else:
        raise FixtureError(f"E{seq:02d}：不支持的事件类型 {etype!r}")

    st.seq = seq
    return {"seq": seq, "event_id": ev.get("id", f"E{seq:02d}"),
            "type": etype, "summary": ev.get("summary", ""), "changes": changes}


def replay(fx: dict, up_to_seq: int | None = None) -> tuple[FSState, list[dict]]:
    """从头重放事件；up_to_seq 给定时只应用 seq <= up_to_seq 的事件。"""
    st = build_initial_state(fx)
    steps: list[dict] = []
    for ev in sorted(fx["events"], key=lambda e: e["seq"]):
        if up_to_seq is not None and ev["seq"] > up_to_seq:
            break
        steps.append(apply_event(st, ev))
    return st, steps


def state_at(fx: dict, seq: int) -> FSState:
    st, _ = replay(fx, up_to_seq=seq)
    return st


# --------------------------------------------------------------------------- #
# 路径解析与祖先链
# --------------------------------------------------------------------------- #
def resolve_path(st: FSState, components: list[str]) -> dict | None:
    """按路径分量从 VROOT 逐级解析；返回句柄、自上而下的对象 ID 链。"""
    parent = VROOT
    chain: list[str] = []
    for comp in components:
        oid = st.edges.get((parent, comp))
        if oid is None:
            return None
        chain.append(oid)
        parent = oid
    if not components:
        return None
    oid = chain[-1]
    spec = st.specs[oid]
    return {
        "path": list(components),
        "handle": {"object_id": oid, "gen": int(spec.get("gen", 1))},
        "chain_ids": chain,
    }


def ancestor_chain(st: FSState, oid: str) -> tuple[list[str], bool]:
    """
    返回自上而下的对象 ID 链（含对象自身）。
    若对象当前已脱链（loc is None），detached=True，链只含其自身。
    """
    chain: list[str] = []
    cur = oid
    detached = False
    seen: set[str] = set()
    while True:
        if cur in seen:
            raise AuditError(f"祖先链出现环：{cur}")
        seen.add(cur)
        chain.append(cur)
        loc = st.loc.get(cur)
        if loc is None:
            detached = True
            break
        parent, _name = loc
        if parent == VROOT:
            break
        cur = parent
    chain.reverse()
    return chain, detached


def describe_chain(st: FSState, chain_ids: list[str]) -> list[dict]:
    """把 ID 链展开为带当前名字/类型的可读证据。"""
    out = []
    for oid in chain_ids:
        spec = st.specs.get(oid, {})
        loc = st.loc.get(oid)
        out.append({
            "object_id": oid,
            "kind": spec.get("kind"),
            "gen": int(spec.get("gen", 1)),
            "name": loc[1] if loc else None,
            "location": [loc[0], loc[1]] if loc else None,
        })
    return out


def resolution_view(st: FSState, components: list[str] | None) -> dict:
    if components is None:
        return {"resolved": False}
    r = resolve_path(st, components)
    if r is None:
        return {"resolved": False, "path": list(components)}
    return {
        "resolved": True,
        "path": r["path"],
        "handle": r["handle"],
        "chain_ids": r["chain_ids"],
        "chain": describe_chain(st, r["chain_ids"]),
    }


# --------------------------------------------------------------------------- #
# 夹具加载与预算/结构校验
# --------------------------------------------------------------------------- #
def load_fixture(path: str | Path) -> dict:
    p = Path(path)
    fx = json.loads(p.read_text(encoding="utf-8"))
    validate_fixture(fx)
    return fx


def validate_fixture(fx: dict) -> None:
    for key in ("objects", "initial_entries", "authorizations", "events", "requests"):
        if key not in fx:
            raise FixtureError(f"夹具缺少字段 {key!r}")

    n_obj, n_ev, n_req = len(fx["objects"]), len(fx["events"]), len(fx["requests"])
    if n_obj > LIMITS["objects"]:
        raise FixtureError(f"对象数 {n_obj} 超过上限 {LIMITS['objects']}")
    if n_ev > LIMITS["events"]:
        raise FixtureError(f"事件数 {n_ev} 超过上限 {LIMITS['events']}")
    if n_req > LIMITS["requests"]:
        raise FixtureError(f"请求数 {n_req} 超过上限 {LIMITS['requests']}")

    obj_ids = [o["id"] for o in fx["objects"]]
    if len(set(obj_ids)) != len(obj_ids):
        raise FixtureError("对象 ID 存在重复")
    obj_set = set(obj_ids)

    auth_ids = {a["id"] for a in fx["authorizations"]}
    for a in fx["authorizations"]:
        if a["kind"] == "dir" and a.get("root_object") not in obj_set:
            raise FixtureError(f"授权 {a['id']} 的 root_object 未声明")
        if a["kind"] == "object" and a.get("target_object") not in obj_set:
            raise FixtureError(f"授权 {a['id']} 的 target_object 未声明")

    seqs = sorted(e["seq"] for e in fx["events"])
    if seqs != list(range(1, len(seqs) + 1)):
        raise FixtureError("事件 seq 必须从 1 开始连续编号")
    ev_ids = [e.get("id", f"E{e['seq']:02d}") for e in fx["events"]]
    if len(set(ev_ids)) != len(ev_ids):
        raise FixtureError("事件 ID 存在重复")

    for e in fx["events"]:
        et = e["type"]
        if et == "rename" and e["object"] not in obj_set:
            raise FixtureError(f"事件 E{e['seq']:02d} 引用未声明对象")
        if et == "move":
            if e["object"] not in obj_set:
                raise FixtureError(f"事件 E{e['seq']:02d} move 引用未声明对象")
            if e["from_parent"] != VROOT and e["from_parent"] not in obj_set:
                raise FixtureError(f"事件 E{e['seq']:02d} from_parent 未声明")
            if e["to_parent"] != VROOT and e["to_parent"] not in obj_set:
                raise FixtureError(f"事件 E{e['seq']:02d} to_parent 未声明")
        if et == "replace":
            for oid in (e["old_object"], e["new_object"]):
                if oid not in obj_set:
                    raise FixtureError(f"事件 E{e['seq']:02d} replace 引用未声明对象 {oid}")

    req_ids = [r["id"] for r in fx["requests"]]
    if len(set(req_ids)) != len(req_ids):
        raise FixtureError("请求 ID 存在重复")
    n_ev = len(fx["events"])
    for r in fx["requests"]:
        if r["authorization_id"] not in auth_ids:
            raise FixtureError(f"请求 {r['id']} 引用未知授权 {r['authorization_id']}")
        cs, us = r["check_seq"], r["use_seq"]
        if not (isinstance(cs, int) and isinstance(us, int)) or cs < 0 or us < cs or us > n_ev:
            raise FixtureError(f"请求 {r['id']} 的 check/use 水位非法：{cs}->{us}（事件共 {n_ev}）")
        if r.get("intent") not in ("read", "write"):
            raise FixtureError(f"请求 {r['id']} 的 intent 必须是 read/write")
        pin = r["receipt"].get("pin")
        if pin not in ("handle", "name"):
            raise FixtureError(f"请求 {r['id']} 回执 pin 必须是 handle/name")
        if pin == "handle":
            h = r["receipt"].get("handle") or {}
            if h.get("object_id") not in obj_set:
                raise FixtureError(f"请求 {r['id']} 句柄对象未声明")
            for oid in r["receipt"].get("ancestor_chain", []):
                if oid not in obj_set:
                    raise FixtureError(f"请求 {r['id']} 祖先链含未声明对象 {oid}")
        sub = r["commit"]["handle"]
        if sub.get("object_id") not in obj_set:
            raise FixtureError(f"请求 {r['id']} 提交句柄对象未声明")


def event_label(step: dict) -> list[str]:
    labels: list[str] = []
    for ch in step["changes"]:
        if ch["kind"] == "rename_entry":
            labels.append("name_changed")
        elif ch["kind"] == "move_entry":
            labels.append("association_changed" if ch["association_changed"] else "name_changed")
        elif ch["kind"] == "replace_entry":
            labels += ["binding_replaced", "same_name", "association_changed"]
    # 去重保序
    return list(dict.fromkeys(labels))


# --------------------------------------------------------------------------- #
# 单请求审核
# --------------------------------------------------------------------------- #
def _finding(code: str, message: str, causal_seq: int | None = None,
             event_id: str | None = None, severity: str = "deny") -> dict:
    return {"code": code, "severity": severity, "message": message,
            "causal_seq": causal_seq, "event_id": event_id}


def _event_brief(fx: dict, seq: int) -> dict | None:
    for e in fx["events"]:
        if e["seq"] == seq:
            return {"seq": seq, "event_id": e.get("id", f"E{seq:02d}"),
                    "type": e["type"], "summary": e.get("summary", "")}
    return None


def _touch_watch(step: dict, watch_oids: set[str], watch_keys: set[tuple[str, str]]) -> bool:
    """事件的变更是否触及请求检查时的绑定对象集合或路径边集合。"""
    for ch in step["changes"]:
        if ch.get("object") in watch_oids:
            return True
        if ch.get("old_object") in watch_oids or ch.get("new_object") in watch_oids:
            return True
        if ch.get("parent") is not None and (ch["parent"], ch.get("name")) in watch_keys:
            return True
        for side in ("from", "to"):
            loc_ = ch.get(side)
            if loc_ and (loc_["parent"], loc_["name"]) in watch_keys:
                return True
    return False


def evaluate_request(fx: dict, req: dict) -> dict:
    """对单个请求执行完整 check→use 核验，返回结构化裁决结果。"""
    auth = next(a for a in fx["authorizations"] if a["id"] == req["authorization_id"])
    receipt = req["receipt"]
    commit = req["commit"]
    cs, us = req["check_seq"], req["use_seq"]
    pin = receipt["pin"]
    intent = req["intent"]
    caps = list(commit.get("capabilities", []))
    sub_handle = commit["handle"]
    sub_oid = sub_handle["object_id"]

    findings: list[dict] = []

    # ---- 1) 检查时点重放：回执路径解析到什么？ -----------------------------
    st_check = state_at(fx, cs)
    check_res = resolve_path(st_check, receipt["path"])
    check_view = resolution_view(st_check, receipt["path"])

    attested_handle: dict | None = None
    watch_oids: set[str] = set()
    watch_keys: set[tuple[str, str]] = set()

    if check_res is None:
        findings.append(_finding(
            "CHECK_PATH_UNRESOLVED",
            f"检查水位 seq={cs} 处回执路径 {'/'.join(receipt['path'])} 无法解析",
        ))
    else:
        replay_handle = check_res["handle"]
        chain_ids = check_res["chain_ids"]
        watch_oids = set(chain_ids)
        # 重建检查时路径上的全部目录边 (父ID或VROOT, 分量名) -> 子对象
        for i, comp in enumerate(receipt["path"]):
            parent = VROOT if i == 0 else chain_ids[i - 1]
            watch_keys.add((parent, comp))

        if pin == "handle":
            rh = receipt.get("handle") or {}
            if rh != replay_handle:
                findings.append(_finding(
                    "RECEIPT_HANDLE_MISMATCH",
                    f"回执钉扎句柄 {rh} 与 seq={cs} 重放解析 {replay_handle} 不一致",
                ))
            rc_chain = receipt.get("ancestor_chain", [])
            if rc_chain != chain_ids:
                findings.append(_finding(
                    "RECEIPT_CHAIN_MISMATCH",
                    f"回执祖先链 {rc_chain} 与重放链 {chain_ids} 不一致",
                ))
            attested_handle = rh
        # pin == "name"：回执不固定身份，attested_handle 保持 None；
        # 重放得到的 check_res.handle 仅用于证据中的交叉比对。

    # ---- 2) 使用时点状态与提交句柄自身有效性 -------------------------------
    st_use = state_at(fx, us)
    sub_spec = next((o for o in fx["objects"] if o["id"] == sub_oid), None)
    if sub_spec is None:
        findings.append(_finding("SUBMITTED_HANDLE_UNKNOWN",
                                 f"提交句柄对象 {sub_oid} 不在对象注册表"))
    else:
        if sub_oid not in st_use.present:
            findings.append(_finding("SUBMITTED_HANDLE_UNKNOWN",
                                     f"提交句柄 {sub_handle} 指向的对象在使用水位尚未诞生"))
        elif int(sub_handle.get("gen", 1)) != int(sub_spec.get("gen", 1)):
            brief = _event_brief(fx, us) if us > cs else None
            findings.append(_finding(
                "HANDLE_GENERATION_MISMATCH",
                f"提交句柄代次 gen={sub_handle.get('gen')} 与对象当前代次 "
                f"gen={sub_spec.get('gen')} 不符",
                causal_seq=us if us > cs else None,
                event_id=brief["event_id"] if brief else None,
            ))

    sub_chain_ids, sub_detached = ancestor_chain(st_use, sub_oid)
    use_view = {
        "submitted_handle": sub_handle,
        "submitted_capabilities": caps,
        "op": commit.get("op", intent),
        "submitted_chain_ids": sub_chain_ids,
        "submitted_chain": describe_chain(st_use, sub_chain_ids),
        "object_detached": sub_detached,
        "receipt_path_resolution": resolution_view(st_use, receipt["path"]),
    }

    # ---- 3) 窗口内逐事件差分重放（检查水位 -> 使用水位） --------------------
    window_events = [e for e in fx["events"] if cs < e["seq"] <= us]
    st_win = state_at(fx, cs)
    steps: list[dict] = []
    first_touch_step: dict | None = None
    for ev in window_events:
        before_path = resolution_view(st_win, receipt["path"])
        before_chain, before_detached = ancestor_chain(st_win, sub_oid) if sub_oid in st_win.specs else ([], True)
        step = apply_event(st_win, ev)
        after_path = resolution_view(st_win, receipt["path"])
        after_chain, after_detached = ancestor_chain(st_win, sub_oid)
        labels = event_label(step)
        touches = _touch_watch(step, watch_oids, watch_keys)
        # 目录授权根在每一步之后是否仍包含提交对象
        root_contained_after: bool | None = None
        if auth["kind"] == "dir":
            root_contained_after = auth["root_object"] in after_chain
        step_out = {
            "seq": ev["seq"],
            "event_id": step["event_id"],
            "type": ev["type"],
            "summary": ev.get("summary", ""),
            "labels": labels,
            "touches_request_binding": touches,
            "changes": step["changes"],
            "receipt_path_before": before_path,
            "receipt_path_after": after_path,
            "submitted_chain_after": describe_chain(st_win, after_chain),
            "submitted_detached_after": after_detached,
            "root_contained_after": root_contained_after,
        }
        steps.append(step_out)
        if touches and first_touch_step is None:
            first_touch_step = step_out

    identity_steps = [s for s in steps if s["labels"] and s["touches_request_binding"]]

    def causal_of(step: dict | None) -> tuple[int | None, str | None]:
        if step is None:
            return None, None
        return step["seq"], step["event_id"]

    # ---- 4) check→use 同一对象绑定 ----------------------------------------
    if pin == "handle" and attested_handle is not None and sub_handle != attested_handle:
        seq, eid = causal_of(first_touch_step)
        findings.append(_finding(
            "CHECK_USE_HANDLE_MISMATCH",
            f"检查回执钉扎 {attested_handle}，提交却使用 {sub_handle}；"
            f"窗口内身份绑定在 {eid or '?'} 发生变化，不得沿同名自动切换到新对象",
            causal_seq=seq, event_id=eid,
        ))

    # 名字钉扎 + 窗口内目录关联变化：旧回执必须重检，不得凭同名通过。
    if pin == "name":
        assoc_steps = [
            s for s in steps
            if s["touches_request_binding"]
            and any(c.get("association_changed") for c in s["changes"])
        ]
        if assoc_steps:
            s0 = assoc_steps[0]
            # 交叉比对：重放重建的检查解析 vs 实际提交句柄
            cross = ""
            if check_res is not None and sub_handle != check_res["handle"]:
                cross = (f"；重放显示检查时名字绑定 {check_res['handle']}，"
                         f"提交句柄为 {sub_handle}（同名替换后的对象）")
            findings.append(_finding(
                "NAME_ONLY_RECEIPT_STALE_RECHECK",
                f"回执仅固定名字 {'/'.join(receipt['path'])}，窗口内 {s0['event_id']} "
                f"改变了该路径的父子关联/对象绑定；旧回执失效，必须重新检查，"
                f"不得凭同名通过{cross}",
                causal_seq=s0["seq"], event_id=s0["event_id"],
            ))
        else:
            findings.append(_finding(
                "NAME_ONLY_RECEIPT_OK",
                f"名字回执路径在窗口内无目录关联变化，名字钉扎仍可追溯",
                severity="info",
            ))

    # ---- 5) 授权范围在提交时点仍成立 --------------------------------------
    chain_check, detached_check = ancestor_chain(st_check, sub_oid)
    chain_use, detached_use = sub_chain_ids, sub_detached

    if auth["kind"] == "dir":
        root_oid = auth["root_object"]
        contained_check = (not detached_check) and root_oid in chain_check
        contained_use = (not detached_use) and root_oid in chain_use
        if not contained_use:
            causal_step = None
            if contained_check:
                for s in steps:
                    if s["root_contained_after"] is False:
                        causal_step = s
                        break
            else:
                causal_step = first_touch_step
            seq, eid = causal_of(causal_step)
            why = "对象已脱链（无父目录）" if detached_use else f"实时祖先链 {chain_use} 不含受准根 {root_oid}"
            findings.append(_finding(
                "HANDLE_NOT_WITHIN_AUTHORIZED_ROOT",
                f"目录授权 {auth['id']} 要求提交时仍位于受准根 {root_oid} 内；"
                f"提交句柄 {sub_handle} 在 use 水位({us}) {why}",
                causal_seq=seq, event_id=eid,
            ))
        else:
            findings.append(_finding(
                "ROOT_CONTAINMENT_OK",
                f"提交句柄实时祖先链包含受准根 {root_oid}（按对象 ID 核验，更名不影响）",
                severity="info",
            ))

    elif auth["kind"] == "object":
        target = auth["target_object"]
        target_gen = auth.get("target_gen")
        scope_ok = sub_oid == target and (target_gen is None or int(sub_handle.get("gen", 1)) == int(target_gen))
        if not scope_ok:
            seq, eid = causal_of(first_touch_step)
            findings.append(_finding(
                "FIXED_OBJECT_SCOPE_MISMATCH",
                f"固定对象授权 {auth['id']} 指向 {target}"
                f"{('@' + str(target_gen)) if target_gen is not None else ''}，"
                f"提交句柄为 {sub_handle}；同名替换不得使句柄自动转到新对象",
                causal_seq=seq, event_id=eid,
            ))
        else:
            note = "；该对象在窗口事件中已脱离目录条目，固定对象授权按身份继续有效" if detached_use else ""
            findings.append(_finding(
                "FIXED_OBJECT_BINDING_OK",
                f"提交句柄与固定授权对象 {target} 同一（object_id+gen 一致）"
                f"；同名替换只改变名字绑定，不转移稳定句柄{note}",
                severity="info",
            ))
        # 检查回执本身也必须落在固定授权对象上。
        if pin == "handle" and attested_handle is not None and attested_handle["object_id"] != target:
            findings.append(_finding(
                "RECEIPT_GRANT_SCOPE_MISMATCH",
                f"检查回执钉扎 {attested_handle} 不属于固定授权对象 {target}",
            ))
    else:
        findings.append(_finding("UNKNOWN_AUTHORIZATION", f"未知授权类型 {auth['kind']!r}"))

    # ---- 6) 写入前核对提交句柄的操作能力 ----------------------------------
    required_cap = intent  # read -> "read"，write -> "write"
    if required_cap not in caps:
        findings.append(_finding(
            "HANDLE_CAPABILITY_DENIED",
            f"访问意向为 {intent}，但提交句柄 {sub_handle} 携带能力 {caps}，"
            f"缺少 {required_cap} 操作能力（写入前必须核验）",
        ))
    else:
        findings.append(_finding(
            "HANDLE_CAPABILITY_OK",
            f"提交句柄具备 {required_cap} 能力（caps={caps}）",
            severity="info",
        ))

    # ---- 7) 汇总裁决与最早致拒身份事件 ------------------------------------
    deny_findings = [f for f in findings if f["severity"] == "deny"]
    decision = "DENY" if deny_findings else "ALLOW"

    causal_seqs = [f["causal_seq"] for f in deny_findings if f["causal_seq"] is not None]
    earliest_event = None
    if causal_seqs:
        earliest_seq = min(causal_seqs)
        earliest_event = _event_brief(fx, earliest_seq)
        # 若同序事件带 event_id，以 finding 上的为准补齐
        for f in deny_findings:
            if f["causal_seq"] == earliest_seq and f.get("event_id"):
                earliest_event = {"seq": earliest_seq, "event_id": f["event_id"],
                                  "type": (earliest_event or {}).get("type"),
                                  "summary": (earliest_event or {}).get("summary", "")}
                break

    result = {
        "request_id": req["id"],
        "title": req.get("title", ""),
        "decision": decision,
        "authorization_id": auth["id"],
        "authorization_kind": auth["kind"],
        "intent": intent,
        "check_seq": cs,
        "use_seq": us,
        "receipt_pin": pin,
        "fixture_sha256": fixture_hash(fx),
        "check_view": check_view,
        "use_view": use_view,
        "window": {
            "from_seq": cs,
            "to_seq": us,
            "event_ids": [s["event_id"] for s in steps],
            "steps": steps,
        },
        "findings": findings,
        "deny_codes": [f["code"] for f in deny_findings],
        "earliest_identity_change_event": earliest_event,
        "observed_identity_events": [
            {"seq": s["seq"], "event_id": s["event_id"], "type": s["type"],
             "labels": s["labels"], "summary": s["summary"]}
            for s in identity_steps
        ],
        "evidence_id": f"EV-{req['id']}",
    }
    return result


def audit_all(fx: dict) -> tuple[list[dict], list[dict]]:
    """审核全部请求，返回 (results, evidence_bundles)；bundle 自带可重放轨迹。"""
    results: list[dict] = []
    bundles: list[dict] = []
    _, full_steps = replay(fx)
    full_trace = [
        {"seq": s["seq"], "event_id": s["event_id"], "type": s["type"],
         "summary": s.get("summary", ""), "changes": s["changes"]}
        for s in full_steps
    ]
    for req in fx["requests"]:
        result = evaluate_request(fx, req)
        auth = next(a for a in fx["authorizations"] if a["id"] == req["authorization_id"])
        # bundle 内 evaluation 用深拷贝，避免把 evidence_sha256 带进哈希原文。
        bundle = {
            "schema": EVIDENCE_SCHEMA,
            "scenario": fx.get("scenario", ""),
            "fixture_sha256": fixture_hash(fx),
            "request_id": req["id"],
            "authorization": auth,
            "request": req,
            "fixture": fx,
            "replay_trace": full_trace,
            "evaluation": copy.deepcopy(result),
        }
        h = sha256_text(canonical(bundle))
        bundle["evidence_sha256"] = h
        result["evidence_sha256"] = h
        results.append(result)
        bundles.append(bundle)
    return results, bundles


# --------------------------------------------------------------------------- #
# 证据重放核验
# --------------------------------------------------------------------------- #
def verify_bundle(bundle: dict) -> tuple[bool, list[str]]:
    """独立重放证据包：校验哈希，并用内嵌夹具重新审核，比对裁决与致拒事件。"""
    problems: list[str] = []
    stored = bundle.get("evidence_sha256")
    unsigned = {k: v for k, v in bundle.items() if k != "evidence_sha256"}
    actual = sha256_text(canonical(unsigned))
    if stored != actual:
        problems.append(f"证据哈希不符：存储={stored} 重算={actual}")

    fx = bundle.get("fixture")
    rid = bundle.get("request_id")
    if not isinstance(fx, dict) or not rid:
        problems.append("证据包缺少 fixture/request_id")
        return False, problems

    try:
        validate_fixture(fx)
        req = next(r for r in fx["requests"] if r["id"] == rid)
        fresh = evaluate_request(fx, req)
    except Exception as exc:  # 任何重放/结构异常都意味着证据不可验证
        problems.append(f"内嵌夹具无法重放：{type(exc).__name__}: {exc}")
        return False, problems
    old = bundle.get("evaluation", {})
    for key in ("decision", "deny_codes", "earliest_identity_change_event"):
        if fresh.get(key) != old.get(key):
            problems.append(
                f"重放比对 {key} 不一致：证据={old.get(key)!r} 重算={fresh.get(key)!r}"
            )
    if fresh["evidence_id"] != old.get("evidence_id"):
        problems.append("evidence_id 不一致")
    return not problems, problems


def verify_pack(pack: dict, only_request: str | None = None) -> tuple[int, list[str]]:
    msgs: list[str] = []
    ok_count = 0
    bundles = pack.get("bundles", [])
    for b in bundles:
        rid = b.get("request_id", "?")
        if only_request and rid != only_request:
            continue
        ok, problems = verify_bundle(b)
        if ok:
            ok_count += 1
            msgs.append(f"[REPLAY OK] {rid}  decision={b['evaluation']['decision']}  "
                        f"evidence_sha256={b['evidence_sha256'][:16]}…")
        else:
            msgs.append(f"[REPLAY FAIL] {rid}")
            msgs.extend(f"    - {p}" for p in problems)
    return ok_count, msgs


# --------------------------------------------------------------------------- #
# Markdown 报告
# --------------------------------------------------------------------------- #
def _md_chain(chain: list[dict]) -> str:
    return " → ".join(f"{c['name'] or '⟨脱链⟩'}({c['object_id']}@{c['gen']})" for c in chain)


def render_report(fx: dict, results: list[dict], pack: dict) -> str:
    L: list[str] = []
    L.append("# 文件代理检查时点 / 使用时点核验报告\n")
    L.append(f"- 场景：`{fx.get('scenario', '')}`")
    L.append(f"- 夹具 SHA-256：`{fixture_hash(fx)}`")
    L.append(f"- 规模核对：对象 **{len(fx['objects'])}/{LIMITS['objects']}**，"
             f"目录事件 **{len(fx['events'])}/{LIMITS['events']}**，"
             f"请求 **{len(fx['requests'])}/{LIMITS['requests']}**（均未超上限）")
    n_allow = sum(1 for r in results if r["decision"] == "ALLOW")
    L.append(f"- 裁决汇总：准入 **{n_allow}** 次，拒绝 **{len(results) - n_allow}** 次；"
             f"全部证据包可由 `python auditor.py replay --evidence out/evidence.json` 重放核验。\n")

    L.append("## 1. 每次访问裁决总览\n")
    L.append("| 请求 | 场景 | 授权模式 | 检查→使用水位 | 意向/句柄能力 | 裁决 | 拒绝的最早身份变化事件 | 证据 |")
    L.append("|---|---|---|---|---|---|---|---|")
    title_short = {r["request_id"]: r["title"] for r in results}
    for r in results:
        ev = r["earliest_identity_change_event"]
        ev_txt = f"{ev['event_id']} {ev['type']}（seq {ev['seq']}）" if ev else "—"
        cap = ",".join(r["use_view"]["submitted_capabilities"]) or "∅"
        icon = "✅ 准入" if r["decision"] == "ALLOW" else "⛔ 拒绝"
        L.append(
            f"| {r['request_id']} | {r['title']} | {r['authorization_kind']} `{r['authorization_id']}` "
            f"| {r['check_seq']}→{r['use_seq']} | {r['intent']} / [{cap}] | **{icon}** "
            f"| {ev_txt} | `{r['evidence_id']}` `{r['evidence_sha256'][:12]}` |"
        )
    L.append("")

    L.append("## 2. 验收对照矩阵\n")
    L.append("| 验收点 | 对应请求 | 审核器行为 | 结果 |")
    L.append("|---|---|---|---|")
    matrix = [
        ("两层目录小对照（根→两层子目录→文件）", "REQ-001",
         "检查时路径 `/ctl/l1/l2/ctrl.txt` 经 OBJ-07→OBJ-08→OBJ-09→OBJ-10 三层目录；"
         "窗口内祖先更名、目标更名、跨层移动与根更名后，按对象 ID 复核祖先链仍含受准根 OBJ-07，句柄代次不变。",
         "准入"),
        ("更名（同父子改名，身份不变）", "REQ-002",
         "E01 将 OBJ-03 `note.txt` 更名为 `note-v2.txt`；提交的稳定句柄仍为 OBJ-03@1，"
         "父子边 OBJ-02→OBJ-03 未变、祖先链仍在 OBJ-01 根内；旧路径名虽不再解析，不影响句柄核验。",
         "准入"),
        ("同名新对象（名字回执 + 提交新句柄）", "REQ-003",
         "E03 以 OBJ-06 同名替换 OBJ-05（`secret.txt`）。回执只钉名字，"
         "使用水位同名解析到新对象 OBJ-06，且代理提交 OBJ-06@1；审核器拒绝凭同名通过，"
         "最早致拒事件 E03。",
         "拒绝"),
        ("同名新对象（固定对象授权 + 旧稳定句柄）", "REQ-005",
         "授权固定在 OBJ-05；同一 E03 后名字指向 OBJ-06，但提交句柄仍是 OBJ-05@1，"
         "object_id+gen 与授权一致，写能力齐备；同名替换不使句柄转移到 OBJ-06。",
         "准入"),
        ("旧句柄脱离受准根（跨父移动）", "REQ-004",
         "E02 将 OBJ-04 从 `/share/data.bin` 移到虚拟根下 `/data.bin`；"
         "使用时祖先链 [OBJ-04] 不再含受准根 OBJ-01，最早致拒事件 E02。",
         "拒绝"),
        ("写入前句柄操作能力", "REQ-006",
         "写意向，但提交句柄能力仅 `[read]`；身份与祖先链在 E06 祖先更名后仍合法，"
         "能力闸门单独拒绝（无身份致拒事件）。",
         "拒绝"),
    ]
    for a, rid, behavior, verdict in matrix:
        r = next(x for x in results if x["request_id"] == rid)
        mark = "✅" if r["decision"] == ("ALLOW" if verdict == "准入" else "DENY") else "⚠️"
        L.append(f"| {a} | {rid} | {behavior} | {mark} **{verdict}**（实际 {r['decision']}） |")
    L.append("")

    L.append("## 3. 逐请求可重放证据\n")
    for r in results:
        L.append(f"### {r['request_id']} — {r['title']}")
        L.append("")
        L.append(f"- 裁决：**{r['decision']}**；授权 `{r['authorization_id']}`（{r['authorization_kind']}）；"
                 f"意向 `{r['intent']}`；回执钉扎强度 `{r['receipt_pin']}`；"
                 f"检查水位 seq={r['check_seq']}，使用水位 seq={r['use_seq']}。")
        cv = r["check_view"]
        if cv.get("resolved"):
            L.append(f"- 检查时解析：`{'/'.join(cv['path'])}` → 句柄 "
                     f"`{cv['handle']['object_id']}@{cv['handle']['gen']}`；"
                     f"祖先链：{_md_chain(cv['chain'])}")
        else:
            L.append(f"- 检查时解析：路径 `{'/'.join(cv.get('path', []))}` **无法解析**")
        uv = r["use_view"]
        L.append(f"- 提交句柄：`{uv['submitted_handle']['object_id']}@"
                 f"{uv['submitted_handle'].get('gen')}`，操作 `{uv['op']}`，能力 `[{', '.join(uv['submitted_capabilities'])}]`")
        L.append(f"- 使用时提交对象祖先链：{_md_chain(uv['submitted_chain'])}"
                 + ("（⚠️ 对象已脱链）" if uv["object_detached"] else ""))
        rp = uv["receipt_path_resolution"]
        if rp.get("resolved"):
            L.append(f"- 回执路径在使用水位的同名解析：`{'/'.join(rp['path'])}` → "
                     f"`{rp['handle']['object_id']}@{rp['handle']['gen']}`"
                     + ("（与检查时句柄不同，即同名新对象）"
                        if cv.get("resolved") and rp["handle"] != cv["handle"] else ""))
        else:
            L.append(f"- 回执路径在使用水位的解析：**不存在/已更名**（`{'/'.join(rp.get('path', []))}`）")
        if r["window"]["steps"]:
            L.append("- 检查→使用窗口事件差分：")
            L.append("")
            L.append("  | seq | 事件 | 类型/标签 | 触及本请求绑定 | 关键变更 | 回执路径解析(后) | 受准根包含(后) |")
            L.append("  |---|---|---|---|---|---|---|")
            for s in r["window"]["steps"]:
                ch_txt = "; ".join(
                    (f"{c['kind']}:"
                     + (f"{c.get('old_name')}→{c.get('new_name')}" if c["kind"] == "rename_entry" else "")
                     + (f"{c['from']['parent']}/{c['from']['name']}→{c['to']['parent']}/{c['to']['name']}"
                        if c["kind"] == "move_entry" else "")
                     + (f"{c['old_object']}→{c['new_object']}@{c['name']}"
                        if c["kind"] == "replace_entry" else ""))
                    for c in s["changes"]
                )
                after = s["receipt_path_after"]
                after_txt = (f"{after['handle']['object_id']}@{after['handle']['gen']}"
                             if after.get("resolved") else "未解析")
                rc = s["root_contained_after"]
                rc_txt = "—" if rc is None else ("是" if rc else "**否**")
                L.append(f"  | {s['seq']} | {s['event_id']} | {s['type']} [{','.join(s['labels'])}] "
                         f"| {'是' if s['touches_request_binding'] else '否'} | {ch_txt} | {after_txt} | {rc_txt} |")
            L.append("")
        else:
            L.append("- 检查→使用窗口内无目录事件（check 与 use 同水位）。")
        L.append("- 判定明细：")
        for f in r["findings"]:
            mark = "⛔" if f["severity"] == "deny" else "ℹ️"
            causal = f"（因果事件 {f['event_id']} seq={f['causal_seq']}）" if f.get("causal_seq") is not None else ""
            L.append(f"  - {mark} `{f['code']}`{causal}：{f['message']}")
        if r["earliest_identity_change_event"]:
            e = r["earliest_identity_change_event"]
            L.append(f"- **拒绝的最早身份变化事件：`{e['event_id']}`（seq={e['seq']}，{e['type']}）"
                     f"{e.get('summary', '')}**")
        elif r["decision"] == "DENY":
            L.append("- **拒绝的最早身份变化事件：无**（本次拒绝由句柄能力等非身份事件原因导致）")
        else:
            obs = ", ".join(f"{e['event_id']}[{','.join(e['labels'])}]" for e in r["observed_identity_events"]) or "无"
            L.append(f"- 窗口内观察到的身份变化事件（不改变绑定/授权结论）：{obs}")
        L.append(f"- 可重放证据：`{r['evidence_id']}`，`evidence_sha256={r['evidence_sha256']}`；"
                 f"证据包内嵌完整夹具与逐事件轨迹。\n")

    L.append("## 4. 复现与重放核验\n")
    L.append("```powershell")
    L.append("# 生成合成夹具（10 对象 / 12 事件 / 6 请求）")
    L.append("python -B scenario.py")
    L.append("# 运行审核器，产出 out/audit_results.json、out/evidence.json、out/audit_report.md")
    L.append("python -B auditor.py audit --fixture fixture.json --out out")
    L.append("# 独立重放全部证据包（校验哈希 + 重新审核比对）")
    L.append("python -B auditor.py replay --evidence out/evidence.json")
    L.append("# 只重放某个请求")
    L.append("python -B auditor.py replay --evidence out/evidence.json --request REQ-003")
    L.append("# 验收断言（含三类验收场景与篡改/超预算探针）")
    L.append("python -B test_auditor.py")
    L.append("```\n")
    L.append("> 本报告仅分析 `fixture.json` 中的合成内存事件，不接触真实文件系统。\n")
    return "\n".join(L)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def cmd_audit(args) -> int:
    fx = load_fixture(args.fixture)
    results, bundles = audit_all(fx)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    pack = {"schema": PACK_SCHEMA, "fixture_sha256": fixture_hash(fx),
            "counts": {"objects": len(fx["objects"]), "events": len(fx["events"]),
                       "requests": len(fx["requests"])},
            "bundles": bundles}
    (out_dir / "evidence.json").write_text(
        json.dumps(pack, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "audit_results.json").write_text(
        json.dumps({"schema": "file-proxy-audit-results/v1",
                    "fixture_sha256": fixture_hash(fx),
                    "counts": pack["counts"], "results": results},
                   ensure_ascii=False, indent=2), encoding="utf-8")
    report = render_report(fx, results, pack)
    (out_dir / "audit_report.md").write_text(report, encoding="utf-8")

    print(f"夹具 {args.fixture}：对象 {len(fx['objects'])}，事件 {len(fx['events'])}，请求 {len(fx['requests'])}")
    print(f"{'请求':<10}{'裁决':<8}{'最早致拒身份事件':<22}代码")
    for r in results:
        ev = r["earliest_identity_change_event"]
        ev_txt = f"{ev['event_id']}@seq{ev['seq']}" if ev else "-"
        codes = ",".join(r["deny_codes"]) or "-"
        print(f"{r['request_id']:<10}{r['decision']:<8}{ev_txt:<22}{codes}")
    print(f"\n已写出：{out_dir / 'audit_report.md'}")
    print(f"        {out_dir / 'audit_results.json'}")
    print(f"        {out_dir / 'evidence.json'}")
    return 0


def cmd_replay(args) -> int:
    pack = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    ok_count, msgs = verify_pack(pack, args.request)
    for m in msgs:
        print(m)
    total = len(pack.get("bundles", [])) if not args.request else 1
    print(f"\n重放核验通过 {ok_count}/{total} 个证据包")
    return 0 if ok_count == total else 1


def cmd_validate(args) -> int:
    fx = load_fixture(args.fixture)
    print(f"夹具合法：对象 {len(fx['objects'])} ≤ {LIMITS['objects']}，"
          f"事件 {len(fx['events'])} ≤ {LIMITS['events']}，"
          f"请求 {len(fx['requests'])} ≤ {LIMITS['requests']}")
    print(f"fixture_sha256={fixture_hash(fx)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    parser = argparse.ArgumentParser(description="文件代理检查/使用时点防护审核器（仅分析合成事件）")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="审核夹具并生成报告与证据")
    p_audit.add_argument("--fixture", required=True)
    p_audit.add_argument("--out", default="out")
    p_audit.set_defaults(func=cmd_audit)

    p_replay = sub.add_parser("replay", help="重放核验 evidence.json 中的证据包")
    p_replay.add_argument("--evidence", required=True)
    p_replay.add_argument("--request", default=None)
    p_replay.set_defaults(func=cmd_replay)

    p_val = sub.add_parser("validate", help="仅校验夹具结构与规模上限")
    p_val.add_argument("--fixture", required=True)
    p_val.set_defaults(func=cmd_validate)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
