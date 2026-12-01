# -*- coding: utf-8 -*-
"""
合成测试场景生成器（纯内存事件，不接触真实文件系统）
=====================================================

规模（题面上限内）：
    对象 10 个（OBJ-01..OBJ-10；其中 OBJ-06 由 E03 同名替换事件诞生）
    目录事件 12 个（E01..E12，seq 连续）
    请求 6 个（REQ-001..REQ-006）

目录布局（seq=0 初始态）：
    VROOT
    ├── share/                         OBJ-01  受准目录根 AUTH-DIR-SHARE
    │   ├── audit/                     OBJ-02
    │   │   ├── note.txt               OBJ-03  (E01 更名 note-v2.txt)
    │   │   └── secret.txt             OBJ-05  (E03 被 OBJ-06 同名替换)
    │   └── data.bin                   OBJ-04  (E02 跨父移到 VROOT 下)
    └── ctl/                           OBJ-07  两层目录对照受准根 AUTH-DIR-CTL
        └── l1/                        OBJ-08  第一层子目录（E06 更名 layer1）
            └── l2/                    OBJ-09  第二层子目录（E07 更名 layer2）
                └── ctrl.txt           OBJ-10  (E08 更名 / E09 跨层移动)

请求与验收点对应：
    REQ-001 两层目录对照（长窗口含更名+跨层移动+根更名）→ 准入
    REQ-002 更名验收（检查后同目录改名，稳定句柄不变）     → 准入
    REQ-003 同名新对象 + 只钉名字的旧回执 + 提交新句柄   → 拒绝（最早 E03）
    REQ-004 旧句柄跨父移动脱离受准根                     → 拒绝（最早 E02）
    REQ-005 固定对象授权 + 同名替换不转移旧句柄 + 写能力  → 准入
    REQ-006 写意向但句柄只有 read 能力                    → 拒绝（能力原因）

运行：python -B scenario.py [输出路径]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

LIMITS = {"objects": 10, "events": 18, "requests": 6}


def build_fixture() -> dict:
    fixture = {
        "scenario": "file-proxy-check-use-toctou-synthetic-v1",
        "description": (
            "文件代理检查/使用时点核验合成场景：路径分量、父子关系变更事件、"
            "检查回执、稳定带代次句柄与访问意向均为纯内存数据。"
        ),
        "limits": LIMITS,
        "vroot_note": "__VROOT__ 为合成文件系统虚拟锚点，不计入对象预算。",
        # ---- 10 个对象（gen 为句柄代次；born_seq 非空表示由事件诞生） ----
        "objects": [
            {"id": "OBJ-01", "kind": "dir", "gen": 1, "born_seq": None,
             "role": "/share 受准目录根（AUTH-DIR-SHARE）"},
            {"id": "OBJ-02", "kind": "dir", "gen": 1, "born_seq": None,
             "role": "/share/audit 目录"},
            {"id": "OBJ-03", "kind": "file", "gen": 1, "born_seq": None,
             "role": "note.txt，更名验收对象（REQ-002）"},
            {"id": "OBJ-04", "kind": "file", "gen": 1, "born_seq": None,
             "role": "data.bin，跨父移出受准根对象（REQ-004）"},
            {"id": "OBJ-05", "kind": "file", "gen": 1, "born_seq": None,
             "role": "secret.txt 旧对象；固定对象授权目标（REQ-005）"},
            {"id": "OBJ-06", "kind": "file", "gen": 1, "born_seq": 3,
             "role": "E03 同名替换产生的新对象（REQ-003 提交的漂移句柄）"},
            {"id": "OBJ-07", "kind": "dir", "gen": 1, "born_seq": None,
             "role": "/ctl 两层目录对照受准根（AUTH-DIR-CTL）"},
            {"id": "OBJ-08", "kind": "dir", "gen": 1, "born_seq": None,
             "role": "对照树第一层子目录 l1"},
            {"id": "OBJ-09", "kind": "dir", "gen": 1, "born_seq": None,
             "role": "对照树第二层子目录 l2"},
            {"id": "OBJ-10", "kind": "file", "gen": 1, "born_seq": None,
             "role": "ctrl.txt 对照树叶文件（REQ-001/REQ-006）"},
        ],
        # ---- seq=0 的目录边：(父, 名字) -> 对象 ----
        "initial_entries": [
            {"parent": "__VROOT__", "name": "share", "object": "OBJ-01"},
            {"parent": "OBJ-01", "name": "audit", "object": "OBJ-02"},
            {"parent": "OBJ-02", "name": "note.txt", "object": "OBJ-03"},
            {"parent": "OBJ-01", "name": "data.bin", "object": "OBJ-04"},
            {"parent": "OBJ-02", "name": "secret.txt", "object": "OBJ-05"},
            {"parent": "__VROOT__", "name": "ctl", "object": "OBJ-07"},
            {"parent": "OBJ-07", "name": "l1", "object": "OBJ-08"},
            {"parent": "OBJ-08", "name": "l2", "object": "OBJ-09"},
            {"parent": "OBJ-09", "name": "ctrl.txt", "object": "OBJ-10"},
        ],
        # ---- 授权：两个目录根 + 一个固定对象 ----
        "authorizations": [
            {"id": "AUTH-DIR-SHARE", "kind": "dir", "root_object": "OBJ-01",
             "root_path": ["share"], "operations": ["read", "write"],
             "description": "目录根授权：提交时句柄对象的实时祖先链必须仍含 OBJ-01"},
            {"id": "AUTH-DIR-CTL", "kind": "dir", "root_object": "OBJ-07",
             "root_path": ["ctl"], "operations": ["read", "write"],
             "description": "两层目录小对照根：ctl/l1/l2/ctrl.txt"},
            {"id": "AUTH-OBJ-SECRET", "kind": "object", "target_object": "OBJ-05",
             "target_gen": 1, "operations": ["read", "write"],
             "description": "固定对象授权：句柄必须绑定 OBJ-05@1，同名替换不转移"},
        ],
        # ---- 12 个会变更父子关系/名字绑定的目录事件 ----
        "events": [
            {"seq": 1, "id": "E01", "type": "rename", "object": "OBJ-03",
             "old_name": "note.txt", "new_name": "note-v2.txt",
             "summary": "同目录更名：/share/audit/note.txt → note-v2.txt（父子归属不变）"},
            {"seq": 2, "id": "E02", "type": "move", "object": "OBJ-04",
             "from_parent": "OBJ-01", "from_name": "data.bin",
             "to_parent": "__VROOT__", "to_name": "data.bin",
             "summary": "跨父移动：/share/data.bin → /data.bin（旧句柄脱离 share 受准根）"},
            {"seq": 3, "id": "E03", "type": "replace", "parent": "OBJ-02",
             "name": "secret.txt", "old_object": "OBJ-05", "new_object": "OBJ-06",
             "summary": "同名替换：audit/secret.txt 条目由旧对象 OBJ-05 换绑为新对象 OBJ-06"},
            {"seq": 4, "id": "E04", "type": "rename", "object": "OBJ-06",
             "old_name": "secret.txt", "new_name": "secret-new.txt",
             "summary": "同名替换后的新对象随即更名（位于 REQ-003/005 使用水位之后）"},
            {"seq": 5, "id": "E05", "type": "rename", "object": "OBJ-02",
             "old_name": "audit", "new_name": "audit-logs",
             "summary": "目录更名：/share/audit → /share/audit-logs"},
            {"seq": 6, "id": "E06", "type": "rename", "object": "OBJ-08",
             "old_name": "l1", "new_name": "layer1",
             "summary": "对照树第一层目录更名：ctl/l1 → ctl/layer1"},
            {"seq": 7, "id": "E07", "type": "rename", "object": "OBJ-09",
             "old_name": "l2", "new_name": "layer2",
             "summary": "对照树第二层目录更名：l2 → layer2"},
            {"seq": 8, "id": "E08", "type": "rename", "object": "OBJ-10",
             "old_name": "ctrl.txt", "new_name": "ctrl-data.txt",
             "summary": "对照树叶文件更名：ctrl.txt → ctrl-data.txt"},
            {"seq": 9, "id": "E09", "type": "move", "object": "OBJ-10",
             "from_parent": "OBJ-09", "from_name": "ctrl-data.txt",
             "to_parent": "OBJ-08", "to_name": "ctrl-data.txt",
             "summary": "对照树跨层移动：ctrl-data.txt 从 layer2 上移到 layer1"},
            {"seq": 10, "id": "E10", "type": "rename", "object": "OBJ-01",
             "old_name": "share", "new_name": "share-root",
             "summary": "受准根目录自身更名：share → share-root（对象 ID 不变）"},
            {"seq": 11, "id": "E11", "type": "rename", "object": "OBJ-07",
             "old_name": "ctl", "new_name": "ctl-root",
             "summary": "对照受准根更名：ctl → ctl-root"},
            {"seq": 12, "id": "E12", "type": "move", "object": "OBJ-03",
             "from_parent": "OBJ-02", "from_name": "note-v2.txt",
             "to_parent": "OBJ-01", "to_name": "note-v2.txt",
             "summary": "note-v2.txt 从 audit-logs 移到 share-root 根下（流末噪声事件）"},
        ],
        # ---- 6 个请求：每个含检查回执 + 使用时提交的稳定句柄/意向/能力 ----
        "requests": [
            {
                "id": "REQ-001",
                "title": "两层目录对照：长窗口历经更名与跨层移动，按 ID 绑定受准根",
                "authorization_id": "AUTH-DIR-CTL",
                "check_seq": 5, "use_seq": 12,
                "intent": "read",
                "receipt": {
                    "receipt_id": "RC-001", "pin": "handle",
                    "path": ["ctl", "l1", "l2", "ctrl.txt"],
                    "handle": {"object_id": "OBJ-10", "gen": 1},
                    "ancestor_chain": ["OBJ-07", "OBJ-08", "OBJ-09", "OBJ-10"],
                },
                "commit": {
                    "handle": {"object_id": "OBJ-10", "gen": 1},
                    "op": "read", "capabilities": ["read"],
                },
            },
            {
                "id": "REQ-002",
                "title": "更名验收：检查后目标同目录更名，稳定句柄与祖先链不变",
                "authorization_id": "AUTH-DIR-SHARE",
                "check_seq": 0, "use_seq": 1,
                "intent": "read",
                "receipt": {
                    "receipt_id": "RC-002", "pin": "handle",
                    "path": ["share", "audit", "note.txt"],
                    "handle": {"object_id": "OBJ-03", "gen": 1},
                    "ancestor_chain": ["OBJ-01", "OBJ-02", "OBJ-03"],
                },
                "commit": {
                    "handle": {"object_id": "OBJ-03", "gen": 1},
                    "op": "read", "capabilities": ["read"],
                },
            },
            {
                "id": "REQ-003",
                "title": "同名新对象验收（名字回执）：旧回执只钉名字，替换后提交新句柄",
                "authorization_id": "AUTH-DIR-SHARE",
                "check_seq": 2, "use_seq": 3,
                "intent": "read",
                "receipt": {
                    "receipt_id": "RC-003", "pin": "name",
                    "path": ["share", "audit", "secret.txt"],
                },
                "commit": {
                    # 代理在替换后按同名/重解析提交了新对象句柄（TOCTOU 漂移）
                    "handle": {"object_id": "OBJ-06", "gen": 1},
                    "op": "read", "capabilities": ["read"],
                },
            },
            {
                "id": "REQ-004",
                "title": "旧句柄脱离受准根验收：文件被跨父移出 /share，仍提交旧句柄",
                "authorization_id": "AUTH-DIR-SHARE",
                "check_seq": 0, "use_seq": 2,
                "intent": "read",
                "receipt": {
                    "receipt_id": "RC-004", "pin": "handle",
                    "path": ["share", "data.bin"],
                    "handle": {"object_id": "OBJ-04", "gen": 1},
                    "ancestor_chain": ["OBJ-01", "OBJ-04"],
                },
                "commit": {
                    "handle": {"object_id": "OBJ-04", "gen": 1},
                    "op": "read", "capabilities": ["read"],
                },
            },
            {
                "id": "REQ-005",
                "title": "同名新对象验收（固定对象授权）：句柄不转移，写能力齐备",
                "authorization_id": "AUTH-OBJ-SECRET",
                "check_seq": 2, "use_seq": 3,
                "intent": "write",
                "receipt": {
                    "receipt_id": "RC-005", "pin": "handle",
                    "path": ["share", "audit", "secret.txt"],
                    "handle": {"object_id": "OBJ-05", "gen": 1},
                    "ancestor_chain": ["OBJ-01", "OBJ-02", "OBJ-05"],
                },
                "commit": {
                    # 代理始终持有检查时解析的旧对象稳定句柄
                    "handle": {"object_id": "OBJ-05", "gen": 1},
                    "op": "write", "capabilities": ["read", "write"],
                },
            },
            {
                "id": "REQ-006",
                "title": "写入能力核验：身份与祖先合法，句柄仅 read 能力",
                "authorization_id": "AUTH-DIR-CTL",
                "check_seq": 5, "use_seq": 6,
                "intent": "write",
                "receipt": {
                    "receipt_id": "RC-006", "pin": "handle",
                    "path": ["ctl", "l1", "l2", "ctrl.txt"],
                    "handle": {"object_id": "OBJ-10", "gen": 1},
                    "ancestor_chain": ["OBJ-07", "OBJ-08", "OBJ-09", "OBJ-10"],
                },
                "commit": {
                    "handle": {"object_id": "OBJ-10", "gen": 1},
                    "op": "write", "capabilities": ["read"],
                },
            },
        ],
    }
    return fixture


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("fixture.json")
    fx = build_fixture()
    out.write_text(json.dumps(fx, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"已生成合成夹具：{out}")
    print(f"对象 {len(fx['objects'])}/{LIMITS['objects']}，"
          f"事件 {len(fx['events'])}/{LIMITS['events']}，"
          f"请求 {len(fx['requests'])}/{LIMITS['requests']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
