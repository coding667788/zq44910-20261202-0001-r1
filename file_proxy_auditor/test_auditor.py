# -*- coding: utf-8 -*-
"""
验收测试：运行 `python -B test_auditor.py`
覆盖题面三类验收场景 + 两层目录对照 + 名字回执规则 + 写能力闸门 + 证据可重放。
另含两个内存探针（不改变交付夹具的 10/12/6 规模）：
  - 把 REQ-003 改成 handle 钉扎但提交新句柄，应触发 CHECK_USE_HANDLE_MISMATCH；
  - 构造 11 个对象的夹具，加载必须被预算校验拒绝。
"""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import auditor as au  # noqa: E402
from scenario import build_fixture  # noqa: E402

FIXTURE_PATH = HERE / "fixture.json"


def load_or_build() -> dict:
    if FIXTURE_PATH.exists():
        return au.load_fixture(FIXTURE_PATH)
    fx = build_fixture()
    FIXTURE_PATH.write_text(json.dumps(fx, ensure_ascii=False, indent=2), encoding="utf-8")
    au.validate_fixture(fx)
    return fx


class FixtureBudgets(unittest.TestCase):
    def test_limits_respected(self):
        fx = load_or_build()
        self.assertLessEqual(len(fx["objects"]), au.LIMITS["objects"])
        self.assertLessEqual(len(fx["events"]), au.LIMITS["events"])
        self.assertLessEqual(len(fx["requests"]), au.LIMITS["requests"])
        # 本场景按上限尺度设计：10 对象 / 12 事件 / 6 请求
        self.assertEqual((len(fx["objects"]), len(fx["events"]), len(fx["requests"])),
                         (10, 12, 6))

    def test_over_budget_rejected(self):
        fx = copy.deepcopy(load_or_build())
        fx["objects"].append({"id": "OBJ-11", "kind": "file", "gen": 1, "born_seq": None})
        with self.assertRaises(au.FixtureError):
            au.validate_fixture(fx)


class Decisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = load_or_build()
        cls.results, cls.bundles = au.audit_all(cls.fx)
        cls.by_id = {r["request_id"]: r for r in cls.results}
        cls.pack = {"schema": au.PACK_SCHEMA, "fixture_sha256": au.fixture_hash(cls.fx),
                    "bundles": cls.bundles}

    def test_overall_decisions(self):
        expected = {
            "REQ-001": ("ALLOW", None),
            "REQ-002": ("ALLOW", None),
            "REQ-003": ("DENY", "E03"),
            "REQ-004": ("DENY", "E02"),
            "REQ-005": ("ALLOW", None),
            "REQ-006": ("DENY", None),  # 能力拒绝，无身份因果事件
        }
        for rid, (decision, causal) in expected.items():
            r = self.by_id[rid]
            self.assertEqual(r["decision"], decision,
                             f"{rid} findings={[f['code'] for f in r['findings']]}")
            ev = r["earliest_identity_change_event"]
            self.assertEqual(ev["event_id"] if ev else None, causal,
                             f"{rid} earliest event")

    def test_req001_two_level_control_survives_churn(self):
        r = self.by_id["REQ-001"]
        cv = r["check_view"]
        # 检查时路径恰好经过 3 个目录对象（受准根 + 两层子目录）
        self.assertEqual(cv["path"], ["ctl", "l1", "l2", "ctrl.txt"])
        self.assertEqual(cv["handle"], {"object_id": "OBJ-10", "gen": 1})
        self.assertEqual(cv["chain_ids"], ["OBJ-07", "OBJ-08", "OBJ-09", "OBJ-10"])
        # 使用时经历 E06/E07/E08/E09/E11：链收缩为 OBJ-07→OBJ-08→OBJ-10，根仍在
        self.assertEqual(r["use_view"]["submitted_chain_ids"], ["OBJ-07", "OBJ-08", "OBJ-10"])
        self.assertIn("ROOT_CONTAINMENT_OK", [f["code"] for f in r["findings"]])
        touched = {e["event_id"] for e in r["observed_identity_events"]}
        self.assertEqual(touched, {"E06", "E07", "E08", "E09", "E11"})
        # 无关的 share 子树事件 E10/E12 不得被计为本请求绑定变化
        self.assertNotIn("E10", touched)
        self.assertNotIn("E12", touched)

    def test_req002_rename_tolerated_by_stable_handle(self):
        r = self.by_id["REQ-002"]
        self.assertEqual(r["decision"], "ALLOW")
        self.assertEqual(r["window"]["event_ids"], ["E01"])
        # 旧路径名在使用水位已不存在（更名），但句柄 OBJ-03 与祖先链完好
        self.assertFalse(r["use_view"]["receipt_path_resolution"].get("resolved"))
        self.assertEqual(r["use_view"]["submitted_handle"], {"object_id": "OBJ-03", "gen": 1})
        self.assertEqual(r["use_view"]["submitted_chain_ids"], ["OBJ-01", "OBJ-02", "OBJ-03"])
        self.assertEqual(r["observed_identity_events"][0]["event_id"], "E01")

    def test_req003_same_name_new_object_name_receipt_denied(self):
        r = self.by_id["REQ-003"]
        codes = r["deny_codes"]
        self.assertIn("NAME_ONLY_RECEIPT_STALE_RECHECK", codes)
        # 同名路径在使用水位解析到新对象 OBJ-06 —— 这正是「凭同名通过」的陷阱
        rp = r["use_view"]["receipt_path_resolution"]
        self.assertTrue(rp["resolved"])
        self.assertEqual(rp["handle"]["object_id"], "OBJ-06")
        self.assertEqual(r["check_view"]["handle"]["object_id"], "OBJ-05")
        self.assertEqual(r["earliest_identity_change_event"]["seq"], 3)
        # 提交的新句柄本身仍在目录根内（目录包含性通过），拒绝 purely 来自证据/身份绑定
        self.assertIn("ROOT_CONTAINMENT_OK", [f["code"] for f in r["findings"]])
        self.assertTrue(any("OBJ-05" in f["message"] and "OBJ-06" in f["message"]
                            for f in r["findings"]))

    def test_req004_old_handle_escapes_root(self):
        r = self.by_id["REQ-004"]
        self.assertIn("HANDLE_NOT_WITHIN_AUTHORIZED_ROOT", r["deny_codes"])
        self.assertEqual(r["earliest_identity_change_event"]["event_id"], "E02")
        # E02 之后 OBJ-04 直接挂在 VROOT 下，链中没有受准根 OBJ-01
        self.assertEqual(r["use_view"]["submitted_chain_ids"], ["OBJ-04"])
        self.assertFalse(r["use_view"]["object_detached"])  # 仍有父条目，只是在根外
        # 窗口内 E01 与本请求无关，因果扫描必须锁定 E02
        root_flags = {s["event_id"]: s["root_contained_after"] for s in r["window"]["steps"]}
        self.assertEqual(root_flags["E01"], True)
        self.assertEqual(root_flags["E02"], False)

    def test_req005_fixed_object_handle_does_not_transfer(self):
        r = self.by_id["REQ-005"]
        self.assertEqual(r["decision"], "ALLOW")
        self.assertIn("FIXED_OBJECT_BINDING_OK", [f["code"] for f in r["findings"]])
        self.assertIn("HANDLE_CAPABILITY_OK", [f["code"] for f in r["findings"]])
        self.assertEqual(r["use_view"]["submitted_handle"], {"object_id": "OBJ-05", "gen": 1})
        # E03 后 OBJ-05 已脱链，但固定对象授权按身份继续有效（证据中明确记录）
        self.assertTrue(r["use_view"]["object_detached"])
        # 同名路径使用时指向新对象 OBJ-06，审核器没有采用它
        self.assertEqual(r["use_view"]["receipt_path_resolution"]["handle"]["object_id"], "OBJ-06")

    def test_req006_write_capability_gate(self):
        r = self.by_id["REQ-006"]
        self.assertEqual(r["decision"], "DENY")
        self.assertEqual(r["deny_codes"], ["HANDLE_CAPABILITY_DENIED"])
        self.assertIsNone(r["earliest_identity_change_event"])
        self.assertIn("E06", {e["event_id"] for e in r["observed_identity_events"]})
        self.assertTrue(any("write" in f["message"] for f in r["findings"]
                            if f["code"] == "HANDLE_CAPABILITY_DENIED"))

    def test_handle_pinned_mismatch_probe(self):
        """内存探针：REQ-003 改为 handle 回执钉扎 OBJ-05，但提交 OBJ-06 → 同一性拒绝。"""
        fx = copy.deepcopy(self.fx)
        req = next(r for r in fx["requests"] if r["id"] == "REQ-003")
        req["receipt"] = {
            "receipt_id": "RC-003-PROBE", "pin": "handle",
            "path": ["share", "audit", "secret.txt"],
            "handle": {"object_id": "OBJ-05", "gen": 1},
            "ancestor_chain": ["OBJ-01", "OBJ-02", "OBJ-05"],
        }
        r = au.evaluate_request(fx, req)
        self.assertEqual(r["decision"], "DENY")
        self.assertIn("CHECK_USE_HANDLE_MISMATCH", r["deny_codes"])
        self.assertEqual(r["earliest_identity_change_event"]["event_id"], "E03")
        self.assertNotIn("NAME_ONLY_RECEIPT_STALE_RECHECK", r["deny_codes"])


class EvidenceReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = load_or_build()
        cls.results, cls.bundles = au.audit_all(cls.fx)

    def test_each_bundle_verifies(self):
        for b in self.bundles:
            ok, problems = au.verify_bundle(b)
            self.assertTrue(ok, f"{b['request_id']}: {problems}")

    def test_pack_replay(self):
        pack = {"schema": au.PACK_SCHEMA, "bundles": self.bundles}
        ok_count, msgs = au.verify_pack(pack)
        self.assertEqual(ok_count, len(self.bundles))
        self.assertTrue(all(m.startswith("[REPLAY OK]") for m in msgs))

    def test_tampered_evaluation_fails_hash_and_replay(self):
        b = copy.deepcopy(self.bundles[2])  # REQ-003
        # 篡改证据中的裁决但不重算哈希
        b["evaluation"]["decision"] = "ALLOW"
        ok, problems = au.verify_bundle(b)
        self.assertFalse(ok)
        self.assertTrue(any("哈希不符" in p or "decision 不一致" in p for p in problems))

    def test_tampered_fixture_fails(self):
        b = copy.deepcopy(self.bundles[0])
        b["fixture"]["events"][0]["new_name"] = "hacked.txt"  # 破坏重放一致性
        ok, problems = au.verify_bundle(b)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
