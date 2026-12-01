# 文件代理 Check-Time / Use-Time 防护审核器

针对「文件代理在**检查请求时**把路径名解析成带代次的对象句柄、**稍后**才提交读/写」
这一检查时点与使用时点分离（TOCTOU）的虚构场景，提供一个只分析**合成内存事件**的
防护审核器。它重放目录事件流，判定同一次请求在检查与使用之间是否始终绑定
**同一受准对象 + 合法祖先**，并在写入前核对句柄操作能力。

## 快速运行（Windows PowerShell / Python 3.12，仅标准库）

```powershell
cd D:\Zhongqiang-20261202-vsi0wxz6\zq44910-20261202-0001-r1-work\file_proxy_auditor
python -B scenario.py                                   # 生成 fixture.json（10 对象/12 事件/6 请求）
python -B test_auditor.py                               # 14 项验收断言（应全部 OK）
python -B auditor.py audit --fixture fixture.json --out out
python -B auditor.py replay --evidence out\evidence.json # 独立重放核验 6/6
```

产出：

- `out/audit_report.md` —— 中文审核报告：逐请求裁决、最早致拒身份事件、窗口事件差分、验收矩阵；
- `out/audit_results.json` —— 机器可读的全部裁决与判定明细；
- `out/evidence.json` —— 6 个可重放证据包（内嵌完整夹具、逐事件轨迹、SHA-256）。

## 文件职责

| 文件 | 职责 |
|---|---|
| `auditor.py` | 状态机（rename/move/replace 重放）、路径/祖先链解析、单请求审核管线、证据哈希与 `audit`/`replay`/`validate` CLI、Markdown 报告渲染 |
| `scenario.py` | 合成场景唯一作者：构建 10 对象、12 事件、3 条授权、6 请求并写出 `fixture.json` |
| `fixture.json` | 测试输入（纯内存路径分量、目录事件、检查回执、稳定句柄、访问意向） |
| `test_auditor.py` | 验收测试：六请求预期裁决、三类验收场景、两层目录对照、证据篡改检测、超预算/句柄漂移探针 |
| `out/` | 审核报告、结果 JSON、证据包（已随本目录生成，可随时重新生成） |

## 审核语义

### 身份模型

- 对象有稳定 ID（`OBJ-01…`）与代次 `gen`；检查时路径解析结果为句柄 `{object_id, gen}`。
- 目录状态是边集合 `(父对象ID 或虚拟锚点 `__VROOT__`, 名字) → 子对象 ID`，
  外加每个对象的当前位置 `loc[oid] = (parent, name)`；`replace` 使旧对象**脱链但仍存活**
  （稳定句柄继续指向它），新对象在同名条目诞生。
- 名字是易变标签，**对象 ID 与祖先链 ID 才是绑定依据**；更名只改名字分量，
  跨父移动/同名替换才改变父子关联。`__VROOT__` 是路径起点锚点，不计入 10 对象预算。

### 两类授权

- `kind="dir"`（目录根，如 `AUTH-DIR-SHARE→OBJ-01`、对照 `AUTH-DIR-CTL→OBJ-07`）：
  提交时点用**提交句柄对象的实时祖先链**（按 ID）核验是否仍包含受准根；
  更名根/祖先、同目录改名均不影响；跨父移出或替换脱链即拒绝
  （`HANDLE_NOT_WITHIN_AUTHORIZED_ROOT`）。
- `kind="object"`（固定对象，如 `AUTH-OBJ-SECRET→OBJ-05@1`）：
  提交句柄必须与授权对象 `object_id+gen` 同一；同名替换产生的新对象不会让稳定句柄
  自动转移（`FIXED_OBJECT_SCOPE_MISMATCH`）。固定对象授权按身份成立，
  即使该对象在事件中已脱离目录条目（证据中显式记录 `object_detached`）。

### 两类检查回执

- `pin="handle"`：回执记录解析句柄与祖先链 ID，审核器先重放校验回执真实性
  （`RECEIPT_HANDLE_MISMATCH` / `RECEIPT_CHAIN_MISMATCH`），再比对提交句柄；
  不一致即 `CHECK_USE_HANDLE_MISMATCH`。
- `pin="name"`：回执只固定路径名字。窗口内一旦发生**触及该路径绑定的目录关联变化**
  （move 跨父 / replace 换绑），旧回执立即失效，判 `NAME_ONLY_RECEIPT_STALE_RECHECK`
  （访问拒绝、须重新检查），**不得凭同名仍存在而通过**；报告同时给出重放重建的
  检查时绑定与提交句柄的交叉比对。

### 能力闸门

- 提交句柄携带 `capabilities`；`intent="write"` 时必须含 `write`，否则
  `HANDLE_CAPABILITY_DENIED`（写入前核验）。能力拒绝不产生身份因果事件，
  报告中 `earliest_identity_change_event=null` 并明确说明原因。

### 「最早身份变化事件」的选取

对每个请求按 `check_seq < seq ≤ use_seq` 取窗口事件做逐事件差分
（回执路径前后解析、提交对象祖先链、受准根包含标志、变更是否触及检查时观察集）。
裁决拒绝时，取所有身份类否定结论中 `causal_seq` 最小的事件；能力类拒绝无身份因果事件。
与本请求绑定无关的事件（如 REQ-001 窗口内 share 子树的 E10/E12）会被标记
`touches_request_binding=false`，不会被误判为致拒事件。

### 规模强制

加载夹具即校验 `对象 ≤ 10、事件 ≤ 18、请求 ≤ 6`、事件 seq 连续、引用完整、
水位合法；超限抛 `FixtureError`（有专门测试）。

## 本场景裁决结果（与 `out/audit_report.md` 一致）

| 请求 | 验收点 | 水位 | 裁决 | 最早致拒事件 | 主代码 |
|---|---|---|---|---|---|
| REQ-001 | 两层目录对照（`ctl/l1/l2/ctrl.txt`，长窗口含 5 次相关更名/移动） | 5→12 | ✅ ALLOW | — | `ROOT_CONTAINMENT_OK` |
| REQ-002 | 更名：E01 `note.txt→note-v2.txt`，句柄 OBJ-03@1 不变 | 0→1 | ✅ ALLOW | — | — |
| REQ-003 | 同名新对象：E03 以 OBJ-06 替换 OBJ-05；名字回执 + 提交新句柄 | 2→3 | ⛔ DENY | **E03** (seq 3, replace) | `NAME_ONLY_RECEIPT_STALE_RECHECK` |
| REQ-004 | 旧句柄脱离受准根：E02 OBJ-04 从 `/share` 移到 `/data.bin` | 0→2 | ⛔ DENY | **E02** (seq 2, move) | `HANDLE_NOT_WITHIN_AUTHORIZED_ROOT` |
| REQ-005 | 同名新对象 + 固定对象授权：提交 OBJ-05@1 不转移，write 能力齐 | 2→3 | ✅ ALLOW | — | `FIXED_OBJECT_BINDING_OK` |
| REQ-006 | 写入能力：身份/祖先合法，句柄仅 `[read]` | 5→6 | ⛔ DENY | 无（能力原因） | `HANDLE_CAPABILITY_DENIED` |

关键对照：同一事件 E03、同一被替换对象 OBJ-05，REQ-003（目录授权 + 名字回执 +
漂移新句柄）被拒绝，REQ-005（固定对象授权 + 句柄回执 + 旧稳定句柄 + 写能力）准入——
直观体现「绑身份不绑名字」的审核原则。

## 可重放证据

每个证据包包含：夹具全文与 `fixture_sha256`、请求与授权、12 事件完整重放轨迹、
评估结果，以及对「除 `evidence_sha256` 外的规范 JSON」计算的 SHA-256。
`auditor.py replay` 会：① 重算哈希；② 用内嵌夹具重新执行审核；
③ 比对 `decision / deny_codes / earliest_identity_change_event`。
测试中的篡改探针证明：改裁决、改事件都会使核验失败。

> 边界声明：本审核器只分析合成事件与内存数据，不读取或修改真实文件系统。
