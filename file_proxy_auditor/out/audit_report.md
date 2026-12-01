# 文件代理检查时点 / 使用时点核验报告

- 场景：`file-proxy-check-use-toctou-synthetic-v1`
- 夹具 SHA-256：`79fe96d7b9f5da4a7f8b942af625592f75ad49d5b3f42f775858ac014ef93ace`
- 规模核对：对象 **10/10**，目录事件 **12/18**，请求 **6/6**（均未超上限）
- 裁决汇总：准入 **3** 次，拒绝 **3** 次；全部证据包可由 `python auditor.py replay --evidence out/evidence.json` 重放核验。

## 1. 每次访问裁决总览

| 请求 | 场景 | 授权模式 | 检查→使用水位 | 意向/句柄能力 | 裁决 | 拒绝的最早身份变化事件 | 证据 |
|---|---|---|---|---|---|---|---|
| REQ-001 | 两层目录对照：长窗口历经更名与跨层移动，按 ID 绑定受准根 | dir `AUTH-DIR-CTL` | 5→12 | read / [read] | **✅ 准入** | — | `EV-REQ-001` `e5087971cd81` |
| REQ-002 | 更名验收：检查后目标同目录更名，稳定句柄与祖先链不变 | dir `AUTH-DIR-SHARE` | 0→1 | read / [read] | **✅ 准入** | — | `EV-REQ-002` `577fa12b8fe4` |
| REQ-003 | 同名新对象验收（名字回执）：旧回执只钉名字，替换后提交新句柄 | dir `AUTH-DIR-SHARE` | 2→3 | read / [read] | **⛔ 拒绝** | E03 replace（seq 3） | `EV-REQ-003` `d70d9059027d` |
| REQ-004 | 旧句柄脱离受准根验收：文件被跨父移出 /share，仍提交旧句柄 | dir `AUTH-DIR-SHARE` | 0→2 | read / [read] | **⛔ 拒绝** | E02 move（seq 2） | `EV-REQ-004` `0fea29ce3bd7` |
| REQ-005 | 同名新对象验收（固定对象授权）：句柄不转移，写能力齐备 | object `AUTH-OBJ-SECRET` | 2→3 | write / [read,write] | **✅ 准入** | — | `EV-REQ-005` `8230f3682646` |
| REQ-006 | 写入能力核验：身份与祖先合法，句柄仅 read 能力 | dir `AUTH-DIR-CTL` | 5→6 | write / [read] | **⛔ 拒绝** | — | `EV-REQ-006` `6589c3a20933` |

## 2. 验收对照矩阵

| 验收点 | 对应请求 | 审核器行为 | 结果 |
|---|---|---|---|
| 两层目录小对照（根→两层子目录→文件） | REQ-001 | 检查时路径 `/ctl/l1/l2/ctrl.txt` 经 OBJ-07→OBJ-08→OBJ-09→OBJ-10 三层目录；窗口内祖先更名、目标更名、跨层移动与根更名后，按对象 ID 复核祖先链仍含受准根 OBJ-07，句柄代次不变。 | ✅ **准入**（实际 ALLOW） |
| 更名（同父子改名，身份不变） | REQ-002 | E01 将 OBJ-03 `note.txt` 更名为 `note-v2.txt`；提交的稳定句柄仍为 OBJ-03@1，父子边 OBJ-02→OBJ-03 未变、祖先链仍在 OBJ-01 根内；旧路径名虽不再解析，不影响句柄核验。 | ✅ **准入**（实际 ALLOW） |
| 同名新对象（名字回执 + 提交新句柄） | REQ-003 | E03 以 OBJ-06 同名替换 OBJ-05（`secret.txt`）。回执只钉名字，使用水位同名解析到新对象 OBJ-06，且代理提交 OBJ-06@1；审核器拒绝凭同名通过，最早致拒事件 E03。 | ✅ **拒绝**（实际 DENY） |
| 同名新对象（固定对象授权 + 旧稳定句柄） | REQ-005 | 授权固定在 OBJ-05；同一 E03 后名字指向 OBJ-06，但提交句柄仍是 OBJ-05@1，object_id+gen 与授权一致，写能力齐备；同名替换不使句柄转移到 OBJ-06。 | ✅ **准入**（实际 ALLOW） |
| 旧句柄脱离受准根（跨父移动） | REQ-004 | E02 将 OBJ-04 从 `/share/data.bin` 移到虚拟根下 `/data.bin`；使用时祖先链 [OBJ-04] 不再含受准根 OBJ-01，最早致拒事件 E02。 | ✅ **拒绝**（实际 DENY） |
| 写入前句柄操作能力 | REQ-006 | 写意向，但提交句柄能力仅 `[read]`；身份与祖先链在 E06 祖先更名后仍合法，能力闸门单独拒绝（无身份致拒事件）。 | ✅ **拒绝**（实际 DENY） |

## 3. 逐请求可重放证据

### REQ-001 — 两层目录对照：长窗口历经更名与跨层移动，按 ID 绑定受准根

- 裁决：**ALLOW**；授权 `AUTH-DIR-CTL`（dir）；意向 `read`；回执钉扎强度 `handle`；检查水位 seq=5，使用水位 seq=12。
- 检查时解析：`ctl/l1/l2/ctrl.txt` → 句柄 `OBJ-10@1`；祖先链：ctl(OBJ-07@1) → l1(OBJ-08@1) → l2(OBJ-09@1) → ctrl.txt(OBJ-10@1)
- 提交句柄：`OBJ-10@1`，操作 `read`，能力 `[read]`
- 使用时提交对象祖先链：ctl-root(OBJ-07@1) → layer1(OBJ-08@1) → ctrl-data.txt(OBJ-10@1)
- 回执路径在使用水位的解析：**不存在/已更名**（`ctl/l1/l2/ctrl.txt`）
- 检查→使用窗口事件差分：

  | seq | 事件 | 类型/标签 | 触及本请求绑定 | 关键变更 | 回执路径解析(后) | 受准根包含(后) |
  |---|---|---|---|---|---|---|
  | 6 | E06 | rename [name_changed] | 是 | rename_entry:l1→layer1 | 未解析 | 是 |
  | 7 | E07 | rename [name_changed] | 是 | rename_entry:l2→layer2 | 未解析 | 是 |
  | 8 | E08 | rename [name_changed] | 是 | rename_entry:ctrl.txt→ctrl-data.txt | 未解析 | 是 |
  | 9 | E09 | move [association_changed] | 是 | move_entry:OBJ-09/ctrl-data.txt→OBJ-08/ctrl-data.txt | 未解析 | 是 |
  | 10 | E10 | rename [name_changed] | 否 | rename_entry:share→share-root | 未解析 | 是 |
  | 11 | E11 | rename [name_changed] | 是 | rename_entry:ctl→ctl-root | 未解析 | 是 |
  | 12 | E12 | move [association_changed] | 否 | move_entry:OBJ-02/note-v2.txt→OBJ-01/note-v2.txt | 未解析 | 是 |

- 判定明细：
  - ℹ️ `ROOT_CONTAINMENT_OK`：提交句柄实时祖先链包含受准根 OBJ-07（按对象 ID 核验，更名不影响）
  - ℹ️ `HANDLE_CAPABILITY_OK`：提交句柄具备 read 能力（caps=['read']）
- 窗口内观察到的身份变化事件（不改变绑定/授权结论）：E06[name_changed], E07[name_changed], E08[name_changed], E09[association_changed], E11[name_changed]
- 可重放证据：`EV-REQ-001`，`evidence_sha256=e5087971cd819b5aa814bc1929889ce798ad6b0d8dd5e5f96febd9c2d3cbe3ce`；证据包内嵌完整夹具与逐事件轨迹。

### REQ-002 — 更名验收：检查后目标同目录更名，稳定句柄与祖先链不变

- 裁决：**ALLOW**；授权 `AUTH-DIR-SHARE`（dir）；意向 `read`；回执钉扎强度 `handle`；检查水位 seq=0，使用水位 seq=1。
- 检查时解析：`share/audit/note.txt` → 句柄 `OBJ-03@1`；祖先链：share(OBJ-01@1) → audit(OBJ-02@1) → note.txt(OBJ-03@1)
- 提交句柄：`OBJ-03@1`，操作 `read`，能力 `[read]`
- 使用时提交对象祖先链：share(OBJ-01@1) → audit(OBJ-02@1) → note-v2.txt(OBJ-03@1)
- 回执路径在使用水位的解析：**不存在/已更名**（`share/audit/note.txt`）
- 检查→使用窗口事件差分：

  | seq | 事件 | 类型/标签 | 触及本请求绑定 | 关键变更 | 回执路径解析(后) | 受准根包含(后) |
  |---|---|---|---|---|---|---|
  | 1 | E01 | rename [name_changed] | 是 | rename_entry:note.txt→note-v2.txt | 未解析 | 是 |

- 判定明细：
  - ℹ️ `ROOT_CONTAINMENT_OK`：提交句柄实时祖先链包含受准根 OBJ-01（按对象 ID 核验，更名不影响）
  - ℹ️ `HANDLE_CAPABILITY_OK`：提交句柄具备 read 能力（caps=['read']）
- 窗口内观察到的身份变化事件（不改变绑定/授权结论）：E01[name_changed]
- 可重放证据：`EV-REQ-002`，`evidence_sha256=577fa12b8fe42a43b7f947bc7cac0ae4eaaa3cc5ba3d6172368002cde4bd70dd`；证据包内嵌完整夹具与逐事件轨迹。

### REQ-003 — 同名新对象验收（名字回执）：旧回执只钉名字，替换后提交新句柄

- 裁决：**DENY**；授权 `AUTH-DIR-SHARE`（dir）；意向 `read`；回执钉扎强度 `name`；检查水位 seq=2，使用水位 seq=3。
- 检查时解析：`share/audit/secret.txt` → 句柄 `OBJ-05@1`；祖先链：share(OBJ-01@1) → audit(OBJ-02@1) → secret.txt(OBJ-05@1)
- 提交句柄：`OBJ-06@1`，操作 `read`，能力 `[read]`
- 使用时提交对象祖先链：share(OBJ-01@1) → audit(OBJ-02@1) → secret.txt(OBJ-06@1)
- 回执路径在使用水位的同名解析：`share/audit/secret.txt` → `OBJ-06@1`（与检查时句柄不同，即同名新对象）
- 检查→使用窗口事件差分：

  | seq | 事件 | 类型/标签 | 触及本请求绑定 | 关键变更 | 回执路径解析(后) | 受准根包含(后) |
  |---|---|---|---|---|---|---|
  | 3 | E03 | replace [binding_replaced,same_name,association_changed] | 是 | replace_entry:OBJ-05→OBJ-06@secret.txt | OBJ-06@1 | 是 |

- 判定明细：
  - ⛔ `NAME_ONLY_RECEIPT_STALE_RECHECK`（因果事件 E03 seq=3）：回执仅固定名字 share/audit/secret.txt，窗口内 E03 改变了该路径的父子关联/对象绑定；旧回执失效，必须重新检查，不得凭同名通过；重放显示检查时名字绑定 {'object_id': 'OBJ-05', 'gen': 1}，提交句柄为 {'object_id': 'OBJ-06', 'gen': 1}（同名替换后的对象）
  - ℹ️ `ROOT_CONTAINMENT_OK`：提交句柄实时祖先链包含受准根 OBJ-01（按对象 ID 核验，更名不影响）
  - ℹ️ `HANDLE_CAPABILITY_OK`：提交句柄具备 read 能力（caps=['read']）
- **拒绝的最早身份变化事件：`E03`（seq=3，replace）同名替换：audit/secret.txt 条目由旧对象 OBJ-05 换绑为新对象 OBJ-06**
- 可重放证据：`EV-REQ-003`，`evidence_sha256=d70d9059027da94a2aee0f3e2bf0ad87ddc2d5dc84510d3e32d810fd0b67402e`；证据包内嵌完整夹具与逐事件轨迹。

### REQ-004 — 旧句柄脱离受准根验收：文件被跨父移出 /share，仍提交旧句柄

- 裁决：**DENY**；授权 `AUTH-DIR-SHARE`（dir）；意向 `read`；回执钉扎强度 `handle`；检查水位 seq=0，使用水位 seq=2。
- 检查时解析：`share/data.bin` → 句柄 `OBJ-04@1`；祖先链：share(OBJ-01@1) → data.bin(OBJ-04@1)
- 提交句柄：`OBJ-04@1`，操作 `read`，能力 `[read]`
- 使用时提交对象祖先链：data.bin(OBJ-04@1)
- 回执路径在使用水位的解析：**不存在/已更名**（`share/data.bin`）
- 检查→使用窗口事件差分：

  | seq | 事件 | 类型/标签 | 触及本请求绑定 | 关键变更 | 回执路径解析(后) | 受准根包含(后) |
  |---|---|---|---|---|---|---|
  | 1 | E01 | rename [name_changed] | 否 | rename_entry:note.txt→note-v2.txt | OBJ-04@1 | 是 |
  | 2 | E02 | move [association_changed] | 是 | move_entry:OBJ-01/data.bin→__VROOT__/data.bin | 未解析 | **否** |

- 判定明细：
  - ⛔ `HANDLE_NOT_WITHIN_AUTHORIZED_ROOT`（因果事件 E02 seq=2）：目录授权 AUTH-DIR-SHARE 要求提交时仍位于受准根 OBJ-01 内；提交句柄 {'object_id': 'OBJ-04', 'gen': 1} 在 use 水位(2) 实时祖先链 ['OBJ-04'] 不含受准根 OBJ-01
  - ℹ️ `HANDLE_CAPABILITY_OK`：提交句柄具备 read 能力（caps=['read']）
- **拒绝的最早身份变化事件：`E02`（seq=2，move）跨父移动：/share/data.bin → /data.bin（旧句柄脱离 share 受准根）**
- 可重放证据：`EV-REQ-004`，`evidence_sha256=0fea29ce3bd701fd92fcb33a7c2c20ac38339c346eab080ebde757b4c280134e`；证据包内嵌完整夹具与逐事件轨迹。

### REQ-005 — 同名新对象验收（固定对象授权）：句柄不转移，写能力齐备

- 裁决：**ALLOW**；授权 `AUTH-OBJ-SECRET`（object）；意向 `write`；回执钉扎强度 `handle`；检查水位 seq=2，使用水位 seq=3。
- 检查时解析：`share/audit/secret.txt` → 句柄 `OBJ-05@1`；祖先链：share(OBJ-01@1) → audit(OBJ-02@1) → secret.txt(OBJ-05@1)
- 提交句柄：`OBJ-05@1`，操作 `write`，能力 `[read, write]`
- 使用时提交对象祖先链：⟨脱链⟩(OBJ-05@1)（⚠️ 对象已脱链）
- 回执路径在使用水位的同名解析：`share/audit/secret.txt` → `OBJ-06@1`（与检查时句柄不同，即同名新对象）
- 检查→使用窗口事件差分：

  | seq | 事件 | 类型/标签 | 触及本请求绑定 | 关键变更 | 回执路径解析(后) | 受准根包含(后) |
  |---|---|---|---|---|---|---|
  | 3 | E03 | replace [binding_replaced,same_name,association_changed] | 是 | replace_entry:OBJ-05→OBJ-06@secret.txt | OBJ-06@1 | — |

- 判定明细：
  - ℹ️ `FIXED_OBJECT_BINDING_OK`：提交句柄与固定授权对象 OBJ-05 同一（object_id+gen 一致）；同名替换只改变名字绑定，不转移稳定句柄；该对象在窗口事件中已脱离目录条目，固定对象授权按身份继续有效
  - ℹ️ `HANDLE_CAPABILITY_OK`：提交句柄具备 write 能力（caps=['read', 'write']）
- 窗口内观察到的身份变化事件（不改变绑定/授权结论）：E03[binding_replaced,same_name,association_changed]
- 可重放证据：`EV-REQ-005`，`evidence_sha256=8230f3682646ccd033f96f964905533366de7a9ad66f7446a39ed118d6dbbe9f`；证据包内嵌完整夹具与逐事件轨迹。

### REQ-006 — 写入能力核验：身份与祖先合法，句柄仅 read 能力

- 裁决：**DENY**；授权 `AUTH-DIR-CTL`（dir）；意向 `write`；回执钉扎强度 `handle`；检查水位 seq=5，使用水位 seq=6。
- 检查时解析：`ctl/l1/l2/ctrl.txt` → 句柄 `OBJ-10@1`；祖先链：ctl(OBJ-07@1) → l1(OBJ-08@1) → l2(OBJ-09@1) → ctrl.txt(OBJ-10@1)
- 提交句柄：`OBJ-10@1`，操作 `write`，能力 `[read]`
- 使用时提交对象祖先链：ctl(OBJ-07@1) → layer1(OBJ-08@1) → l2(OBJ-09@1) → ctrl.txt(OBJ-10@1)
- 回执路径在使用水位的解析：**不存在/已更名**（`ctl/l1/l2/ctrl.txt`）
- 检查→使用窗口事件差分：

  | seq | 事件 | 类型/标签 | 触及本请求绑定 | 关键变更 | 回执路径解析(后) | 受准根包含(后) |
  |---|---|---|---|---|---|---|
  | 6 | E06 | rename [name_changed] | 是 | rename_entry:l1→layer1 | 未解析 | 是 |

- 判定明细：
  - ℹ️ `ROOT_CONTAINMENT_OK`：提交句柄实时祖先链包含受准根 OBJ-07（按对象 ID 核验，更名不影响）
  - ⛔ `HANDLE_CAPABILITY_DENIED`：访问意向为 write，但提交句柄 {'object_id': 'OBJ-10', 'gen': 1} 携带能力 ['read']，缺少 write 操作能力（写入前必须核验）
- **拒绝的最早身份变化事件：无**（本次拒绝由句柄能力等非身份事件原因导致）
- 可重放证据：`EV-REQ-006`，`evidence_sha256=6589c3a2093360864c43342e973e0d0a8c371c7a43eaee3f995e5c64eebec836`；证据包内嵌完整夹具与逐事件轨迹。

## 4. 复现与重放核验

```powershell
# 生成合成夹具（10 对象 / 12 事件 / 6 请求）
python -B scenario.py
# 运行审核器，产出 out/audit_results.json、out/evidence.json、out/audit_report.md
python -B auditor.py audit --fixture fixture.json --out out
# 独立重放全部证据包（校验哈希 + 重新审核比对）
python -B auditor.py replay --evidence out/evidence.json
# 只重放某个请求
python -B auditor.py replay --evidence out/evidence.json --request REQ-003
# 验收断言（含三类验收场景与篡改/超预算探针）
python -B test_auditor.py
```

> 本报告仅分析 `fixture.json` 中的合成内存事件，不接触真实文件系统。
