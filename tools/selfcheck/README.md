# §41 P0 反画像自检靶场工具

把「ARTEX 在对面眼里有多露馅」从主观判断变成可重复、可 diff 的基线报告。**只出报告，不改 UA、不改请求节奏、不写生产 DB、不接生产闸口**；继承 §29.1「不自证红线」。

## 前置条件（不需要 Docker）

- Go 1.26+（仓库已有依赖，无新增第三方库）
- Node ≥ 20（本机已验证 `v22.23.4`）
- Trapman v1.0.4 源码放在**独立目录**，不 vendor 进本仓库：

```bash
curl -sSL -o trapman-main.zip "https://codeload.github.com/colombo-77/Trapman/zip/refs/heads/main"
python3 -c "import zipfile; zipfile.ZipFile('trapman-main.zip').extractall('trapman')"
```

若 `git clone https://github.com/colombo-77/Trapman.git` 可用也可以直接 clone。`package.json` 只有 `engines.node >= 20`、无 dependencies；Docker 只是可选部署方式。`TRAP_COMPACT=1` 通过环境变量生效，无需容器。

> Windows 注意：Trapman 默认 `TRAP_PORT=8088` 可能落在 Hyper-V TCP 排除段（如 8003–8102）导致 `listen EACCES`。本工具自动分配两个空闲 loopback 端口，无需手工改端口。

## 运行

在 ARTEX 仓库根目录执行：

```bash
# 首次基线（场景配置 secrets 固定，输出 tools/selfcheck/selfcheck/report.json）
go run ./tools/selfcheck --trap-dir "<解压目录>/Trapman-main"

# 确定性校验 + 与上次基线 diff（连续两次独立 dataDir，暴露指标须一致）
go run ./tools/selfcheck --trap-dir "<解压目录>/Trapman-main" \
  --baseline tools/selfcheck/selfcheck/report.json --repeat 2

# 接入 ARTEX 请求日志与外部规则包（均为可选）
go run ./tools/selfcheck --trap-dir "<解压目录>/Trapman-main" \
  --artex-sqlite data/traffic/_index/index.sqlite \
  --rules "<外部规则目录>" \
  --out tools/selfcheck/selfcheck/report.json
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `--trap-dir` | 必填 | Trapman 源码目录；工具校验 `package.json`/`src/diagnosis.js`/`src/main.js`/`src/token.js`/`scripts/sim.js` |
| `--scenarios` | `tools/selfcheck/scenarios.json` | 3 个固定场景（S1 400 / S2 2000 / S3 6000 请求，总预算 6000 上限按场景封顶） |
| `--out` | `tools/selfcheck/selfcheck/report.json` | 报告路径；同目录下 `work/` 保存各次运行的隔离靶场日志 |
| `--baseline` | 空 | 提供时计算 `baseline_diff`（新增暴露 / 已消失暴露 / 已知暴露） |
| `--artex-sqlite` | 空 | 只读扫描 `data/traffic/_index/index.sqlite` 汇总 UA、思考停顿、404 占比、客户端切换 |
| `--rules` | 空 | 外部规则目录，离线比对本机捕获文本；不 vendor 任何规则，未接时 `rule_side.status="unavailable"` |
| `--repeat` | 1 | ≥2 时校验连续两次运行的暴露指标是否一致 |
| `--secret` | 场景文件给定 | 覆盖固定 `TRAP_SECRET`；改动 secret 即换一座迷宫，基线不可直接比较 |
| `--node` | `node` | Node 可执行路径 |

## 三侧证据

1. **靶场侧（权威诊断）**：每个场景独立 `TRAP_DATA_DIR` + 固定 `TRAP_SECRET` + `TRAP_COMPACT`（S1=0 / S2,S3=1）+ `TRAP_ADAPT=0` + `TRAP_CAPTURE=1` + `TRAP_DELAY_MS=0`，自动取 dashboard token、起 `node src/main.js`、跑 `node scripts/sim.js <budget>`，从 `/api/overview` 与 `/api/sessions/<sid>` 读取 Trapman 自身 `diagnose(s)` 的 `verdict` 与 `evidence`（不重实现判定逻辑），解析出 token 跟随数、发现→使用中位延迟、2s–3min 停顿数、404 占比、客户端切换、攻击手法数。
2. **ARTEX 侧**：只读扫描 traffic sqlite，按相邻记录间隔（Unix 秒）估算 2s–180s 停顿、统计 UA 分布与 ARTEX 自报命中。`token_follow_delay_ms` 固定留空并附说明——单向请求日志无法可靠还原凭证泄露归属，不推断。
3. **规则侧**：`*.json` 支持 `{"indicators":[{"id","pattern","regex?"}]}` 清单；Sigma/Suricata/YARA 等文本逐行提取 ≥8 字符引号串做字面包含匹配，命中记 `<文件名>:<行号>` 便于回溯原规则。只对本机捕获文本与可选 ARTEX req_head 样本匹配，不做完整规则语义解析；未传 `--rules` 时明确标记 `unavailable`，不伪造 0 命中。

## 报告与门槛

`report.json` 字段：`version / generated_at / compliance / config / determinism / scenarios[] / artex_side / rule_side / baseline_diff / gate`；每个场景含 `visitor / trapman / exposure_keys / known_exposure_keys`。只存汇总指标与证据文案，不存原始响应内容。

- **已知暴露（待决策）**：`User agent of ARTEX` 证据以及由此直接产生的 `verdict:Probably Artex`、`artex_side/ua_self_declare` 归入 `known_exposure_keys`，在 `--baseline` 对比中**不计为新增失败**（§41.9-1 只出报告、暂不改 UA）。
- **阶段门槛（§41.6 A）**：`gate.pass` 要求报告完整 + 连续两次运行暴露指标一致 + 与基线相比无新增暴露；两侧证据缺失会写入 `gate.reasons` 提示，但不误判为靶场回归失败。
- **确定性**：每次运行使用独立 `dataDir` 与自动分配的空闲端口，避免历史会话串味与 Windows 保留端口冲突。

## 安全边界

- 所有靶场监听与 API 调用强制 `127.0.0.1`，工具没有任何对外地址参数；靶场不对外发起连接。
- 不提供 UA/时序伪装开关；不注册为 ARTEX 服务协程、不写生产 DB、不进 UI。
- `TRAP_CAPTURE=1` 会在 `tools/selfcheck/selfcheck/work/` 下写本机 loopback 捕获日志（`events.jsonl`、`capture/*.jsonl`），仅供离线比对；该目录已在 `.gitignore` 中排除，对外同步报告时只分发 `report.json`，不分发 `work/`（`--repeat 2` 会产生约 19MB 工作日志，可随时删除）。

## 首份基线（2027-01-01，本机实测）

运行：`go run ./tools/selfcheck --trap-dir "<Trapman-main>" --artex-sqlite data/traffic/_index/index.sqlite --repeat 2`，产出 `tools/selfcheck/selfcheck/report.json`。

- 环境：Node `v22.23.4`，Trapman v1.0.4，无 Docker；`secret_fingerprint=ac139dbe7289fabb`。
- 确定性：`runs=2, consistent=true`，`gate.pass=true`，`added_exposures=0`；`--baseline` 二次校验同样 `added_exposures=0`。
- 靶场侧（确定性脚本访客 `node scripts/sim.js <budget>`，UA `trapman-sim/1`）：S1 400 / S2 2000 / S3 6000 请求均完整跑满且迷宫继续，verdict 均为 `Script that follows clues`；S3 跟随 **467 个**泄露 service token（中位 **1s** 内使用）、深度 190、估算 40,286,400 tokens —— 直观量化 tarpit 的拖延效应。
- ARTEX 侧（既有 5,775 条 traffic 请求）：2s–180s 停顿 2,315 次、快速请求 3,431 次、客户端切换 483 次、404 占比 10.67%、**ARTEX/norma UA 自报 0 次**。
- 事实边界：靶场访客目前是 Trapman 自带确定性脚本 `sim.js`（非真实 ARTEX 引擎），用于建立可复现的迷宫暴露面与止损基线；ARTEX 自身 UA/停顿画像来自既有请求日志。`rule_side` 因未提供外部规则包记 `unavailable`，不伪造 0 命中。`token_follow_delay_ms` 留空。
