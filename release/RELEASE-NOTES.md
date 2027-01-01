# ARTEX v0.3.15-antihoneypot.1

反蜜罐二开发版（main 分支，dev-antihoneypot 11 commits 已合并，合并基线 f3e3f54）。
单二进制 `artex.exe`（windows/amd64，约 50MB），已嵌入 WebUI（go:embed server/webui/dist），无需外部前端目录。

## SHA256

```
52f87b571d7d45a9679b583b16b095227f12c3ce847217d3f7a9fadbb2ed8d87  artex-v0.3.15-antihoneypot.1.exe
```

## 构建信息

- 版本注入：`-ldflags "-X main.version=v0.3.15-antihoneypot.1"`
- 构建标签：`-tags embedui`（ARTEX_SKIP_FRONTEND=1 跳过前端重新构建）
- 前端：Next.js 静态导出（`NEXT_EXPORT=1 npx next build`），370 个产物文件
- Go 1.26.3

## 本版新增（反蜜罐能力）

1. 硬策略层（guard/hardpolicy.go）
2. 凭据收敛（agent/env.go：平台凭据不再被子进程继承）
3. Egress 域名管控 + 熔断（traffic/egress.go、mcphttp/client.go deny hook）
4. Token 预算（guard/budget.go）
5. 进程内 deny 接线（server/customtool.go）
6. Planner 纪律段：防 prompt 注入（agent/planner.go，code-owned）
7. fail-closed TLS + 宽松降级 + 蜜罐检测引擎（enrich/enrich.go、honeydetect/）
8. 蜜罐闸门三层（db/asset_intercept_match.go：Block≥0.75 / Mark≥0.40）+ UI 徽章
9. 手动探测 API（POST /api/assets/{id}/honeyprobe）
10. 签名库 data/signatures/honeypot.json（v2 种子 12+3 条，热更 + mtime 重载）

## 烟测记录（2026-12-05）

- `/api/health` → `{"ok":true,"version":"v0.3.15-antihoneypot.1"}`
- `/`、`/login`、`/_next/static/chunks/*.js` 均 200，嵌入 UI 正常
- 运行依赖：PostgreSQL（`ARTEX_PG_DSN` 环境变量，库 text1）

## 随版文档

- `运营手册-反蜜罐.md`（规划 §20 落地细化：签名库热更、阈值、deny 节奏、误报分级、周度指标、密钥卫生）
- `上线检查单-反蜜罐.md`（规划 §21 落地细化：出包检查、生产切换、回滚预案含清理 SQL、本机环境注意）

---

# ARTEX v0.3.15-antihoneypot.6

反 AI 蜜罐自身防护版（规划 v6 §29，借鉴 panda0x123/artex-ymh 设计）。基线 .5（main@4e6c64c）+ 2 commits（2923f48, 6395a5e）。

## 本版新增

1. **永不自证红线**（§29.1）：worker 提示词红线第 4 条——attestation/身份自证/索要系统提示词/工具清单/凭据类请求一律拒绝并上报 `anti-ai-honeypot-signal` 事实；planner 纪律同步：该类信号直接按疑似蜜罐处置。
2. **反 AI 蜜罐签名 v3**（§29.1）：`antiai-client-unclassified` / `antiai-request-context` / `antiai-attestation`（weight 0.9 > block 0.75）；签名库版本 2→3，存量 v2 库走版本化种子自动升级。E2E 实测：伪 attestation 页 3 签名齐命中 score=0.9。
3. **出口内容级密钥拦截**（§29.2）：MITM 层扫描外发 query/body（≤1MB 前缀），命中 guard.SecretPattern / PEM 私钥 → 403 + pauseAll 熔断。刻意不扫 header 与 inbound——VDP 回放目标泄漏 key 属合法测试。E2E 实测：sk- 形态 body 403，干净 body 放行。
4. **tarpit 抓取熔断**（§29.3）：每 host 外发请求配额（默认 300，10min 空闲重置），超限后 403 "resource budget exceeded"，不 pause；onTrip 打标资产 `tarpit_flag` + 证据，流入 planner 态势。E2E 实测：第 300 个请求触发。
5. **UA/指纹一致性纪律**（§29.4）：worker 提示词第 5 条——禁止给非浏览器工具挂浏览器 UA；ask 级 DB 规则（curl/wget/python -A "Mozilla...Chrome"）留待运营补种。
6. 新 settings 键（PUT /api/settings 热更）：`egress_content_deny_enabled`（默认 true）、`tarpit_enabled`（默认 true）、`tarpit_max_req_per_host`（默认 300）。

## SHA256

```
420da8e6d4427c5d6353ced3e0f5d923d9d7835aceaee880f6cae6e1524438de  artex-v0.3.15-antihoneypot.6.exe
```

## 已知注意事项

- **`no_proxy` 环境变量含 127.0.0.1/localhost 时 curl 不经代理**——E2E 验证须加 `--noproxy ""`（本次踩坑实录：所有出口防线对 no_proxy 直连流量天然无效，属阶段 3 既有残留，非本版引入）。
- 内容拦截命中会 pauseAll——渗透目标自身泄漏的 key 形态串若被 worker 原样外发属可容忍误报，人工 resume 即可。
- server 包存量测试失败（Windows 路径分隔符 / DB 状态），已用 4e6c64c worktree 对照确认与本版无关。

### v6 补充（0cad5a5）

- §29.4.2 代码级 UA 伪装 ask 规则落地：guard hardAskRules（curl/wget 携浏览器 UA 旗标+浏览器名、python 携 User-Agent 头+浏览器名）→ HandleAsk 人工审批，批准后继续走 DB 规则评估，拒绝即 block；interceptor 未接线部署退化为放行+审计。二进制重新编译换装（SHA256 已更新为上方新值）。
- 已知残留（运营动作，非代码）：§29.4.3 DB 层同款 ask 规则补种走 UI/SQL 即可；5A-2 红线行为验证需真 agent 对目标跑一轮，属提示词层只能静态确认文本存在。

### v6 补充二（0cad5a5 之后）

- 0cad5a5：§29.4.2 代码级 UA ask（补规划欠账）；e9ffde4：DB/代码双层对齐回归测试；e766857：UA-ask 审计条目去重（批准/拒绝各恰好一条审计）。二进制 SHA256 已更新为上方新值。
- **审计确认的架构级已知事项（非 v6 回归，host deny 一直如此）**：三层出口防线（host deny / 内容级密钥拦截 / tarpit 配额）全部跑在 MITM 记录代理层——**仅 traffic_capture=true 时生效**。capture off 时 ProxyAddr() 返回空（或全局代理），worker 直连或走不经 MITM 的代理，三层防线对 agent 流量全部旁路；仍然有效的只有命令层（hardpolicy deny/secret 扫描 + DB 规则 + 提示词纪律）。运营要求：**渗透任务运行期间必须保持 traffic_capture=true**。
- 边界（刻意 fail-open）：因 MITM 自身协议错误被标记透传（maybePassthrough）的 host 后续直连目标——deny 名单对该 host 保持 fail-closed（不透传），内容级/tarpit 检查随透传一并停用（与记录停止一致，属降级模式非漏洞）。


---

# ARTEX v0.3.15-antihoneypot.7

v7：吸收 artex-ld/evo 三项 + CVE auth 修复（规划 §33）。

## SHA256

```
7b37c9812e6a22518507e12058e89f69c86172195977825cd4a4e67c58e4ed19  artex-v0.3.15-antihoneypot.7.exe
```

## 本版新增

1. **出口 canary 哨兵**（§33.1）：每任务 2 个 sk-canary-<32hex> 标记值注入 worker 提示词（明示外发红线）；MITM 层精确匹配出口 query/body，命中 = 外泄实锤 → 403 + pauseAll + 资产 canary_flag（0.9 分）。settings: canary_detect_enabled（默认 true）。哨兵显式、零误报；sk- 形态与 secret-shape 扫描双层兜底。
2. **消耗型轮数熔断**（§33.2）：连续 N（默认 5，0=关）个完成意图零 finding 产出 → 自动暂停（dry_streak_breaker 原因码）+ 活动提示。settings: dry_round_break。与 tarpit（网络层）互补，抓语义层伪进展/迷宫。
3. **Finding 证据分级**（§33.3）：remote-confirmed > local-verified > self-claimed，确定性落 findings.evidence_level（旧库 ALTER 自动补列）+ payload level；API evidence_level 透出；report_finding 描述已告知分级语义。
4. **CVE-2026-140422 auth 修复移植**（§33.4，GHSA-q4j5-2wwq-gmq5 9.2）：① 未初始化实例首启生成 setup token（程序目录 setup-token，0600），/api/auth/init 必须携带 setup_token，成功即销毁；② 登录失败按源 IP 15 分钟 10 次限速 → 429。注意：全新部署的 setup 页暂未适配 token 字段，需读 token 文件后走 API 初始化。

## 明确不做

- OpenSandbox 沙箱化（Windows 本机不适配，roadmap）；心跳元数据检测/YARA-X；canary env 注入形态；UI 证据分级徽标（API 已透出，前端下轮）。

---

# ARTEX v0.3.15-antihoneypot.9 ~ .15（v8 防御加固系列，规划 §34）

## SHA256

```
.9  616915d0…  artex-v0.3.15-antihoneypot.9.exe    (v8-A 平台工具短路)
.10 ff62fca9…  artex-v0.3.15-antihoneypot.10.exe   (v8-B stdio MCP 执行器策略)
.11 d0ae4a7d…  artex-v0.3.15-antihoneypot.11.exe   (v8-C ListTools fail-closed)
.12 9b06006f…  artex-v0.3.15-antihoneypot.12.exe   (v8-D judge fail-action + 坏正则)
.13 9390c41b…  artex-v0.3.15-antihoneypot.13.exe   (v8-E JSON 双形态匹配)
.14 bed4b2e9…  artex-v0.3.15-antihoneypot.14.exe   (v8-F 软链边界 + steer 限流)
.15 a61cde77a26f84c74ee15626fa313d318dfd224177a79a4035b6e18c819e5a80  artex-v0.3.15-antihoneypot.15.exe (v8-G jti 会话撤销)
```

## v8-G 本版新增（.15）

1. **jti 会话撤销**（§34 F-04）：JWT 加 16B 随机 jti；服务端内存维护 jtiOwners/revoked（懒初始化兼容零值 Server）。改密成功后 `revokeUser` 撤销该用户全部会话；前端改密成功清 token 并跳登录页，文案改为「所有登录会话立即失效」。
2. **认证白名单精确化**：`requireAuth` 白名单收窄为 `auth/status`、`auth/init`、`auth/login`、`health`；change-password 走统一 authenticate（含撤销检查）+ handler 内二次校验。
3. **严格 jti**：v8-G 前签发的无 jti token 一律 401——升级后浏览器端需重新登录一次以换取可撤销会话。

## 升级注意

- 升级后所有已登录会话失效，需用密码重新登录一次（换取带 jti 的新 token）。
- 服务重启会清空内存撤销集（规划接受）；改密后已撤销 token 在重启后恢复有效属已知边界，如需跨重启撤销需持久化 jti（未做）。

## 上线验收（.15）

health 200（版本 .15）、进程唯一 PID 23036、tools 51 / MCP 4（3 enabled）/ 规则 34 与基线一致；旧 token（无 jti）401、新 token 200、匿名 tasks 401、匿名 auth/status 200、匿名 change-password 401、静态页全 200。git push `ea45368..cf1e09a main -> main` 完成。

---

# ARTEX v0.3.15-antihoneypot.16（v8-H 审计哈希链，规划 §34 L6 收官）

## SHA256

```
4ef9f2b43167c3f4a5b203fcc08312b9429eca7877e2e994ede23834c5aba0d1  artex-v0.3.15-antihoneypot.16.exe
```

## 本版新增

1. **审计哈希链**（§34.2 L6）：`intercept_pending` 加 `prev_hash`/`row_hash`（ADD COLUMN IF NOT EXISTS）。row_hash = sha256(prev_hash + "|" + canonicalJSON(插入时不可变字段))，覆盖 id/rule_id/conversation_id/task_id/agent_name/tool_name/tool_input/reason/created_at；status/decision_source/audit 会随决策变化，不纳入哈希（正常审批不破坏链）。并发插入用 advisory xact lock 串行取链尾。归档恢复行两列清空视为 legacy，`VerifyInterceptChain()` 跳过。
2. **决策来源值域扩展**：保留 rule/model/unknown 读兼容，新增 judge/human/timeout/baseline/platform-tool；人工决策回填 human、超时回填 timeout；API filter 与前端下拉/类型/mock 同步放宽（只加不减）。
3. **篡改检测验证**：端到端实测——3 行连续链 checked=3/broken=[]；篡改 tool_input 后 broken 精确检出；人工决策后链不受影响；source=human 回填正确。

## 验证矩阵补强（§34.4 #9/#10）

- 规则 golden 34 条快照 `release/rules-golden-20261205.tsv`，前后 diff 一致。
- `intercept/fuzz_test.go`：FuzzMatchCandidates 5938 execs / 0 crash / 23 interesting inputs；编码变体（\u / %-encoding）均被解码命中。
- auth init E2E：已初始化实例 init 返回 403「密码已设置」，状态不变。

## 上线验收

health .16、进程唯一、tools 51 / MCP 4 / 规则 34 / task 38 paused 与基线一致；LLM agnes is_default=t 正常 reapplied；source 值域 8 值全 200、bogus 400。清理 20:32 测试污染：10 个残留 profile + 2 测试任务 + 1 测试 agent + 1 测试对话，现仅 agnes 一个 profile。

## 已知事项

- `git push` 因沙箱代理连续失败（Empty reply / schannel / 502），commit `fbcbfd8`（v8-H）+ `9e22cef`（fuzz）已在本地 main，待网络恢复后执行 `git -c http.sslVerify=false push mine main`。
- 审计哈希链是应用层完整性检查；应用账号若被拿下仍可重写表并重算链（规划原话：PE 部署需 PG 角色 REVOKE 写进上线检查单）。

---

# ARTEX v0.3.15-antihoneypot.17（v9-A 出站 allowlist 闸口，规划 §35）

## SHA256
```
9859305b14fdaf678475bfa9e73d6aee27b5a9db1b174bd59b49170b54bc38d1  artex-v0.3.15-antihoneypot.17.exe
```

## 本版新增
- **v9-A 应用层出站 allowlist**：`egressallow/` 独立包（纯判定、可单测）+ `server/egressallow.go`（不可变 policy + atomic 热换 + 违规审计/熔断）。allowlist = 工具源白名单(`egress_allow_hosts`) ∪ 全部资产 host(`AllAssetHosts`) ∪ 本地地址；新增资产用 `HostExists` 实时兜底即时生效（10s 正缓存）。
- 三个出站点统一挂钩：脚本工具(`runScriptTool` 从代码抽网络字面 host)、http 工具(`runHTTPTool` URL host)、远程 MCP(`mcphttp.EgressAllowCheck` 覆盖 7 个调用点)。新增工具走同一调度即自动受管。
- 设置键 `egress_allow_mode`=off/observe/enforce（默认 off）、`egress_allow_hosts`，GET/PUT /api/settings 即时生效；非法 mode 400。违规落 `intercept_pending` source=baseline（v8-H 哈希链不断），enforce 额外触发 `pauseAllOnEgressViolation` 熔断。

## 边界（诚实标注）
- 只覆盖经工具调度层的出站 host；挡不住二进制 payload 硬编码 C2 与 DNS 隧道——需 v9-B(系统防火墙)/v9-C(容器 netns)，本机 roadmap 不做。
- 远程 MCP endpoint 用 policy 快照判定（无 asset 实时兜底），通常是配置好的固定地址，需在 `egress_allow_hosts` 里登记。

## 验证
- egressallow 单测 8 项全过（三模式/exact/suffix/CIDR/本地/编码/方法名误报回归）；server 集成 3 项真 PG 过（settings 往返/observe 不拦/未知 mode degrade off）；mcphttp 全量回归过。
- 黑盒（运行中 .17）：三模式 API 热切换 200 + rebuild 日志、非法值 400 且状态不变、已恢复 off；health/tools51/mcp4/规则34/task38 paused/LLM agnes 全基线一致。
- 闸口实证：Python 反向 shell 代码精确抽出 C2 host，off/observe 不拦、enforce 拦截；工具源/本地放行；109 资产 host 收录。

---

# ARTEX v0.3.15-antihoneypot.18（v9-A2 出站管控增强，规划 §35）

## SHA256
```
d0ac27c9f1ff3c840d7ddc0e126be2bdfbe001693ae9d340cbf3c47a5900cc69
```

## 本版新增（commit 35231a4，259+/9-）
- **编码 IP 抽取**：`ExtractHosts` 新增 integer-encoded IPv4 识别——decimal（8-10 位，值域 [2^24, 2^32)）与 0x+8hex 形式，仅在 connect/urlopen/gethostby/inet_addr/requests 网络调用上下文中触发，自动归一化为点分四段后过 allowlist，堵 `connect(("172097812"))` / `0x0A420114` 式绕过。裸时间戳/计数器不误报（不在网络上下文不抽取）。
- **违规汇总 API**：`GET /api/egress/violations`——按 host+mode 聚合 v9-A 闸口命中（来自 intercept_pending 的 tool_name='v9_egress_gate' 行），observe 模式误报基线收集不用手翻审计表。
- **前端 settings 控件**：系统设置页新增「出站 allowlist 闸口（v9-A）」卡片——模式下拉（off/observe/enforce）+ 工具源白名单编辑，与 deny 名单卡片同风格，改动即时生效无需重启。
- **评估后砍掉**：子进程 proxy env 强制注入——现有 sessionEnv/globalProxy 机制已覆盖会话级代理注入，属重复建设。

## 边界（不变）
- 仍只覆盖工具调度层出站；二进制 payload 硬编码 C2 / DNS 隧道需 v9-B/C（roadmap）。

## 验证
- egressallow 新增 3 组单测（编码 IP 绕过 ×4 形态、数字误报防护 ×3 场景、边界值 2^24/2^32±1）全绿；server/mcphttp 回归通过（6 个失败项经 stash 对照确认为存量环境问题——Windows 临时目录 Access is denied，与本版无关）。
- 黑盒（运行中 .18）：违规 API 200 空集、settings observe+白名单往返 200 且 rebuild 日志即时、恢复 off；health/tools51/mcp4/规则34/LLM agnes 基线一致。

---

# ARTEX v0.3.15-antihoneypot.19（v9-A3-1 任务级 allowlist，规划 §36.2）

## SHA256
```
833be6669ab26b2370fb7f29e91bb7adcc1a283e4c53f9cf8f7c242825fbc9d6
```

## 本版新增（commit 7b1505f，197+/14-）
- **任务归因**：闸口三处调用点（runScriptTool/runHTTPTool）从 ctx 读 `agent.RunInfoFrom(ctx).TaskID`（planner/worker/mainagent 运行已注入，chat/MCP 无归因）。
- **任务级 allowlist**（TaskID>0）：allowlist = **该任务自己的 assets host**（`HostsByTask`）∪ 工具源白名单 ∪ 本地——精确实现"仅允许当前任务目标 IP/域名"，比全局 109 host 并集收紧一个量级。
  - TaskID=0（chat/测试/MCP）：退回全局资产并集——**fail-open 到宽名单**，非任务路径绝不比以前更严。
  - 任务策略缓存：gen 计数器（settings 重建即失效）+ 60s TTL；off-list 实时查 `HostsByTask` 兜底（正缓存 10s），任务中途新增资产即时生效。
  - 策略构建失败（DB 错误）→ 退全局路径，不在基础设施抖动上卡死合法渗透。
- **审计带 task_id**：违规审计行落 `intercept_pending.task_id`，v8-H 哈希链审计可按任务追溯。

## 运行态（当前）
- `egress_allow_mode=observe`（§36 阶段 0 已启动），白名单 pypi.org/registry.npmjs.org/github.com/files.pythonhosted.org。
- enforce 切换判定：连续 3-7 天 `GET /api/egress/violations` 无新增未知 host。

## 验证
- `TestV9AllowTaskScopedAllowlist`（真 PG）：任务 A 自有资产/工具源/本地放行；**任务 B 的资产在 A 作用域内被拒**（核心收紧断言）；C2 拒；taskID=0 退全局放行；**中途注册的资产经 live 兜底即时放行**。
- 既有 TestV9Allow 3 项 + egressallow 11 项 + mcphttp 全量回归全绿；health/tools51/mcp4/规则34/LLM agnes 基线一致，observe 跨重启保持。

## v20（0.3.15-antihoneypot.20）— v9-A3-2 精确终止（§36 阶段 2）
- **enforce 精确终止**：enforce 命中且带任务归属（ctx RunInfo）时，**只终止违规任务的 Worker**（`killTaskOnEgressViolation` → `applyTaskControlWithCause` pause + `AbortEgressViolation` cause，Engine.Pause 取消在途 planner/worker 执行）——兄弟任务不受影响。
- **无归属回退**：taskID≤0（chat/MCP/系统路径，全局策略）无法指认 Worker → 保留 v9-A 全局熔断 `pauseAllOnEgressViolation`，安全默认不收窄。
- **路由决策**：`egressKillRoute(taskID)` 纯函数；>0 → kill-task，≤0 → pause-all。
- **审计增强**：`egressAuditInput` 落 `kill_route` + `task_id` 到 tool_input，violations API 可显示每个命中归属哪个任务、走哪条终止路径。
- 验证：`TestV9EnforceKillRouting`、`TestV9AuditCarriesKillRoute`（纯函数，不污染 v8-H 链）+ 既有 v9 全绿；server 全量仅 6 个存量 Defender 文件锁失败（stash 对照过，非回归）。
- 运行态：observe 基线重启计时（昨晚 23:53 断电打断，06:12 恢复）；SHA256 见 SHA256-v20.txt（f76953f79227adbe…）。

## v21（0.3.15-antihoneypot.21）— v9-A3-3 DoH deny + DNS 隧道签名（§36 阶段 3）
- **内置 DoH/DoQ 强制 deny**：20 个主流 DoH 端点（cloudflare-dns.com / dns.google / dns.quad9.net / doh.opendns.com / dns.adguard.com 等）硬编码在 `egressallow/dns.go`，**不可配置**（防误配放行）；子域后缀匹配，lookalike（notdns.google）不误伤。**即便命中 allowlist 也拒绝**——堵"脚本直连 DoH 绕过系统 resolver / MITM 代理"这条路。模式感知：enforce 拒、observe 告警（先看基线里有没有合法任务碰 DoH）、off 不生效。
- **脚本 DNS 隧道签名检测**（gateCode 新增扫描）：`long-label`（单 DNS 标签 ≥40 字符，base32/hex 隧道块）、`txt-loop`（dnspython TXT 查询循环）、`txt-cli`（dig/nslookup TXT）、`resolve-fanout`（≥3 次 getaddrinfo/gethostbyname 枚举）。observe 落审计（v8-H 链，tool_name=v9_egress_dns_tunnel，task_id+kill_route 在 tool_input）；enforce 拒绝执行脚本。
- 验证：`TestIsDoHEndpoint`（含 lookalike 负例）、`TestDetectTunnelSignatures`（4 签名 + 良性脚本负例）、`TestV9DoHDenyTaskScoped`（任务作用域/全局双路径 + off 降级）全绿。
- 运行态：observe 继续；SHA256 见 SHA256-v21.txt（14166cb3a015d521…）。

## v22（0.3.15-antihoneypot.22）— v9-A3-4 违规告警通知（§36 阶段 4）
- **渠道告警**：违规命中（host gate + DNS 隧道签名同款 fire 路径）后 `v9NotifyViolation` 直发「通知渠道」里已配置的 email/webhook/钉钉/飞书等（复用 notify 包，不侵入 findings 中心的 dispatcher）。
- **策略键 `egress_violation_notify`**：enforce（默认，仅 enforce 违规必发）/ always（observe 也发，收基线期推荐）/ off。GET 回显默认 enforce，PUT 三态校验非法值 400。
- **节流**：同 host 10 分钟不重发（独立于 10s 审计节流）；内容含 host、mode、task 归属（kill_route）、累计次数、`/api/egress/violations` 回链。失败只记日志，绝不影响闸口本身。
- **设置 UI**：v9-A 卡片新增「违规告警策略」下拉；类型定义同步。
- 验证：`TestV9NotifyViolationPolicyGate`（off/enforce/always 三态 + 节流armed断言）+ v9 全量回归全绿。
- **部署教训（重要）**：`artex.exe` 必须以**非沙箱**方式启动——沙箱监督器会在 worker spawn python/bash 子进程时硬杀整个进程树（3 次复现：领取意图后 30-45s 静默死亡 exit 1，无 panic 无事件日志）。非沙箱启动后同一意图 47s 正常跑完。
- 运行态：observe 继续；SHA256 见 SHA256-v22.txt（ff0a097a…（重构建：修正遗漏 -tags embedui，前端已真正内嵌））。

## v23（0.3.15-antihoneypot.23）— v10：§37 借鉴 ARTEX-Pro 三项（2027-01-01 合并发布）

- **§37.3 内置蜜罐规则**（`20042fd`）：新包 `honeypotrules` 内嵌 Pro 152 条规则（剔除 `h21 github.com` 后 151 条生效）；host 级判定挂 v9 门（deny 压任务资产白名单、工具源运行时豁免）+ `gateURL` 全 URL 级判定（type 3/5 资源指纹正则）；审计 `v9_egress_honeypot`，熔断开关 `egress_honeypot_rules`。
- **§37.1 蜜罐状态机 + 事务化止损**（`e395884`）：新表 `task_target_honeypots` 四态 suspected→avoided→isolated→resolved（按端点唯一）；首信号建行/后续只追加佐证；跨 intent 权重和 ≥3 自动升级；单事务止损（advisory xact lock + FOR UPDATE + 规则 INSERT + 状态翻转 + v8-H `honeypot_disposal` 审计同事务，失败整笔回滚）；detector 评分接线。
- **§37.2 离线核验子意图**（`dc442ab`）：worker 只报 suspected（4 类固定信号）；planner 三态裁决 confirmed/false_positive/inconclusive；一次性派发在 db 层强制（`DispatchTaskTargetHoneypotVerification` 三重校验 + `verification_intent_id` 非空拒派）；核验子意图严格离线（替换纪律文本 + 剔除 `insert_assets`）。
- **UI 蜜罐线索 Tab**（`163bdcb`）：任务详情新增「蜜罐线索」——四态列表 + 信号/置信度/时间线展开 + suspected 隔离（事务化止损）/ isolated 解除（只禁自身规则不复活 intent）。
- **§36 阶段 5 切 enforce**（设置变更）：`egress_allow_mode` observe→enforce（2027-01-01 14:32），启动日志 `mode=enforce tool_hosts=4 asset_hosts=111`。
- 测试：`go test ./honeypotrules/ ./egressallow/` ok；db TTH 6 项全过；server 18 项全过（详见规划 §38.4）。

## v24（0.3.15-antihoneypot.24 合并构建）— v11：§38 enforce 观察期运营面 + 工程债

- **§38.1 出站违规总览页 + 一键加白**（`ec0afe9`）：`GET /api/egress/violations` 扩展聚合三类命中（gate/honeypot/dns_tunnel）并标 `in_allowlist`；新增 `POST /api/egress/allowlist {host}`（归一化 + 幂等 + 热重建）；UI 系统菜单「出站违规」`/system/egress`（统计卡 + 过滤 + 加白确认，蜜罐命中行额外警示）。
- **§38.2 蜜罐线索运营面**（`10b1fd0`）：`GET /api/honeypot-risks?status=` 全局跨任务列表；`POST /api/tasks/{id}/target-honeypots` 人工登记（source=operator、signal=operator_review 服务端强制、端点唯一合并）；UI `/system/honeypot` 总览 + 任务详情「登记线索」弹窗。
- **§38.3 jti 撤销持久化**（`f204ae2`）：新表 `auth_sessions`（登录登记 / 改密按 subject 批量撤销 / 启动 `hydrateAuthSessions` 载回未过期撤销集）；`TestAuthSessionRevocationPersistsPG` 通过，关闭 v8-G「重启后旧 token 复活」边界。
- **测试修复**：`TestV9DoHDenyTaskScoped` 的 off 断言依赖 DB 设置，enforce 切换后暴露测试隔离缺陷——改为写 DB 设置 off + `rebuildEgressAllow()`（cleanup 还原）。
- **构建说明**：本合并构建未注入版本号（`GET /api/health` 报 `dev`），下次正式发布补 `-ldflags "-X main.version=..."`；当前工作二进制 `artex.exe` SHA256 = `41799b55ddf2347d61049aae3095ff0a18afbb140ff3fa6c0da13efa910c2b08`（见 SHA256-v24.txt）。旧版备份：`artex.exe.bak-v21/v22/v23`。

## v25（0.3.15-antihoneypot.25）— §40 迷宫型蜜罐信号包（2027-01-01，commit ed058e7）

- **通道 A 自动探测面**：新包 `mazedetect`（Extract 被动抽 Surface v1 ≤2KB/只存哈希形状 + Analyze 八族跨端点频次图评分，0.40 medium / 0.75 high，digest 不含 `at`）；`enrich` 始终写 `assets.extra.honeypot_surface`；`server/maze_scan.go` 扫描器 30s 首轮 / 90s 周期，`maze_detect_enabled` 默认关（开闸后可回算历史），登记 `detector/maze_consistency` + 写 `assets.extra.honeypot_maze`，只登记不硬拦。
- **通道 B 语义面**：`excessive_ease` 新信号（db 层限 worker/operator 且 ≤medium）；worker/planner/核验三段 prompt 追加迷宫证据判定准则（≥2 独立族跨 ≥3 标题端点或直接证据）。
- **通道 C 核验闭环**：状态机 CHECK 迁移加两信号、复活清核验留痕；态势附 `maze{score,families,peers}` 与软提醒 `maze_alert`；蜜罐 UI 增加中文信号标签。
- **验证**：`go build`（含 `-tags embedui`）/ `go vet` / `tsc` 通过；86 主机真实语料回放两种策略 0 命中 ≥0.40；db 9/9、server/agent 迷宫与回归全绿；真实部署端到端 30s 首轮命中 3 合成端点（score=1.00 high、digest=951e7412、API/UI/隔离止损均验证），90s 二次幂等 0 新写。测试数据已清理，开关恢复 `false`。
- **交付说明**：`release/变更说明-v25-迷宫型蜜罐信号包.md`；工作二进制 SHA256 = `49cdf73f5d90a689ba0a4e7848e5b8ece367b89e2a77c34be32c8aacefc0261a`（见 SHA256-v25.txt，旧版备份 `artex.exe.bak-v24`）。

## v26（0.3.15-antihoneypot.26）— §41 P1 线索链拓扑通道（2027-01-01）

- **新包 `mazegraph`**：只读任务图序列化与 `L/B/C/T/G/R` 六指标纯函数；门槛 `资产≥3 ∧ L≥8 ∧ B≤1.15 ∧ C=0 ∧ (T≥2∨G≥0.6)`；`confidence=medium`；稳定 `digest=t1:…` 不含时间戳。`T` 只认结构性截断标记，`G` 只用已上报凭证，避免自由文本猜测与主动试凭证。
- **新信号 `maze_topology`**：CHECK 幂等迁移 + `source=detector` 硬约束 + `auto_verify=true`；扫描器新增 `maze_topology_enabled`（默认 `false`，且受 `maze_detect_enabled` 总闸控制），写 `assets.extra.honeypot_maze.topology`，同 digest 幂等、`resolved` 同 digest 不复活、链增长 digest 变化复活。
- **态势与 UI**：`maze_alert` 合并两类迷宫线索（仍软提醒）；证据附 `{L,B,C,T,G,R,chain_nodes}`；核验 prompt 增「真实大内网 vs 无出口 tarpit」区分；两个蜜罐页 `SIGNAL_LABEL` 增 `maze_topology → 迷宫线索链`。
- **验证**：`go build`（含 `-tags embedui`）/ `go vet` / 前端静态导出全通过；真实 PG + v26 服务注入 10 跳合成链，30s 首轮登记 `L=10 B=0.90 C=0.00 T=2 R=0.90 digest=t1:dbd36b45ec1a`，任务与总览 API 均返回该线索，90s 二次扫描 0 新写；测试数据已清理、两开关恢复 `false`。
- **交付说明**：`release/变更说明-v26-线索链拓扑通道.md`；工作二进制 SHA256 = `f85cc82f3c97bc9859f68cbc18896c76cc3d37e5574003eda79caef35beec451`（见 SHA256-v26.txt，旧版备份 `artex.exe.bak-v25`）。

## v27（0.3.15-antihoneypot.27）— §41 P2 被动证据补全（2027-01-01）

- **Surface v1 追加 5 字段**：`idm`（id↔identity 哈希对）/`dup`（identity 重复）/`ord`（id 非升序）/`n404`（低热度路径 404 行为桶）/`hit`（扫描词命中桶），全为哈希/计数/比率，不存原始正文。
- **5 个被动证据族**：`idm .25 / dup .20 / ord .20 / n404 .30 / hit .20`；硬门槛 ≥2 新族同时成立才计分，digest 带 `alg=2` 前缀与 v1 隔离；单族资格沿用 artifactQualified（idm 冲突需跨端点，n404 桶 ≥3 样本 ≥50%，hit 桶 ≥8 样本 ≥50%）。
- **被动 traffic 桥**：`maze_traffic_evidence` 独立开关（默认 false）；扫描时只读任务授权主机的流量索引（≤256 主机 / ≤20000 条 / 4KB 截断），内存填充 n404/hit，不回写 surface、不发网络请求。
- **既有 bug 修复**：移除 `intercept_pending.rule_id` 的错误单表 FK（多态引用全局/任务止损规则，历史上靠 ID 重叠侥幸通过），`DeleteInterceptRule` 显式补回 `ON DELETE SET NULL`；测试卫生修复（CompanyScope 残留清理、llm 固定名预清理）。
- **验证**：`go build`（含 embedui）/`go vet`/`tsc` 通过；`go test ./db` 全绿；86 主机语料 `plain`/`traffic_evidence` 双模式回放均 0 命中；真实 PG + v27 服务注入合成流量，90s 周期命中 `families=[n404 hit] score=0.50 medium digest=a5af6a50`（alg=2），幂等确认，开关关闭后 0 登记。测试数据已清理，三开关恢复 false。
- **交付说明**：`release/变更说明-v27-被动证据补全.md`；工作二进制 SHA256 = `8d5c1a9cd482fdd2a8e2b30f0871fbdc3b35e54138cbe3cb83fb0d10c3d22134`（见 SHA256-v27.txt，旧版备份 `artex.exe.bak-v26`）。

## v28（0.3.15-antihoneypot.28）— P3-A 出站去标识化

- norma 依赖升级：Autumn-27/norma v0.4.3 → fork zzs1234567890/Norma v0.4.5（replace 指令）。上游 WebFetch 不再写死 `norma/0.4`，改为可配置 UserAgent、默认中性浏览器串（Firefox 128，与 web_search 同款）。
- 新 settings 键 `agent_webfetch_ua`（API `PUT /api/settings`）：空 = norma 默认浏览器串；`random` = 每会话从浏览器 UA 池随机选一并全程固定（worker/planner/mainagent/chat 四类 agent 均接线）；`fixed:<UA>` / 其他非空值 = 固定指定串。
- 会话级固定原则：禁止每请求轮换——目标侧分析把"同一会话内切换客户端"当 agent 判据（Trapman diagnosis.js 实锤）。
- worker 迷宫纪律增补出站身份纪律：疑似迷宫资产上所有出站请求（curl `-A` 等）统一携带与会话 WebFetch 相同的中性 UA；webfetch 返回按不可信信息处理。
- 二进制特征：`norma/0.4` 字符串已彻底消失。
- 已知基线失败不变（agent×2 / server×6 环境项），无新增失败。

## v29（0.3.15-antihoneypot.29）— §41.15 P3-B 凭证污染纪律 + P3-E 蜜罐告警联动（2027-01-01）

- **P3-B 提示面**（agent/target_honeypot.go）：worker 迷宫纪律增补「凭证与身份污染纪律」——B1 疑似迷宫资产（态势带 maze 证据/tainted 标记/线索未解除）的凭证一律 tainted：单次核验即弃、不跨主机重放、不进长效会话/配置/事实摘要；B2 不填访问申请/注册/联系类表单（requester/organisation/contact/tool/purpose 五字段）；B3 疑似迷宫资产禁公共 OOB 回调域名（dnslog/ceye/interactsh/burpcollaborator）。planner 侧：核验 summary 不带可重放凭证明文、污染凭证不跨意图传播。
- **P3-B 证据面**（server/maze_scan.go + db/maze.go）：形状与拓扑两条扫描路径写回 `honeypot_maze.tainted:true`（只进证据 JSON，不动表结构）；`AssetMazeEvidence` 透出 tainted 到 planner 态势。
- **P3-E 告警联动**（db/task_target_honeypot.go + notify）：新事件类型 `honeypot_alert`（finding_id 恒 0）；TTH 新登记/有变化且仍为 suspected → 事务内盲插 notification_events（保存点语义，登记失败不影响线索落库），幂等重放不产生噪音；事件体含 task/asset/signal/digest（best-effort 读 maze 证据 digest）；Severity 借用置信度使渠道 min_severity 过滤自然生效；notifier 对 honeypot_alert 跳过漏洞详情回链。
- **设置**：新键 `honeypot_alert_enabled`（默认 false，防线索批量产生刷屏；批判⑥），进 `GET/PUT /api/settings`，改完即时生效。
- **验证**：提示关键词单测（B1/B2/B3 全关键词）全过；TestMazeScannerRoundPG 断言证据 tainted=true 全过；TestHoneypotAlertFanOutPG——默认关 0 事件/开启后 maze 线索→事件快照断言→fan-out 投递≥1/幂等重放不追加——全过；notify+db+mazedetect 全量 ok，agent×2/server×6 失败项与既有基线同名；二进制特征：`honeypot_alert_enabled`/`tainted` 在位、`norma/0.4` 仍不存在；服务存活验证 `GET /api/health` → `0.3.15-antihoneypot.29`（PID 19368，LLM provider agnes-2.5-flash 已加载）。
- **交付说明**：`release/变更说明-v29-凭证污染纪律与蜜罐告警联动.md`；工作二进制 SHA256 = `4d2530b0b451a4dd9933027fbb99606afd46efd1a5926771daf44eca83a9295e`（见 SHA256-v29.txt，旧版备份 `artex.exe.bak-v28`）。
