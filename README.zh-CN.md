# context-preflight

**在把代码、日志或长草稿发给 Claude / AI 之前，先在本地做一次体检。**  
帮你提前揪出容易触发误判的内容、超大脏日志和明文密钥，一键生成 `.claudeignore`，防止长对话聊到一半突然中断报废（会话中毒）。

[English](./README.md) | [简体中文](./README.zh-CN.md)

> **免责声明与合规边界：** `context-preflight` 是非官方、独立的开源社区工具，**与 Anthropic 或任何模型厂商无关**。当前版本 **100% 在本地离线运行、零第三方依赖、零网络请求**。本工具仅用于**上下文卫生检查、防泄密与 `.claudeignore` 隔离发现**——绝不提供洗词、混淆、越狱或伪造“封号概率”，也无法保证模型平台的实际判定结果。

---

## 它帮你拦住哪 3 种常见翻车？

1. **长对话突然被拦，整条会话报废（Session Poisoning）**  
   有时只是因为 `CLAUDE.md` 里写了语气很重的清理警示语，或者项目里混进了原始安全扫描日志、实验笔记、外部抓取文本，就可能触发实时安全分类器误判，导致后面连正常修 Bug 都被拒。提前扫出来隔离掉，避免污染对话。
2. **AI 一口吞进脏文件，额度瞬间烧光**  
   自动找出藏在目录里的超大文件、单行压缩代码、几百行重复心跳日志、原始 `stream-json` 会话记录和 SQL 数据库转储。（已默认跳过 `package-lock.json`、`pnpm-lock.yaml`、`yarn.lock` 等 14 种常见锁文件，不会乱刷屏。）
3. **手滑把密钥或私人代理配置喂给 AI**  
   顺手拦截明文 API Key、私钥、高熵令牌以及第三方中转端点配置；终端和报告里会自动打码，绝不把密钥原文再打印出来。

---

## 30 秒上手（只需 3 条命令）

环境要求：**Node.js 20 及以上**（纯原生 ESM，无需安装任何第三方依赖）。  
*(说明：当前为 `v0.1.0` 早期开源版本，尚未发布至 npm，先通过源码本地安装。)*

### 第一步：本地安装
```bash
git clone https://github.com/Xsasdes/context-preflight.git
cd context-preflight
npm install -g .
```
*(如果不想全局安装，也可直接在仓库目录运行 `node bin/context-preflight.js .`。)*

### 第二步：挑你最常用的场景跑一条命令

```bash
# 1）往网页版 Claude / 客户端粘贴长文本前：直接检查刚刚复制的剪贴板内容
context-preflight --clipboard

# 2）让本地 AI 代理读整个项目前：扫描当前文件夹
context-preflight .

# 3）查出脏文件后一键屏蔽：先预览将写入 .claudeignore 的精确内容，你按 y 确认后才修改
context-preflight . --apply-ignore
```

### 运行效果示例（基于隔离的脱敏合成样例）

```text
policy-fixtures/instruction-sample/CLAUDE.md
  WARN  L7-8  community/instruction-destructive-framing  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Instruction files (such as CLAUDE.md) are injected on turn 1 of every session. Clustered destructive verbs paired with sensitive targets have been reported to trigger false-positive policy blocks and poison the session from the start.
        snippet: - WARNING: Never run `rm -rf` or wipe commands against the production database or live server.
        action : Isolate destructive maintenance scripts via .claudeignore, or clarify operational scope with concrete technical constraints rather than dramatic destructive phrasing.

policy-fixtures/stream-session.jsonl
  WARN  L1  context/raw-stream-or-dump-payload  [builtin | observed:2026-12]
        Found 6 structured agent stream/transcript JSONL lines. Feeding raw transcripts into an active session risks cascading session poisoning and heavy token waste.
        snippet: {"type":"system","session_id":"sess_synthetic_001","message":"SYNTHETIC LINTER TEST FIXTURE stream start"}
        action : Exclude raw .jsonl / stream-json dumps via .claudeignore and summarize only the relevant turn.

policy-fixtures/bloated-log-sample.log
  WARN  L1  context/bloat-or-noisy-log  [builtin]
        30 of 31 lines (97%) repeat the same normalized log pattern.
        snippet: <TS> INFO heartbeat worker_id=<N> status=ok latency_ms=<N>
        action : Keep only 2-3 representative log lines or isolate this log file via .claudeignore.

WARN Scanned 7 item(s): 0 error(s), 7 warn(s), 0 info (exit: 1 | block-on: error)
Tip: 6 file(s) recommended for isolation. Run --suggest-ignore to print or --apply-ignore to preview & update .claudeignore.
```

> 怎么看结果：`ERROR` 表示高危项（如明文密钥），建议立刻清理；`WARN` 表示高误伤或脏上下文风险，按 `action` 提示用 `--apply-ignore` 把文件加进 `.claudeignore` 即可。想看完整样例输出，可在仓库目录执行 `node bin/context-preflight.js policy-fixtures/ --no-ignore`。

---

## 为什么不只做“关键词查找”？

模型厂商的安全策略是不公开且随时可能调整的。如果只是写死一批关键词，要么误报满天飞，要么平台一改规则就彻底失效。因此本工具把 **稳定引擎** 与 **社区踩坑库** 拆开：

* **确定性底线规则（`src/rules/`）**：原始 `stream-json`/SQL 转储、超大重复日志、密钥前缀与高熵赋值、第三方代理配置——不依赖平台黑盒，永远有效。
* **可版本化社区踩坑库（`rulepacks/community-default.json`）**：采用“滑动窗口多信号组共现”代替单词匹配；每条案例都标注最后复现时间（`lastObserved`）与状态（`active` / `needs-verification` / `deprecated`），官方策略变动时可随时更新或淘汰，无需重写工具。
* **全流程零黑箱**：`--apply-ignore` 改写 `.claudeignore`（可选 `--sync-geminiignore` 同步 `.geminiignore`）前必先展示受控注释块预览并征得确认；`--review-preview` 可提前查看未来 Stage 2 小模型语义复核准备发送的脱敏片段（当前 0 联网）。

### 与现有工具的分工互补

| 工具 | 核心定位 | `context-preflight` 的互补价值 |
| --- | --- | --- |
| **`gitleaks`** | 深度 Git 历史密钥审计与 CI 密钥扫描 | 聚焦**发给 AI 前的上下文体检**（防分类器误报、原始流/转储、指令文件措辞、脏日志），辅以本地脱敏密钥兜底。 |
| **`claude-ignore`** | 在运行时按已写好的 `.claudeignore` 强制拦截文件读取 | 负责**“提前揪出哪些文件该放进 `.claudeignore`”**，并提供可视化预览与安全更新。 |

---

## 进阶用法与开发者集成

<details>
<summary><strong>点击展开：全部 CLI 参数、Git 暂存区检查与输出模式</strong></summary>

```bash
# 仅检查 Git 暂存区新增行（适合 pre-commit）
context-preflight --staged

# 仅检查相对某次提交的新增改动
context-preflight --diff HEAD~1

# 通过管道检查草稿；无问题时完全静默（--quiet）
pbpaste | context-preflight --stdin --quiet

# 只打印 .claudeignore 建议，不改动任何文件
context-preflight . --suggest-ignore

# 同时预览并更新 .claudeignore 与 .geminiignore
context-preflight . --apply-ignore --sync-geminiignore

# 输出机器可读 JSON（供 CI / 脚本集成）
context-preflight . --json

# 预览可选 Stage 2 语义复核将使用的脱敏片段（本地运行，0 网络请求，自动排除密钥）
context-preflight . --review-preview

# 加载自定义 JSON 规则包（纯声明式数据，不执行外部 JS）
context-preflight . --pack ./my-rules.json

# 强制扫描被 .gitignore / .claudeignore / 默认锁文件排除的文件
context-preflight . --no-ignore
```

</details>

<details>
<summary><strong>点击展开：Claude Code Hook 集成（Experimental）与退出码规范</strong></summary>

> **状态说明（Experimental）：** `--claude-hook` 已按 Claude Code 官方 Hook JSON 协议与单元测试验证实现，但**尚未在真实 Claude Code 客户端完成大规模联调**。该模式默认强制开启 `--fail-open`（解析异常或运行报错一律仅向 `stderr` 打印提示并返回 `0`，绝不卡死正常会话）。非常欢迎 Claude Code 用户实测并反馈！

完成全局安装 `npm install -g .` 后，可在项目的 `.claude/settings.json` 中挂载：

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "context-preflight --claude-hook"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Read|Write|Edit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "context-preflight --claude-hook"
          }
        ]
      }
    ]
  }
}
```

**退出码规范（原生对齐 Claude Code Hook 语义）：**
- `0`：通过（无告警或阻断项）。
- `1`：警告 / 建议隔离（非阻断提醒）。
- `2`：高危阻断（达到 `--block-on` 阈值，默认 `error`，对应 Claude Code Hook 原生阻断码）。
- `3`：参数错误或内部异常（开启 `--fail-open` 或 `--claude-hook` 时自动降级为 `0`）。

</details>

<details>
<summary><strong>点击展开：全部内置规则与社区规则包清单</strong></summary>

- **内置确定性规则（`src/rules/`）**：
  - `context/raw-stream-or-dump-payload`：原始 `stream-json` / `.jsonl` 会话记录与 `pg_dump` / `mysqldump` 数据库转储。
  - `context/bloat-or-noisy-log`：超大文本文件、超长单行压缩代码、高重复心跳日志。
  - `secret/known-prefix` & `secret/high-entropy-assignment`：已知密钥前缀、私钥头与高熵凭据赋值（全链路自动脱敏）。
  - `env/unofficial-endpoint-or-proxy`：非官方 API Base URL 覆写或带内联凭据的代理配置。
- **社区踩坑规则包（`rulepacks/community-default.json`）**：
  - `community/instruction-destructive-framing`：`CLAUDE.md` / `GEMINI.md` / `AGENTS.md` / 清理脚本中密集的破坏性措辞组合。
  - `community/security-scan-raw-log`：原始安全扫描与漏洞日志术语簇。
  - `community/bio-protocol-terminology-cluster`：高密度湿实验与生物安全术语簇。
  - `community/ctf-reversing-notes-cluster`：逆向工程 / CTF 笔记术语簇。
  - `community/untrusted-prompt-boundary`：外部抓取文本中的疑似提示词注入边界。

</details>

---

## 一起维护规则库（零代码也能参与）

因为平台误伤边界不断变化，这个项目最需要社区一起迭代：

1. **普通用户（无需写代码）**：
   - 遇到新的误伤或会话中断？用 [提交误伤 / 会话中毒案例](https://github.com/Xsasdes/context-preflight/issues/new?template=report-false-positive-case.yml) 表单反馈**已脱敏的内容形态**（严禁粘贴真实密钥或危险载荷）。
   - 发现某条旧规则已经不准了？用 [标记过时规则](https://github.com/Xsasdes/context-preflight/issues/new?template=flag-stale-rule.yml) 通知社区及时降级或废弃。
2. **开发者**：
   - 通过 `--pack` 加载自定义 JSON 规则包，或参考 [CONTRIBUTING.md](./CONTRIBUTING.md) 提交规则优化、真机 Hook 反馈与 Stage 2（本地 Ollama / 自配小模型语义复核）PR。

## 开源协议

[MIT](./LICENSE)
