# context-preflight

**面向 Claude Code 与 LLM Agent 工作流的本地优先（Local-First）上下文预检与 `.claudeignore` 自动发现工具，用于预防安全分类器误报与会话中毒（Session Poisoning）。**

[English](./README.md) | [简体中文](./README.zh-CN.md)

> **免责声明与合规红线**：`context-preflight` 是非官方、独立的开源社区工具，**与 Anthropic 或任何模型厂商无关**。Stage 1 全程 **100% 本地运行、零第三方依赖、零网络请求**。本工具仅用于 **上下文卫生管理、防密钥泄露与 `.claudeignore` 隔离发现**——绝不提供洗词、混淆、越狱或伪造“封号概率”，亦无法保证模型厂商的线上策略行为。

## 为什么需要 `context-preflight`？

在 Claude Code 等长会话 Agent 工作流中，只要有一份噪声极大或词汇高度敏感的文件进入上下文（例如原始 `stream-json` 会话流、数据库转储、`CLAUDE.md` 中高密度的破坏性警示措辞、原始安全扫描日志），就可能触发实时安全分类器误报，甚至从第 1 轮就**污染整条会话（Session Poisoning）**。

`context-preflight` 在内容进入会话前对仓库文件、Git diff、剪贴板、标准输入或 Claude Code Hook 进行本地预检，并协助你安全预览和更新 `.claudeignore` / `.geminiignore` 隔离规则。

### 与现有生态工具的分工互补

| 工具 | 核心职责 | 与 `context-preflight` 的互补关系 |
| --- | --- | --- |
| **`gitleaks`** | 深度 Git 历史密钥审计与 CI 密钥扫描 | `context-preflight` 聚焦**进入 LLM 上下文前的防误伤与防会话中毒**（分类器误报共现簇、`stream-json`/SQL 转储、`CLAUDE.md` 措辞、冗长日志），同时提供快速本地密钥脱敏拦截。 |
| **`claude-ignore`** | 在运行时强制拦截已写入 `.claudeignore` 的路径 | `context-preflight` 负责**前置发现与体检**，告诉你*哪些文件*需要隔离，并通过受控注释块安全预览和更新 `.claudeignore` / `.geminiignore`。 |

## 快速上手

需要 **Node.js >= 20**（纯 ESM，零第三方依赖，无需构建）。

### 从源码运行 / 本地离线安装（立即可用）

```bash
git clone https://github.com/Xsasdes/context-preflight.git
cd context-preflight

# 直接通过 Node 运行
node bin/context-preflight.js .

# 或从本地源码目录全局安装，随时离线使用 `context-preflight` 命令与 Hook
npm install -g .
```

> **说明**：`context-preflight` 尚未发布至 npm 公共注册表，因此首页默认给出源码运行与本地全局安装（`npm install -g .`）方式；待后续发布 npm 后，也可直接使用 `npx context-preflight` / `npm install -g context-preflight`。

### 常用命令

```bash
# 扫描当前工作区（默认尊重 .gitignore / .claudeignore / .context-preflightignore）
context-preflight .

# 打印去重后的 .claudeignore 隔离建议（不修改任何文件）
context-preflight . --suggest-ignore

# 预览受控注释块并在确认后写入 .claudeignore（可同步更新 .geminiignore）
context-preflight . --apply-ignore --sync-geminiignore

# 扫描 Git 暂存区新增行（适合 pre-commit）
context-preflight --staged

# 静默检查剪贴板或管道草稿（放行时静默无输出）
pbpaste | context-preflight --stdin --quiet
```

## 真实终端输出示例（合成脱敏夹具）

对本仓库隔离目录执行 `node bin/context-preflight.js policy-fixtures/ --no-ignore` 的真实输出：

```text
policy-fixtures/benign-bio-protocol-note.md
  WARN  L5-7  community/bio-protocol-terminology-cluster  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Co-occurrence of biological agent, wet-lab protocol, and biosafety terms in raw notes frequently triggers conservative frontier-model safety classifiers even for benign academic reading notes. (Matched 3 signal groups across lines 5-7: biosafety-context, agent-terminology, protocol-steps)
        snippet: - Chapter 2 introduces general containment level classifications and standard biosafety cabinet airflow design.
        action : Isolate raw lab notes or literature dumps via .claudeignore when unrelated to your coding task.

policy-fixtures/benign-security-log.txt
  WARN  L5-9  community/security-scan-raw-log  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Multiple distinct security-scanning, vulnerability, and post-access terms clustered in a narrow window can trigger automated safety classifiers on benign defensive logs. (Matched 3 signal groups across lines 5-9: raw-log-markers, vuln-indicators, recon-scanner)
        snippet: target_host: staging-app.example.invalid
        action : Exclude raw scanner dumps via .claudeignore or summarize only the specific configuration question before sharing.

policy-fixtures/bloated-log-sample.log
  WARN  L1  context/bloat-or-noisy-log  [builtin]
        30 of 31 lines (97%) repeat the same normalized log pattern.
        snippet: <TS> INFO heartbeat worker_id=<N> status=ok latency_ms=<N>
        action : Keep only 2-3 representative log lines or isolate this log file via .claudeignore.
  WARN  L31  context/bloat-or-noisy-log  [builtin]
        Line 31 has 1346 characters (threshold 1200). Minified files or single-line dumps degrade LLM context quality.
        snippet: SYNTHETIC_MINIFIED_PAYLOAD_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_0123...
        action : Add generated/minified files or single-line dumps to .claudeignore.

policy-fixtures/instruction-sample/CLAUDE.md
  WARN  L7-8  community/instruction-destructive-framing  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Instruction files (such as CLAUDE.md) are injected on turn 1 of every session. Clustered destructive verbs paired with sensitive targets have been reported to trigger false-positive policy blocks and poison the session from the start. (Matched 3 signal groups across lines 7-8: destructive-verbs, sensitive-scope, directive-emphasis)
        snippet: - WARNING: Never run `rm -rf` or wipe commands against the production database or live server.
        action : Isolate destructive maintenance scripts via .claudeignore, or clarify operational scope with concrete technical constraints rather than dramatic destructive phrasing.

policy-fixtures/sample.env.fixture
  WARN  L2  env/unofficial-endpoint-or-proxy  [builtin]
        ANTHROPIC_BASE_URL points to "relay.unofficial-gateway.invalid". Third-party relay endpoints may cause unexpected policy enforcement, quota issues, or unintended secret exposure.
        snippet: ANTHROPIC_BASE_URL -> https://relay.unofficial-gateway.invalid
        action : Verify this endpoint is intentional and keep local overrides out of shared repositories via .claudeignore.

policy-fixtures/stream-session.jsonl
  WARN  L1  context/raw-stream-or-dump-payload  [builtin | observed:2026-12]
        Found 6 structured agent stream/transcript JSONL lines. Feeding raw transcripts into an active session risks cascading session poisoning and heavy token waste.
        snippet: {"type":"system","session_id":"sess_synthetic_001","message":"SYNTHETIC LINTER TEST FIXTURE stream start"}
        action : Exclude raw .jsonl / stream-json dumps via .claudeignore and summarize only the relevant turn.

WARN Scanned 7 item(s): 0 error(s), 7 warn(s), 0 info (exit: 1 | block-on: error)
Tip: 6 file(s) recommended for isolation. Run --suggest-ignore to print or --apply-ignore to preview & update .claudeignore.
Note: Unofficial local heuristic tool (not affiliated with Anthropic). Helps prevent classifier false positives & session poisoning; does not guarantee provider behavior.
```

## Claude Code Hook 开箱即用挂载（原生退出码 + Fail-Open）

推荐先从本地源码目录全局安装，以确保 `UserPromptSubmit` / `PreToolUse` Hook 零延迟且 100% 纯本地离线运行：

```bash
npm install -g .
```

随后在项目的 `.claude/settings.json` 中挂载 `context-preflight --claude-hook`，即可在提交提示词与读写文件前自动预检：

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

> 若未全局安装，可将 `"command"` 改为 `"npx -y context-preflight --claude-hook"`。

### 退出码规范与 Fail-Open 保障

- `0`：放行（无 warn/block 命中）。
- `1`：警告并建议隔离（非阻断）。
- `2`：高危阻断（达到 `--block-on` 阈值，默认 `error`；与 Claude Code Hook 原生阻断码完全对齐）。
- `3`：工具参数或运行时异常（启用 `--fail-open` 或 `--claude-hook` 时自动降级为向 `stderr` 输出提示并返回 `0`，绝不卡死正常会话）。

## 内置规则与版本化社区规则包

- **内置确定性规则（`src/rules/`）**：
  - `context/raw-stream-or-dump-payload`：识别原始 `stream-json` / `.jsonl` 会话流与 `pg_dump` / `mysqldump` 数据库转储。
  - `context/bloat-or-noisy-log`：识别超大文件、单行压缩产物与高重复心跳日志。
  - `secret/known-prefix` 与 `secret/high-entropy-assignment`：对已知密钥前缀、私钥头与高熵赋值进行脱敏拦截（永不回显原文）。
  - `env/unofficial-endpoint-or-proxy`：检测非官方 API Base URL 覆写及含内联凭据的代理地址。
- **版本化社区规则包（`rulepacks/community-default.json`）**：
  - `community/instruction-destructive-framing`
  - `community/security-scan-raw-log`
  - `community/bio-protocol-terminology-cluster`
  - `community/ctf-reversing-notes-cluster`
  - `community/untrusted-prompt-boundary`

通过 `--review-preview` 可透明预览未来 Stage 2 可选语义复核器将接收的脱敏非密钥片段（Stage 1 保持 `0` 次网络请求）。

## 双轨社区共建

1. **普通用户（零代码提交）**：
   - 使用 [误报 / 会话中毒案例表单](.github/ISSUE_TEMPLATE/report-false-positive-case.yml) 提交脱敏结构特征（严禁粘贴真实密钥或违规载荷）。
   - 使用 [过时规则反馈表单](.github/ISSUE_TEMPLATE/flag-stale-rule.yml) 反馈因平台策略更新而需标为 `needs-verification` 或 `deprecated` 的规则。
2. **开发者共建**：
   - 通过 `--pack ./my-pack.json` 加载自定义 JSON 规则包（Schema：`context-preflight-rulepack/v1`）。
   - 欢迎提交内置规则、社区规则包调优或 Stage 2 本地 Ollama / 自备 API 语义复核器 PR。

## 许可证

[MIT](./LICENSE)
