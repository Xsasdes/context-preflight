# context-preflight

**在把代码、日志或草稿交给 AI 助手之前，先在本地检查潜在凭据、超大文件和无关内容。**  
支持生成可预览的 `.claudeignore` / `.geminiignore` 忽略规则，不自动修改你的原始文本。

[English](./README.md) | [简体中文](./README.zh-CN.md)

> **免责声明与使用边界：** `context-preflight` 是非官方、独立的开源社区工具，**与 Anthropic 或任何模型厂商无关**。Stage 1 在本地离线运行、零第三方依赖、不发起网络请求。本工具仅用于**本地上下文卫生检查、潜在凭据提醒与忽略规则发现**——不提供洗词、混淆、越狱或任何规避风控功能。
>
> **已知限制（请知悉）：**
> - 检查结果可能包含**误报和漏报**；生成的报告与日志仍应视为敏感资料妥善处理。
> - 写入 `.claudeignore` / `.geminiignore` 仅更新配置文件，**忽略规则是否生效取决于你使用的客户端**。
> - 本工具**不预测也不保证**任何模型平台的安全或政策判定结果；社区规则包属于需要人工复核的经验性提示。

---

## 它能帮你提前查出哪 3 类问题？

1. **潜在密钥与私人代理配置**  
   检查常见 API Key 前缀、私钥头、高熵凭据赋值（含 JSON 字段）以及非官方 API Base URL 或带凭据的代理地址。对命中凭据的行，报告用占位符替换片段，复核预览排除整行。相邻的 HTTP(S) 地址和密码中的括号、逗号、分号也在检测范围内。
2. **超大文件与高噪原始转储**  
   找出容易占用大量上下文窗口的超大文本、单行压缩文件、高重复心跳日志、原始 `stream-json` / `.jsonl` 会话记录与 SQL 数据库转储。（默认跳过 `package-lock.json`、`pnpm-lock.yaml`、`yarn.lock` 等 14 种常见锁文件，也默认跳过符号链接。）
3. **社区经验提示的高噪或敏感上下文（供人工复核）**  
   通过可版本化的社区规则包，提示可能混入工作区的原始安全扫描日志、湿实验笔记、外部抓取的疑似提示词注入边界，以及 `CLAUDE.md` / 运维脚本中密集的破坏性措辞组合，方便你人工确认是否需要隔离或精简。

---

## 30 秒上手（3 条常用命令）

环境要求：**Node.js 20 及以上**（纯原生 ESM，零第三方依赖）。

### 方式一：通过 npm 使用（推荐）
```bash
# 免安装直接扫描当前目录
npx context-preflight@0.1.0 .

# 或全局安装后随时调用
npm install -g context-preflight
```

<details>
<summary>开发者 / 从源码本地安装</summary>

```bash
git clone https://github.com/Xsasdes/context-preflight.git
cd context-preflight
npm install -g .
# 或不安装直接运行：node bin/context-preflight.js .
```

</details>

### 3 条日常命令
```bash
# 1）往网页版 AI / 客户端粘贴长草稿前：检查系统剪贴板
context-preflight --clipboard

# 2）让本地 AI 代理读整个项目前：扫描当前目录（在 CI/脚本中建议始终显式传入 "."）
context-preflight .

# 3）预览并更新 .claudeignore（先展示精确受管注释块，写入前校验文件指纹并原子替换，自动省略含敏感信息的文件名，并拒绝符号链接目标）
context-preflight . --apply-ignore
```

### 运行效果示例（基于隔离的合成良性样例）

```text
policy-fixtures/instruction-sample/CLAUDE.md
  WARN  L7-8  community/instruction-destructive-framing  [rulepack:community-default@2026.12.1 | observed:2026-12]
        Instruction files (such as CLAUDE.md) are injected on turn 1 of every session. Clustered destructive verbs paired with sensitive targets have been reported to trigger false-positive policy blocks and poison the session from the start. (Matched 3 signal groups across lines 7-8: destructive-verbs, sensitive-scope, directive-emphasis)
        snippet: - WARNING: Never run `rm -rf` or wipe commands against the production database or live server.
        action : Clarify operational scope with concrete technical constraints rather than dramatic destructive phrasing, or isolate destructive maintenance scripts via .claudeignore.

policy-fixtures/stream-session.jsonl
  WARN  L1  context/raw-stream-or-dump-payload  [builtin | observed:2026-12]
        Found 6 structured agent stream/transcript JSONL lines. Feeding raw transcripts into an active session risks cascading session poisoning and heavy token waste.
        snippet: {"type":"system","session_id":"sess_synthetic_001","message":"SYNTHETIC LINTER TEST FIXTURE stream start"}
        action : Exclude raw .jsonl / stream-json dumps via .claudeignore and summarize only the relevant turn.

policy-fixtures/bloated-log-sample.log
  WARN  L1  context/bloat-or-noisy-log  [builtin]
        30 of 30 lines (100%) repeat the same normalized log pattern.
        snippet: <TS> INFO heartbeat worker_id=<N> status=ok latency_ms=<N>
        action : Keep only 2-3 representative log lines or isolate this log file via .claudeignore.
  WARN  L31  context/bloat-or-noisy-log  [builtin]
        Line 31 has 1346 characters (threshold 1200). Minified files or single-line dumps degrade LLM context quality.
        snippet: SYNTHETIC_MINIFIED_PAYLOAD_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789_0123...
        action : Add generated/minified files or single-line dumps to .claudeignore.

WARN Scanned 7 item(s): 0 error(s), 7 warn(s), 0 info (exit: 1 | block-on: error)
Tip: 5 file(s) recommended for isolation. Run --suggest-ignore to print or --apply-ignore to preview & update .claudeignore.
Note: Unofficial local heuristic tool (not affiliated with Anthropic). Results may contain false positives/negatives; treat reports as sensitive and do not rely on them to predict provider decisions.
```

> 怎么看结果：`ERROR` 表示高风险项（如疑似明文凭据），建议立刻核查清理；`WARN` 表示上下文卫生或经验性风险提示，可人工确认后使用 `--apply-ignore` 写入 `.claudeignore`。完整样例可在仓库目录运行 `node bin/context-preflight.js policy-fixtures/ --no-ignore` 查看。

---

## 设计思路：稳定引擎与社区经验规则解耦

* **内置确定性规则（`src/rules/`）**：原始 `stream-json` / SQL 转储、超大或高重复日志、常见密钥前缀与高熵赋值、非官方端点或含凭据代理——适用于绝大多数 AI 编程工作流。
* **可版本化社区规则包（`rulepacks/community-default.json`）**：采用“滑动窗口多信号组共现”替代单词查找；每条规则标注 `lastObserved` 与 `status`（`active` / `needs-verification` / `deprecated`），供社区随实践演进更新或淘汰。所有社区提示均需结合你的实际业务人工判断。
* **扫描范围**：请在要检查的目录内启动 CLI 或 Hook。文件和目录目标（含显式路径、Hook 的 `Read` 请求）必须位于这个目录内。事件中的 `cwd` 只用于解析相对路径。即使使用 `--no-ignore`，也会跳过根目录下的符号链接及经过它们的路径。
* **文本编码**：文件扫描、标准输入和 Hook 读取支持带或不带字节序标记（BOM）的 UTF-8，以及带 BOM 的 UTF-16 LE 和 BE。遇到 UTF-32 BOM、解码失败或疑似二进制内容时，会记录跳过原因。
* **上限与检查完整性**：二进制文件也占用文件数和读取字节预算。Hook 读取标准输入还有超时限制。即使退出码为 `0`，也请检查常规 JSON 报告里的 `summary.incomplete` 和 `skippedFiles`，了解因权限、越界或超限等原因跳过的输入。文件名含疑似凭据或控制字符时，不会自动生成忽略建议。

### 与现有工具的分工互补

| 工具 | 核心定位 | `context-preflight` 的互补价值 |
| --- | --- | --- |
| **`gitleaks`** | 深度 Git 历史密钥审计与 CI 密钥扫描 | 聚焦**发给 AI 前的本地上下文体检**（大转储、高噪日志、经验性敏感目录与基础凭据检查）。 |
| **`claude-ignore`** | 在客户端运行时按已有 `.claudeignore` 拦截读取 | 负责**提前发现哪些文件适合放进 `.claudeignore`**，并提供带确认的受管区块更新（实际拦截仍由客户端负责）。 |

---

## 进阶用法与开发者集成

<details>
<summary><strong>点击展开：全部 CLI 参数、Git 暂存区检查与输出模式</strong></summary>

```bash
# 仅检查 Git 暂存区新增行（适合 pre-commit）
context-preflight --staged

# 仅检查相对某次提交的新增改动
context-preflight --diff HEAD~1

# 通过管道显式检查标准输入；无告警时静默（--quiet）
pbpaste | context-preflight --stdin --quiet

# 只打印 .claudeignore 建议，不改动任何文件
context-preflight . --suggest-ignore

# 同时预览并更新 .claudeignore 与 .geminiignore
context-preflight . --apply-ignore --sync-geminiignore

# 输出机器可读 JSON（供 CI / 脚本集成；在非交互 CI 中建议显式传入目录 "."）
context-preflight . --json

# 预览可选 Stage 2 语义复核将使用的脱敏片段（Stage 1 本地运行、0 网络请求，自动排除含凭据行）
context-preflight . --review-preview

# 加载用户显式指定的声明式 JSON 规则包（不执行外部 JS）
context-preflight . --pack ./my-rules.json

# 强制扫描被 .gitignore / .claudeignore / 默认锁文件排除的文件
context-preflight . --no-ignore
```

</details>

<details>
<summary><strong>点击展开：Claude Code Hook 集成（Experimental）与退出码规范</strong></summary>

> **状态说明（Experimental）：** `--claude-hook` 已按 Claude Code Hook JSON 协议和本地自动化测试实现（支持按 `Read` / `Write` / `Edit` / `Bash` 分流，避免阻止删除旧密钥），但**尚未在真实 Claude Code 客户端完成广泛真机验证**。
> - 该模式默认开启 `--fail-open` 并带读取/超时硬上限，在解析或运行异常时尽量降级返回 `0`；若遇到超大文件、软链接、仓外路径或无效仓库配置导致未完整检查，会在 `stderr` 显式输出 `[context-preflight incomplete]` 提示，绝不静默放行。
> - Hook 模式下仓库 `.context-preflight.json` 与行内注释不能关闭内置凭据规则，也不能覆盖 Hook 的读取/超时预算，且仓库配置或自定义规则包损坏时仅告警降级并继续执行内置规则；当 `Read` 工具显式请求工作区内常规文件（不含父目录软链接）时，Hook 会直接检查请求的实际行范围（即使该文件已写在 `.claudeignore` 中）。

全局安装后，可在项目的 `.claude/settings.json` 中挂载：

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

**退出码说明：**
- `0`：无 warn / block 命中（注意：报告中的 `outcome` 会进一步区分 `pass`、`incomplete` 与 `fail-open`）。
- `1`：存在警告 / 建议隔离（非阻断）。
- `2`：达到 `--block-on` 阈值（默认 `error`；对应 Claude Code Hook 协议的阻断退出码）。
- `3`：CLI 参数或运行时错误（开启 `--fail-open` / `--claude-hook` 时转为 `0` 并在 `stderr` 输出固定提示）。

</details>

<details>
<summary><strong>点击展开：全部内置规则与社区规则包清单</strong></summary>

- **内置规则（`src/rules/`）**：
  - `context/raw-stream-or-dump-payload`：原始 `stream-json` / `.jsonl` 会话记录与 `pg_dump` / `mysqldump` 数据库转储。
  - `context/bloat-or-noisy-log`：超大文本文件、超长单行文件、高重复心跳日志。
  - `secret/known-prefix` & `secret/high-entropy-assignment`：常见密钥前缀、私钥头与高熵凭据赋值（含 JSON 带引号字段）。
  - `env/unofficial-endpoint-or-proxy`：非官方 API Base URL 覆写或带内联凭据的代理 URL。
- **社区经验规则包（`rulepacks/community-default.json`）**：
  - `community/instruction-destructive-framing`：指令文件（如 `CLAUDE.md`）或清理脚本中密集的破坏性措辞组合（仅提示复核，不默认建议加入 `.claudeignore`）。
  - `community/security-scan-raw-log`：原始安全扫描与漏洞日志术语簇。
  - `community/bio-protocol-terminology-cluster`：高密度湿实验与生物安全术语簇。
  - `community/ctf-reversing-notes-cluster`：逆向工程 / CTF 笔记术语簇。
  - `community/untrusted-prompt-boundary`：外部抓取文本中的疑似提示词注入边界。

</details>

---

## 社区共建

1. **普通用户（无需写代码）**：
   - 使用 [提交经验性案例](https://github.com/Xsasdes/context-preflight/issues/new?template=report-false-positive-case.yml) 分享**已脱敏的内容结构特征**（严禁粘贴真实密钥或危险载荷）。
   - 使用 [标记过时规则](https://github.com/Xsasdes/context-preflight/issues/new?template=flag-stale-rule.yml) 反馈需要降级或废弃的规则。
2. **开发者**：
   - 通过 `--pack` 测试自定义 JSON 规则包，或参考 [CONTRIBUTING.md](./CONTRIBUTING.md) 提交规则改进、真机 Hook 反馈与 Stage 2 可选复核适配器。

## 开源协议

[MIT](./LICENSE)
