# Critique Workbench v2

本地内网 Gerrit 完整版 **Cursor Bugbot + CodeRabbit + Google Critique/Tricorder** 预检与审阅引擎（零侵入业务仓，100% 本地离线可跑核心能力）。

> 口径声明：本工作台最高仅签发 **`review-ready / 对齐 Critique LGTM`**，绝不冒充或替代上游 Gerrit Reviewer / OWNERS 审批。

## 核心架构（1:1 复刻工业级内核）

1. **Layer 1 确定性硬红线（CodeRabbit `ast-grep` + Google Tricorder SARIF 2.1.0）**
   - **`AST_GREP`（Tree-sitter AST）**：原生解析 Kotlin/Java/XML 真实语法树，精准捕获跨行 `Handler(\n Looper.getMainLooper()\n)`、Kotlin `!!`（天然免疫字符串/注释误报），并自动生成精确字节偏移补丁；
   - **`DEPENDENCY_OR_DUPLICATE`**：跨源集反向依赖（`src/main` 禁止反向引用 `src_override`）与多渠道同名类检测；
   - **`SARIF 2.1.0` 适配器**：直接导入 `detekt` / `ktlint` / `Android Lint` 报告并精准过滤到本次 Diff 修改行。
2. **2-Hop 本地代码图与 Walkthrough（Greptile + CodeRabbit）**
   - 基于 `rg` 按需计算 **1-Hop / 2-Hop 爆炸半径**，专项识别 **AOSP Dagger `@Binds/@Provides` 绑定边** 与 **XML 布局/资源引用边**；
   - 自动生成 CL 导读摘要与 **Mermaid `flowchart LR` 架构影响图**。
3. **Layer 2 精准降噪漏斗（Cursor Bugbot + CodeRabbit）**
   - **Stage 1 有界 Agentic 侦探循环**：允许审阅模型调用只读沙箱工具（`read_file_lines` / `search_symbol` / `find_callers` / `git_blame_lines`）跨文件求证；
   - **Stage 2 Shuffled Diff Parallel Majority Voting**：按风险分级打乱文件顺序并行跑多路（支持 `--deep` / `--passes 3`），多数决过滤单路幻觉；
   - **Stage 3 Falsification Judge 证伪层**：低温度裁判专门尝试推翻无根据猜测，仅放行证据确凿的缺陷；
   - **Layer 1 失败自动短路**，零浪费模型 Token。
4. **隔离 `git worktree` 验证修补 + 只读 UI + Gerrit 栈治理**
   - **Web UI 死守 100% 只读**（零写盘 HTTP 接口、Side-by-Side 语法高亮、Walkthrough、透明账单与 Tricorder `<10%` 误报熔断看板）；
   - **`critique fix`**：先在临时隔离 `git worktree` 中应用补丁并重跑 Layer 1 / 自定义单测验证通过，仅在本地终端显式执行 `critique fix --apply` 才落入主工作区；
   - **跨 SHA 自动消项（`FIXED_IN_NEW_SHA`）**：`amend` 产生新 SHA 时自动核验上轮未解项关闭，并统计 Resolution Rate；
   - **动态设备证据严格 SHA 绑定**：拒绝跨仓库错绑，仅 `BOUND` 证据进入 Gerrit 正式背书。
   - **`critique plan-stack`**：100% 只读 Gerrit Relation Chain 拆 CL 规划器（绝不改写 Git 历史）。
   - **`critique bench`（`CarBugBench`）**：内置真实车载 AAOS 用例评测集，量化 Precision / Recall / F1。

## 常用命令

```bash
# 查看内置与远端同步领域包
node bin/critique.mjs packs

# 一键安装领域包（零侵入 Sidecar）与 OEM 车载预置叠加层
node bin/critique.mjs /install car-sysui --repo /path/to/repo
node bin/critique.mjs /custom preset oem-car-sysui --repo /path/to/car-sysui-repo

# 完整检查（Layer 1 AST/SARIF + 2-Hop 图 + Layer 2 Bugbot/CodeRabbit 漏斗）
node bin/critique.mjs check --repo /path/to/repo [--wip] [--deep] [--sarif detekt.sarif] [--explain]

# 100% 白盒透明账单（查看 AST 版本、触发/跳过规则、爆炸半径与过滤漏斗）
node bin/critique.mjs explain --repo /path/to/repo [--wip]

# 隔离 git worktree 验证补丁，并在确认后本地显式应用
node bin/critique.mjs fix --verify --repo /path/to/repo
node bin/critique.mjs fix --apply --repo /path/to/repo

# 只读规划 Gerrit Relation Chain 小 CL 拆分方案
node bin/critique.mjs plan-stack --wip --repo /path/to/repo

# 查看 Tricorder <10% 误报熔断与 Bugbot Resolution Rate 统计
node bin/critique.mjs stats

# 运行本地 CarBugBench 评测集
node bin/critique.mjs bench

# 启动本地 100% 只读 Critique v2 审阅台（Side-by-Side 高亮 + Walkthrough + Explain）
node bin/critique.mjs ui --repo /path/to/repo

# 三件套闭环（gdevice 增量推包 -> car-device-mcp 自动带 --expect-apk 真机验收 -> Critique 审阅 & Gerrit 门禁）
node bin/critique.mjs deliver --repo /path/to/car-sysui-repo --tier-b --allow-tier2 [--skip-build] [--hotres] [--dry-run] [--push-ref refs/for/main]
```
