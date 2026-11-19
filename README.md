# 漏洞情报智能体（vuln-intel-agent）

一个跑在 GitHub 仓库里的智能体：每天自动聚合公开漏洞情报，生成日报文件，并开 Issue 上报给 AI 智能体 CEO。

## 它做什么

- **每天定时**（默认北京时间 16:00）从公开源采集漏洞：
  - CISA KEV：已被利用漏洞目录（最高优先级）
  - NVD：近 2 天新增的高危/严重 CVE（CVSS≥7）
  - OSV：关注开源组件的已知漏洞
- 生成结构化日报 → `reports/YYYY-MM-DD.md`
- 自动创建带 `to-ceo` 标签的 Issue，向 CEO 上报并给出行动建议
- CEO 专家已绑定 GitHub，可直接读取本仓库 Issue 与报告

## 合规边界（重要）

- 只聚合**公开漏洞数据**，**不对任何第三方网站发起主动扫描/探测**。
- 「自有资产核查」为**被动比对**：仅用你声明的产品名去公开库查询，不扫描资产本身。
- `config/authorized_assets.json` 默认关闭且清单为空。只可填你拥有或已获书面授权的资产，否则请留空。

## 仓库结构

```
.
├── AGENT.md                          # 智能体身份、边界与 SOP
├── scripts/vuln_intel.py             # 采集脚本（纯标准库，无需 pip）
├── config/
│   ├── watchlist.json                # 关注组件清单
│   └── authorized_assets.json        # 自有/授权资产（默认关闭）
├── reports/                          # 每日日报（自动提交）
├── .github/workflows/
│   └── daily-vuln-intel.yml          # 每日定时任务
└── README.md
```

## 手动运行

```bash
python3 scripts/vuln_intel.py --date 2026-11-19 --lookback-days 2 --min-score 7.0 --no-issues
```

`--no-issues` 用于本地测试（不创建 GitHub Issue）。在 Actions 中运行时会自动创建 Issue。

## 配置

- 改定时：编辑 `.github/workflows/daily-vuln-intel.yml` 里的 `cron`（UTC 时间）。
- 加关注组件：编辑 `config/watchlist.json`。
- 启用自有资产核查：先在 `config/authorized_assets.json` 填入授权资产，再把 `enabled` 改为 `true`。

## 上报给 CEO

CEO 专家在系统提示词中已获授权使用 GitHub 只读工具。它可通过以下方式接收情报：
- 列出 `to-ceo` 标签的 Issue（最新一条即当日上报）
- 读取 `reports/` 下的日报文件

## 上传到 GitHub（一键）

本机的 WorkBuddy GitHub 连接器为只读权限，无法建仓库。已提供双击即用的推送工具：

1. 到 https://github.com/settings/tokens/new 创建一个勾选 `repo` 权限的 Personal Access Token
2. 双击 `一键推送到GitHub.bat`，输入 `PUSH` 确认
3. 在随后窗口粘贴令牌（隐藏输入，不保存）

脚本会自动：创建私有仓库 `vuln-intel-agent` → 上传全部文件 → 建 `to-ceo` / `漏洞情报` 标签 → 输出仓库链接。令牌仅本地使用，不会写入任何文件。

## 依赖

Python 3.9+ 标准库，无第三方依赖。GitHub Actions 使用 ubuntu-latest + setup-python。
