#!/usr/bin/env python3
"""漏洞情报官 · 每日漏洞收集与上报

合规边界（硬性）：
  1. 仅聚合公开漏洞数据源（CISA KEV / NVD / OSV）——不扫描、不探测任何第三方站点。
  2. 「自有/授权资产核查」只做被动比对：用你声明的资产清单中的产品名去公开源查询
     是否存在已知漏洞，绝不发起任何主动探测。清单默认为空，未填写则跳过。
  3. 仅向你自己的仓库写报告文件与 Issue。

依赖：Python 3.9+ 标准库（urllib / json / datetime / argparse），无需 pip install。
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/query"
GITHUB_API = "https://api.github.com"

HEADERS = {
    "User-Agent": "vuln-intel-agent/1.0 (+GitHub Actions)",
    "Accept": "application/json",
}


def log(msg):
    print(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}Z] {msg}", flush=True)


def http_json(url, *, method="GET", payload=None, timeout=45, headers=None):
    """请求 JSON 接口，返回 dict；失败抛异常由调用方处理。"""
    hdr = dict(HEADERS)
    if headers:
        hdr.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdr["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# 数据源 1：CISA KEV（已知被利用漏洞，最高优先级）
# ---------------------------------------------------------------------------
def fetch_cisa_kev(lookback_days):
    log("拉取 CISA KEV 目录 …")
    data = http_json(CISA_KEV_URL, timeout=60)
    vulns = data.get("vulnerabilities", [])
    cutoff = (datetime.now(timezone.utc) - timedelta(days=lookback_days)).date()
    recent = []
    for v in vulns:
        try:
            added = datetime.strptime(v.get("dateAdded", ""), "%Y-%m-%d").date()
        except ValueError:
            continue
        if added >= cutoff:
            recent.append(v)
    recent.sort(key=lambda x: x.get("dateAdded", ""), reverse=True)
    return {
        "catalog_version": data.get("catalogVersion"),
        "total": data.get("count", len(vulns)),
        "recent": recent,
    }


# ---------------------------------------------------------------------------
# 数据源 2：NVD 近 N 天 高危/严重 CVE
# ---------------------------------------------------------------------------
def _cvss_score(cve):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            return arr[0].get("cvssData", {}).get("baseScore")
    return None


def fetch_nvd(lookback_days, min_score, page_size=150):
    log(f"拉取 NVD 近 {lookback_days} 天 CVE …")
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=lookback_days)
    params = (
        f"?pubStartDate={start.strftime('%Y-%m-%dT%H:%M:%S.000')}"
        f"&pubEndDate={end.strftime('%Y-%m-%dT%H:%M:%S.000')}"
        f"&resultsPerPage={page_size}"
    )
    data = http_json(NVD_URL + params, timeout=60)
    high = []
    total = data.get("totalResults", 0)
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        score = _cvss_score(cve)
        if score is not None and score >= min_score:
            desc = next(
                (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                "",
            )
            high.append({
                "id": cve.get("id"),
                "score": score,
                "published": cve.get("published", "")[:10],
                "description": desc[:300],
            })
    high.sort(key=lambda x: (-x["score"], x["published"]), reverse=False)
    return {"total_published": total, "high_critical": high}


# ---------------------------------------------------------------------------
# 数据源 3：OSV 组件漏洞（覆盖 GHSA / PyPI / npm / Go / Maven 等）
# ---------------------------------------------------------------------------
def fetch_osv(packages):
    if not packages:
        return []
    log(f"查询 OSV 组件漏洞（{len(packages)} 项）…")
    out = []
    for pkg in packages:
        name = pkg.get("name")
        ecosystem = pkg.get("ecosystem")
        if not name or not ecosystem:
            continue
        try:
            data = http_json(
                OSV_URL,
                method="POST",
                payload={"package": {"name": name, "ecosystem": ecosystem}},
                timeout=45,
            )
        except Exception as exc:  # noqa: BLE001 - 单组件失败不影响整体
            log(f"  OSV 查询失败 {ecosystem}/{name}: {exc}")
            continue
        for v in data.get("vulns", []):
            out.append({
                "id": v.get("id"),
                "package": f"{ecosystem}/{name}",
                "summary": (v.get("summary") or "").strip()[:200],
                "severity": (v.get("database_specific") or {}).get("severity", ""),
            })
    return out[:100]


# ---------------------------------------------------------------------------
# 自有/授权资产：被动比对（清单为空则完全跳过）
# ---------------------------------------------------------------------------
def check_authorized_assets(assets):
    active = [a for a in assets if a.get("enabled", False)]
    if not active:
        return {"enabled": False, "items": []}
    log(f"被动核查 {len(active)} 项授权资产（仅查询公开源，不主动探测）…")
    results = []
    for a in active:
        name = a.get("product")
        ecosystem = a.get("ecosystem")
        try:
            data = http_json(
                OSV_URL,
                method="POST",
                payload={
                    "package": {"name": name, "ecosystem": ecosystem},
                    **({"version": a["version"]} if a.get("version") else {}),
                },
                timeout=45,
            )
            ids = [v.get("id") for v in data.get("vulns", [])]
        except Exception as exc:  # noqa: BLE001
            ids = [f"查询失败: {exc}"]
        results.append({
            "asset": a.get("asset"),
            "product": f"{ecosystem}/{name}" if ecosystem else name,
            "version": a.get("version", ""),
            "known_vuln_ids": ids,
        })
    return {"enabled": True, "items": results}


# ---------------------------------------------------------------------------
# 生成报告
# ---------------------------------------------------------------------------
def build_report(date_str, kev, nvd, osv, assets):
    high = nvd["high_critical"]
    critical = [c for c in high if c["score"] and c["score"] >= 9.0]
    lines = []
    a = lines.append
    a(f"# 每日漏洞情报日报 · {date_str}")
    a("")
    a("> 生成方：漏洞情报官（vuln-intel-agent）｜数据来源：CISA KEV / NVD / OSV 公开接口")
    a("> 合规声明：本报告仅聚合公开漏洞信息；未对任何第三方站点发起主动扫描。")
    a("")
    a("## 一句话结论")
    if kev["recent"] or critical:
        a(f"**需关注**：新增/在册被利用漏洞 {len(kev['recent'])} 项，"
          f"近 {nvd.get('window_days', 1)} 天严重级(CVSS≥9) CVE {len(critical)} 项，"
          f"高危级共 {len(high)} 项。")
    else:
        a("**平稳**：采集窗口内未发现新增被利用漏洞或严重级 CVE。")
    a("")
    a("## 关键指标")
    a("")
    a("| 指标 | 数值 |")
    a("|------|------|")
    a(f"| CISA KEV 目录总量 | {kev['total']} |")
    a(f"| 近窗口新增 KEV | {len(kev['recent'])} |")
    a(f"| NVD 窗口内新增 CVE 总数 | {nvd['total_published']} |")
    a(f"| 其中高危/严重 (CVSS≥{nvd.get('min_score', 7.0)}) | {len(high)} |")
    a(f"| 其中严重 (CVSS≥9.0) | {len(critical)} |")
    a(f"| 关注组件命中漏洞 | {len(osv)} |")
    a("")

    a("## 一、CISA KEV · 已知被利用漏洞（最高优先级）")
    if kev["recent"]:
        a("")
        a("| CVE | 产品 | 厂商 | 加入日期 | 需采取动作 |")
        a("|-----|------|------|----------|------------|")
        for v in kev["recent"][:30]:
            a(f"| {v.get('cveID')} | {v.get('product','')[:40]} | {v.get('vendorProject','')[:25]} | "
              f"{v.get('dateAdded')} | {v.get('requiredAction','')[:45]} |")
    else:
        a("")
        a("_采集窗口内无新增。_")
    a("")

    a("## 二、NVD · 近窗口高危/严重 CVE")
    if high:
        a("")
        a("| CVE | CVSS | 发布日期 | 描述摘要 |")
        a("|-----|------|----------|----------|")
        for c in high[:40]:
            a(f"| {c['id']} | {c['score']} | {c['published']} | {c['description'][:110]} |")
    else:
        a("")
        a("_采集窗口内无高危/严重 CVE。_")
    a("")

    a("## 三、关注组件漏洞（OSV）")
    if osv:
        a("")
        a("| 漏洞ID | 组件 | 严重度 | 摘要 |")
        a("|--------|------|--------|------|")
        for v in osv[:40]:
            a(f"| {v['id']} | {v['package']} | {v['severity'] or '-'} | {v['summary'][:90]} |")
    else:
        a("")
        a("_关注清单无命中（或清单未配置）。_")
    a("")

    a("## 四、自有/授权资产核查（被动比对）")
    if assets["enabled"]:
        a("")
        a("> 仅用你声明的产品去公开源查询，未发起任何主动探测。")
        a("")
        a("| 资产 | 产品/版本 | 已知漏洞ID |")
        a("|------|-----------|------------|")
        for it in assets["items"]:
            a(f"| {it['asset']} | {it['product']} {it['version']} | "
              f"{', '.join(it['known_vuln_ids'][:8]) or '无'} |")
    else:
        a("")
        a("_未启用：授权清单为空。请填写 `config/authorized_assets.json` 并将 enabled 设为 true；"
          "只可填写你拥有或已获书面授权的资产。_")
    a("")

    a("## 五、给 CEO 的行动建议")
    a("")
    if kev["recent"]:
        a(f"1. **立即处置**：{len(kev['recent'])} 项 KEV 为已被利用漏洞，核对自有资产是否涉及，"
          "涉及则按官方 requiredAction 修补。")
    if critical:
        a(f"2. **优先评估**：{len(critical)} 项 CVSS≥9.0 的严重漏洞，分派给对应技术智能体评估影响。")
    if assets["enabled"]:
        affected = [i for i in assets["items"] if i["known_vuln_ids"]]
        if affected:
            a(f"3. **资产跟进**：{len(affected)} 项授权资产存在已知漏洞，安排责任人复核版本。")
    a("4. 复核上一期遗留项是否闭环（阅读 `reports/` 历史日报）。")
    a("")
    a("---")
    a(f"_生成时间：{datetime.now(timezone.utc).isoformat()} ｜ 仓库：漏洞情报智能体_")
    return "\n".join(lines) + "\n"


def create_issue(title, body, repo_full, token):
    """通过 GitHub REST API 创建上报 Issue（需要 GITHUB_TOKEN）。"""
    if not token or not repo_full:
        log("跳过 Issue 创建：缺少 GITHUB_TOKEN 或 GITHUB_REPOSITORY")
        return None
    url = f"{GITHUB_API}/repos/{repo_full}/issues"
    payload = {"title": title, "body": body, "labels": ["to-ceo", "漏洞情报"]}
    try:
        result = http_json(
            url,
            method="POST",
            payload=payload,
            timeout=30,
            headers={"Authorization": f"Bearer {token}"},
        )
        log(f"Issue 已创建：{result.get('html_url')}")
        return result.get("html_url")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "ignore")[:300]
        log(f"Issue 创建失败 HTTP {exc.code}: {detail}")
    except Exception as exc:  # noqa: BLE001
        log(f"Issue 创建失败: {exc}")
    return None


def main():
    ap = argparse.ArgumentParser(description="漏洞情报官 · 每日收集与上报")
    ap.add_argument("--date", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    ap.add_argument("--lookback-days", type=int, default=2)
    ap.add_argument("--min-score", type=float, default=7.0)
    ap.add_argument("--config-dir", default=None, help="配置目录（默认脚本上级目录/config）")
    ap.add_argument("--output-dir", default=None, help="报告输出目录（默认脚本上级目录/reports）")
    ap.add_argument("--no-issues", action="store_true", help="本地测试：不创建 GitHub Issue")
    args = ap.parse_args()

    base = os.path.dirname(os.path.abspath(__file__))
    parent = os.path.dirname(base)
    config_dir = args.config_dir or os.path.join(parent, "config")
    output_dir = args.output_dir or os.path.join(parent, "reports")
    os.makedirs(output_dir, exist_ok=True)

    def load_json(name, default):
        path = os.path.join(config_dir, name)
        if not os.path.exists(path):
            log(f"配置文件缺失 {path}，使用默认值")
            return default
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    watchlist = load_json("watchlist.json", {"packages": []}).get("packages", [])
    authorized = load_json("authorized_assets.json", {"assets": []}).get("assets", [])

    kev = {"catalog_version": None, "total": 0, "recent": []}
    nvd = {"total_published": 0, "high_critical": [],
           "window_days": args.lookback_days, "min_score": args.min_score}
    osv = []
    try:
        kev = fetch_cisa_kev(args.lookback_days)
    except Exception as exc:  # noqa: BLE001
        log(f"CISA KEV 拉取失败: {exc}")
    try:
        nvd = fetch_nvd(args.lookback_days, args.min_score)
        nvd["window_days"] = args.lookback_days
        nvd["min_score"] = args.min_score
    except Exception as exc:  # noqa: BLE001
        log(f"NVD 拉取失败: {exc}")
    try:
        osv = fetch_osv(watchlist)
    except Exception as exc:  # noqa: BLE001
        log(f"OSV 拉取失败: {exc}")
    assets = check_authorized_assets(authorized)

    report = build_report(args.date, kev, nvd, osv, assets)
    report_path = os.path.join(output_dir, f"{args.date}.md")
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(report)
    log(f"报告已写入：{report_path}")

    summary = {
        "date": args.date,
        "kev_recent": len(kev["recent"]),
        "nvd_high": len(nvd["high_critical"]),
        "osv_hits": len(osv),
        "assets_enabled": assets["enabled"],
        "report_path": report_path,
    }
    print("SUMMARY_JSON=" + json.dumps(summary, ensure_ascii=False))

    if not args.no_issues:
        issue_body = (
            "## 每日漏洞情报上报\n\n"
            f"CEO 你好，今日漏洞情报已生成，请查阅报告文件 `reports/{args.date}.md`。\n\n"
            f"- 近窗口新增 KEV：**{len(kev['recent'])}**\n"
            f"- NVD 高危/严重 CVE：**{len(nvd['high_critical'])}**\n"
            f"- 关注组件命中：**{len(osv)}**\n"
            f"- 授权资产核查：{'已启用' if assets['enabled'] else '未启用（清单为空）'}\n\n"
            "请按报告「给 CEO 的行动建议」分派处置。\n\n"
            "— 漏洞情报官"
        )
        create_issue(
            f"[每日漏洞情报][to-ceo] {args.date}",
            issue_body,
            os.environ.get("GITHUB_REPOSITORY", ""),
            os.environ.get("GITHUB_TOKEN", ""),
        )


if __name__ == "__main__":
    main()
