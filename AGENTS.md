# test-a 协作指南

## 目标与边界

- 使用中文沟通，路径写项目相对路径或以 ~/ 开头。先读本地可用的 `docs/CONTEXT.md`，再核对 README、代码、配置和实际产物。架构或业务约束变更时同步文档。
- 维护面向大众的精简广告、追踪与 HTTPDNS 规则。只使用公开且可解释的证据，不按个人偏好增删规则或添加干扰项。设备、账户、私有策略、访问日志和使用习惯不得出现在公共文件、提交、报告或 Actions 日志中。
- 与 geosite 独立维护。不得将相邻仓库或个人样本作为构建输入。遵守根目录 `LICENSE` 和各第三方来源的许可、归属要求。
- 仅要求评估时只读分析，说明证据、限制和建议。变更前检查工作树，保留已有改动。未经明确授权不提交、不推送、不发布，不执行破坏性操作。

## 入口与产物

Python 3.10，依赖按 `requirements.txt` 安装。入口为 `scripts/process_rules.py`，处理模块位于 `scripts/rules/`。配置以 `scripts/sources.json` 和 `scripts/rule_policy.json` 为准。

- `preview-dist/` 保存本地候选，`dist/` 保存已发布版本。评估指定版本前核对其 manifest 与文件哈希，避免重建覆盖待评估样本。
- Clash 和 Quantumult X 只筛选一次。逻辑规则目标 1,800 条，软上限 2,200 条，硬上限 2,500 条。不为凑数扩域或补长尾。
- `Clash_Unified.yaml` 与 `QX_Universal.list` 规范化后应相等。`QX_Compact.list` 仅作兼容副本，必须与 Universal 字节一致。
- 同目录输出 `rankings.json`、`Rule_Report.md`、`rule_decisions.jsonl`、`rule_baseline.json` 和 `manifest.json`。通过源码或策略修复问题，不手改生成物。

## 来源与选择

1. blackmatrix7 的 Privacy 与 AdvertisingLite 从 `scripts/frozen/` 读取并核对 SHA-256，共计一个来源组。MetaCubeX 提供动态增量，anti-AD 校验声明行数后按精确主机导入。多来源可能共享上游。
2. `scripts/BlockDNS.list` 独立维护，是唯一 IP 规则来源。优先精确主机及单地址。显式放行冲突、无效或重复条目、保留不完整均须阻止发布。
3. 本地优先复用已批准的排名快照，首次使用 `scripts/rankings.json`。Tranco 前 2,000 与中文网站前 500 按注册域取最佳名次，平台别名仅继承已上榜主体的排名。榜单不代表 App 活跃度，排名不能单独触发拦截。
4. 使用离线 PSL（含私有后缀）与 IDNA 规范化。拒绝公共后缀根、无效地址和未经审核的注册域后缀。不得从多个精确主机推导整域拦截。
5. 先检查放行及其父后缀，再保留 DNS 规则。保护普通上榜主站和登录、支付、验证码、推送等敏感标签。检查关键词按子串匹配造成的误伤，以及父后缀对正常子域的影响。
6. 优先审核目录、专用广告网络和 SDK 端点，再选有广告或追踪证据的候选，最后考虑前 500 内的受限长尾。同层结合排名、来源组和信号强度排序。结构随机域名按策略过滤。
7. 下载限定 HTTPS 主机、重定向、超时、大小与重试次数。遇 403、429 或验证码立即停止相关请求并报告。来源或排名校验失败时保留已发布版本。

## 验证

在仓库根目录运行。已有候选只需前两项检查，安装依赖和重新构建按需进行。

```bash
python3.10 -B -m unittest discover -s tests -v
python3.10 -B scripts/evaluate.py tests/domains.csv --strict
```

```bash
python3.10 -m pip install -r requirements.txt
python3.10 -B scripts/check_sources.py
python3.10 -B scripts/process_rules.py --preview-only --force
python3.10 -B scripts/evaluate.py tests/domains.csv --strict
```

- 未带 `--preview-only` 的构建可能写入生产目录。仅在需要刷新公开榜单时为预览增加 `--refresh-rankings`。
- 有离线 AdGuard 和 DuckDuckGo TDS 副本时，可运行 `python3.10 -B scripts/benchmark.py local-samples/adguard.txt local-samples/tds.json`。在同一份样本上比较新旧结果，分别报告新增、丢失和误拦。
- 私有脱敏 CSV 仅放在已忽略的 `local-samples/`。用 `scripts/evaluate.py` 离线汇总，区分 MosDNS 已拦和客户端增量。禁止提交原始样本、逐域命中记录或可识别个人的组合。
- 公开回归、榜单覆盖、外部列表交集与真实请求命中率分别报告。确认广告端点覆盖目标为前 100 达 95%、前 500 达 85%、SDK 达 95%。缺少独立标注样本时不得声称达标。明确客户端实测范围与未验证项。严格模式也要核对全部放行域名与受保护主站。

## 巡检与发布

- `.github/workflows/ci.yml` 执行离线测试。`radar.yml` 每周一 UTC 02:00 只读巡检，180 天为过期告警阈值。发布排名快照后对已发布订阅执行公开列表对照，结果仅用于巡检。
- `.github/workflows/update.yml` 每月首日 UTC 00:00 自动构建并检查基线。月度任务与手动预览刷新榜单。手动留空生成预览，审阅后填写预览运行编号即批准发布，异常放行另填不含敏感信息的原因。
- 修改处理器、策略或来源配置时递增对应版本。版本、依赖或本地 DNS 内容变化需要审核新基线。审批复用预览榜单，核对完整输入身份、榜单和三份订阅的哈希。不得绕过防护或直接覆盖基线。
