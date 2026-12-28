# test-a

跨平台广告、追踪及 HTTPDNS 过滤规则。候选来自公开规则源，覆盖搜索、社交、购物、影音、新闻、游戏、办公及移动设备服务。构建不读取浏览历史、设备清单或个人访问日志。

| 订阅文件 | 使用场景 | 目标 / 硬上限 |
| --- | --- | --- |
| `dist/Clash_Unified.yaml` | Clash / mihomo，与 QX 使用相同规则 | 1,800 / 2,500 |
| `dist/QX_Universal.list` | 桌面与移动通用 QX | 1,800 / 2,500 |

Quantumult X 桌面端与移动端共用 [QX_Universal.list](https://raw.githubusercontent.com/ssxxs1/test-a/main/dist/QX_Universal.list)。使用旧精简版地址的用户请切换到此订阅。

软上限为 2,200 条，核心规则可用到硬上限。目标用于控制容量，同一评分档位可适度浮动，不强制补齐。已发布版本以 `dist/manifest.json` 为准。

## 数据来源

- [Privacy](https://github.com/blackmatrix7/ios_rule_script/blob/master/rule/QuantumultX/Privacy/Privacy.list) 和 [AdvertisingLite](https://github.com/blackmatrix7/ios_rule_script/blob/master/rule/QuantumultX/AdvertisingLite/AdvertisingLite.list) 采用 2025-12-08 的原始快照，保留作者和来源。构建从 `scripts/frozen/` 读取，按 `scripts/sources.json` 校验 SHA-256。两表算同一个来源。
- [MetaCubeX category-ads-all](https://github.com/MetaCubeX/meta-rules-dat/blob/meta/geo/geosite/category-ads-all.yaml) 是动态增量。普通域名保留精确匹配，`+.` 表示后缀。增量子域不能替换已启用的目录后缀。
- [anti-AD](https://github.com/privacy-protection-tools/anti-AD) 提供补充证据。核对声明行数，只按精确主机导入。
- [Tranco](https://tranco-list.eu/) 前 2,000 与[站长之家中文网站榜](https://top.chinaz.com/alltop/)前 500 用于衡量网站流行度，不能推断 App 活跃人数。注册域取最佳名次，平台别名仅继承已上榜主体的名次。排名本身不能触发拦截。
- `scripts/BlockDNS.list` 由本仓库独立维护，初始条目来自 [VirgilClyne/GetSomeFries](https://github.com/VirgilClyne/GetSomeFries/blob/main/ruleset/HTTPDNS.Block.list)。修改该文件即可增删，不需要更新快照哈希。每行使用 DOMAIN、DOMAIN-SUFFIX、IP-CIDR 或 IP-CIDR6 加逗号和值，优先精确域名和单地址。仅此清单可提供 IP 规则。重复、无效、放行冲突或任何一档未完整保留都会阻止构建。

每周一 UTC 02:00 执行只读巡检。冻结表校验完整性，BlockDNS 校验本地内容，动态源核对文件时间和已发布内容连续不变时长。超过 180 天或读取失败时在 Actions 摘要中告警，不自动删除。遇 403、429 停止巡检。

## 筛选规则

- `scripts/rule_policy.json` 中的平台别名用于归并公开服务。保护榜单主站和登录、支付、验证码、推送等服务标签。除本地 DNS 与审核过的专用域外，拒绝整个注册域的后缀拦截。
- 专用广告网络依据 `ad_network_domains` 和目录选择。兼有正常功能的平台用 `sdk_endpoints` 缩小到上游已覆盖的特定主机。不会从多个精确主机推断父域拦截。
- Clash 和 Universal 还覆盖公共广告源中具有专用广告标签的站点，以及同一注册域至少出现两个不同子域、且目标首标签符合广告或统计模式的站点。所有条件均确定性执行。
- 离线 PSL 包含私有后缀。放行表 `domain_exclusions` 保护子域及覆盖它们的父后缀。关键词按客户端子串语义检查。冲突的全域关键词不入选。已选关键词覆盖的普通域名不再重复输出，本地 DNS 条目始终独立保留。

同一层内按证据排序。前 100、101–500、501–2,000 分别加 30、20、10 分。两个或至少三个来源组分别加 25、35 分。专用网络或 SDK、广告、追踪、其他信号依次取一档加 40、25、20、10 分。仅冻结源支持时扣 15 分。来源组可能共享上游。

## 本地验证

使用 Python 3.10，在仓库根目录执行。

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/process_rules.py --preview-only
python scripts/evaluate.py tests/domains.csv --strict
python scripts/check_sources.py
```

严格检查同时核对两端规则、BlockDNS、受保护主站和放行清单。查看 `preview-dist/Rule_Report.md`、Clash 与 QX 规则和 `rule_decisions.jsonl`。增量独有条数按输入规则键统计，不代表净增加的域名数。

`tests/domains.csv` 是公开的功能回归样本。可在已忽略的 `local-samples/` 下提供脱敏 CSV，用 `python scripts/evaluate.py local-samples/events.csv --directory preview-dist` 离线评估。列为 `domain,expected,count,mosdns`，expected 取 block 或 allow，后两项可选，分别表示请求次数和 MosDNS 是否拦截（1 或 0）。仅对标注了 MosDNS 结果的请求计算两端重叠、客户端新增、共同漏拦、合并命中率和合并误拦。只输出汇总，不模拟 IP、规则顺序或客户端例外。不要提交个人样本。

可选外部对照使用 [AdGuard DNS](https://github.com/AdguardTeam/AdGuardSDNSFilter) 和 [DuckDuckGo TDS](https://staticcdn.duckduckgo.com/trackerblocking/tds.json) 的离线副本。

```bash
python scripts/benchmark.py local-samples/adguard.txt local-samples/tds.json --compare dist
python scripts/benchmark.py --online --compare dist
```

Top100 / Top500 统计普通上榜站点下的简单域名规则（`||host^`），排除专用根域。TDS 统计默认拦截且归类为 Advertising 的域名。TDS20 和 TDS50 按 prevalence 降序取样。首次发布排名快照后，周巡检自动用公开列表检查已发布订阅，记录来源哈希及汇总。命中受保护主站或明确放行域名时告警。AdGuard 中有少量端点经审核后纳入精确目录，对照集与构建证据有重合。仅比较列表交集，未执行第三方例外或上下文条件。确认广告端点的覆盖目标为前 100 达 95%、前 500 达 85%、SDK 达 95%，需要另有标注样本才能判断。

## GitHub Actions

1. 在主分支运行 **Rules Production Deploy**，留空生成预览。在摘要查看报告和预览编号，下载产物审阅。
2. 确认后再次运行，填入预览编号即可批准发布。仅批准异常波动时才填写第二项，避免输入敏感信息。预览保留 14 天。

月度任务和手动预览刷新榜单，任一榜单不完整则停止，保留已发布版本。本地默认复用已批准的 `dist/rankings.json`，首次使用 `scripts/rankings.json`，可加 `--refresh-rankings` 刷新。审批复用预览快照，重建时核对输入身份、排名及两份订阅文件哈希。版本、依赖或本地 DNS 内容变动后，用已审阅的预览更新基线。变更处理器、政策或来源配置时同步增加相应版本。每月自动构建继续执行基线检查，无变化跳过。仅主分支可发布。

## 权利声明

原创内容适用 [LICENSE](LICENSE) 的自动化访问限制，第三方内容沿用各自许可。
