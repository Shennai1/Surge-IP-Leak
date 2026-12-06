# Surge IP Leak

打开 IP 检测站时，将主站和已核实的专用出口探针交给同一个 Surge 代理策略。收录公网 IP、IPv6、归属地与 IP 质量查询，综合泄漏与指纹检测，以及国内外多出口检测。

## Surge 用法

在规则模式下，将订阅放在可能抢先命中这些主机的应用分流、国内域名和 ASN 直连规则之前。已有的 STUN 阻断规则放在订阅前面。将 `Proxy` 替换为你实际使用的策略组。

```ini
[Rule]
PROTOCOL,STUN,REJECT
RULE-SET,https://raw.githubusercontent.com/Shennai1/Surge-IP-Leak/main/rules/IPLeak.list,Proxy,extended-matching,update-interval=86400

# 可选。只在使用这些裸 IP 测试时启用。
# RULE-SET,https://raw.githubusercontent.com/Shennai1/Surge-IP-Leak/main/rules/IPLeak-IP.list,Proxy,no-resolve,update-interval=86400
```

已经启用 STUN 阻断的配置沿用原规则即可。DNS 仍由你的 Surge 和浏览器配置控制。域名规则本身无需触发 DNS 解析。`extended-matching` 可利用 TLS SNI 或 HTTP Host 匹配连接。`no-resolve` 让 IP 规则跳过尚未解析的域名，同时继续匹配裸地址。全局代理模式会绕过规则，包括上面的 STUN 阻断。 [Surge 匹配顺序](https://manual.nssurge.com/rules/overview.html) · [规则集选项](https://manual.nssurge.com/rules/ruleset.html)

多出口测试页中，已覆盖的“国内出口”探针会显示所选代理的出口。若页面访问业务 API、验证码、共享 CDN 或公共 DNS 来读出口，其请求仍按配置中的其他规则匹配。域名规则对同一主机的请求一视同仁。观察结果时可在 Surge 请求记录核对具体目标和策略。Do I Leak 的新版页面也会跳转到综合网站 `www.top10vpn.com`，跳转后的请求按其他规则匹配。

## 订阅来源与维护

- [人工审核清单](supplements/IPLeak.list)收录检测站和实际依赖。多用途服务使用精确主机，专用检测站和动态探测区按需使用后缀。iP138 的年份子域、Scamalytics 的数字 API 主机和 Google IPv6 检测的随机编号探针使用 `DOMAIN-WILDCARD`，按主机名格式匹配。
- [Falling Sky 官方探针清单](https://github.com/falling-sky/source/blob/master/sites/sites.json)继续每日同步，采集未隐藏站点的 IPv4 和 IPv6 探针。成对的 IPv4/IPv6 主机都落在同一 `test-ipv6.*` 专用镜像域时，用该镜像域的后缀涵盖双栈和 MTU 等探针。其他主机使用精确域名。
- [v2fly](https://github.com/v2fly/domain-list-community/blob/master/data/category-ip-geo-detect) 的 `category-ip-geo-detect` 与 `test-ipv6`、[iab0x00 的 IPCheck.txt](https://github.com/iab0x00/ProxyRules/blob/main/Rule/IPCheck.txt) 和 [zzerding 的 ip-test](https://gist.github.com/zzerding/2708745eda41024b366100f6896d0067) 用于人工发现候选。[IPCheck.ing](https://github.com/jason5ng32/MyIP)、[One-IP](https://github.com/zhihui-hu/one-ip) 和 [Sukka](https://ip.skk.moe/multi) 等检测服务的公开代码或说明用于核实新增条目。
- [排除清单](supplements/exclusions.list)记录已识别的共享或一般业务主机。构建会过滤远程探针中的排除项，并拒绝会覆盖排除项的人工规则。
- [裸 IP 清单](rules/IPLeak-IP.list)独立订阅，包含 [tlund.se](https://tlund.se/) 公布的两个测试地址。test-ipv6 主站已移除历史裸 IP 检测。IPCheck.ing 源码中的 Cloudflare 裸地址还用于公共 DNS。 [test-ipv6 FAQ](https://test-ipv6.com/faq.html) · [IPCheck.ing IPv4 实现](https://github.com/jason5ng32/MyIP/blob/main/frontend/utils/getips/cloudflare-v4.js) · [IPv6 实现](https://github.com/jason5ng32/MyIP/blob/main/frontend/utils/getips/cloudflare-v6.js) · [Cloudflare DNS 地址](https://developers.cloudflare.com/1.1.1.1/ip-addresses/)

## 构建

```bash
python3 -m unittest discover -s tests -v
python3 scripts/build.py
```

Actions 每天拉取正式上游并运行测试。仅当生成的域名文件发生变化时提交。上游获取或解析失败会保留已发布的规则。人工新增条目时，请记录检测目的和页面、源码或请求记录来源。裸 IP 必须有明确测试用途，且使用单地址前缀与 `no-resolve`。
