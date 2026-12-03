# DNS Monitor

用于企业网络的轻量 DNS 安全监控应用。Python、FastAPI 与 SQLite，无微步或其他威胁情报 API，也不依赖前端 CDN。可监控指定递归 DNS，保存每次主动查询结果，并对返回的 IP 进行 TLS 和网页特征验证。

## Windows HTTPS 部署

`deploy/run-web.ps1` 和 `deploy/run-worker.ps1` 默认使用本机 HTTPS 地址。供其他电脑访问时，在部署主机设置机器级环境变量 `DNSWATCH_ALLOWED_HOSTS`（保留 `localhost,127.0.0.1,[::1]` 并加入实际管理域名）和 `DNSWATCH_PUBLIC_URL`（与 TLS 证书匹配的完整 HTTPS 地址）。确保 Web 与 Worker 的任务进程均已读取这些设置。邮件密码可通过部署环境的 `DNSWATCH_SMTP_PASSWORD` 提供。

## 本机运行

需要 Python 3.11+。本项目已在 Python 3.14 验证。

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
sh run.sh
```

打开 <http://127.0.0.1:8765>。首次启动前需要设置管理员初始密码，例如：

```sh
DNSWATCH_ADMIN_PASSWORD='请替换为至少10位的强密码' sh run.sh
```

`run.sh` 启动两个独立进程：Web 管理服务与定时采集 Worker；按 Ctrl+C 停止。Web 不会因多进程启动而重复创建定时任务。

也可在两个终端分别运行：

```sh
.venv/bin/python -m dnswatch serve
.venv/bin/python -m dnswatch worker
```

初始数据库为空，不包含样例观测或预设的企业 DNS。依次完成：

1. 在「DNS 配置」添加真实企业 DNS 的固定 IP、端口与 UDP/TCP 协议。
2. 按需添加两个不同服务商的参照 DNS，使用 DoH URL 与固定引导 IP。不同供应商的独立性需要运维人员确认；同服务主机名或同引导 IP 会去重。
3. 在「监控目标」添加域名、检查间隔及 HTTPS 路径；建议填写稳定标题或关键文本。内部域名应使用适合分视环境的参照与规则。
4. 点击「立即检查」，在「解析记录」打开详细证据；任务由 Worker 执行，离线时留在队列中。
5. 对已核实、TLS 验证成功且无网页特征异常的 IP，可在证据面板人工批准可信基线。

关键域名可设置60秒，普通域名默认300秒。探针应运行于实际受影响的企业网络/供应商线路；本机或云端的其他网络不能替代员工网络的观测。

## 已实现的检查

- 每台被监控 DNS 分别查询 A/AAAA，保留 CNAME 链、TTL、响应状态、延迟、错误及 DNS 消息证据。UDP 截断自动转 TCP；部分查询失败不会显示为完整成功。
- 参照 DNS 使用证书验证后的 HTTPS 与固定引导 IP，避免引导过程再次依赖待测 DNS。
- 对监控答案中的 IP 直接建立 TCP/TLS，原域名用于 SNI、证书域名验证和 HTTP Host；不使用系统 DNS 或代理环境变量。
- 校验证书信任链、有效期与域名。证书更新不依赖固定指纹匹配；没有额外实现 OCSP/CRL 吊销查询。
- 使用有界 HTTP/1.1 抓取，提取标题、归一化文本、脚本来源和表单提交主机；可按预期文字、可信页面相似度与结构变化判断。执行结果区分「页面获取成功」与「业务特征校验通过」。
- 不执行 JavaScript、不携带登录凭据、不自动访问其他主机的跳转。允许列表中的跨域跳转只记录为未知；未允许的跨域或降级跳转形成异常证据。
- 每次检查复验历史 IP。默认单次最多验证32个IP，其余明确标记为未知，DNS记录仍全部保存。

DNS消息的 `wire_base64` 是 dnspython 对收到响应的标准序列化，可复核内容；它不是 PCAP、原始链路抓包，也不能独立证明供应商线路归因。

## 基线与学习

**观测库与可信基线相互独立。** 首月用于了解变化，但从第一天起就告警；运行满30天不会自动把历史观测全部加入白名单。后续持续检测新增IP，并维护有有效期的可信基线。

可信来源：

- `manual`：管理人员确认，默认有效90天，可选择1–365天；只接受最近24小时、配置仍一致且TLS通过、无内容异常的证据。
- `reference_verified`：至少两个独立、完整成功的参照共同支持同一IP，且该IP TLS通过、成功抓取页面、没有明确内容异常时自动建立，默认90天。没有页面特征可比较时，内容仍显示未知，不冒充内容已验证。

单个可信 ASN、历史出现过、单个公共 DNS 返回过、连续一个月无异常，都不足以自动建立信任。正常 CDN 调度可以持续产生新IP，参照不一致只是差异证据。

修改域名、路径、匹配规则或被监控DNS连接配置会撤销相关基线；修改参照配置会撤销依赖参照建立的基线。手动撤销也会使旧在途证据失效，需重新采集后再批准。基线变化记入本地审计表。

## 告警与恢复

| 证据 | 初始分级 |
| --- | --- |
| 新 IP，未发现其他安全异常 | 低危变化 |
| 单一页面内容或结构差异 | 低危，等待复查 |
| TLS身份/信任链异常、未允许的跳转、异常内网地址 | 中危疑似污染 |
| 同一IP既与有共同答案的两个参照明显冲突，又出现TLS身份异常 | 高危疑似污染 |
| 查询、连接、证书过期或HTTP抓取故障 | 可用性故障 |
| 检查无法完成、页面超限、压缩或缺少可比较特征 | 相应信号未知 |

安全异常优先于可用性故障；TLS失败引起网页未获取，不再重复算一条安全异常。低/中危与故障需连续2次同类观测才建立事件，高危立即建立。事件按目标与DNS合并，重复出现增加次数；人工确认不会删除证据，风险升级会重新打开。

恢复需连续2次完整正常采样；高危事件还需要至少两个可用独立参照。未知状态、检查失败、一次正常结果都不会消除高危事件。告警保留峰值等级和对应证据，恢复状态单独记录。

首版的通知渠道是管理页面内的告警事件；未接入短信、邮件、企业微信、自动封禁或自动切换 DNS。

## 存储、备份与部署

默认数据库为当前工作目录下 `data/dnswatch.db`，使用本机磁盘和WAL。观测记录追加保存；删除域名/DNS只归档配置，不删除历史。完整解析结果、证书和有界页面特征会持续占用磁盘，**首版不自动清理或按月轮转**，部署时需设置磁盘监控和外部备份计划。

在线一致性备份：

```sh
.venv/bin/python -m dnswatch backup /path/to/backups/dnswatch-20261027.db
```

命令使用SQLite Backup API，包含已提交到WAL的内容。恢复时先停止Web和Worker，将备份放到新路径，设置`DNSWATCH_DB`后启动；不要在服务运行时只复制`.db`文件而忽略WAL。数据库不是网络共享文件，多机采集应经应用层汇聚或后续迁移服务式数据库。

环境变量由两个进程共同读取；程序不会自动加载`.env`：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `DNSWATCH_DB` | `data/dnswatch.db` | Web与Worker须使用同一个绝对路径 |
| `DNSWATCH_TOKEN` | 空 | 可选的服务令牌；设置后可用于API自动化（Bearer），不替代页面登录 |
| `DNSWATCH_ALLOWED_HOSTS` | `localhost,127.0.0.1,[::1]` | 允许的管理域名，逗号分隔，不含协议和端口 |
| `DNSWATCH_TIMEOUT` | `5` | 单项网络操作超时秒数，限制1–30 |
| `DNSWATCH_CONCURRENCY` | `8` | 单目标检查并发数，限制1–32 |
| `DNSWATCH_ADMIN_USER` | `admin` | 首次初始化管理员用户名 |
| `DNSWATCH_ADMIN_PASSWORD` | 空 | 首次初始化管理员密码（至少10位）；用户创建后不再读取 |
| `DNSWATCH_SESSION_HOURS` | `12` | 登录会话有效期，1–168 小时 |
| `DNSWATCH_COOKIE_SECURE` | `0` | 通过HTTPS反向代理访问时设为1，Cookie仅经HTTPS发送 |
| `DNSWATCH_PUBLIC_URL` | `http://127.0.0.1:8765` | 邮件中的管理页面链接 |
| `DNSWATCH_SMTP_PASSWORD` | 空 | SMTP认证密码；仅从环境变量读取，不写入数据库或API响应 |
| `DNSWATCH_RANGE_MAX_AGE_HOURS` | `24` | 官方地址段超过该时长标记过期，Worker会定期刷新 |
| `DNSWATCH_TRUSTED_PROXIES` | 空 | 可信反向代理 IP/CIDR（逗号分隔），配置后才从 `X-Forwarded-For` 解析真实客户端 IP |
| `DNSWATCH_RETENTION_DAYS` | `90` | 历史观测、已完成任务与通知保留天数（0 表示关闭自动清理；告警/基线引用及最近 10 条保留） |

默认只绑定127.0.0.1。远程管理应保持Web只监听回环地址，通过企业现有HTTPS反向代理访问，并设置 `DNSWATCH_ALLOWED_HOSTS`、`DNSWATCH_COOKIE_SECURE=1` 与 `DNSWATCH_PUBLIC_URL`。直接对外监听（如 `--host 0.0.0.0`）会被拒绝，除非同时启用安全Cookie；即使启用，也应通过HTTPS代理，否则登录Cookie不会发送。当前为单管理员账号模型，没有多用户角色管理；`DNSWATCH_TOKEN` 只是可选的API自动化令牌。

网页探针默认拦截非公网IP。确需检测RFC1918/ULA内部站点时，可在单个目标显式允许私网；环回、链路本地、元数据、多播、未指定地址仍被拦截。企业HTTPS代理或私有CA可使用Python标准信任库配置（如`SSL_CERT_FILE`），不要关闭证书校验。

Worker 使用单所有者租约、心跳、任务去重和失租写入隔离。重启后恢复未完成任务；停用目标取消尚未执行的定时任务，但仍允许明确的手动检查。Web与Worker分别由systemd、容器或企业现有进程管理器守护即可。

手动批量检查（不启动长期定时进程）：

```sh
.venv/bin/python -m dnswatch scan
.venv/bin/python -m dnswatch scan --target 1
```

如果Worker在线，命令只入队；否则自行执行队列后退出。

## 登录、会话与邮件告警

首次启动需要设置 `DNSWATCH_ADMIN_PASSWORD`（至少 10 位），管理员只会在用户表为空时创建；之后可通过右上角钥匙图标或「系统设置」修改密码。所有管理页面和 API 都要求登录，只有 `/login`、`/api/auth/login`、`/api/auth/session` 和只返回状态的 `/api/health` 是公开的。

登录使用 scrypt 密码哈希、服务端随机会话和 HttpOnly / SameSite=Strict Cookie；写操作还要求 `X-CSRF-Token`，连续 5 次失败会按来源 IP 锁定 15 分钟。通过 HTTPS 反向代理时应设置 `DNSWATCH_COOKIE_SECURE=1`。`DNSWATCH_TOKEN` 是可选的 API 自动化服务令牌，不参与页面登录。

管理员可在「用户管理」中创建账号、重置密码、启用/停用或删除用户。角色分为管理员（全部配置权限）和只读用户（只能查看数据、告警和证据）；至少保留一个启用的管理员，当前登录账号不能在用户管理中停用或删除自己。重置密码、修改角色或停用账号会立即失效该用户的所有会话。

邮件告警在「系统设置」配置内网 SMTP 主机、端口、加密方式、发件人、收件人、最低等级和模板。SMTP 密码只从 `DNSWATCH_SMTP_PASSWORD` 读取，不写入数据库；Web 与 Worker 两个进程必须设置同一个密码（测试邮件由 Web 发送，告警由 Worker 发送）。提供 `classic`（经典表格）、`card`（告警卡片）、`compact`（紧凑摘要）三套模板，按高危、中危、低危、可用性故障使用不同颜色；告警新建或等级升级时进入通知队列，由 Worker 发送，超过 24 小时的通知会跳过。修改设置后可发送测试邮件。

## 官方地址段

目标配置可选择 Microsoft 365 官方地址段。Worker 从固定的 Microsoft 365 官方端点读取 CIDR 并缓存，也可在「系统设置」手动同步；不接受自定义 URL。启用后，解析 IP 不在官方地址段内会作为疑似污染证据（中危；同一 IP 同时有 TLS 身份异常时为高危），未同步时只标记未知，不冒充通过。地址段数据超过 `DNSWATCH_RANGE_MAX_AGE_HOURS` 会标记过期。

## 验证

```sh
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python -m pytest -q
node --check dnswatch/static/app.js
node tests/frontend_contract.cjs
```

测试涵盖策略误报/漏报边界、基线和配置竞态、租约隔离、队列、告警确认/恢复、API鉴权，以及真实回环UDP/TCP DNS、TLS握手和固定引导DoH。协议集成测试需要允许绑定本机临时端口并安装`openssl`；全部只访问本机测试服务，不向公网发起攻击或污染测试。

前端契约测试使用最小DOM替身检查六个页面、表单、筛选、令牌和证据转义；它不替代真实浏览器的视觉与兼容性验收。

范围限制：只覆盖配置域名的主动采样，不是企业全部DNS日志；不覆盖短于采样间隔或选择性污染。没有实现本地DNSSEC验证、浏览器渲染、登录后页面检查和链路级归因。TLS正常也不能证明网站本身没有被入侵。
