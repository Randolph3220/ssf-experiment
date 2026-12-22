# 毕设实验进度

更新日期 2026-12-22

## 研究范围

为既有 OIDC 系统设计两部分可独立部署、也可组合的外部组件。发送侧从 IdP 采集事件、映射为 CAEP 事件并签发和投递 SET。接收侧由 SSF 接收端和网关组成。当前原型已实现发送侧、独立 HTTPS Push 接收端、网关 OIDC 登录、指定会话撤销后的入口拦截和改密后重新认证。

## 已完成和已验证

| 验证项目 | 当前证据 |
| --- | --- |
| Keycloak 在线采集和投递 | 用户自行改密、管理员撤销指定会话均已现场触发。运行中的发送组件自动查审计接口，两枚 SET 到达本机临时接收端，均返回 202。本轮走 HTTP，临时端解码展示。 |
| ZITADEL webhook 直推 | ZITADEL 4.16.0 Actions v2 通过隔离 Docker 网络直接向发送端的 HTTPS `/ingest/zitadel` 投递。用 Session API 建立会话，触发用户自行改密与管理员撤销指定会话。发送端对两条通知验签入队，签发并投递两枚 SET，正式接收端均验签入库并返回 202。两侧 `jti` 一致，入库主体分别对应改密账号和撤销目标，另一条 ZITADEL 会话仍存在。本轮验证到 SET 入库。 |
| HTTPS 与 SET 验签 | 自动化测试以 Keycloak 和 ZITADEL 各两份实测记录为输入，经本机 HTTPS 投递四枚 SET。测试从发现端点取得 JWKS 地址，并核对签名、签发者、受众、事件类型及主体。 |
| Keycloak 容错 | 用户审计接口发生读取错误时，管理审计接口仍可继续采集并保存。失败一路的游标不前移。 |
| 独立 HTTPS Push 接收端 | 用上述四份样本经现有发送端联调，验证四条事件验签入库。错误签名、未知签发者或受众、无效主体、未订阅事件和同键冲突返回 400。数据库暂不可写时返回 503，重启后重投返回 202，库中仍为四条。 |
| Keycloak 网关访问基线 | Keycloak 26.8.2 与两个独立 Chromium 浏览器上下文。网关和应用 A 各自完成 OIDC 登录。两条网关 `sid` 分别与 Keycloak 管理会话 ID 一致。管理接口撤销一条会话，审计路径 `sessions/{id}` 与目标 `sid` 一致，Keycloak 会话从两条减为一条。关闭 SET 处置时，两个浏览器撤销前后访问应用均返回 200，直连应用后端返回 403。 |
| Keycloak 指定会话撤销组合实验 | 同一 Keycloak 26.8.2、同一测试账号和应用 A。两组分别建立一对 Chromium 会话，通过管理接口撤销其中一条。两组均由发送端在线采集，签发 `session-revoked` 并通过 HTTPS 投递。接收端验签入库并返回 202。审计路径中的会话 ID、接收库的主体编号和目标网关 `sid` 一致，签发与入库的 `jti` 一致。 |
| Keycloak 改密组合实验 | 同一 Keycloak 26.8.2 与应用 A，用两个账号分别建立浏览器会话。通过 Keycloak 的自行改密流程更新一个账号的密码。两组均在线采集、签发 `credential-change` 并通过 HTTPS 投递，按 `jti` 核对接收端返回 202 且记录已入库。SET 未声明 `event_timestamp`，网关按入库时间判断，并验证新 ID Token 的 `auth_time` 晚于入库时间。 |

改密映射为 `credential-change`，主体是 IdP 的签发者与账号标识。指定会话撤销映射为 `session-revoked`，主体携带约定的会话编号。缺少可用会话编号时，保留记录供排查。WSO2 样本中管理会话编号和 OIDC `sid` 不一致，可作为接入时需要核对标识的例子。字段依据见 [适配器映射记录](../lab/adapter-mapping.json)。

### ZITADEL 直推的最终证据

2026-12-22 用 ZITADEL 4.16.0 和 `b6eaac9` 的运行代码补跑两条事件。本轮在测试实例中经 User API 提供旧密码完成改密，经 Session API 建立两个会话并只删除其中一个。Actions v2 通过 HTTPS 直接通知发送端。先按源事件序号关联发送库，再核对 SET、接收库主体和投递正文摘要。两条接收响应均为 `202`，对照会话从 Session API 查询仍存在。

| 源事件 | 该主体的事件序号 | SET `jti` 前八位 | 接收响应 |
| --- | --- | --- | --- |
| `user.human.password.changed` | 3 | `cca82cda` | `202` |
| `session.terminated` | 5 | `1e214e2b` | `202` |

此复核覆盖来源适配至验签入库。ZITADEL 的网关和浏览器处置超出本轮实验范围。 [完整记录](../lab/samples/zitadel-webhook-closeout-evidence.json) · [复现步骤](../README.md#zitadel-actions-直推)

## Keycloak 网关对照实验证据

2026-11-30 用 Keycloak 26.8.2、独立 Chromium 浏览器上下文及同一应用 A 的 `/app/` 路径复跑。两组均在线采集、签发并经 HTTPS 推送，组间只切换网关是否根据入库 SET 处置。会话撤销用同一账号的两条会话，改密用不同账号的会话。HTTP 状态按「目标、对照」排列。表中标识取前八位，时间为北京时间。 [完整字段记录](../lab/samples/keycloak-gateway-evidence.json) · [复现步骤](../README.md#keycloak-网关访问基线)

| 用例 | SET 处置 | Keycloak 源审计 ID | SET `jti` | 接收入库 | 网关访问状态 |
| --- | --- | --- | --- | --- | --- |
| 撤销指定会话 | 关闭 | `1991c045` | `23368aa2` | `202`，15:41:35 | `200 / 200` → `200 / 200` |
| 撤销指定会话 | 开启 | `c1a60465` | `c64b7ff6` | `202`，15:41:51 | `200 / 200` → `403 / 200` |
| 用户自行改密 | 关闭 | `1f63c101` | `ac20218a` | `202`，15:41:43 | `200 / 200` → `200 / 200` |
| 用户自行改密 | 开启 | `f9b5dc44` | `886610c8` | `202`，15:41:58 | `200 / 200` → `302 / 200` → 新密码认证后 `200 / 200` |

- **源审计与主体。** 撤销组的 `DELETE USER_SESSION` 审计路径、SET 的 `opaque.id`、接收库的 `subject_id` 与目标网关会话的 `sid` 一致。改密组的 `UPDATE_PASSWORD.userId`、SET 的 `iss_sub.sub`、接收库的主体编号与目标网关会话的 `sub` 一致。实验逐次触发操作，按事件类型、主体和本轮记录对应源事件与 SET。
- **投递与入库。** 四枚 SET 在发送端均记为 `delivered`，返回码均为 `202`。发送端实际投递正文的 SHA-256 摘要与接收库的 `token_digest` 逐条一致，`jti`、事件类型和主体也一致。证据文件保留解码后的声明和摘要，供核对字段。
- **重新认证。** 两枚改密 SET 均省略 `event_timestamp`。开启处置的一组，目标原会话的 `auth_time` 为 15:41:53，入库时间为 15:41:58，重新认证后的 `auth_time` 为 15:41:59。重投保留原入库时间、旧认证回调或跨账号回调被拒绝，以及带较早事件时间的迟到通知，均由自动化测试覆盖。

| 论文引用位置 | 规范依据 | 本实验用法 |
| --- | --- | --- |
| 事件与主体映射 | [CAEP 1.0 §2、§3.1、§3.3](https://openid.net/specs/openid-caep-1_0-final.html) · [SSF 1.0 §3.1、§3.4](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) | 用两种事件 URI 和 `sub_id` 表达撤销会话与改密账号。Keycloak 审计字段的选择及 `sid` 对应关系由本实验验证。 |
| SET 签发、投递与接收 | [RFC 8417 §2.2](https://www.rfc-editor.org/rfc/rfc8417.html#section-2.2) · [RFC 8935 §2.1–2.2](https://www.rfc-editor.org/rfc/rfc8935.html#section-2) · [SSF 1.0 §4.1.4、§6.1.1](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) | 用 `jti` 关联签发与入库，通过 HTTPS Push 投递，接收方通过 JWKS 验签并以 `202` 确认受理。 |
| 网关重新认证 | [OIDC Core 1.0 §2、§3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest) | 使用 `prompt=login`、`max_age=0` 请求认证并检查 ID Token 的 `auth_time`。缺少事件时间时采用入库时间，是本项目的网关策略。 |

结果适用于本次 Keycloak 与应用 A 的网关入口。应用 A 自行维护本地会话。CAEP/SSF 第三方互操作及 ZITADEL 网关处置待验证。

### 指定会话撤销的网关决策记录

2026-12-21 使用 Keycloak 26.8.2、新测试 realm 和独立 Chromium 会话各复跑一次。两组都由 Keycloak 审计触发，经 HTTPS Push 投递并返回 `202`。组间切换的是网关是否读取接收库。测试在目标 SET 入库后使用原来的浏览器会话重访 `/app/`。

| 网关处置 | 源审计 ID 前八位 | SET `jti` 前八位 | 入库后目标 / 对照 | 网关决策记录 |
| --- | --- | --- | --- | --- |
| 关闭 | `5579db08` | `f67881ed` | `200 / 200` | 无撤销拦截 |
| 开启 | `58478a7b` | `0c6d6808` | `403 / 200` | `session_revoked`，`403`，命中同一 `jti` |

两组都观察到撤销前 `200 / 200`。发送端实际投递的 SET 摘要与入库摘要一致。开启组的日志直接给出用于拦截的 SET 签发者和 `jti`，可连接到入库记录及对应的目标会话。日志保留受保护路径、处置原因和状态码，省略 Cookie、账号标识、`sid`、请求参数及 SET 正文。本轮每组一次，验证的是日志关联和处置结果。 [完整记录](../lab/samples/keycloak-gateway-decision-evidence.json) · [复现步骤](../README.md#指定会话撤销对照实验)

### 改密重新认证的最终复核

在 `b6eaac9` 的运行代码上使用 Keycloak 26.8.2 和两个独立浏览器上下文复跑。目标与对照使用不同账号。目标用户通过 Keycloak 的改密操作设置新密码，取消「退出其他会话」，两组都在改密 SET 入库后用原会话请求 `/app/`。

| 网关处置 | 审计 ID 前八位 | SET `jti` 前八位 | 改密后目标 / 对照 | 新认证后目标 / 对照 |
| --- | --- | --- | --- | --- |
| 关闭 | `888f6871` | `8f1a6266` | `200 / 200` | — |
| 开启 | `8212ee15` | `b390e0a3` | `302 / 200` | `200 / 200` |

两组均收到 `202`。开启组的 OIDC 重认证含 `prompt=login` 和 `max_age=0`。用新密码认证后，账号标识与原登录一致，新的 `auth_time` 晚于本次事件的首次入库时间。入库主体与源审计中的账号标识一致。 [完整记录](../lab/samples/keycloak-password-closeout-evidence.json) · [复现步骤](../README.md#自行改密后的网关重新认证)

## 换电脑后如何复现

在仓库根目录打开 PowerShell，安装 Python 依赖并运行测试。

```powershell
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

当前有九项测试，使用项目内样本、临时 SQLite、本机 HTTP/HTTPS 服务和模拟 OIDC 提供方，无需启动 Docker。真实 IdP 联调按 [项目 README](../README.md) 准备容器、独立的本机配置和密钥。另一台电脑需要重新准备本机配置、实验账号和运行状态。

## 应用直接接入与中期材料

接收逻辑已抽为可安装的 Python 包 `ssf-experiment-receiver`。共享 SET 校验和入库组件供独立接收端与 Flask 接入层调用。应用自行建立会话标识的对应关系，并选择在访问时查询撤销记录，或者收到事件后删除对应的服务端会话。

在仓库外的新环境从 wheel 安装，用真实 Keycloak 和独立 Chromium 上下文验证四组对照。两种会话方式在关闭 SET 时撤销后均为 `200 / 200`。接入后，签名 Cookie 版为 `403 / 200`，SQLite 服务端会话版为 `302 / 200` 并核对目标会话行已删除。两组均验证发送端收到 `202`，入库摘要与投递正文一致。 [实验数据](../lab/samples/keycloak-sdk-evidence.json) · [打包及实验步骤](../lab/oidc_app/README.md)

应用侧另有三个无需 Docker 的测试。在安装应用依赖后运行 `python -m unittest discover -s lab/oidc_app/tests -v`。

中期设计、接入条件及验收方法、安全分析和论文提纲见 [设计与实验](../毕业论文/1221/设计与实验.md)。当前证据支持开始写作。ZITADEL 网关处置、跨框架适配、生产环境试点和第三方互操作认证保留为后续验证。
