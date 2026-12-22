# 第一步：采集 IdP 事件样本

本项目用真实记录确定适配器接口。

[当前实验进度](docs/progress.md) · [应用直接接入和接收库安装](lab/oidc_app/README.md) · [中期设计与实验证据](毕业论文/1221/设计与实验.md)

- `sender/` 实现采集、事件处理和签名 Push。`receiver/` 实现独立 HTTPS Push 接收端。`tests/` 存放发送侧测试和收发联调测试。
- `lab/idps/` 存放 Keycloak 和 WSO2 的启动配置。
- `lab/samples/` 存放实测记录和离线转换结果。`lab/adapter-mapping.json` 记录字段映射。
- `lab/exploratory/authentik/` 存放候选环境和取样记录。

## 启动

在 Windows 启动 Docker Desktop，等 Linux 引擎就绪。在项目根目录打开 PowerShell 执行：

```powershell
docker info --format '{{.ServerVersion}}'
$env:SSF_LAB_ADMIN_PASSWORD = [Guid]::NewGuid().ToString('N')
docker compose -f lab/idps/keycloak/compose.yaml up -d
docker compose -f lab/idps/keycloak/compose.yaml logs -f keycloak
```

打开 <http://localhost:18080/admin/>，用户名为 `lab-admin`。密码是首次启动时设置的 PowerShell 变量 `$env:SSF_LAB_ADMIN_PASSWORD`。使用同一终端可在本机查看它。Compose 卷保存身份中心的数据，后续修改该变量不会更改已创建账号的密码。

## 取两类样本

1. 建立 `lab` realm，创建一个本地测试用户，设置非临时密码。在 realm 的事件设置中开启用户事件和管理事件保存。为本次取样开启管理事件详情，记录时只抄下必要字段。
2. 在与管理台不同的浏览器配置文件打开 <http://localhost:18080/realms/lab/account/>，用测试用户登录。这会产生可用于取样的在线会话。
3. **改密。** 在账户页面更改密码。如果界面提供“登出其他设备”选项，本次关闭。检查用户事件，记下出现的事件类型、用户标识、会话标识和操作结果。一次操作产生多条记录，就分别记下。
4. **撤销指定会话。** 用测试账号登录以确认仍有在线会话，再从管理台结束其中一条在线会话。到管理事件页查看对应记录，保存资源类型、操作类型、资源路径、时间和错误状态。不要用整账号登出代替单条会话撤销。
5. 用下表记录观察。字段缺失直接写“缺失”，取样时先保留源事件的含义，待实际样本齐全后再确定 CAEP 映射。

| 操作 | 事件来源和类型 | 成功的证据 | 账号标识 | 会话标识 | 时间和记录编号 | 同一次操作产生的其他记录 |
|---|---|---|---|---|---|---|
| 修改密码 | 待采样 | | | | | |
| 撤销指定在线会话 | 待采样 | | | | | |

本次先确认 IdP 能提供哪些数据。等接入 OIDC 测试应用后，再核对事件中的会话标识能否与 OIDC 登录取得的标识对应，并建立访问基线。

## 发送侧原型

运行位置为项目根目录。示例配置在 sender/config.example.json。复制为 sender/local.json 后，检查其中的两个 IdP 地址和测试接收地址。按需设置 SSF_KEYCLOAK_SECRET（只读采集客户端密钥）与 SSF_ZITADEL_SIGNING_KEY（Actions 创建目标时返回的签名密钥）。如果只测试一个来源，可以在配置中去掉另一个来源。密钥保存在本机，接收方通过 /jwks 读取公钥。

```powershell
python -m pip install -r requirements.txt
Copy-Item sender/config.example.json sender/local.json
python -m sender.main --generate-key sender/sender.pem
python -m sender.main --config sender/local.json
```

Keycloak 适配器按配置主动读取用户和管理记录。首次运行只回看配置的窗口，之后从已保存的进度继续并重叠回查。ZITADEL Actions 可直接将通知发到发送进程的 `POST /ingest/zitadel`。

发送侧使用预配置 Push 事件流。每条流限制事件类型并绑定一个主体所属的 OIDC 签发方。SQLite 记录处理结果，以及每个接收方的待发、已接收或失败状态。接收方返回 202 后记为已接收，暂时失败重发同一个 SET。无匹配订阅的事件保留在库中（outbox.scheduled = 2）。当前版本没有实现标准的动态事件流管理接口。源时间仅确认是记录时间时，不填 CAEP 的 event_timestamp。

### HTTPS 联调

`sender/config.example.json` 使用普通 HTTP，供本机调试。联调 SSF 1.0 Push 时，将 `allow_http_lab` 设为 `false`，使用全新的数据库文件，并设置以下配置。

| 配置项 | 值 |
| --- | --- |
| `sender_issuer` | 发送方的 HTTPS 地址，域名须与发送方 TLS 证书匹配 |
| `tls.cert_file`、`tls.key_file` | 发送方 TLS 证书及私钥路径，以配置文件所在目录为基准 |
| `key_file` | SET 签名私钥路径，由 `--generate-key` 生成 |
| `streams[].url` | 接收方的 HTTPS 事件投递地址 |
| `receiver_ca_file` | 使用私有 CA 时，配置发送方用来验证接收地址证书的 CA 文件 |

接收方需要信任发送方的 TLS 证书，并预先约定签发者、受众和事件类型。接收方可通过 SSF 发现地址获取发送方元数据和签名公钥位置。签发者没有路径时，发现地址为 `/.well-known/ssf-configuration`，公钥地址为 `/jwks`。有路径时，发现地址在 `/.well-known/ssf-configuration` 后加上签发者路径，公钥地址在签发者路径后加上 `/jwks`。

在项目根目录运行测试：

```powershell
python -m unittest discover -s tests -v
```

## 独立 HTTPS Push 接收端

接收端以静态配置绑定发送方签发者、受众、主体所属的 IdP 和允许接收的事件。在项目根目录运行以下命令。

```powershell
Copy-Item receiver/config.example.json receiver/local.json
python -m receiver.main --config receiver/local.json
```

启动前准备接收端 TLS 证书和私钥，以及验证发送方 HTTPS 证书所需的 CA。文件路径以接收端配置所在目录为基准。使用系统信任的 CA 时可省略 `sender_ca_file`。发送侧的每条流将 `url` 指向 `https://localhost:19101/events`，私有 CA 填入发送侧的 `receiver_ca_file`。两个方向的 TLS 证书须与访问域名匹配。接收端的 `streams[].issuer` 对应 `sender_issuer`，`audience` 和 `subject_issuer` 分别对应发送侧同名流配置。

接收端通过发送方的 SSF 发现文档取得 JWKS，验签后解析一枚 SET 中的一条改密或指定会话撤销事件。SQLite 的 `received_events` 表保存事件明细、主体所属 IdP、主体编号及 SET 摘要。按 SET 的签发者与 `jti` 去重。提交成功和原样重投均返回空的 `202`，无效 SET 或同键冲突返回 `400`，签名公钥暂不可用或数据库写入失败返回 `503`。

自动化联调用四份实测样本验证本项目发送端与接收端的消息链路，无需 Docker。OIDC 会话匹配和访问处置在网关实验中验证。

### ZITADEL Actions 直推

1. 在实验网络中，让 ZITADEL 容器能够直接访问发送端的 HTTPS 地址。发送端监听该网络的地址，ZITADEL 信任发送端证书使用的 CA。若 Docker 注入了 HTTP 代理，检查实验内网地址是否按预期直连。本次验证用隔离 Docker 网络，出站规则只为发送端地址开通实验所需的私网访问。
2. 创建一个 Actions v2 的 REST Async 目标，地址为发送端的 `/ingest/zitadel`。将目标返回的签名密钥设置为发送端的 `SSF_ZITADEL_SIGNING_KEY`。把 `user.human.password.changed` 和 `session.terminated` 两个事件分别绑定到该目标。
3. 使用实验账号自行改密，再建立两条会话并由管理员撤销其中一条。确认发送端的两条采集记录分别对应改密账号和被撤销的会话。根据签发与入库的 `jti` 对照两条 SET，发送端应记录接收端返回的 `202`。

`lab/idps/zitadel/webhook-local.compose.yaml` 保留了早期用于取样的临时采集器配置。直推实验只需运行 ZITADEL、发送端和正式接收端。

最终复核用 ZITADEL 4.16.0。可在测试账号上用 User API 的 `POST /v2/users/{user_id}/password` 提供当前密码并更改凭据，用 `POST /v2/sessions` 建立两条会话，再用 `DELETE /v2/sessions/{session_id}` 删除目标并从 Session API 核对另一条仍存在。记录所选源事件的 `aggregate_type`、`aggregate_id` 和 `sequence`，按 `类型:编号:序号` 对应发送库的源记录键，再核对匹配的投递和入库。 [复核证据](lab/samples/zitadel-webhook-closeout-evidence.json)

## Keycloak 网关访问基线

网关与测试应用 A 分别注册为 OIDC 客户端，各自建立本地会话。应用后端监听回环地址，只接受网关发出的请求。此基线关闭 SET 处置，网关和应用同进程启动，默认本地会话有效期均为 30 分钟。

在实验 realm 建立两个 OpenID Connect 客户端。开启 Client authentication 和 Standard flow，使用 S256 PKCE。保留各自的客户端密钥，回调地址按下表填写。

| 客户端 ID | Valid redirect URI |
| --- | --- |
| `ssf-gateway` | `http://localhost:19102/__gateway/callback` |
| `ssf-app-a` | `http://localhost:19102/app/callback` |

从仓库根目录复制配置，将 `issuer` 改成实际 realm 的 issuer。设置两个客户端密钥的环境变量后启动。

```powershell
Copy-Item gateway/config.example.json gateway/local.json
$env:SSF_GATEWAY_CLIENT_SECRET = Read-Host 'Gateway client secret'
$env:SSF_APP_CLIENT_SECRET = Read-Host 'Application client secret'
python -m gateway.main --config gateway/local.json
```

1. 用两个互相独立的浏览器配置文件访问 <http://localhost:19102/app/>，登录同一测试账号。应用 A 返回自己的账号标识，每个浏览器还可在 <http://localhost:19102/__gateway/session> 查看网关会话的 `iss`、`sub`、`sid` 和 `auth_time`。
2. 记录两个 `sid`，与 Keycloak 管理台或用户会话列表对照。在 Keycloak 撤销其中一条，并记录管理审计的 `sessions/{id}`。
3. 在两个浏览器里重新访问同一应用地址，记录 HTTP 状态。终端显示的私有应用端口可用于检查直连，访问 `http://localhost:<私有端口>/app/` 应返回 `403`。

示例中的 HTTP 仅用于本机回环调试。若将网关地址改为 HTTPS，在配置里设置 `tls.cert_file` 和 `tls.key_file`，并同步修改 Keycloak 的回调地址。

### 指定会话撤销对照实验

1. 按上面的 HTTPS 联调步骤启动发送端和接收端。Keycloak 的采集客户端启用 Service accounts roles，为服务账号分配 `realm-management` 的 `view-events` 角色，并为客户端分配可选的 `kc-admin-api` scope。在 realm 中启用用户事件、管理事件和管理事件详情。发送流与接收流须允许 `session-revoked`，两者的 `subject_issuer` 与网关的 `issuer` 一致。
2. 先保留网关配置中的 `"receiver_database": null`。用两个浏览器会话重复基线操作，等待目标 SET 入库后重新访问应用，记录两个 HTTP 状态。可以用接收库中 `received_events` 的 `subject_issuer`、`subject_id`、`jti` 将审计记录与发送结果对应起来。
3. 将 `receiver_database` 改为接收库的路径，例如 `"../receiver/receiver.sqlite3"`。路径相对于网关配置文件。重启网关，用同一账号建立两个新会话，重复相同的撤销操作，确认入库后重访目标会话返回 `403`，另一条会话仍返回 `200`。
4. 查看网关终端的 `access_decision`。目标请求的记录应为 `reason=session_revoked`、`status=403`。把记录的 `set_issuer`、`jti` 与接收库的 `issuer`、`jti` 对照。接收库的 `subject_issuer`、`subject_id` 则对应网关会话的 `iss`、`sid`。关闭处置时，受理的事件仍可入库，网关不会产生该撤销拦截记录。 [实测证据](lab/samples/keycloak-gateway-decision-evidence.json)

配置了数据库时，网关在转发应用请求前只读查询已提交的撤销记录，按网关会话的 IdP 签发者与 `sid` 同时匹配。缺少 `sid` 时跳过该条会话的匹配。查询失败时应用请求返回 `503`，网关诊断地址仍可用于核对会话。实验观察的是网关入口的 HTTP 访问结果。

### 自行改密后的网关重新认证

发送流和接收流启用 `credential-change`，沿用上一节的 `receiver_database` 开关。用两个浏览器配置文件登录不同账号。让其中一个账号在 Keycloak 自行改密，关闭改密表单中的“退出其他会话”选项，再用两个原浏览器访问同一个应用地址。分别记录关闭和开启 SET 处置时的状态。开启时，改密账号收到 OIDC 登录重定向，用新密码完成认证后恢复访问，另一账号仍可直接访问。

网关按 IdP 签发者与 `sub` 取账号的最新改密时间门槛。使用发送端提供的 `event_timestamp`，缺失或晚于入库时间时使用 SQLite 的 `received_at`。无事件时间的延迟通知按到达处理，可能要求已登录的用户再认证。原样重投复用首次入库时间，有事件时间的旧通知会按事件时间参与比较。

网关要求 ID Token 的 `auth_time` 严格晚于门槛。需要重新认证时，网关发送 `prompt=login` 和 `max_age=0`，回调验证同一账号及认证时间，成功后替换网关会话。时钟按秒比较。同秒或缺少有效 `auth_time` 的回调返回 `403`，可重新访问 `/app/` 发起认证。

复核时先等改密 SET 入库，再用两个原会话检查首次访问的响应。目标出现重认证跳转时，用新密码完成认证，并在网关诊断入口核对 `auth_time` 晚于该 SET 的首次入库时间。 [复核证据](lab/samples/keycloak-password-closeout-evidence.json)
