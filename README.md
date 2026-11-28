# 第一步：采集 IdP 事件样本

本项目用真实记录确定适配器接口。

- `sender/` 实现采集、事件处理和签名 Push。`tests/` 存放发送侧测试，`receiver/` 用于后续接收侧。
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

ZITADEL Actions 的目标需要能访问发送进程的 POST /ingest/zitadel。直接接收时要按实际部署配置监听地址与网络可达性。现有 Docker 取样配置使用独立接收器，联调时将它收到的原始请求体和签名交给发送进程。Keycloak 适配器按配置主动读取用户和管理记录。首次运行只回看配置的窗口，之后从已保存的进度继续并重叠回查。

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
