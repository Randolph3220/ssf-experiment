# 独立 OIDC 应用接入会话撤销

本实验比较普通 OIDC 应用和直接接收 CAEP 信号后的版本。两个版本使用同一 Flask 应用、Authlib 登录流程、Keycloak 客户端和受保护页面 `/me`。浏览器直连应用，Keycloak 客户端保持后端登出地址为空。目标是记录接入需要的实际改动，并验证被撤销的旧会话失去访问、同账号的另一条会话保持有效。

## 接入前后改动

| 位置 | 普通登录版 | 直接接收 SET 后 |
| --- | --- | --- |
| Keycloak 客户端 | 注册 OIDC 客户端及回调地址 | 同一登录配置 |
| 登录回调 | Authlib 验证 ID Token，应用把 `iss` 和 `sub` 保存到 Flask 会话 | 把经过验证的 `sid` 一并保存。缺少 `sid` 时拒绝建立这类会话 |
| Flask 会话 | 浏览器保存由应用签名的 Cookie | 继续使用同一种 Cookie。每次访问 `/me` 时，应用用身份中心签发者和 `sid` 查询撤销记录，命中时返回 403 |
| SET 接收 | 应用没有 `/events` 接收端点 | 增加 HTTPS `POST /events`，复用现有接收端的发现、JWKS、验签、事件校验和持久化去重。入库后返回 202 |
| 发送侧 | 普通登录无需事件流 | 用现有发送端配置一条直接投递给应用的流，限制为 `session-revoked` |

Flask 的默认会话放在客户端 Cookie。这里让**应用拒绝继续接受目标旧 Cookie**，没有可供删除的服务端会话对象。对使用服务端会话存储的框架，接入时还需要确认能否通过 OIDC 会话编号定位并撤销本地记录。本实验的改动范围只代表这种 Flask 会话方式。 [普通登录版](baseline.py) · [接入版](integrated.py)

## 配置与运行

以下命令从仓库根目录执行。需要运行 Keycloak，并准备测试账号和一套本机可信的 HTTPS 证书。复用已有实验 CA 和证书时，证书须包含 `localhost`。 [主实验的 Keycloak 与 HTTPS 配置](../../README.md)

1. 在 Keycloak 的 `lab-source` realm 中注册机密客户端 `ssf-standalone-app`，启用 Standard flow，回调地址设为 `https://localhost:19103/callback`。可以设置 PKCE 为 S256。将 Backchannel logout URL 留空，用专用测试账号登录。
2. 准备应用配置。模板里的 TLS 文件路径相对于配置文件，默认引用主实验中的实验文件。不同环境按实际证书路径调整。

   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r lab/oidc_app/requirements.txt
   Copy-Item lab/oidc_app/config.example.json lab/oidc_app/local.json
   $env:SSF_STANDALONE_CLIENT_SECRET = Read-Host '输入 ssf-standalone-app 的客户端密钥'
   $env:SSF_STANDALONE_SESSION_SECRET = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

3. 启动普通登录版，访问 `https://localhost:19103/me`。两个浏览器窗口用同一账号登录，确认都返回应用信息。跑接入版时先停止普通版，并分别建立新会话。

   ```powershell
   .\.venv\Scripts\python.exe -m lab.oidc_app.baseline --config lab/oidc_app/local.json
   ```

4. 为接入版配置发送端。沿用现有 HTTPS 模式、Keycloak 审计读取及签名密钥。给本实验使用独立的发送数据库，例如 `sender-standalone.sqlite3`。发送端的 `sender_issuer` 对应应用配置中的 `ssf.sender_issuer`，发送端信任应用 HTTPS 证书，应用信任发送端证书。将流设为：

   ```json
   {
     "id": "standalone",
     "audience": "urn:lab:standalone-app",
     "url": "https://localhost:19103/events",
     "subject_issuer": "http://localhost:18080/realms/lab-source",
     "events": ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]
   }
   ```

5. 在第 2 步所用的 PowerShell 启动接入版，另开窗口启动现有发送端。接入版在应用进程里提供 HTTPS 投递接口，浏览器和发送端都访问端口 `19103`。

   ```powershell
   .\.venv\Scripts\python.exe -m lab.oidc_app.integrated --config lab/oidc_app/local.json
   ```

6. 用两个独立浏览器会话访问 `/me`，记录相同的 `sub` 和不同的 `sid`。从 Keycloak 管理台只撤销其中一条。在管理审计中核对 `sessions/<sid>` 以及 `"offline": false`。等发送端投递后，用原来的浏览器会话重访 `/me`。预期目标返回 403，另一条返回 200。

## 实测与验收

实验用 Keycloak 26.8.2、Flask 3.1.3、Authlib 1.9.11 和两个独立 Chromium 会话。两组均以应用自己的受保护地址为观测点。状态依次为目标会话、同账号的另一条会话。

| 版本 | 撤销前 | 撤销后 |
| --- | --- | --- |
| 普通登录版 | 200、200 | 200、200 |
| 直接接收 SET | 200、200 | 403、200 |

接入版的实测中，源审计 ID 为 `3cc48c9f-71cc-4f4e-8365-9dd93ce3bbec`，对应 SET `jti` 为 `6561e169-03da-44a6-8163-8b87e95bfd5e`。发送端记录了应用返回的 202。应用入库摘要与实际投递的 SET 相符，浏览器复用了撤销前的 Cookie。

可在无 Docker 环境验证目标范围、受众校验和重投确认：

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s lab/oidc_app/tests -v
```

## 服务端会话对照组

第三个启动入口复用同一个 Flask 应用、Authlib 登录和 `/me`。登录完成后，Cookie 中保存随机的应用本地会话编号，`iss`、`sub`、`sid` 和 30 分钟有效期保存在 SQLite 的 `browser_sessions`。这里替换的是登录后的应用会话，OIDC 回调所需的临时状态仍由原有登录流程管理。

```powershell
.\.venv\Scripts\python.exe -m lab.oidc_app.server_session --config lab/oidc_app/local.json
```

- **关闭接收的服务端会话对照**。复制应用配置，设置 `"ssf": null`，另设 `"session_database": "server-control.sqlite3"`。用上述命令启动，走同样的双会话登录和 Keycloak 指定撤销。在 `/me` 观察原会话是否仍可访问。
- **开启接收的服务端会话组**。保留示例中的 `ssf` 对象，另设 `"session_database": "server-enabled.sqlite3"`。服务端会话和 SET 收件箱共用该文件，`ssf.database` 只用于签名 Cookie 接入版。重新登录两条会话，再按前面的步骤启动发送端、撤销并观察。检查原始请求状态时关闭自动重定向，以免登录流程掩盖原会话已失效。

| 对照点 | 签名 Cookie 接入版 | 服务端会话接入版 |
| --- | --- | --- |
| SET 接收 | HTTPS 接收、验签和去重 | 复用同一接收入口和验签入库代码 |
| 目标定位 | 从签名 Cookie 读取 `iss` 和 `sid` | 登录时将 `iss` 和 `sid` 与本地会话编号关联，撤销时使用该关联 |
| 处置位置 | 每次访问时查撤销记录，命中返回 403 | 收到 SET 时删除目标会话记录。旧 Cookie 再访问时查不到会话，返回 302 到 `/login` |
| 故障与重投 | 重投不增加入库记录 | 首次入库与删除会话在同一事务内提交，失败回滚。重投再次确认。创建会话时也检查撤销记录，避免晚到登录回调重新建立已撤销的会话 |

两个版本都是 Flask 实验样本。服务端版用 SQLite 保存本地认证状态，这说明如何复用接收层并替换处置方式。使用 Redis、框架内置会话库或多个应用实例时，还需要按照真实会话后端设计一致性和失效方式。

### 服务端会话实测

Keycloak 26.8.2、独立 Chromium 上下文、同一账号和同一 `/me` 入口。撤销前两条会话均返回 200。只撤销其中一条 Keycloak 会话，使用原有 Cookie 重新请求，并直接检查应用的 SQLite 会话记录。

| SET 接收 | 源审计 ID | SET `jti` | 撤销后（目标 / 对照） | 服务端会话检查 |
| --- | --- | --- | --- | --- |
| 关闭 | `c3d41feb-4ff6-4111-af92-8d95d0b53944` | — | 200 / 200 | 两条仍存在 |
| 开启 | `e4551173-45c5-4b0e-a558-bb999bbaf21d` | `2cc05b80-7e77-4c30-9614-b0a53f72c684` | 302 / 200 | 目标记录删除，对照保留 |

开启组还核对了发送端的 202 记录、应用入库的 SET 摘要，以及目标请求的重定向地址 `/login`。

## 安装接收库并接入另一份应用

在本仓库构建 wheel，再用另一应用的 Python 环境安装。下面以 PowerShell 为例，安装时可在仓库外运行。

```powershell
python -m pip wheel --no-deps --wheel-dir dist .
python -m pip install '完整路径\ssf_experiment_receiver-0.1.0-py3-none-any.whl[flask]'
```

其中 `ssf-experiment-receiver` 是安装名，`ssf_receiver` 是导入名。应用已经有 Flask、OIDC 客户端、HTTPS 服务及本地配置时，在初始化阶段挂载接收接口：

```python
from ssf_receiver import Inbox
from ssf_receiver.flask import mount_session_revocation

mount_session_revocation(
    app, sender_issuer="https://localhost:19100", audience="urn:lab:standalone-app",
    subject_issuer="http://localhost:18080/realms/lab-source",
    inbox=Inbox("app.sqlite3"), ca_file="lab-tls.crt",
)
```

这段配置注册 `POST /events`。接收库负责按配置取得验签公钥、校验 SET、去重入库和确认。应用需要在登录回调建立会话标识，并决定受保护入口怎样使用这个结果。Cookie 示例用 `AccessEvents` 查询入库记录。服务端会话示例传入 `on_revoke(db, issuer, sid)`，在同一个 SQLite 事务里删除匹配记录。其他会话后端需要自行设计处置接口和重试边界。证书由应用或外部反向代理配置。当前 Flask 接入接口每个应用挂载一次，只处理 `session-revoked`，它与发送端采用静态流配置。

仓库外复验时，将本目录的 `baseline.py`、`integrated.py`、`server_session.py` 放进新目录的 `lab/oidc_app/` 下，另外安装 `Authlib>=1.6,<2`。不要复制库源码。使用前述命令从新目录启动应用，把配置中的地址和证书改为实际地址。独立发送端仍从原仓库运行。

验收人员可从发送端确认 `202`，再复用旧浏览器会话检查目标及对照请求。已有接入通过和「返回 `202` 但未处置」的失败实测。 [验收步骤、通过条件和反例](../../毕业论文/1221/新应用接入与验收.md)
