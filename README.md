# Xray Reality Vision Installer

面向个人或少量用户、systemd Linux VPS 的 Python 3 部署脚本。使用直接的 `VLESS + RAW/TCP + REALITY + xtls-rprx-vision`，无面板、无额外反向代理、无第三方 Python 依赖。

当前审核基线：**Xray-core v26.11.9**（2026-12-18 核对的官方稳定版）。安装器固定版本，运行中的服务器不会随仓库更新。请另行维护操作系统与内核安全更新。

## 从零部署（Ubuntu 24.04 示例）

以下步骤默认 SSH 监听 22，Xray 监听 TCP 443。先确认云安全组允许管理端口和 Xray 端口，保留现有 SSH 会话和云控制台。若 443 已有 Web 服务，请换端口并同步修改云安全组与客户端。

```bash
sudo apt-get update
sudo apt-get install -y git python3 ca-certificates curl unzip ufw iproute2 procps util-linux
git clone https://github.com/yuboliu/xray-reality-vision-installer.git
cd xray-reality-vision-installer
python3 --version
sudo ss -lntp
git log -1 --oneline
python3 -m unittest discover -s tests
python3 reality_installer.py --help
```

先审阅代码。仅部署 Xray 不需要执行仓库里的其他主机管理脚本。以下两条正式安装命令**二选一**，不要连续执行。把示例地址换成真实公网地址，SSH 非默认端口时同时修改 `--ssh-port`。预演不检查网络可达性。已有节点直接阅读 [Google 住宅代理分流](#google-住宅代理分流)。

```bash
sudo python3 reality_installer.py --dry-run --skip-upgrade
```

**方案 A** 普通直连出口

```bash
sudo python3 reality_installer.py --server-ip 203.0.113.10 --ssh-port 22 --skip-upgrade
```

**方案 B** 开启 Google 分流，先准备好一行代理凭据

```bash
sudo python3 reality_installer.py --server-ip 203.0.113.10 --ssh-port 22 --skip-upgrade --google-residential
```

安装成功后安全保存输出的客户端参数，按下文客户端章节配置，再运行 `sudo python3 check_deployment.py`。验证另一个 SSH 会话能正常连接后再关闭原会话。这里只跳过系统升级，仍会按需安装固定版本核心。非 root 账户可能没有权限预演已有受限配置，请使用 sudo。

## 安装条件与自定义参数

要求：root/sudo、Python 3.10+（OpenSSL 支持 TLS 1.3）、systemd、`runuser`、`sysctl`；官方安装器还需要系统包管理器及 curl/unzip。已安装的 Xray 必须使用官方 `/usr/local/bin/xray` 和单配置 `xray.service`。

NAT 主机尤其需要显式指定公网地址。自动检测仅使用本机 hostname -I，可能返回私网地址。

默认 SNI 为 `www.tesla.com`，目标为 `www.tesla.com:443`。部署前会从 VPS 检查目标证书匹配 SNI、TLS 1.3、H2 以及根路径不返回 HTTP 跳转；安装核心后还会用 `xray tls ping` 复查目标协商的密钥组，只接受 `X25519` 或 `X25519MLKEM768`，任一失败即停止，不自动降级验证或更换目标。目标状态可能随地区和时间变化。目标选择不保证隐蔽性或带宽，也不让代理流量经过目标站点的下载服务。官方建议优先选择与 VPS 网络拓扑接近、最好同 ASN 的合适目标；部署检查只确认基础协议条件，不替代目标 ASN、客户端兼容性和实际网络环境验证。

自定义目标与监听端口：

```bash
sudo python3 reality_installer.py \
  --server-ip YOUR_PUBLIC_IP \
  --server-name www.tesla.com \
  --target www.tesla.com:443 \
  --port 8443 --skip-upgrade
```

监听端口与目标端口独立；不传 `--target` 时目标始终是 `server-name:443`。`--dest` 保留为 `--target` 的别名。

## 安装与配置的安全边界

- 固定官方 Xray-install 提交和 SHA256，校验通过后执行；上游安装器再校验核心归档的 SHA256。摘要校验不等于独立签名认证，仍依赖官方发布渠道及其供应链。
- 缺失或较旧的 Xray 会安装到固定审核版本；不自动追踪预发布版本。比审核版本更新的现有核心会被拒绝，避免静默降级或使用未审核版本。
- 默认路径 `/usr/local/etc/xray/config.json`。自定义路径暂不支持，避免校验的文件与服务实际加载的文件不同。
- 服务必须使用非 root 用户及非 root 组，且 ExecStart 与官方单配置服务一致；配置目录 `root:<服务组> 0750`，配置文件 `root:<服务组> 0640`，备份 `root:root 0600`。
- 先写受限临时文件，再以服务用户执行 `xray run -test`，通过后原子替换。启动失败恢复旧配置并尝试重启；首次部署失败移除新配置并停止服务。
- 回滚只覆盖配置，不回滚已经完成的核心升级、系统包升级、BBR、防火墙规则/启用状态或服务开机启用状态。磁盘故障、断电和旧配置与新核心不兼容仍可能需要人工恢复；备份路径会打印。
- 私钥不从命令行接收，避免进程参数和 shell 历史泄露；每次部署生成新密钥。`--verbose` 不打印密钥生成输出；`--print-config` 只打印脱敏配置。
- 最后输出的客户端参数仍含敏感凭据，请保存在密码管理器中，不上传日志或公开分享。REALITY 的 `Password/PublicKey` 也应保密。
- 代理出站默认拒绝常见私网、环回、链路本地和云元数据地址，包含 IPv6 地址段，不下载 GeoIP 数据库。该规则是应用层基本保护，不是完整的主机出站隔离；恶意 DNS 重绑定等威胁需要独立的网络层控制。
- 保留官方基础 REALITY/Vision 行为；不默认叠加 VLESS Encryption、ML-DSA、Mux、TFO、MPTCP、固定回落限速或任意大缓冲参数。启用可选功能需要核对两端支持和对应目标条件。

默认检查并按需启用系统防火墙。已运行时只添加 `--port` 指定的 TCP 监听端口（默认 `443/tcp`）；首次启用时，还会先添加 SSH 管理端口的 TCP 放行规则。不会放行 UDP、目标网站端口，也不会清理已有规则或修改默认策略。

首次启用前，SSH 端口由 `--ssh-port` 指定，默认 `22`；不自动读取 `SSH_CONNECTION`。如果 SSH 使用非 22 端口，必须显式传入实际端口，例如：

```bash
sudo python3 reality_installer.py --server-ip YOUR_PUBLIC_IP --ssh-port 2222 --skip-upgrade
```

这里指定的是 VPS 本机 SSH 监听端口；如果通过端口映射连接，不要填写映射前的外部端口。

- Debian/Ubuntu 使用 UFW：读取状态，添加端口规则；未启用时先添加 SSH 和 Xray 端口规则，再执行 `ufw --force enable`，随后复查 active 状态和每个端口的 ALLOW 规则，规则缺失会停止部署。UFW 的 enable 同时设置开机启用。
- RHEL 系使用 firewalld：运行中分别添加运行时和永久规则，不执行全局 reload；未运行时先用 `firewall-offline-cmd` 保存 SSH/Xray 规则并校验配置，再执行 `systemctl enable --now firewalld`，最后确认 running。
- firewalld 规则添加到默认 zone；若公网接口绑定其他 zone，或主机已有复杂拒绝规则、多个防火墙管理器，请自行管理并使用 `--skip-firewall`。端口放行不等于已验证远程 SSH 可重连，首次启用建议保留云控制台访问途径。
- 工具缺失、状态无法识别或规则/启动操作失败会停止部署，不自动安装防火墙。失败时已添加规则或已启用状态可能保留，不自动删除或停用，以免影响现有规则和服务。
- Arch 等未适配的防火墙由部署者管理，请使用 `--skip-firewall`。`--skip-ufw` 保留为兼容别名。

云安全组、IPv6 防护和公网可达性仍由部署者验证。`--dry-run` 只描述状态检查与条件启用步骤，不读取或启动真实防火墙。

## 部署检查

`check_deployment.py` 是只读检查脚本，不修改防火墙、sysctl 或服务状态：

```bash
sudo python3 check_deployment.py
sudo python3 check_deployment.py --offline          # 跳过 GitHub 和目标网络检查
sudo python3 check_deployment.py --port 8443 --ssh-port 2222
```

检查内容：

- 已安装 Xray 版本、GitHub 最新稳定版、安装器审核基线
- UFW 状态、默认入站策略、Xray/SSH TCP 规则、IPv6 规则
- `net.core.default_qdisc` 与 `net.ipv4.tcp_congestion_control` 的实际值和持久化配置
- `xray.service` 运行/开机启用状态、端口监听、以服务用户执行配置校验
- REALITY 目标的 TLS 1.3 与 X25519/X25519MLKEM768 密钥组

失败项返回非零退出码；脚本只报告问题和建议命令，不自动修复。

## Google 住宅代理分流

适用于支持账号密码认证的 SOCKS5 网关。客户端仍连接原 VPS。住宅代理只改变选定请求离开 VPS 后的公网出口，不改变客户端到 VPS 的地址、端口或握手。若只有少量住宅流量，请先确认能接受整个 Google 分组的用量。

### 已有节点新增或更换代理

先进入仓库目录。下列操作只适用于本安装器生成的单入站配置。自定义路由、出站或嗅探设置可能使脚本停止，先审查差异，不要删除自定义规则来强行执行。

```bash
sudo python3 check_deployment.py --offline
sudo python3 reality_installer.py --routing-only --google-residential --dry-run
sudo python3 reality_installer.py --routing-only --google-residential
sudo python3 check_deployment.py
```

1. 在 1024proxy 的动态住宅代理控制台选择地区、SOCKS5、Sticky IP 和需要的会话时长。例如选 120 分钟，生成数量填 1。实际保持时间受节点在线状态影响。
2. 选择 `hostname:port:username:password`，复制一整行。在第三条命令的隐藏提示中粘贴并回车。保留完整的地区、SID、时长后缀。不要粘贴 curl 命令或把密码放在命令行。地址支持主机名或 IPv4。预演使用占位值，不验证账号。
3. 脚本校验 [V2Fly 规则库](https://github.com/v2fly/domain-list-community/releases/tag/20261217204955) 的 SHA256，缺失时下载至 `/usr/local/share/xray/geosite.dat`。已有文件摘要不符时停止，先核查是否有其他服务共用。不会自动跟踪最新版。
4. 脚本只在配置变化时备份、以服务用户校验、替换配置并重启。客户端 UUID 和 REALITY 密钥保持不变。重启会短暂断线。旧模板的 UseIP 将从 freedom.settings 迁移到 streamSettings.sockopt。重启失败会尝试恢复，代理认证失败不会触发自动恢复。
5. 换密码、地区或 SID 时重新执行第三条命令。正常会话到期一般无需换配置。凭据会明文存放在受限配置文件及其历史备份中。普通 SOCKS5 本身不加密网关认证，跨公网使用前请评估风险。

全新部署时在安装命令后追加 `--google-residential`，只执行一次完整安装。撤销分流使用下列命令，保留规则文件、历史备份和原客户端身份。

```bash
sudo python3 reality_installer.py --routing-only --disable-google
sudo python3 check_deployment.py --offline
```

### 实际匹配顺序

| 顺序 | 条件 | 处理 |
|---|---|---|
| 1 | 原私网及特殊地址 | blocked |
| 2 | geosite:youtube，包括 googlevideo.com | direct，经 VPS 出口 |
| 3 | geosite:google 的 UDP/443 | blocked，支持回退的应用改用 TCP |
| 4 | 其余 geosite:google | google-residential，经 SOCKS5 |
| 5 | 未命中 | 首个出站 direct |

[Google 分组](https://github.com/v2fly/domain-list-community/blob/master/data/google) 包含 [YouTube](https://github.com/v2fly/domain-list-community/blob/master/data/youtube) 和 [Google DeepMind](https://github.com/v2fly/domain-list-community/blob/master/data/google-deepmind)，因此 YouTube 必须排在 Google 前面。链接指向上游当前源码，部署使用固定版本。此配置对全部客户端生效。住宅代理故障时已命中的请求没有自动直连后备。其他 UDP 能力取决于上游。

| 业务 | 代表域名 | 当前出口与建议 |
|---|---|---|
| Gemini、AI Studio、NotebookLM、Gemini API | gemini.google.com、aistudio.google.com、notebooklm.google、generativelanguage.googleapis.com | 住宅，建议保留 |
| YouTube 页面和媒体 | youtube.com、googlevideo.com | 已直连 |
| Drive 下载及同步 | drive.google.com、drive.usercontent.google.com、drive.googleapis.com | 住宅，优先评估单独直连 |
| 应用和更新 | play.google.com、dl.google.com、update.googleapis.com | 住宅，优先评估直连 |
| 相册、会议和数据集 | photos.google.com、meet.google.com、kaggle.com、kaggleusercontent.com | 住宅，按实际用量评估 |
| 对象存储、图片和共享 API | storage.googleapis.com、googleusercontent.com、googleapis.com、gstatic.com | 可能承载 AI 上传、附件或登录依赖，避免整域放行 |

表中建议没有自动加入例外。域名只能标识部分业务，无法按同一域名内部的 URL 路径分流。AI 生成视频和附件本身也可能产生大流量。

### 验证、故障定位与回退

在客户端把下列地址交给已连接该节点的本地 SOCKS5 端口，按实际端口修改 1080。客户端也要将测试域名送往该节点。优先传递域名，服务端只用 HTTP、TLS、QUIC 嗅探结果辅助路由，不改写目标。只传 IP、ECH、握手分段或客户端提前直连都会影响判断。

```bash
curl --socks5-hostname 127.0.0.1:1080 -IsS --max-time 20 https://gemini.google.com/
curl --socks5-hostname 127.0.0.1:1080 -IsS --max-time 20 https://www.youtube.com/
```

HTTP 响应只证明连接结果。要核对路由，在隔离测试实例中使用相同规则、仅监听回环地址，查看 Xray access 日志中对应的出站标签。不要公开日志或长期记录访问域名。普通查 IP 站点会走 direct，不能证明 Google 的出口。

- 全部失败时先核对云安全组、监听端口、客户端参数和时间同步。服务端运行 `sudo systemctl status xray --no-pager`，必要时在本机查看 `sudo journalctl -u xray -n 30 --no-pager`。
- 仅 Google 失败时检查代理余额、地区、账号密码和网关连通性。相同网关多个 SID 无法消除该网关故障。检查客户端是否支持从 QUIC 回退到 TCP。
- 需要恢复某次配置时，将下面路径换成脚本输出的实际备份。示例针对默认 xray 用户和组，先验证再原子替换。回退可能恢复旧密码。若只想关闭分流，优先使用上面的撤销命令。

```bash
(
  set -eu
  cd /usr/local
  backup=/usr/local/etc/xray/config.json.REPLACE_WITH_TIMESTAMP
  tmp=$(sudo mktemp /usr/local/etc/xray/.restore-XXXXXXXX.json)
  trap 'sudo rm -f -- "$tmp"' EXIT
  sudo install -o root -g xray -m 0640 "$backup" "$tmp"
  sudo -u xray /usr/local/bin/xray run -test -config "$tmp"
  sudo mv -T "$tmp" /usr/local/etc/xray/config.json
  sudo systemctl restart xray
  sudo systemctl is-active xray
)
```

## 升级与重复部署

不要将重复运行部署脚本当作无损升级：覆盖配置将生成新密钥并替换客户端列表，旧客户端失效。发现已有非空配置时，脚本先显示不含凭据的摘要，询问是否覆盖，并建立权限受限的唯一备份；`--yes` 明确跳过这次询问。首次安装不需要确认。

已有少量用户时，优先保留正式配置，按照经过审核的官方升级流程更新核心。维护本项目版本基线时，应重新核对稳定版公告、安装器固定提交和摘要，并验证配置；不要仅修改版本字符串来追新。

系统升级默认按发行版执行，可能更新内核或影响其他服务；已有业务的主机可用 `--skip-upgrade`，自行安排安全更新。

## 只读更新检查与版本维护

```bash
python3 check_updates.py
echo $?
sudo python3 check_deployment.py --offline
```

第一条无需 sudo，读取本机官方路径的核心版本并向 GitHub 查询最新稳定版及 XTLS/Xray-core 仓库的公开安全公告。不读取代理配置、上传版本或自动安装。退出码 0 表示版本一致且已达到脚本可识别的公告修复门槛，1 表示需要人工复核版本差异或公告，2 表示查询不完整，例如 API 限流、网络故障或核心缺失。只识别单一修复版本下限，不判断全部受影响范围、依赖库漏洞、客户端缺陷或未公开问题。检查本地文件版本不代表进程已经重启。第二个脚本的警告不改变退出码，失败项才返回非零。

已有节点先记录当前版本，备份配置、核心和服务文件，保留回滚渠道。查看 [版本差异](https://github.com/XTLS/Xray-core/compare/v26.10.31...v26.11.9) 和 [公开安全公告](https://github.com/XTLS/Xray-core/security/advisories)。使用官方发布页与机器架构对应的包，校验摘要。下面仅测试候选核心，不替换运行文件。示例仅适用于 Linux x86_64，摘要来自该版本 GitHub Release。

```bash
(
  set -eu
  test "$(uname -m)" = x86_64
  work=$(mktemp -d)
  echo "临时目录 $work"
  curl -fLsS https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip -o "$work/core.zip"
  echo "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82  $work/core.zip" | sha256sum -c -
  unzip -q "$work/core.zip" xray -d "$work"
  chmod 755 "$work/xray"
  XRAY_TEST_BINARY="$work/xray" python3 -m unittest discover -s tests -v
  sudo env XRAY_LOCATION_ASSET=/usr/local/share/xray "$work/xray" run -test -config /usr/local/etc/xray/config.json
)
```

维护窗口中使用 [官方安装器](https://github.com/XTLS/Xray-install) 的指定版本安装流程更新核心，保留原有单配置、规则库和服务权限。不要重新运行全量部署。重启后重跑两个检查脚本并从客户端复测。异常时恢复已备份的核心和对应服务文件，再按需恢复配置。候选测试临时目录由操作人按上面输出的路径清理。

### 传输方案与证据边界（2026-12-18）

- 本项目使用 [REALITY + RAW + Vision](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/config/transports/reality.md)，是上游支持的直接连接组合。客户端内核、握手实现、目标站兼容性和线路都会影响实际结果。
- [XHTTP](https://github.com/XTLS/Xray-core/discussions/4113) 适合有 HTTP 中间层或特定承载需求的部署。引入额外组件会增加排障和客户端兼容成本。
- [Hysteria 2](https://v2.hysteria.network/docs/developers/Protocol/) 使用 QUIC，依赖 UDP 路径。[USENIX Security 2025 的中国网络测量](https://gfw.report/publications/usenixsecurity25/en/) 观察到针对 QUIC 的选择性干扰。研究没有给这几种代理做全国可用率排名。
- [v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) 更新默认客户端指纹，公告提及的 TSPU 环境不能直接外推到中国网络。后续 [#7544](https://github.com/XTLS/Xray-core/pull/7544) 涉及不完整 TLS ClientHello 的嗅探，需关注后续稳定版。分流误判和链路封锁应分开排查。

任何版本号或单机检查都无法证明不会被识别或封锁。建议用实际客户端分别检查握手、目标页面、认证业务和长连接，并记录网络、客户端版本和失败阶段，避免公开真实节点信息。

## 客户端与少量用户

按脚本输出填写：VLESS、RAW/TCP、`xtls-rprx-vision`、REALITY、对应 SNI、UUID、`Password/PublicKey`、ShortId、`chrome` 指纹及 SpiderX。客户端地址必须是 VPS 公网地址，而不是目标网站地址。VLESS encryption 使用 `none`，传输安全仍然由 REALITY 提供；不要关闭 REALITY 验证。

SpiderX 输出一个随机路径，不是服务端路由；不同客户端可以各自设置不同路径。不同用户建议分别生成 UUID，以便撤销单个用户，不要共享一份订阅：

```bash
/usr/local/bin/xray uuid
```

用 `sudoedit /usr/local/etc/xray/config.json` 在 `settings.clients` 中增加一个条目，保留原有条目和共享的 REALITY 服务端密钥：

```json
{"id": "NEW_UUID", "flow": "xtls-rprx-vision"}
```

手动编辑前先保存权限受限的备份；校验通过后再重启。默认官方服务用户为 `xray`，若已有服务使用其他用户，请使用其实际用户名：

```bash
sudo -u xray /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json
sudo systemctl restart xray
sudo systemctl is-active xray
```

修改前后的 UUID 都是敏感信息。删除对应条目即可撤销该用户的新连接；如果共享的 REALITY 私钥或 Password 已泄露，应轮换相关凭据并更新全部客户端。

客户端 DNS、分流、IPv6 和断线后是否直连由客户端管理，请自行验证。不建议将客户端本地 SOCKS/HTTP 代理暴露到局域网或公网。

## 参数与测试

- `--skip-upgrade`：不升级系统包。
- `--skip-firewall`：跳过系统防火墙状态检查、端口规则和启用操作。
- `--ssh-port`：首次启用防火墙前保留的 SSH TCP 端口，默认 `22`；非 22 端口必须显式指定。
- `--skip-bbr`：不修改 BBR。开启时验证实际拥塞算法为 BBR；不调整现有网卡队列或保证降低延时。
- `--skip-install-xray`：禁止安装或升级核心，现有版本必须符合审核基线。
- `--uuid`：指定合法 UUID；默认安全随机生成。
- `--short-id`：8–16 位、小写十六进制、偶数长度；默认随机 16 位。
- `--distro-id` / `--distro-like`：覆盖发行版识别。
- `--dry-run`：不下载、不连接目标、不写配置、不运行系统修改命令；仅模拟流程。
- `--verbose` / `--print-config`：执行详情 / 脱敏配置预览。

支持 Debian/Ubuntu、RHEL 系及 Arch 的系统升级和 BBR 命令。保持单进程和低日志量，适用于小型 VPS；线路、吞吐、延时和实际封锁环境的测试由部署者完成。

```bash
python3 -m unittest discover -s tests -v
sudo python3 reality_installer.py --dry-run --print-config
```

官方参考：[稳定版公告](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)、[REALITY 配置](https://xtls.github.io/config/transports/reality.html)、[官方实践示例](https://github.com/XTLS/REALITY/blob/main/README.en.md)、[固定版本安装器](https://github.com/XTLS/Xray-install/blob/04e6f3bd9534811ed901a48c47b2c042dd64eb3a/install-release.sh)。
