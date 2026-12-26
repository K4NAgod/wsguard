> [!WARNING]
> 本项目仅为技术概念验证，仅供学习和研究。请勿将其用于任何违反您所在国家或地区法律法规的行为，使用者须自行承担由此产生的一切责任。
>
> This project is a technical proof of concept, intended for study and research only. Do not use it for any activity that violates the laws or regulations of the country or region where you live. You are solely responsible for how you use it.

# wsguard

让 WireGuard 走 HTTPS 端口，支持两种模式：

| 模式 | 协议 | 特点 |
|---|---|---|
| h3 | HTTP/3 + WebTransport 数据报 | 不可靠传输，没有 TCP 套 TCP 的问题；需要 UDP 可用，**过不了 nginx 七层代理和 CDN** |
| h2 | WebSocket：HTTP/2（RFC 8441），不支持时用 HTTP/1.1（RFC 6455） | 只需要 TCP，能过 nginx 和支持 WebSocket 的 CDN；丢包时性能明显变差 |

## 服务端：开放哪些模式

在 `[Interface]` 中设置：

| 配置 | 效果 |
|---|---|
| `Listen = :443` | 默认：同时开放 h2（TCP）和 h3（UDP） |
| 再加 `Protocols = h2` | 只开放 h2，不监听 UDP |
| 再加 `Protocols = h3` | 只开放 h3，不监听 TCP |
| `ProxyListen = 127.0.0.1:8080` | 明文 HTTP/1.1 和 h2c，供反向代理转发；可单独使用，也可与上面组合 |

`Listen` 需要 `Cert` 和 `Key`，`ProxyListen` 不需要。`ProxyListen` 信任 `X-Forwarded-For`，只能让反向代理访问到。

## 客户端：端点的写法

- `https://`：自动。先试 h3；服务器明确不支持就立刻改用 h2，1 秒内没有回应就同时试 h2。用 h2 期间每 2 分钟重试 h3，通了就切过去。
- `h3://`、`h2://`：强制使用某一种。
- `wss://`：跳过 HTTP/2，直接用 HTTP/1.1 WebSocket。

重连和切换模式都不会中断隧道内的连接，也不需要重新握手。

## 安装

Linux：

```
curl -fsSL https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.sh | sudo sh
```

Windows（PowerShell，建议以管理员身份运行；要先存成文件，不能直接管道给 `iex`）：

```
irm https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1
```

首次运行时，脚本会识别系统和处理器，下载源码并编译、安装，再通过问答生成配置，并可注册为开机启动的系统服务。

**安装后**再次运行上面的命令，或运行 `wsguard-manage`（Windows 是安装目录中的 `wsguard-manage.cmd`），会打开管理菜单：更新程序、修改或重新生成配置、注册和控制服务、查看日志、卸载。也可以直接带命令运行，例如 `wsguard-manage update`：

| 命令 | 作用 |
|---|---|
| `update` | 更新到最新版本并重启服务；新版本无法启动时自动恢复旧版本 |
| `config` | 修改配置，例如端口、Token、证书、增删客户端；同一目录中的客户端配置会同步修改 |
| `service` | 注册系统服务并开机启动，或更换它使用的配置 |
| `start` `stop` `restart` `status` | 控制服务，查看状态和日志 |
| `uninstall` | 停止并删除服务和程序，并询问是否删除配置和密钥 |

### Windows 图形界面

以管理员身份安装时，脚本会一并编译和安装图形界面，在开始菜单中打开 `wsguard` 即可。用法和 WireGuard 官方客户端相近：从文件导入、新建、编辑和删除隧道，激活和停用，查看最近握手、流量和日志。关闭窗口后，它留在通知区域。

- 它只是界面，不含隧道和传输的代码。隧道仍由 `wsguard.exe` 作为系统服务运行，和脚本注册的是同一个服务、同一个配置目录，所以两种方式可以混用。退出图形界面不影响隧道。
- 激活的隧道会开机自动启动，停用时会删除服务。同一时间只能激活一条，激活另一条时会自动切换。
- 控制服务和读取密钥需要管理员权限，所以打开时会弹出确认。程序目录能被普通用户改写时，它会拒绝激活。
- 手动编译：`go build -ldflags "-H windowsgui -s -w" ./cmd/wsguard-gui`，和 `wsguard.exe`、`wintun.dll` 放在同一个目录。

### 选项和说明

| install.sh | install.ps1 | 选项 |
|---|---|---|
| `--dir 目录` | `-Dir 目录` | 安装目录，默认 `/usr/local/bin` 或 `Program Files\wsguard` |
| `--config-dir 目录` | `-ConfigDir 目录` | 配置目录，默认 `/etc/wsguard` 或 `ProgramData\wsguard` |
| `--ref 版本` | `-Ref 版本` | 要编译的分支、标签或提交，默认 `main` |
| `--force` | `-Force` | 已是最新版时也重新编译 |
| `--no-config` | `-NoConfig` | 只安装程序 |
| `--purge` | `-Purge` | 卸载时一并删除配置和密钥 |
| `-y` | `-Yes` | 不提问，全部用默认值 |

- 以上是 root 或管理员的默认目录；普通用户会装到自己的目录，但不能注册服务。通过管道运行时，选项写在 `sudo sh -s --` 后面。
- 支持的服务管理器：systemd、OpenRC、OpenWrt 的 procd、SysV init 和 Windows 服务。意外退出后 5 秒自动重启。
- 不需要预先安装 Go。已有 1.21 以上版本就直接使用，否则临时下载官方版本并核对校验值。
- 源码、编译器和缓存都放在一个临时目录里，成功、失败或中断都会删除。编译时需要约 1.5 GB 空闲空间。
- Windows 上还会下载 wintun.dll，核对校验值后放在程序旁边。卸载时不删除 wintun 驱动，因为 WireGuard 等程序也可能在用。
- 连不上 proxy.golang.org 时改用 goproxy.cn；已设置的 `GOPROXY` 和 `HTTPS_PROXY` 照常生效。
- 脚本不修改防火墙，配置结束时会列出需要放行的端口。

## 使用

```
go build ./cmd/wsguard              # 或使用上面的安装脚本
wsguard init -dir conf              # 交互式生成服务端和客户端的配置，或在客户端导入 clientN.conf
wsguard config conf/server.conf     # 交互式修改，例如添加客户端
wsguard gencert vpn.example.com     # 自己写配置，又没有正式证书时
wsguard up server.conf
wsguard up client.conf
```

需要 Go 1.27.4 或更高版本；旧一些的 Go（1.21 起）会自动下载。配置格式与 wg-quick 相同，另加几个键，见 `examples/`。防火墙要放行所开放模式对应的端口：h2 是 TCP，h3 是 UDP。

- 需要管理员或 root 权限。Windows 还要把 [wintun.dll](https://www.wintun.net/) 放在程序同目录。
- 两端都要运行本程序，官方 WireGuard 客户端不认识这些端点。
- 隧道 MTU 默认 1360，两端应当一致。低于 1328 时，部分游戏会严重丢包：例如 Steam 的网络库会发送最大 1328 字节（含 IP 头）的 UDP 包，若带有禁止分片标记，就会在隧道入口被系统丢弃。
- h3 的数据报装不下的包会拆成两份发送（刚连接时，或路径 MTU 低于 1500 时），丢包率相应变高；MTU 超过 2500 的整包无法通过 h3。h2 和 wss 没有这些限制，只用它们时可以设 `MTU = 1500`。
- 会自动为 AllowedIPs 添加路由。
- 客户端默认只用一条连接。端点是 `h2://` 或 `wss://` 时，可以在客户端 `[Interface]` 中加上例如 `Connections = 4`，同时使用多条（最多 8）。线路有丢包时，多线程下载会更快；多线程跑满线路时，延迟的尖峰会更高。单个下载只走其中一条，不会因此变快。服务端不需要配置，但两端都要是支持它的版本，否则仍只用一条。
- 客户端可以自动挑选更快的线路。运营商的两点之间常有多条线路（ECMP），每条新连接按源端口等信息落到其中一条，质量可能差很多。端点是 `h2://` 或 `wss://` 时，在客户端 `[Interface]` 中加上例如 `TryPaths = 9`（9 到 32）：连上后另开 9 条连接，各用一个新的源端口，和当前连接同时测约 4 秒的应答时间，换到最快的一条，其余关闭；之后每 2 分钟重复一次。默认不启用。
  - 每条使用中的连接都要和 8 条以上比较，所以最少是 9。试得太少，可能一条好线路都碰不到：假设有 8 条线路、只有一条好，试 9 次碰到它的机会约 70%，试 32 次约 99%。没碰到时，下一轮会换一批端口再试。
  - 测的是经过 CDN 或反向代理到服务端的整段往返。丢包会让应答变慢，所以丢包的线路也会被避开。至少快 10% 且快 2 ms 才换，换的时候不中断。
  - 隧道流量超过约 2 Mbit/s 时，测出来的是自己造成的排队，所以不比较，等空闲后再测。
  - 和 `Connections` 一起用时，每条连接轮流挑选，各试一批，两端都要更新；只有一条连接时，更新客户端就够了。
  - 日志中的 `keeping the path: 45ms, others [46ms 45ms 90ms …]` 是首次比较的结果。如果各条线路总是差不多，就不需要这个功能。
- Linux 上，如果系统默认的拥塞控制是 cubic 或 reno，本程序会给自己的 TCP 连接换用 BBR（内核有的话），不改系统设置。前面有 nginx 等反向代理时，对外的连接属于代理，需要自己在系统中开启 BBR。

## 全局代理

用 `wsguard init` 生成服务端配置时选择“全部流量”即可。已有的配置这样改：

```
# 服务端 [Interface]
NAT = yes

# 客户端 [Interface]
DNS = 1.1.1.1, 8.8.8.8
# 客户端 [Peer]
AllowedIPs = 0.0.0.0/0, ::/0
```

- **服务器地址自动绕过隧道。** 做法是标记或绑定隧道自己的连接，而不是给服务器 IP 加路由，所以 CDN 更换 IP 时不受影响，同一 IP 上的其他网站也仍然走隧道。Linux 用 fwmark 和策略路由，Windows 把连接绑定到能到达服务器的物理网卡。
- **断线时流量不会改走直连。** 程序正常退出后，路由恢复原样。
- **局域网和入站连接照常工作。** 从外部连进来的 SSH、网站等仍从原网卡回复。Linux 上，Docker 映射的端口和其他端口转发也一样（需要 iptables 或 nft），容器自己发起的连接仍走隧道。
- **UDP 服务的例外**：有些 UDP 服务回复时不指定源地址，系统会把回复送进隧道。在 Linux 客户端的 `[Interface]` 中列出它们的端口即可，例如 `DirectUDPPorts = 53, 27000-27100`。这些端口发出的所有数据都不经过隧道。Windows 不支持这一项。
- 如果自己配置过优先级数字大于 29540 的 `ip rule`，隧道的规则会先生效。
- **IPv6**：服务器有公网 IPv6 时，可以给隧道加上 IPv6 网段，让客户端访问 IPv6 网站；已有的配置用 `wsguard config` 的“隧道 IPv6 网段”添加。隧道没有 IPv6 地址时，写上 `::/0` 可以避免 IPv6 流量绕过隧道泄漏；Linux 上会立即拒绝，程序随即改用 IPv4。
- **DNS**：Linux 需要 systemd-resolved 或 resolvconf，否则只给出警告。Windows 可能同时向其他网卡的 DNS 服务器查询，不能保证完全没有 DNS 泄漏。
- **Linux 服务端的 NAT** 使用 iptables 和 ip6tables，没有时用 nft。它会打开系统的 IP 转发，退出时删除规则，但不关闭转发。打开 IPv6 转发时，会把靠路由通告上网的网卡设为 `accept_ra=2`，否则服务器会丢失自己的 IPv6 默认路由。
- **Windows 服务端的 NAT** 在程序内部完成，不修改系统的转发和 NAT 设置，不会与 Hyper-V 或 Docker 冲突。它支持 TCP、UDP 和 ping，CPU 占用比系统 NAT 高。客户端可以访问服务器所在的局域网，但访问服务器自己的地址时仍受 Windows 防火墙限制。
- Linux 客户端需要完整的 iproute2，BusyBox 自带的 `ip` 不够。

## 反向代理与 CDN

| 前端 | h2 模式 | h3 模式 |
|---|---|---|
| nginx | 可用，走 HTTP/1.1 Upgrade | 七层不支持；用 `stream` 四层转发 UDP，或让 UDP 443 直达本程序 |
| HAProxy | 可用，走 HTTP/2 | 不支持 |
| Cloudflare 等 CDN | 按标准应可用，**未实测** | 不支持，自动改用 h2 |

nginx 配置见 `examples/nginx.conf`。推荐组合：TCP 443 交给 nginx，UDP 443 留给本程序：

```
ProxyListen = 127.0.0.1:8080
Listen = :443
Protocols = h3
```

用 CDN 时只需要 `ProxyListen` 加 nginx，或把 CDN 回源到 `Listen`。CDN 后面的 nginx 应配置 `realip` 模块，否则握手限速看到的是 CDN 节点的地址。使用前请确认 CDN 的服务条款允许这类流量。

## 代码

- `httpbind/`：wireguard-go 的 `conn.Bind` 实现，可以单独嵌入其他程序。服务端是一个 `http.Handler`。
- `cmd/wsguard/`：命令行程序。
- `cmd/bench/`：性能对比，全部在进程内完成，不需要特权。
- `internal/usernat/`：Windows 服务端用的用户态 NAT，基于 gVisor。
- `internal/netem/`：基于 gVisor 的限速、延迟、丢包链路模拟。

## 实测

模拟链路 50 Mbit/s、RTT 40 ms、缓冲 1 个 RTT，隧道 MTU 1280（`-mtu` 可改），单条 TCP 流，3 次的中位数。
延迟是同一隧道内 100 包/秒 UDP 流在满载时的单向延迟 p50 / p99（链路本身 20 ms）。

| 随机丢包 | 原生 UDP | h3 | h2 | wss | h3 延迟 | h2 延迟 | wss 延迟 |
|---|---|---|---|---|---|---|---|
| 0% | 45.1 | 43.9 | 42.0 | 43.3 | 41 / 59 | 38 / 97 | 37 / 108 |
| 0.1% | 10.3 | 9.6 | 12.2 | 13.2 | 20 / 81 | 58 / 109 | 62 / 161 |
| 1% | 3.0 | 3.0 | 2.7 | 2.8 | 21 / 140 | 132 / 546 | 139 / 390 |
| 3% | 1.6 | 1.4 | 1.2 | 1.0 | 28 / 225 | 240 / 747 | 205 / 779 |

吞吐单位 Mbit/s，延迟单位 ms。各次之间波动较大，无丢包时个别一次只有约一半。

h2 和 wss 的延迟依赖 Linux 的 `TCP_NOTSENT_LOWAT`：它让未发送的数据留在本程序的队列里，而不是堆在内核中，这样排队过久的包才能及时丢弃。
没有它时，丢包 1% 的满载延迟 p50 约 1.4 秒，隧道内丢包约 12%（加入下述公平排队之前测得）。模拟器按 Linux 的语义实现了这一选项（`-unsent 0` 关闭），没有在真实内核上测过。
Windows 和 macOS 上不起作用。它也只管到第一跳：经 CDN 或 nginx 时，代理自己的缓冲不受控制。

隧道内的各个连接轮流发送（FQ-CoDel，RFC 8290）：下载只会拖慢自己，新连接和流量小的连接优先。每个连接内部的顺序不变。
下表是 4 条 TCP 流满载、同时每秒新建 20 个短连接（发 500 字节、收 4000 字节）的结果，4 次合并，延迟为 p50 / p99，单位 ms：

| 随机丢包 | wss 短连接总耗时，先进先出 | 公平排队 | wss 满载延迟，先进先出 | 公平排队 |
|---|---|---|---|---|
| 0% | 187 / 431 | 164 / 226 | 73 / 406 | 60 / 86 |
| 0.1% | 235 / 900 | 183 / 248 | 98 / 738 | 68 / 131 |
| 1% | 490 / 1600 | 418 / 1126 | 220 / 1156 | 171 / 735 |

只在线路跑满时有区别，且同样只管到第一跳。重现：`go run ./cmd/bench -streams 4 -conns 20 -via wss,h3 -loss 0,0.1,1 -seeds 4`。

用 `Connections` 开启多条连接时，隧道内的每个连接按哈希固定走其中一条，所以顺序不变，丢包重传也只耽误同一条上的流量。
500 Mbit/s、RTT 40 ms、隧道 MTU 1360、wss，4 次的中位数，延迟为满载时 p50 / p99：

| 随机丢包，隧道内 TCP 流 | 1 条连接 | 4 条 | 8 条 | 1 条的延迟 | 4 条 | 8 条 |
|---|---|---|---|---|---|---|
| 0%，1 条流 | 446 | 446 | 445 | 39 / 53 | 29 / 44 | 25 / 38 |
| 0%，8 条流 | 446 | 442 | 440 | 38 / 53 | 54 / 157 | 51 / 382 |
| 0.01%，8 条流 | 65 | 230 | 309 | 36 / 438 | 31 / 230 | 21 / 130 |

重现：`go run ./cmd/bench -mbps 500 -streams 8 -pool 4 -via wss -loss 0,0.01 -seeds 4 -parallel 1 -mtu 1360`。模拟器用的是 CUBIC，BBR 的效果没有测过。

局限：外层和内层 TCP 都是 gVisor 协议栈，绝对值不能外推到真实系统，只看相对趋势。开启 gVisor 的 RACK（`-rack`）时，早期测试中隧道偶尔停转，关闭后没再出现；怀疑是 gVisor 的问题，未定位到根因。

### 回环极限

`go run ./cmd/bench -loopback -seeds 5 -t 500ms`，Ryzen 9 7845HX（12 核 24 线程），Windows 11，平衡电源计划。
两端在同一进程、共用 CPU；网卡用内存模拟，不含系统 TUN 驱动和内核协议栈的开销。各协议交替测 5 次取中位数。

| 含 WireGuard 加密，1280 字节包 | 原生 UDP | h3 | h2 | wss |
|---|---|---|---|---|
| 1 个客户端（Mbit/s） | 511 | 421 | 2331 | 2338 |
| 4 个客户端 | 1866 | 1094 | 5298 | 6816 |
| 16 个客户端 | 3315 | 1625 | 5711 | 5702 |
| 1 个客户端，64 字节包（千包/秒） | 52 | 212 | 1022 | 1170 |
| 1 个客户端占用的 CPU 核数，两端合计 | 3.0 | 5.2 | 5.1 | 3.0 |
| 传输层空载往返 p50 / p99（µs） | 52 / 133 | 125 / 248 | 89 / 197 | 73 / 171 |

- 瓶颈是发送系统调用。原生 UDP 和 h3 在 Windows 上每个 UDP 包调用一次，h3 只有小包能几个合装进一个；h2 和 wss 把已在排队的包合成一条 WebSocket 消息、一次写出（不超过一个 TLS 记录），所以快得多。队列里只有一个包时立即发出，不会等待凑批。
- 合成一条消息需要两端都支持，用 WebSocket 子协议 `batch` 协商（`lanes` 还表示支持多条连接）；对端是旧版本时自动改为每个包一条消息，仍可互通，只是慢一些。
- 这只说明 CPU 开销。线路有丢包时 h3 的延迟明显更低，见上表。
- 同一项测试在不同时刻会落在相差约 1.5 倍的两档速度上，原因未查明，所以只比较同一轮里的协议。
- h3 的测试偶尔（早期 74 次中 3 次）只有约 4–7 Mbit/s，升级依赖后仍会出现。早期查看时 quic-go 的 RTT 停在初始值 100 ms。原因推测是它会忽略为 0 的 RTT 样本，而 Go 在 Windows 上的时钟约 0.5 ms 才前进一次。

## 兼容性

- h3：与 Chromium 156 的 `WebTransport` API 互通。只实现了数据报，不支持 WebTransport 流。
- h2：与 Node 24 的 HTTP/2 客户端互通。
- 反向代理：用 nginx 1.26.3 和 HAProxy 3.0.11 实测过双向传输，以及空闲 75 秒不断线。
- 在 WSL1 里运行 nginx 时，任何双向大流量的 Upgrade 连接都会卡住。这是 WSL1 模拟边沿触发 epoll 的问题，与本程序无关；上面的 nginx 测试是强制水平触发后做的。
- 浏览器、nginx 和 HAProxy 的互通是在升级依赖之前测的；Node 在升级后重测过，两个方向都通。
- Go 的 HTTP/2 服务端默认关闭扩展 CONNECT，`httpbind/internal/xconnect` 在初始化时打开它，对整个进程生效。Go 1.27 起，标准客户端发不出这种请求，所以 h2 客户端是自己实现的（`httpbind/h2client.go`）。升级 Go 或依赖后要重新跑测试。

## 许可证

MIT，见 [LICENSE](LICENSE)。
