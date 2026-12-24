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

脚本会识别系统和处理器，下载源码并编译，安装程序，然后询问几个问题并生成配置。

- 不需要预先安装 Go。已有 1.21 以上版本就直接使用，否则临时下载官方版本并核对校验值。
- 源码、编译器和缓存都放在一个临时目录里，成功、失败或中断都会删除。编译时需要约 1.5 GB 空闲空间。
- Windows 上还会下载 wintun.dll，核对校验值后放在程序旁边。
- 连不上 proxy.golang.org 时改用 goproxy.cn；已设置的 `GOPROXY` 和 `HTTPS_PROXY` 照常生效。

| install.sh | install.ps1 | 作用 |
|---|---|---|
| `--dir 目录` | `-Dir 目录` | 安装目录，默认 `/usr/local/bin` 或 `Program Files\wsguard` |
| `--config-dir 目录` | `-ConfigDir 目录` | 配置目录，默认 `/etc/wsguard` 或 `ProgramData\wsguard` |
| `--ref 版本` | `-Ref 版本` | 要编译的分支、标签或提交，默认 `main` |
| `--no-config` | `-NoConfig` | 只安装，不配置 |
| `-y` | `-Yes` | 不提问，也不配置 |

以上是 root 或管理员的默认目录；普通用户会装到自己的目录。通过管道运行时，选项写在 `sudo sh -s --` 后面。

卸载时删除程序目录中的 `wsguard`（Windows 还有 `wintun.dll`）和配置目录即可。脚本不会注册开机启动。

## 使用

```
go build ./cmd/wsguard              # 或使用上面的安装脚本
wsguard init -dir conf              # 交互式生成服务端和客户端的配置
wsguard gencert vpn.example.com     # 自己写配置，又没有正式证书时
wsguard up server.conf
wsguard up client.conf
```

需要 Go 1.27.4 或更高版本；旧一些的 Go（1.21 起）会自动下载。配置格式与 wg-quick 相同，另加几个键，见 `examples/`。防火墙要放行所开放模式对应的端口：h2 是 TCP，h3 是 UDP。

- 需要管理员或 root 权限。Windows 还要把 [wintun.dll](https://www.wintun.net/) 放在程序同目录。
- 两端都要运行本程序，官方 WireGuard 客户端不认识这些端点。
- 隧道 MTU 默认 1280。QUIC 数据报不能分片，调大后整包可能在 h3 上被丢弃。
- 会自动为 AllowedIPs 添加路由，但会跳过包含服务器地址的网段（例如 `0.0.0.0/0`），否则会形成路由环路。**所以目前不支持全局代理。**
- 服务端不会设置 IP 转发或 NAT。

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
- `internal/netem/`：基于 gVisor 的限速、延迟、丢包链路模拟。

## 实测

模拟链路 50 Mbit/s、RTT 40 ms、缓冲 1 个 RTT，隧道 MTU 1280，单条 TCP 流，5 次的中位数。
延迟是隧道内 100 包/秒 UDP 流在空闲时的单向 p99（链路本身 20 ms）。

| 随机丢包 | 原生 UDP | h3 | h2 | h3 延迟 p99 | h2 延迟 p99 |
|---|---|---|---|---|---|
| 0% | 41.5 | 41.2 | 37.0 | 21 ms | 21 ms |
| 0.1% | 14.9 | 11.2 | 7.8 | 21 ms | 21 ms |
| 1% | 4.5 | 2.9 | 1.4 | 21 ms | 90 ms |
| 3% | 2.4 | 1.5 | 0.6 | 21 ms | 1043 ms |

吞吐单位 Mbit/s。丢包时 h3 低于原生 UDP，可能是因为 QUIC 对数据报也做拥塞控制，与隧道内的 TCP 叠加。

上表用 2025 年 5 月的 gVisor 测得，现在的版本重现不出来：新版 gVisor 的 TCP 发送更激进，会塞满隧道的发送队列。
用它测 h2，丢包 1% 时满载延迟 p50 从约 30 ms 升到约 1.4 秒，吞吐从约 1.6 升到约 2.8 Mbit/s；无丢包时，内层 TCP 流偶尔停转，但同一隧道里的其他流量正常。
只换回旧版 gVisor 就恢复原样，所以变化来自模拟用的 TCP，不是传输层。真实系统的 TCP 更接近哪一种，没有验证。

局限：外层和内层 TCP 都是 gVisor 协议栈，绝对值不能外推到真实系统，只看相对趋势。开启 gVisor 的 RACK（`-rack`）时，早期测试中隧道偶尔停转，关闭后没再出现；怀疑是 gVisor 的问题，未定位到根因。

### 回环极限

`go run ./cmd/bench -loopback -seeds 5 -t 500ms`，Ryzen 9 7845HX（12 核 24 线程），Windows 11，平衡电源计划。
两端在同一进程、共用 CPU；网卡用内存模拟，不含系统 TUN 驱动和内核协议栈的开销。各协议交替测 5 次取中位数。

| 含 WireGuard 加密，1280 字节包 | 原生 UDP | h3 | h2 | wss |
|---|---|---|---|---|
| 1 个客户端（Mbit/s） | 537 | 478 | 2085 | 1996 |
| 4 个客户端 | 2042 | 1650 | 5998 | 7342 |
| 16 个客户端 | 4043 | 2316 | 7204 | 7411 |
| 1 个客户端，64 字节包（千包/秒） | 53 | 235 | 458 | 475 |
| 1 个客户端占用的 CPU 核数，两端合计 | 2.7 | 5.0 | 5.2 | 3.4 |
| 传输层空载往返 p50 / p99（µs） | 48 / 139 | 116 / 228 | 89 / 194 | 70 / 172 |

- 瓶颈是发送系统调用。原生 UDP 和 h3 在 Windows 上每个 UDP 包调用一次，h3 只有小包能几个合装进一个；h2 和 wss 把已在排队的包合成一次写出（最多 32 个包或一个 TLS 记录），所以快得多。队列里只有一个包时立即发出，不会等待凑批。
- 这只说明 CPU 开销。真实网络有丢包时 h3 仍然更快，见上表。
- 合并的代价：在上面的 50 Mbit/s 无丢包链路上，h2 满载时的单向延迟 p99 比不合并时高，多数对比中从约 50–85 ms 升到约 110–150 ms；吞吐和空载延迟没有明显变化。原因未证实。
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
