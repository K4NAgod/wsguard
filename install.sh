#!/bin/sh
saved_dir='' saved_confdir=''
# 上面一行由安装过程改写，必须保持在第二行。
#
# wsguard 安装和管理脚本（Linux）
#
#   curl -fsSL https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.sh | sudo sh
#
# 首次运行时下载源码、编译、安装、配置并注册系统服务；已安装时进入管理菜单。
# 选项见 --help。编译所需的一切都放在一个临时目录里，无论成功、失败还是中断都会删除。
set -eu

repo=K4NAgod/wsguard
log=/var/log/wsguard.log # 只用于没有日志系统的 OpenRC 和 SysV
tmp=''

usage() {
	cat <<'EOF'
用法: install.sh [命令] [选项]
不带命令时，未安装则安装，已安装则打开菜单。

命令:
  install            安装；已安装时等同于 update
  update             更新到最新版本，服务会自动重启，新版本无法启动时自动恢复旧版本
  config             修改配置；还没有配置时生成
  service            注册系统服务并开机启动，或更换服务使用的配置
  start | stop | restart | status
                     控制服务，查看状态和日志
  uninstall          卸载
选项:
  --dir 目录         程序的安装目录（root 默认 /usr/local/bin，其他用户默认 ~/.local/bin）
  --config-dir 目录  配置目录（root 默认 /etc/wsguard，其他用户默认 ~/.config/wsguard）
  --ref 版本         要编译的分支、标签或提交（默认 main）
  --force            已是最新版时也重新编译
  --no-config        安装后不进行配置，也不注册服务
  --purge            卸载时连同配置和密钥一起删除
  -y, --yes          不提问，全部用默认值
  -h, --help         显示本说明
环境变量: GOPROXY、GOSUMDB、HTTPS_PROXY 照常生效；TMPDIR 指定临时目录的位置。
EOF
}

say() { printf '%s\n' "$*" >&2; }
step() { printf '\n==> %s\n' "$*" >&2; }
die() { printf '\n错误: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
is_root() { [ "$(id -u)" = 0 ]; }

cleanup() {
	if [ -n "$tmp" ]; then
		chmod -R u+w -- "$tmp" 2>/dev/null || : # Go 工具链的目录是只读的
		rm -rf -- "$tmp" || say "未能完全删除临时目录，请手动删除：$tmp"
		tmp=''
	fi
}

# ask 问题 默认值：从终端读取回答；脚本本身可能来自标准输入。
ask() {
	if [ "$interactive" = 0 ]; then
		printf '%s\n' "$2"
		return
	fi
	printf '%s [%s]: ' "$1" "$2" >/dev/tty
	# 不用 read：BusyBox 的 read 先用 poll 等待输入，而 "curl | sudo sh" 时 sudo 要等到
	# 程序真正读终端才开始转发按键，两边会一直互相等待。
	# 末尾附上 x 和 dd 的状态，用来区分直接按回车和没有读到任何输入。
	reply=$(dd bs=4096 count=1 </dev/tty 2>/dev/null; printf 'x%s' $?)
	case $reply in
	x[0-9] | x[0-9][0-9] | x[0-9][0-9][0-9]) die "没有从终端读到输入（状态 ${reply#x}）。" ;;
	esac
	reply=$(printf %s "${reply%x*}")
	printf '%s\n' "${reply:-$2}"
}

# yes 问题 y|n：第二个参数是默认值。
yes() {
	case $(ask "$1 (y/n)" "$2") in
	[Yy]*) return 0 ;;
	*) return 1 ;;
	esac
}

# fetch 网址 文件 [秒]：连接超时默认 15 秒。
fetch() {
	if have curl; then
		curl -fsSL --connect-timeout "${3:-15}" --speed-limit 1024 --speed-time 30 -o "$2" "$1"
	else
		wget -q -T "${3:-30}" -O "$2" "$1"
	fi
}

sha256() {
	if have sha256sum; then
		sha256sum "$1" | cut -d' ' -f1
	elif have shasum; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		openssl dgst -sha256 "$1" | sed 's/.* //'
	fi
}

detect_system() {
	case $(uname -s) in
	Linux) ;;
	Darwin) die 'wsguard 目前只能在 Linux 和 Windows 上配置网卡，不支持 macOS。' ;;
	MINGW* | MSYS* | CYGWIN*) die 'Windows 请改用 install.ps1。' ;;
	*) die "不支持的系统：$(uname -s)" ;;
	esac
	goarm='' godist=''
	case $(uname -m) in
	x86_64 | amd64) goarch=amd64 ;;
	aarch64 | arm64) goarch=arm64 ;;
	armv7* | armv8l) goarch=arm goarm=7 godist=armv6l ;;
	armv6*) goarch=arm goarm=6 godist=armv6l ;;
	i?86) goarch=386 ;;
	riscv64 | ppc64le | s390x) goarch=$(uname -m) ;;
	loongarch64) goarch=loong64 ;;
	*) die "不支持的处理器：$(uname -m)" ;;
	esac
	godist=linux-${godist:-$goarch}

	have curl || have wget || die '需要 curl 或 wget。'
	for c in tar gzip awk sed mktemp; do
		have "$c" || die "缺少命令 $c。"
	done
	have sha256sum || have shasum || have openssl || die '需要 sha256sum、shasum 或 openssl 来校验下载的文件。'
	name=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d \" || :)
	say "系统：${name:-Linux}，$goarch"
}

# 选一个可写、能执行程序、空间足够的位置；不少系统的 /tmp 是很小的内存盘或禁止执行。
make_tmp() {
	need=$((1500 * 1024)) # KiB
	for d in "${TMPDIR:-/tmp}" /tmp /var/tmp "${HOME:-/root}"; do
		[ -d "$d" ] && [ -w "$d" ] || continue
		free=$(df -Pk "$d" 2>/dev/null | awk 'NR == 2 { print $4 }')
		[ "${free:-0}" -ge "$need" ] || continue
		tmp=$(mktemp -d "$d/wsguard-build.XXXXXX") || { tmp=''; continue; }
		printf '#!/bin/sh\n' >"$tmp/test" && chmod 700 "$tmp/test"
		if "$tmp/test" 2>/dev/null; then
			return
		fi
		cleanup
	done
	die '找不到合适的临时目录：需要可执行且有 1.5 GB 空闲。可用 TMPDIR 指定。'
}

# 在临时目录里查询，以免当前目录的 go.mod 让 Go 去下载别的版本。
go_env() { (cd "$tmp" && GOTOOLCHAIN=local "$go" env "$1" 2>/dev/null) || :; }

# 已有的 Go 只要不低于 1.21，就能自动取得项目要求的版本，而且会放进临时目录。
find_go() {
	# 从第一次运行 go 起，它的统计信息就只写到临时目录；用户的 Go 设置仍从原处读取。
	export GOENV="${GOENV:-${XDG_CONFIG_HOME:-${HOME:-/root}/.config}/go/env}"
	export XDG_CONFIG_HOME="$tmp/config"
	mkdir -p "$tmp/config/go/telemetry"
	echo off >"$tmp/config/go/telemetry/mode"
	for go in "$(command -v go || :)" /usr/local/go/bin/go; do
		[ -x "$go" ] || continue
		v=$(go_env GOVERSION | sed -n 's/^go1\.\([0-9]*\).*/\1/p')
		if [ "${v:-0}" -ge 21 ]; then
			say "使用已有的 Go：$go（1.$v）"
			return
		fi
	done

	step '下载 Go 编译器（仅用于本次编译）'
	for site in https://go.dev/dl https://golang.google.cn/dl; do
		fetch "$site/?mode=json" "$tmp/go.json" 10 || continue
		# 第一个匹配的文件属于最新的稳定版，它的 sha256 在文件名之后。
		file=$(awk -F'"' -v s=".$godist.tar.gz" '$2 == "filename" && index($4, s) { f = $4 } $2 == "sha256" && f { print f, $4; exit }' "$tmp/go.json")
		[ -n "$file" ] || die "Go 官方没有提供 $godist 的编译器，请先自行安装 Go。"
		sum=${file#* } file=${file% *}
		say "$site/$file"
		fetch "$site/$file" "$tmp/go.tgz" || continue
		[ "$(sha256 "$tmp/go.tgz")" = "$sum" ] || die "$file 的校验值不符。"
		tar -xzf "$tmp/go.tgz" -C "$tmp"
		rm -f "$tmp/go.tgz"
		go=$tmp/go/bin/go
		return
	done
	die '无法下载 Go。请检查网络，或先自行安装 Go 1.21 以上版本。'
}

# 让 Go 只在临时目录里写文件，并且不受用户的 Go 设置影响。
setup_go() {
	proxy=${GOPROXY:-$(go_env GOPROXY)}
	sumdb=${GOSUMDB:-$(go_env GOSUMDB)}
	if [ "${proxy:-https://proxy.golang.org,direct}" = https://proxy.golang.org,direct ]; then
		proxy=https://proxy.golang.org,direct
		if ! fetch https://proxy.golang.org/golang.org/x/net/@v/list "$tmp/probe" 6 2>/dev/null; then
			proxy=https://goproxy.cn,direct
		fi
	fi
	say "Go 模块代理：$proxy"
	unset GOROOT GOBIN GOEXPERIMENT GO111MODULE
	export GOPROXY="$proxy" GOSUMDB="${sumdb:-sum.golang.org}" GOTOOLCHAIN=auto GOENV=off GOWORK=off
	export GOPATH="$tmp/gopath" GOMODCACHE="$tmp/mod" GOCACHE="$tmp/cache" GOTMPDIR="$tmp"
	export GOFLAGS=-modcacherw # 否则模块缓存是只读的，删不掉
	export CGO_ENABLED=0 GOOS=linux GOARCH="$goarch"
	[ -z "$goarm" ] || export GOARM="$goarm"
}

# 取得源码，并把版本号（提交的前 12 位）放进 $new；GitHub 不通时留空。
get_source() {
	step "下载源码（$ref）"
	src='' new=''
	if fetch "https://github.com/$repo/archive/$ref.tar.gz" "$tmp/src.tgz"; then
		src=$tmp/src
		mkdir "$src"
		tar -xzf "$tmp/src.tgz" -C "$src" --strip-components=1
		# GitHub 把提交号写在压缩包开头的注释里。
		new=$(gzip -dc "$tmp/src.tgz" 2>/dev/null | head -c 2048 | tr -d '\0' | LC_ALL=C sed -n 's/.*comment=\([0-9a-f]\{12\}\).*/\1/p' | head -n 1)
	fi
}

get_source_from_proxy() {
	say '无法从 GitHub 下载，改从 Go 模块代理获取。'
	(cd "$tmp" && "$go" mod download -json "github.com/$repo@$ref") >"$tmp/mod.json" || { cat "$tmp/mod.json" >&2; die '获取源码失败。'; }
	src=$(sed -n 's/^[[:space:]]*"Dir": "\(.*\)",*$/\1/p' "$tmp/mod.json")
	new=$(sed -n 's/^[[:space:]]*"Version": ".*-\([0-9a-f]\{12\}\)",*$/\1/p' "$tmp/mod.json")
	[ -d "$src" ] || die '获取源码失败。'
}

build() {
	set -- -trimpath -ldflags="-s -w -X main.version=${new:-$ref}"
	# 内存很小的机器上逐个编译，以免内存耗尽。
	if [ "$(awk '/^(MemAvailable|SwapFree):/ { n += $2 } END { print int(n / 1024) }' /proc/meminfo)" -lt 1500 ]; then
		say '内存较小，改为逐个编译，会比较慢。'
		set -- "$@" -p=1
	fi
	step '编译（可能需要几分钟）'
	(cd "$src" && "$go" build "$@" -o "$tmp/wsguard" ./cmd/wsguard) || die '编译失败。'
	"$tmp/wsguard" 2>&1 | grep -q '^usage:' || die '编译出的程序无法运行。'
}

installed() { [ -x "$bindir/wsguard" ]; }

# 旧版程序没有 version 命令，只会输出用法。
current_version() {
	v=$("$bindir/wsguard" version 2>/dev/null) && [ -n "$v" ] || v='未知（旧版）'
	printf '%s\n' "$v"
}

# 先写到旁边再改名，这样正在运行的旧版本也能替换。
put() {
	cp "$1" "$2.new"
	chmod 755 "$2.new"
	mv -f "$2.new" "$2"
}

quote() { printf "'"; printf %s "$1" | sed "s/'/'\\\\''/g"; printf "'"; }

# 把本脚本存成 wsguard-manage，并在第二行记住目录。
save_manager() {
	manager=$bindir/wsguard-manage
	{
		head -n 1 "$1"
		printf 'saved_dir=%s saved_confdir=%s\n' "$(quote "$bindir")" "$(quote "$confdir")"
		tail -n +3 "$1"
	} >"$manager.new"
	chmod 755 "$manager.new"
	mv -f "$manager.new" "$manager"
}

need_write() {
	mkdir -p "$bindir" 2>/dev/null && [ -w "$bindir" ] || die "不能写入 $bindir。请用 root 运行，或用 --dir 换一个目录。"
}

# 安装或更新程序本身。
install_program() {
	trap cleanup EXIT
	detect_system
	need_write
	bindir=$(cd "$bindir" && pwd)
	make_tmp
	get_source
	if installed && [ -n "$new" ] && [ "$new" = "$(current_version)" ] && [ "$force" = 0 ]; then
		say "已是最新版本（$new）。"
		if [ "$interactive" = 0 ] || ! yes '仍要重新编译吗（例如 Go 本身有安全更新时）' n; then
			cleanup
			return
		fi
	fi
	find_go
	setup_go
	[ -n "$src" ] || get_source_from_proxy
	build

	running=0
	if svc_installed && svc_running; then running=1; fi
	if installed; then cp "$bindir/wsguard" "$tmp/old"; fi
	put "$tmp/wsguard" "$bindir/wsguard"
	if [ $running = 1 ]; then
		step '重启服务'
		if ! svc_start restart; then
			put "$tmp/old" "$bindir/wsguard"
			svc_start restart || :
			die '新版本无法启动，已恢复旧版本。原因见上面的日志。'
		fi
	fi
	save_manager "$src/install.sh"
	step '删除源码和编译工具'
	cleanup
	say "已安装 $bindir/wsguard（版本 $(current_version)）"

	case :$PATH: in
	*:"$bindir":*) ;;
	*) say "注意：$bindir 不在 PATH 中，运行时要写完整路径。" ;;
	esac
	have ip || say '注意：运行时需要 ip 命令，请安装 iproute2。'
	# BusyBox 自带的 ip 不支持全局代理用到的策略路由选项。
	case $(readlink -f "$(command -v ip || :)" 2>/dev/null) in
	*busybox*) say '注意：使用全局代理需要完整的 ip 命令，请安装 iproute2（OpenWrt 为 ip-full）。' ;;
	esac
	have_tun || say "注意：隧道现在还无法启动。$no_tun"
}

no_tun='没有 /dev/net/tun，加载 tun 内核模块也没有成功。
  - 刚升级过内核：重启系统后再试。
  - 容器（LXC、OpenVZ、Docker）：需要由宿主机或服务商开放 TUN 设备。
  - OpenWrt：安装 kmod-tun。'

# 有些系统（如 Alpine）不会自动加载 tun 模块。
have_tun() {
	[ -c /dev/net/tun ] && return
	is_root && modprobe tun 2>/dev/null || return 1
	for i in 1 2 3; do
		[ -c /dev/net/tun ] && return
		sleep 1
	done
	return 1
}

has_conf() {
	for f in "$confdir"/*.conf; do
		[ -e "$f" ] && return 0
	done
	return 1
}

conf_sum() { cat "$confdir"/*.conf "$confdir"/*.pem 2>/dev/null | cksum; }

need_tool() {
	installed || die '还没有安装 wsguard。'
	"$bindir/wsguard" version >/dev/null 2>&1 || die '已安装的是旧版程序，请先更新。'
}

# do_config [new]：修改配置；没有配置或参数为 new 时重新生成。
do_config() {
	need_tool
	[ "$interactive" = 1 ] || die '配置需要在终端中进行。'
	if has_conf && [ ! -r "$confdir" ]; then die "不能读取 $confdir，请用 root 运行。"; fi
	before=$(conf_sum)
	if [ "${1:-}" = new ] || ! has_conf; then
		"$bindir/wsguard" init -dir "$confdir" </dev/tty || die "配置没有完成。稍后可运行：$manager config"
	else
		"$bindir/wsguard" config -dir "$confdir" </dev/tty || die '配置没有完成。'
	fi
	if [ "$before" != "$(conf_sum)" ] && svc_installed && is_root; then
		if yes '配置已改变，现在重启服务使它生效吗' y; then
			svc_start restart || die '服务没有正常运行，原因见上面的日志。'
		fi
	fi
}

# ---- 系统服务 ----
# 每种服务文件里都有一行 "# wsguard-config: 路径"，用来识别是本脚本写的，并记住配置。

detect_init() {
	init='' unit=/etc/init.d/wsguard
	if [ -d /run/systemd/system ]; then
		init=systemd unit=/etc/systemd/system/wsguard.service
	elif [ -x /sbin/procd ] && [ -f /etc/rc.common ]; then
		init=procd
	elif have openrc-run && have rc-service; then
		init=openrc
	elif [ -d /etc/init.d ] && { have update-rc.d || have chkconfig; }; then
		init=sysv
	fi
}

svc_conf() { sed -n 's/^# wsguard-config: //p' "$unit" 2>/dev/null || :; }
svc_installed() { [ -n "$init" ] && [ -n "$(svc_conf)" ]; }

svc_do() {
	case $init in
	systemd) systemctl "$1" wsguard ;;
	openrc) rc-service wsguard "$1" ;;
	*) "$unit" "$1" ;;
	esac
}

svc_running() {
	case $init in
	systemd) systemctl is-active --quiet wsguard ;;
	# 程序反复退出时 OpenRC 仍算它已启动，所以还要看进程。
	openrc) rc-service wsguard status >/dev/null 2>&1 && pidof wsguard >/dev/null ;;
	procd) ubus call service list '{"name":"wsguard"}' 2>/dev/null | grep -q '"running": true' ;;
	*) "$unit" status >/dev/null 2>&1 ;;
	esac
}

svc_log() {
	case $init in
	systemd) journalctl -u wsguard -n "$1" --no-pager 2>/dev/null || : ;;
	procd) logread -e wsguard 2>/dev/null | tail -n "$1" ;;
	*) tail -n "$1" "$log" 2>/dev/null || : ;;
	esac >&2
}

# svc_start start|restart：启动，并确认几秒后仍在运行。
svc_start() {
	have_tun || say "$no_tun"
	svc_do "$1" || { svc_log 15; return 1; }
	sleep 3
	svc_log 8
	svc_running || return 1
	say '服务正在运行。'
}

need_service() {
	is_root || die '控制系统服务需要 root。'
	svc_installed || die '还没有注册系统服务。'
}

write_unit() {
	case $init in
	systemd)
		cat <<EOF
# wsguard-config: $conf
[Unit]
Description=wsguard tunnel
Wants=network-online.target
After=network-online.target nss-lookup.target
StartLimitIntervalSec=0

[Service]
ExecStart=$bindir/wsguard up $conf
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
		;;
	openrc)
		cat <<EOF
#!/sbin/openrc-run
# wsguard-config: $conf
description="wsguard tunnel"
supervisor=supervise-daemon
command=$bindir/wsguard
command_args="up -log $log $conf"
respawn_delay=5
respawn_max=0

depend() {
	use net dns
	after firewall
}

start_pre() {
	[ -c /dev/net/tun ] || modprobe tun || :
}
EOF
		;;
	procd)
		cat <<EOF
#!/bin/sh /etc/rc.common
# wsguard-config: $conf
START=95
STOP=10
USE_PROCD=1

start_service() {
	procd_open_instance
	procd_set_param command $bindir/wsguard up $conf
	procd_set_param respawn 3600 5 0
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}
EOF
		;;
	sysv)
		cat <<EOF
#!/bin/sh
# wsguard-config: $conf
# chkconfig: 2345 95 10
# description: wsguard tunnel
### BEGIN INIT INFO
# Provides:          wsguard
# Required-Start:    \$network \$remote_fs
# Required-Stop:     \$network \$remote_fs
# Should-Start:      \$named
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: wsguard tunnel
### END INIT INFO
pidfile=/var/run/wsguard.pid

# alive 文件：其中的进程还在，而且是 wsguard。
alive() {
	pid=\$(cat "\$1" 2>/dev/null) && [ -n "\$pid" ] && grep -q wsguard "/proc/\$pid/cmdline" 2>/dev/null
}

start() {
	alive \$pidfile && return 0
	# 意外退出时，5 秒后重新启动。
	(
		trap '' HUP
		trap 'kill \$child 2>/dev/null; wait \$child; rm -f \$pidfile \$pidfile.child; exit 0' TERM
		while :; do
			$bindir/wsguard up -log $log $conf &
			child=\$!
			echo \$child >\$pidfile.child
			wait \$child
			rm -f \$pidfile.child
			sleep 5 &
			child=\$!
			wait \$child
		done
	) </dev/null >/dev/null 2>&1 &
	echo \$! >\$pidfile
}

stop() {
	alive \$pidfile || return 0
	kill "\$pid"
	for i in 1 2 3 4 5 6 7 8 9 10; do
		alive \$pidfile || return 0
		sleep 1
	done
	echo 'wsguard did not stop' >&2
	return 1
}

case "\$1" in
start) start ;;
stop) stop ;;
restart | force-reload) stop && start ;;
status) if alive \$pidfile.child; then echo running; else echo stopped; exit 3; fi ;;
*) echo "usage: \$0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
EOF
		;;
	esac
}

do_service() {
	is_root || die '注册系统服务需要 root。'
	installed || die '还没有安装 wsguard。'
	[ -n "$init" ] || die "没有找到支持的服务管理器（systemd、OpenRC、procd、SysV）。可手动运行：$bindir/wsguard up 配置文件"
	has_conf || die "$confdir 中没有配置，请先生成配置。"
	if [ -e "$unit" ] && ! svc_installed; then die "$unit 已存在，而且不是本脚本创建的，请先处理它。"; fi
	have_tun || die "$no_tun
解决后运行：$manager service"

	conf=$(svc_conf)
	for f in "$confdir"/client.conf "$confdir"/server.conf; do
		if [ -z "$conf" ] && [ -e "$f" ]; then conf=$f; fi
	done
	for f in "$confdir"/*.conf; do
		[ -n "$conf" ] || conf=$f
		say "  $f"
	done
	conf=$(ask '服务使用哪一个配置' "$conf")
	case $conf in
	/*) ;;
	*) conf=$confdir/$conf ;;
	esac
	[ -f "$conf" ] || die "没有这个文件：$conf"
	case $bindir$conf in
	*[!A-Za-z0-9/._+-]*) die '用作服务时，程序和配置的路径只能包含字母、数字和 / . _ + -' ;;
	esac

	step "注册系统服务（$init）"
	write_unit >"$unit.new"
	case $init in
	systemd) chmod 644 "$unit.new" ;;
	*) chmod 755 "$unit.new" ;;
	esac
	mv -f "$unit.new" "$unit"
	case $init in
	systemd)
		systemctl daemon-reload
		systemctl enable wsguard
		;;
	openrc) rc-update add wsguard default ;;
	procd) "$unit" enable ;;
	sysv) if have update-rc.d; then update-rc.d wsguard defaults; else chkconfig --add wsguard; fi ;;
	esac
	svc_start restart || die "服务没有正常运行，原因见上面的日志。改正后运行：$manager restart"
	say '已设为开机启动。'
}

remove_service() {
	step '停止并删除系统服务'
	svc_do stop || say '停止服务时出错，继续卸载。'
	case $init in
	systemd) systemctl disable wsguard || : ;;
	openrc) rc-update del wsguard default || : ;;
	procd) "$unit" disable || : ;;
	sysv) if have update-rc.d; then :; else chkconfig --del wsguard || :; fi ;;
	esac
	rm -f "$unit"
	case $init in
	systemd)
		systemctl daemon-reload
		systemctl reset-failed wsguard 2>/dev/null || :
		;;
	sysv) if have update-rc.d; then update-rc.d wsguard remove || :; fi ;;
	esac
	rm -f "$log" "$log.1"
}

do_uninstall() {
	installed || svc_installed || die '还没有安装 wsguard。'
	if svc_installed && ! is_root; then die '卸载系统服务需要 root。'; fi
	[ -w "$bindir" ] || die "不能写入 $bindir，请用 root 运行。"
	if [ "$interactive" = 1 ] && ! yes "确定卸载 wsguard 吗" n; then
		say '已取消。'
		return 1
	fi
	# 只处理像是 wsguard 自己的文件，配置目录可能是用户指定的公共目录。
	set --
	for f in "$confdir"/*.conf; do
		if [ -f "$f" ] && grep -q '^\[Interface\]' "$f"; then set -- "$@" "$f"; fi
	done
	for f in "$confdir/cert.pem" "$confdir/key.pem"; do
		if [ -f "$f" ]; then set -- "$@" "$f"; fi
	done
	if [ $# -gt 0 ] && [ "$purge" = 0 ] && [ "$interactive" = 1 ]; then
		say '配置和密钥：'
		printf '  %s\n' "$@" >&2
		if yes '也永久删除这些文件吗？密钥无法恢复' n; then purge=1; fi
	fi

	if svc_installed; then remove_service; fi
	rm -f "$bindir/wsguard" "$bindir/wsguard-manage"
	if [ "$purge" = 1 ]; then
		if [ $# -gt 0 ]; then rm -f -- "$@"; fi
		rmdir "$confdir" 2>/dev/null || [ ! -d "$confdir" ] || say "$confdir 中还有其他文件，没有删除。"
	elif [ $# -gt 0 ]; then
		say "配置保留在 $confdir"
	fi
	if ps w 2>/dev/null | grep -v grep | grep -q "$bindir/wsguard up"; then
		say '注意：还有手动启动的 wsguard 在运行，请自行停止。'
	fi
	say '已卸载。'
}

do_status() {
	installed || die '还没有安装 wsguard。'
	say "程序：$bindir/wsguard（版本 $(current_version)）"
	say "配置：$confdir"
	if ! svc_installed; then
		say '服务：未注册'
		return
	fi
	if svc_running; then s=运行中; else s=未运行; fi
	say "服务：$s（$init，$(svc_conf)）"
	say '最近的日志：'
	svc_log 20
}

do_install() {
	if ! installed; then
		bindir=$(ask '程序安装到' "$bindir")
	fi
	install_program
	[ $config = 1 ] || return 0
	if [ "$interactive" = 1 ] && ! has_conf; then
		step '配置'
		confdir=$(ask '配置保存到' "$confdir")
		save_manager "$manager"
		do_config
	fi
	if ! svc_installed && has_conf && is_root && [ -n "$init" ]; then
		if [ "$interactive" = 1 ] && yes '注册为系统服务并开机启动吗' y; then do_service; fi
	fi
	say ''
	say "以后运行 $manager 可更新、修改配置、控制服务或卸载。"
}

menu() {
	while :; do
		s=未注册
		if svc_installed; then
			if svc_running; then s=运行中; else s=未运行; fi
		fi
		cat >/dev/tty <<EOF

wsguard 管理    版本：$(current_version)    服务：$s
  1) 更新程序
  2) 修改配置
  3) 重新生成配置
  4) 注册系统服务，或更换它使用的配置
  5) 启动服务
  6) 停止服务
  7) 重启服务
  8) 状态和日志
  9) 卸载
  0) 退出
EOF
		choice=$(ask '选择' 0)
		# 在子进程里执行，出错时回到菜单；放在 if 或 || 里会让 set -e 失效。
		set +e
		(
			set -e
			case $choice in
			1) install_program ;;
			2) do_config ;;
			3) do_config new ;;
			4) do_service ;;
			5) need_service; svc_start start ;;
			6) need_service; svc_do stop ;;
			7) need_service; svc_start restart ;;
			8) do_status ;;
			9) do_uninstall ;;
			0) ;;
			*) say '请输入 0 到 9。' ;;
			esac
		)
		result=$?
		set -e
		case $choice$result in
		0* | 90) return ;; # 退出，或卸载成功
		esac
	done
}

main() {
	bindir=$saved_dir confdir=$saved_confdir
	command='' ref=main config=1 yes=0 force=0 purge=0
	while [ $# -gt 0 ]; do
		case $1 in
		--dir | --config-dir | --ref)
			[ $# -ge 2 ] && [ -n "$2" ] || die "$1 需要一个值。"
			case $1 in
			--dir) bindir=$2 ;;
			--config-dir) confdir=$2 ;;
			--ref) ref=$2 ;;
			esac
			shift
			;;
		--no-config) config=0 ;;
		--force) force=1 ;;
		--purge) purge=1 ;;
		-y | --yes) yes=1 ;;
		-h | --help) usage; exit 0 ;;
		install | update | config | service | start | stop | restart | status | uninstall)
			[ -z "$command" ] || die '只能指定一个命令。'
			command=$1
			;;
		*) usage >&2; die "未知选项：$1" ;;
		esac
		shift
	done
	interactive=0
	if [ $yes = 0 ] && (: </dev/tty >/dev/tty) 2>/dev/null; then
		interactive=1
	fi

	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM

	if is_root; then
		defbin=/usr/local/bin defconf=/etc/wsguard
	else
		[ -n "${HOME:-}" ] || die '没有设置 HOME。'
		defbin=$HOME/.local/bin defconf=${XDG_CONFIG_HOME:-$HOME/.config}/wsguard
	fi
	if [ -z "$bindir" ]; then
		bindir=$defbin
		# 已经装在别处时，用原来的位置。
		if ! installed && old=$(command -v wsguard); then bindir=$(dirname "$old"); fi
	fi
	[ -n "$confdir" ] || confdir=$defconf
	case $confdir in
	/*) ;;
	*) confdir=$PWD/$confdir ;;
	esac
	manager=$bindir/wsguard-manage
	detect_init

	if [ -z "$command" ] && installed && [ $interactive = 1 ]; then
		menu
		return
	fi
	case ${command:-install} in
	install) do_install ;;
	update)
		installed || die '还没有安装 wsguard。'
		install_program
		;;
	config) do_config ;;
	service) do_service ;;
	start | restart) need_service; svc_start "$command" || die '服务没有正常运行。' ;;
	stop) need_service; svc_do stop ;;
	status) do_status ;;
	uninstall) do_uninstall ;;
	esac
}

main "$@"
exit
