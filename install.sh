#!/bin/sh
# wsguard 安装脚本（Linux）：下载源码，编译，安装，删除源码和编译工具，再交互式生成配置。
#
#   curl -fsSL https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.sh | sudo sh
#
# 选项见 --help。下载的一切都放在一个临时目录里，无论成功、失败还是中断都会删除。
set -eu

repo=K4NAgod/wsguard
tmp=''

usage() {
	cat <<'EOF'
用法: install.sh [选项]
  --dir 目录         程序的安装目录（root 默认 /usr/local/bin，其他用户默认 ~/.local/bin）
  --config-dir 目录  配置目录（root 默认 /etc/wsguard，其他用户默认 ~/.config/wsguard）
  --ref 版本         要编译的分支、标签或提交（默认 main）
  --no-config        只安装程序，不进行配置
  -y, --yes          不提问，全部用默认值，也不进行配置
  -h, --help         显示本说明
环境变量: GOPROXY、GOSUMDB、HTTPS_PROXY 照常生效；TMPDIR 指定临时目录的位置。
EOF
}

say() { printf '%s\n' "$*" >&2; }
step() { printf '\n==> %s\n' "$*" >&2; }
die() { printf '\n错误: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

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
	IFS= read -r reply </dev/tty || reply=''
	printf '%s\n' "${reply:-$2}"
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

build() {
	set -- -trimpath -ldflags='-s -w'
	# 内存很小的机器上逐个编译，以免内存耗尽。
	if [ "$(awk '/^(MemAvailable|SwapFree):/ { n += $2 } END { print int(n / 1024) }' /proc/meminfo)" -lt 1500 ]; then
		say '内存较小，改为逐个编译，会比较慢。'
		set -- "$@" -p=1
	fi

	step "下载源码（$ref）"
	if fetch "https://github.com/$repo/archive/$ref.tar.gz" "$tmp/src.tgz"; then
		mkdir "$tmp/src"
		tar -xzf "$tmp/src.tgz" -C "$tmp/src" --strip-components=1
		step '编译（可能需要几分钟）'
		(cd "$tmp/src" && "$go" build "$@" -o "$tmp/wsguard" ./cmd/wsguard) || die '编译失败。'
	else
		say '无法从 GitHub 下载，改从 Go 模块代理获取。'
		step '编译（可能需要几分钟）'
		(cd "$tmp" && "$go" install "$@" "github.com/$repo/cmd/wsguard@$ref") || die '获取源码或编译失败。'
		# 交叉编译时，Go 会多加一层目录。
		mv "$(find "$tmp/gopath/bin" -type f -name wsguard)" "$tmp/wsguard"
	fi
	"$tmp/wsguard" 2>&1 | grep -q '^usage:' || die '编译出的程序无法运行。'
}

main() {
	bindir='' confdir='' ref=main config=1 yes=0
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
		-y | --yes) yes=1 config=0 ;;
		-h | --help) usage; exit 0 ;;
		*) usage >&2; die "未知选项：$1" ;;
		esac
		shift
	done
	interactive=0
	if [ $yes = 0 ] && (: </dev/tty >/dev/tty) 2>/dev/null; then
		interactive=1
	fi

	trap cleanup EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM

	detect_system
	if [ "$(id -u)" = 0 ]; then
		defbin=/usr/local/bin defconf=/etc/wsguard
	else
		[ -n "${HOME:-}" ] || die '没有设置 HOME。'
		defbin=$HOME/.local/bin defconf=${XDG_CONFIG_HOME:-$HOME/.config}/wsguard
	fi
	[ -n "$bindir" ] || bindir=$(ask '程序安装到' "$defbin")
	mkdir -p "$bindir" && [ -w "$bindir" ] || die "不能写入 $bindir。请用 root 运行，或用 --dir 换一个目录。"
	bindir=$(cd "$bindir" && pwd)

	make_tmp
	find_go
	setup_go
	build

	# 先写到旁边再改名，这样正在运行的旧版本也能替换。
	cp "$tmp/wsguard" "$bindir/.wsguard.new"
	chmod 755 "$bindir/.wsguard.new"
	mv -f "$bindir/.wsguard.new" "$bindir/wsguard"
	step '删除源码和编译工具'
	cleanup
	say "已安装 $bindir/wsguard"

	case :$PATH: in
	*:"$bindir":*) ;;
	*) say "注意：$bindir 不在 PATH 中，运行时要写完整路径。" ;;
	esac
	have ip || say '注意：运行时需要 ip 命令，请安装 iproute2。'
	[ -c /dev/net/tun ] || say '注意：没有 /dev/net/tun，隧道无法启动。可尝试 modprobe tun；容器需要由宿主机开放该设备。'

	if [ $config = 0 ] || [ $interactive = 0 ]; then
		say "生成配置：$bindir/wsguard init -dir ${confdir:-$defconf}"
		return
	fi
	step '配置'
	[ -n "$confdir" ] || confdir=$(ask '配置保存到' "$defconf")
	for f in "$confdir"/*.conf; do
		[ -e "$f" ] || continue
		case $(ask "$confdir 中已有配置，要重新配置吗 (y/N)" n) in
		[Yy]*) break ;;
		*) say '保留现有配置。'; return ;;
		esac
	done
	"$bindir/wsguard" init -dir "$confdir" </dev/tty || die "配置没有完成。稍后可运行：$bindir/wsguard init -dir $confdir"
}

main "$@"
