#!/bin/sh
# Reproducible rootless builder for the ephemeral x86_64 KVM MicroVM guest
# initramfs (`initramfs.cpio.gz`) and kernel metadata for `luci-rs-terminal-vm`
# (`cloud-hypervisor` with `console=hvc0 ro quiet panic=-1`).
#
# Modes:
#   1. Default (online): downloads the official Alpine Linux x86_64 minirootfs,
#      checked against the SHA-256 pinned below, and diagnostic packages
#      (iproute2, mtr, bind-tools, curl, openssh-client, tcpdump). The packages
#      come over HTTPS from the Alpine mirror and are not checked further.
#   2. --rootfs-tarball <path>: uses a pre-downloaded Alpine minirootfs tarball
#      (offline/reproducible builds).
#   3. --minimal-host-busybox: builds a tiny smoke-test initramfs from a static
#      local busybox binary (zero network required, ideal for CI/local smoke tests).
#
# Output:
#   <out_dir>/initramfs.cpio.gz
#   <out_dir>/SHA256SUMS

set -eu

fail() {
	echo "error: $*" >&2
	exit 1
}

ALPINE_SERIES="v3.21"
ALPINE_VERSION="3.21.3"
# As published by Alpine; change it together with the version.
MINIROOTFS_SHA256="1a694899e406ce55d32334c47ac0b2efb6c06d7e878102d1840892ad44cd5239"
ALPINE_MIRROR="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
MINIROOTFS_NAME="alpine-minirootfs-${ALPINE_VERSION}-x86_64.tar.gz"
MINIROOTFS_URL="${ALPINE_MIRROR}/${ALPINE_SERIES}/releases/x86_64/${MINIROOTFS_NAME}"

OUT_DIR="./dist/vm-image"
ROOTFS_TARBALL=""
GUEST_IP="10.250.250.2/30"
GUEST_GW="10.250.250.1"
GUEST_DNS="1.1.1.1"
WITH_EXTRA_TOOLS=1
MINIMAL_HOST_BUSYBOX=0
BUSYBOX_BIN=""

usage() {
	cat <<EOF
Usage: $0 [options]

Options:
  --out-dir <dir>              Output directory (default: ./dist/vm-image)
  --rootfs-tarball <tar.gz>    Use local Alpine x86_64 minirootfs tarball
  --minimal-host-busybox [bin] Build offline smoke initramfs from a local busybox
  --no-extra-tools             Keep base Alpine minirootfs only (no apk tool install)
  --guest-ip <cidr>            Guest IPv4 CIDR on virtio-net (default: 10.250.250.2/30)
  --guest-gw <ip>              Guest default gateway (default: 10.250.250.1)
  --guest-dns <ip>             Guest DNS resolver (default: 1.1.1.1)
  -h, --help                   Show this help
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--out-dir)
			OUT_DIR="${2:?missing value for --out-dir}"
			shift 2
			;;
		--rootfs-tarball)
			ROOTFS_TARBALL="${2:?missing value for --rootfs-tarball}"
			shift 2
			;;
		--minimal-host-busybox)
			MINIMAL_HOST_BUSYBOX=1
			if [ "$#" -ge 2 ] && [ "${2#-}" = "$2" ]; then
				BUSYBOX_BIN="$2"
				shift 2
			else
				shift
			fi
			;;
		--no-extra-tools)
			WITH_EXTRA_TOOLS=0
			shift
			;;
		--guest-ip)
			GUEST_IP="${2:?missing value for --guest-ip}"
			shift 2
			;;
		--guest-gw)
			GUEST_GW="${2:?missing value for --guest-gw}"
			shift 2
			;;
		--guest-dns)
			GUEST_DNS="${2:?missing value for --guest-dns}"
			shift 2
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "error: unknown option '$1'" >&2
			usage >&2
			exit 2
			;;
	esac
done

for tool in cpio gzip tar sha256sum; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "error: required tool '$tool' not found in PATH" >&2
		exit 1
	fi
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/luci-rs-term-vm-img.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT INT TERM

ROOTFS="$WORK_DIR/rootfs"
mkdir -p "$ROOTFS" "$OUT_DIR"

if [ "$MINIMAL_HOST_BUSYBOX" -eq 1 ]; then
	if [ -z "$BUSYBOX_BIN" ]; then
		BUSYBOX_BIN="$(command -v busybox 2>/dev/null || true)"
	fi
	if [ -z "$BUSYBOX_BIN" ] || [ ! -x "$BUSYBOX_BIN" ]; then
		echo "error: busybox binary not found (pass --minimal-host-busybox /path/to/busybox)" >&2
		exit 1
	fi
	mkdir -p "$ROOTFS/bin" "$ROOTFS/sbin" "$ROOTFS/usr/bin" "$ROOTFS/usr/sbin" \
		"$ROOTFS/etc" "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev" "$ROOTFS/tmp" "$ROOTFS/home/diag"
	cp "$BUSYBOX_BIN" "$ROOTFS/bin/busybox"
	chmod 0755 "$ROOTFS/bin/busybox"
	for app in sh ash ls cat echo ip ping poweroff mount umount mkdir chmod setsid sleep ps id uname hostname; do
		ln -sf busybox "$ROOTFS/bin/$app"
	done
else
	if [ -z "$ROOTFS_TARBALL" ]; then
		command -v curl >/dev/null 2>&1 || fail "curl is required to download the Alpine minirootfs"
		ROOTFS_TARBALL="$WORK_DIR/$MINIROOTFS_NAME"
		echo "Downloading $MINIROOTFS_URL ..."
		curl -fsSL -o "$ROOTFS_TARBALL" "$MINIROOTFS_URL" || fail "cannot download $MINIROOTFS_URL"
		echo "$MINIROOTFS_SHA256  $ROOTFS_TARBALL" | sha256sum -c - \
			|| fail "$MINIROOTFS_NAME is not the archive this script was written for"
	fi

	# Extract rootfs without requiring root privileges (omit device nodes).
	tar -xzf "$ROOTFS_TARBALL" -C "$ROOTFS" --exclude='./dev/*' --no-same-owner \
		|| fail "cannot unpack $ROOTFS_TARBALL"

	# Download and unpack Alpine diagnostic packages into the initramfs without a
	# privileged chroot. An image without one of them is not built.
	if [ "$WITH_EXTRA_TOOLS" -eq 1 ]; then
		for tool in curl python3; do
			command -v "$tool" >/dev/null 2>&1 || fail "$tool is required (or use --no-extra-tools)"
		done
		echo "Fetching Alpine ${ALPINE_SERIES} package indexes for network diagnostic tools..."
		for repo in main community; do
			mkdir -p "$WORK_DIR/$repo"
			curl -fsSL -o "$WORK_DIR/$repo/APKINDEX.tar.gz" \
				"${ALPINE_MIRROR}/${ALPINE_SERIES}/$repo/x86_64/APKINDEX.tar.gz" \
				|| fail "cannot download the package index of $repo"
			tar -xzf "$WORK_DIR/$repo/APKINDEX.tar.gz" -C "$WORK_DIR/$repo" APKINDEX \
				|| fail "cannot unpack the package index of $repo"
		done
		python3 - "$WORK_DIR" "$WORK_DIR/pkg_urls.txt" "${ALPINE_MIRROR}/${ALPINE_SERIES}" <<'PY' || fail "cannot choose the packages"
import re
import sys

work_dir, out_path, base_url = sys.argv[1], sys.argv[2], sys.argv[3]
# What these need comes along: a library left out is noticed only in the VM.
TOOLS = ["iproute2-minimal", "iproute2-ss", "mtr", "curl", "ca-certificates-bundle",
         "openssh-client-default", "bind-tools", "tcpdump"]
# The minirootfs has these, with the links that only apk would make.
IN_ROOTFS = {"musl", "busybox", "busybox-binsh", "alpine-baselayout", "alpine-baselayout-data"}

packages = {}   # name: (repository, version, names it depends on)
providers = {}  # a name, a library or a command: the package that has it
for repo in ("main", "community"):
    with open(f"{work_dir}/{repo}/APKINDEX", encoding="utf-8", errors="replace") as fh:
        for block in fh.read().split("\n\n"):
            field = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
            if "P" not in field or field["P"] in packages:
                continue
            bare = lambda key: [re.split("[<>=~]", w)[0] for w in field.get(key, "").split()]
            packages[field["P"]] = (repo, field["V"], bare("D"))
            for name in bare("p"):
                providers.setdefault(name, field["P"])

chosen, missing, todo = set(), set(), list(TOOLS)
while todo:
    want = todo.pop()
    name = want if want in packages else providers.get(want)
    if want.startswith("!") or name in IN_ROOTFS or name in chosen:
        continue
    if name is None:
        missing.add(want)
        continue
    chosen.add(name)
    todo += packages[name][2]
if missing:
    sys.exit("not in the package index: " + ", ".join(sorted(missing)))
with open(out_path, "w", encoding="utf-8") as out:
    for name in sorted(chosen):
        repo, version, _ = packages[name]
        out.write(f"{base_url}/{repo}/x86_64/{name}-{version}.apk\n")
PY
		while IFS= read -r pkg_url; do
			pkg_file="$WORK_DIR/$(basename "$pkg_url")"
			curl -fsSL -o "$pkg_file" "$pkg_url" || fail "cannot download $pkg_url"
			# Alpine .apk files are concatenated gzip streams; extract data payload safely.
			tar -xzf "$pkg_file" -C "$ROOTFS" --warning=no-unknown-keyword \
				--exclude='.PKGINFO' --exclude='.SIGN*' --exclude='.pre-*' --exclude='.post-*' \
				--no-same-owner || fail "cannot unpack $(basename "$pkg_file")"
		done < "$WORK_DIR/pkg_urls.txt"
	fi
fi

mkdir -p "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev" "$ROOTFS/dev/pts" \
	"$ROOTFS/tmp" "$ROOTFS/run" "$ROOTFS/etc" "$ROOTFS/home/diag"

# Minimal locked-down /etc files inside the ephemeral MicroVM guest.
cat > "$ROOTFS/etc/hostname" <<'EOF'
luci-rs-vm
EOF

cat > "$ROOTFS/etc/hosts" <<'EOF'
127.0.0.1 localhost luci-rs-vm
::1       localhost ip6-localhost
EOF

cat > "$ROOTFS/etc/resolv.conf" <<EOF
nameserver ${GUEST_DNS}
EOF

cat > "$ROOTFS/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
diag:x:1000:1000:Diagnostics Sandbox:/home/diag:/bin/sh
EOF

cat > "$ROOTFS/etc/group" <<'EOF'
root:x:0:
diag:x:1000:
EOF

cat > "$ROOTFS/etc/profile" <<'EOF'
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export TERM="${TERM:-xterm-256color}"
export PS1='[microvm:\w]\$ '
EOF

# Hardened PID 1 /init for cloud-hypervisor virtio-console (console=hvc0).
cat > "$ROOTFS/init" <<EOF
#!/bin/sh
set -u

export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export TERM="xterm-256color"

mount -t proc -o hidepid=2 proc /proc 2>/dev/null || mount -t proc proc /proc
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs -o noexec,nosuid,nodev,size=32m tmpfs /tmp 2>/dev/null || true
mount -t tmpfs -o noexec,nosuid,nodev,size=8m tmpfs /run 2>/dev/null || true

hostname -F /etc/hostname 2>/dev/null || hostname luci-rs-vm 2>/dev/null || true

# Bring up loopback and isolated virtio-net interface when attached.
ip link set lo up 2>/dev/null || true
if [ -d /sys/class/net/eth0 ]; then
	ip addr add "${GUEST_IP}" dev eth0 2>/dev/null || true
	ip link set eth0 up 2>/dev/null || true
	ip route add default via "${GUEST_GW}" dev eth0 2>/dev/null || true
fi

CONSOLE="/dev/hvc0"
[ -c "\$CONSOLE" ] || CONSOLE="/dev/console"

printf '\n=== luci-rs-terminal Ephemeral KVM MicroVM Sandbox ===\n' > "\$CONSOLE"
printf 'Network: %s via %s (nftables isolated; destroyed on exit)\n\n' "${GUEST_IP}" "${GUEST_GW}" > "\$CONSOLE"

export HOME="/home/diag"
cd /home/diag 2>/dev/null || cd /tmp

# Run interactive shell attached to virtio-console with proper job control,
# then power off the ephemeral VM immediately when the shell exits.
if command -v su >/dev/null 2>&1; then
	setsid -c su -s /bin/sh diag < "\$CONSOLE" > "\$CONSOLE" 2>&1 || true
else
	setsid -c /bin/sh -l < "\$CONSOLE" > "\$CONSOLE" 2>&1 || true
fi

sync 2>/dev/null || true
poweroff -f 2>/dev/null || exit 0
EOF
chmod 0755 "$ROOTFS/init"

# A program that /init calls and the image does not have means a VM that prints
# its banner and switches itself off.
for tool in sh mount mkdir hostname ip setsid poweroff; do
	found=0
	for dir in bin sbin usr/bin usr/sbin; do
		if [ -e "$ROOTFS/$dir/$tool" ] || [ -L "$ROOTFS/$dir/$tool" ]; then
			found=1
		fi
	done
	[ "$found" -eq 1 ] || fail "the image has no $tool"
done

OUT_INITRAMFS="$(cd "$OUT_DIR" && pwd)/initramfs.cpio.gz"
(
	cd "$ROOTFS"
	find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --owner=0:0 2>/dev/null | gzip -9n > "$OUT_INITRAMFS"
)

(
	cd "$OUT_DIR"
	sha256sum initramfs.cpio.gz > SHA256SUMS
)

ls -lh "$OUT_INITRAMFS"
cat "$OUT_DIR/SHA256SUMS"
