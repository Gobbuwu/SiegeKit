#!/usr/bin/env bash
# Reproducible multi-arch builder and offline sandbox smoke tester for SiegeKit's
# pinned hashcat + PoCL CPU OpenCL bundle (ADR 0006, ADR 0008, ADR 0024).
#
# Usage:
#   tools/hashcat-bundle/build.sh --arch amd64 --out /tmp/hashcat-bundles
#
# Builds PoCL 6.0 (MIT) + hashcat 8.1.0 (MIT) inside a digest-pinned Debian
# Bookworm image, bundles OpenCL ICD + lld linker + non-glibc shared libraries
# with fixed RPATH (zero LD_LIBRARY_PATH), verifies dual-pack tarball byte
# identity, and smoke-tests cracking inside locked-down python:3.13.17-slim
# (--network=none, --read-only, --cap-drop=ALL, --user=65532:65532,
# noexec /tmp and /dev/shm).
set -euo pipefail

ENGINE="${SIEGEKIT_ENGINE:-docker}"
ARCH=""
OUT_DIR=""

while [ "$#" -gt 0 ]; do
	case "$1" in
		--arch)
			ARCH="${2:-}"
			shift 2
			;;
		--out)
			OUT_DIR="${2:-}"
			shift 2
			;;
		*)
			echo "usage: $0 --arch <amd64|arm64> --out <dir>" >&2
			exit 2
			;;
	esac
done

case "$ARCH" in
	amd64|arm64) ;;
	*)
		echo "invalid --arch '$ARCH' (want amd64 or arm64)" >&2
		exit 2
		;;
esac

if [ -z "$OUT_DIR" ]; then
	echo "missing --out directory" >&2
	exit 2
fi

if [ "$ENGINE" != "docker" ] && [ "$ENGINE" != "podman" ]; then
	echo "SIEGEKIT_ENGINE must be docker or podman, got '$ENGINE'" >&2
	exit 2
fi

# Official multi-arch images pinned by digest (ADR 0008).
PYTHON_BUILD_IMAGE="docker.io/library/python@sha256:a3799099b64fd333f262768c7a64733f6e4edb7bc569813710a100214bdcf278" # 3.13.17-bookworm
PYTHON_RUN_IMAGE="docker.io/library/python@sha256:e32be0e55814a08977501ca863271d9bd02443710db8f2afaf8372e2c4508530"   # 3.13.17-slim-bookworm

HASHCAT_VERSION="8.1.0"
HASHCAT_URL="https://github.com/hashcat/hashcat/archive/refs/tags/v${HASHCAT_VERSION}.tar.gz"
HASHCAT_SRC_SHA256="4a7c93b3b6c8964e9dc8bc287c3e4e6fbc952251908fcef29aa415fecc5aa4f9"

POCL_VERSION="6.0"
POCL_URL="https://github.com/pocl/pocl/archive/refs/tags/v${POCL_VERSION}.tar.gz"
POCL_SRC_SHA256="de9710223fc1855f833dbbf42ea2681e06aa8ec0464f0201104dc80a74dfd1f2"

mkdir -p "$OUT_DIR"
OUT_ABS=$(cd "$OUT_DIR" && pwd)
WORK=$(mktemp -d)
podman_extra=()
if [ "$ENGINE" = "podman" ]; then
	podman_extra=(--read-only-tmpfs=false)
fi

cleanup() {
	if [ -d "$WORK/smoke/scratch" ]; then
		"$ENGINE" run --rm --platform "linux/${ARCH}" --pull=never \
			--network=none --read-only "${podman_extra[@]}" \
			--cap-drop=ALL --security-opt=no-new-privileges \
			--user=65532:65532 \
			-v "$WORK/smoke/scratch:/siegekit/scratch" \
			-v "$WORK/smoke/out:/out" \
			"$PYTHON_RUN_IMAGE" \
			rm -rf /siegekit/scratch/pocl-cache /out/cracked.txt /out/cracked-partial.txt /out/cracked-bcrypt.txt >/dev/null 2>&1 || true
	fi
	rm -rf "$WORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

pull_pinned() {
	local img=$1
	for wait_s in 1 2 4 0; do
		if "$ENGINE" pull --platform "linux/${ARCH}" -q "$img"; then
			return 0
		fi
		[ "$wait_s" -gt 0 ] && sleep "$wait_s"
	done
	echo "failed to pull $img (linux/${ARCH})" >&2
	exit 1
}

echo "=== Pulling pinned multi-arch images for linux/${ARCH} ==="
pull_pinned "$PYTHON_BUILD_IMAGE"
pull_pinned "$PYTHON_RUN_IMAGE"

echo "=== Downloading and verifying upstream source tarballs ==="
curl -fsSL "$HASHCAT_URL" -o "$WORK/hashcat-src.tar.gz"
echo "${HASHCAT_SRC_SHA256}  $WORK/hashcat-src.tar.gz" | sha256sum -c -
curl -fsSL "$POCL_URL" -o "$WORK/pocl-src.tar.gz"
echo "${POCL_SRC_SHA256}  $WORK/pocl-src.tar.gz" | sha256sum -c -

BUNDLE="hashcat-${HASHCAT_VERSION}-bundle-linux-${ARCH}.tar.gz"
echo "=== Building ${BUNDLE} ==="
mkdir -p "$WORK/in" "$WORK/out"
cp "$WORK/hashcat-src.tar.gz" "$WORK/in/hashcat-src.tar.gz"
cp "$WORK/pocl-src.tar.gz" "$WORK/in/pocl-src.tar.gz"
chmod -R a+rX "$WORK/in"
chmod 0777 "$WORK/out"

"$ENGINE" run --rm --platform "linux/${ARCH}" \
	-v "$WORK/in:/in:ro" \
	-v "$WORK/out:/out" \
	-e SOURCE_DATE_EPOCH=315532800 \
	-e LC_ALL=C \
	-e TZ=UTC \
	-e ARCH="$ARCH" \
	"$PYTHON_BUILD_IMAGE" \
	bash -euo pipefail -c '
		export DEBIAN_FRONTEND=noninteractive
		apt-get update -qq
		apt-get install -y -qq --no-install-recommends \
			build-essential cmake ninja-build pkg-config patchelf \
			ocl-icd-libopencl1 ocl-icd-opencl-dev opencl-headers \
			libhwloc-dev libhwloc15 llvm-15-dev libclang-15-dev \
			libclang-cpp15-dev clang-15 lld-15 \
			zlib1g-dev libzstd-dev libedit-dev libffi-dev libxml2-dev >/dev/null

		MULTIARCH=$(dpkg-architecture -qDEB_HOST_MULTIARCH)
		PREFIX=/siegekit/files/hashcat
		mkdir -p /build/pocl-src /build/pocl-build /build/hc-src "${PREFIX}/bin" "${PREFIX}/lib" "${PREFIX}/etc/OpenCL/vendors" "${PREFIX}/licenses"

		tar -xzf /in/pocl-src.tar.gz -C /build/pocl-src --strip-components=1
		tar -xzf /in/hashcat-src.tar.gz -C /build/hc-src --strip-components=1

		# Use lld inside the bundle so PoCL links CPU OpenCL kernels without requiring system gcc/ld in slim runtime images.
		cp -L /usr/lib/llvm-15/bin/lld "${PREFIX}/bin/ld.lld"
		chmod 0755 "${PREFIX}/bin/ld.lld"

		pocl_arch_flags=()
		if [ "$ARCH" = "amd64" ]; then
			pocl_arch_flags=(-DLLC_HOST_CPU=x86-64)
		else
			pocl_arch_flags=(-DLLC_HOST_CPU=generic -DKERNELLIB_HOST_CPU_VARIANTS=generic)
		fi

		cmake -G Ninja -S /build/pocl-src -B /build/pocl-build \
			-DCMAKE_BUILD_TYPE=Release \
			-DCMAKE_C_COMPILER=clang-15 \
			-DCMAKE_CXX_COMPILER=clang++-15 \
			-DCMAKE_INSTALL_PREFIX="${PREFIX}" \
			-DCMAKE_INSTALL_LIBDIR=lib \
			-DCMAKE_INSTALL_RPATH="${PREFIX}/lib" \
			-DCMAKE_C_FLAGS="-O2 -ffile-prefix-map=/build=. -ffile-prefix-map=/tmp=." \
			-DCMAKE_CXX_FLAGS="-O2 -ffile-prefix-map=/build=. -ffile-prefix-map=/tmp=." \
			-DCMAKE_EXE_LINKER_FLAGS="-Wl,--build-id=sha1" \
			-DCMAKE_SHARED_LINKER_FLAGS="-Wl,--build-id=sha1" \
			-DCMAKE_MODULE_LINKER_FLAGS="-Wl,--build-id=sha1" \
			-DWITH_LLVM_CONFIG=/usr/bin/llvm-config-15 \
			-DSTATIC_LLVM=OFF \
			-DENABLE_IPO=OFF \
			-DENABLE_ICD=ON \
			-DENABLE_RELOCATION=ON \
			-DENABLE_LOADABLE_DRIVERS=OFF \
			-DENABLE_POCLCC=OFF \
			-DENABLE_TESTS=OFF \
			-DENABLE_EXAMPLES=OFF \
			-DENABLE_HOST_CPU_DEVICES=ON \
			"${pocl_arch_flags[@]}" \
			-DPOCL_ICD_ABSOLUTE_PATH=ON \
			-DPOCL_INSTALL_ICD_VENDORDIR="${PREFIX}/etc/OpenCL/vendors" \
			-DEXTRA_HOST_LD_FLAGS="-fuse-ld=${PREFIX}/bin/ld.lld -L${PREFIX}/lib"
		cmake --build /build/pocl-build -j"$(nproc)"
		cmake --install /build/pocl-build

		# Build hashcat with SHARED=1, deterministic COMPTIME, portable CPU baseline, and deterministic module mtimes before cache generation.
		make -C /build/hc-src -j"$(nproc)" \
			PREFIX="${PREFIX}" \
			SHARED=1 \
			PRODUCTION=1 \
			ENABLE_BRAIN=0 \
			COMPTIME=315532800 \
			HAVE_MARCH_NATIVE=0 \
			HAVE_MCPU_NATIVE=0 \
			CFLAGS_EXTRA="-ffile-prefix-map=/build=. -ffile-prefix-map=/tmp=." \
			LFLAGS_EXTRA="-Wl,--build-id=sha1 -Wl,-rpath,${PREFIX}/lib"
		find /build/hc-src/modules /build/hc-src/bridges /build/hc-src/feeds -exec touch -h -d "@315532800" {} +
		LD_LIBRARY_PATH=/build/hc-src /build/hc-src/hashcat --module-cache-rebuild
		make -C /build/hc-src install \
			PREFIX="${PREFIX}" \
			SHARED=1 \
			PRODUCTION=1 \
			ENABLE_BRAIN=0 \
			COMPTIME=315532800 \
			HAVE_MARCH_NATIVE=0 \
			HAVE_MCPU_NATIVE=0 \
			CFLAGS_EXTRA="-ffile-prefix-map=/build=. -ffile-prefix-map=/tmp=." \
			LFLAGS_EXTRA="-Wl,--build-id=sha1 -Wl,-rpath,${PREFIX}/lib"

		# Copy ocl-icd OpenCL dispatcher and expose runtime libgcc objects as regular files (SiegeKit T5 unpacker refuses symlinks).
		cp -L "/usr/lib/${MULTIARCH}/libOpenCL.so.1" "${PREFIX}/lib/libOpenCL.so.1"
		cp -L "$(gcc -print-libgcc-file-name)" "${PREFIX}/lib/libgcc.a"
		cp -L "/lib/${MULTIARCH}/libgcc_s.so.1" "${PREFIX}/lib/libgcc_s.so.1"

		# Bundle non-glibc ELF shared library dependencies so no LD_LIBRARY_PATH is needed.
		copy_deps=1
		while [ "$copy_deps" -eq 1 ]; do
			copy_deps=0
			for bin in "${PREFIX}/bin/"* "${PREFIX}/lib/"*.so*; do
				[ -f "$bin" ] && [ ! -L "$bin" ] || continue
				while read -r path; do
					[ -n "$path" ] && [ -f "$path" ] || continue
					base=$(basename "$path")
					case "$base" in
						libc.so*|libm.so*|libdl.so*|libpthread.so*|librt.so*|libresolv.so*|libutil.so*|ld-linux*.so*)
							continue
							;;
					esac
					if [ ! -e "${PREFIX}/lib/${base}" ]; then
						cp -L "$path" "${PREFIX}/lib/${base}"
						copy_deps=1
					fi
				done < <(ldd "$bin" 2>/dev/null | awk "/=> \//{print \$3}" | sort -u)
			done
		done

		# Include clang-15 builtin OpenCL headers if present for PoCL kernel builds.
		CLANG_RES=$(clang-15 -print-resource-dir)
		if [ -d "${CLANG_RES}/include" ]; then
			mkdir -p "${PREFIX}/share/pocl/clang-include"
			cp -a "${CLANG_RES}/include/." "${PREFIX}/share/pocl/clang-include/"
		fi

		for bin in "${PREFIX}/bin/"* "${PREFIX}/lib/"*.so*; do
			[ -f "$bin" ] && [ ! -L "$bin" ] || continue
			if readelf -h "$bin" >/dev/null 2>&1; then
				patchelf --set-rpath "${PREFIX}/lib" "$bin"
			fi
		done

		# Remove all symlinks (internal/files Unpack only permits regular files and directories) and provide regular linker scripts for ld.lld.
		find "${PREFIX}" -type l -delete
		printf 'INPUT ( /lib/%s/libc.so.6 )\n' "${MULTIARCH}" > "${PREFIX}/lib/libc.so"
		printf 'INPUT ( /lib/%s/libm.so.6 )\n' "${MULTIARCH}" > "${PREFIX}/lib/libm.so"
		printf 'INPUT ( /siegekit/files/hashcat/lib/libgcc_s.so.1 )\n' > "${PREFIX}/lib/libgcc_s.so"

		# Record upstream license texts alongside the bundle.
		cp /build/hc-src/docs/license.txt "${PREFIX}/licenses/hashcat-MIT.txt"
		cp /build/pocl-src/LICENSE "${PREFIX}/licenses/pocl-MIT.txt"
		for pkg_lic in /usr/share/doc/ocl-icd-libopencl1/copyright /usr/share/doc/libhwloc15/copyright /usr/share/doc/libllvm15/copyright; do
			if [ -f "$pkg_lic" ]; then
				name=$(basename "$(dirname "$pkg_lic")")
				cp "$pkg_lic" "${PREFIX}/licenses/${name}-copyright.txt"
			fi
		done

		rm -rf "${PREFIX}/lib/pkgconfig" "${PREFIX}/lib/cmake" "${PREFIX}/include" "${PREFIX}/share/doc" "${PREFIX}/share/man" "${PREFIX}/share/hashcat/module_options.so.cache"
		find "${PREFIX}" -type d -exec chmod 0755 {} +
		find "${PREFIX}" -type f ! -perm /111 -exec chmod 0644 {} +
		find "${PREFIX}" -exec touch -h -d "@315532800" {} +

		tar --sort=name --mtime="@315532800" --owner=0 --group=0 --numeric-owner -cf /build/hc.tar -C "${PREFIX}" .
		if tar -tvf /build/hc.tar | grep -qvE '^[-d]'; then
			echo "ERROR: archive contains non-regular/non-directory entries:" >&2
			tar -tvf /build/hc.tar | grep -vE '^[-d]' >&2
			exit 1
		fi
		gzip -n -c /build/hc.tar > "/out/'"$BUNDLE"'"
		gzip -n -c /build/hc.tar > /out/repro.tar.gz
		cmp -s "/out/'"$BUNDLE"'" /out/repro.tar.gz
		rm -f /out/repro.tar.gz
	'

cp "$WORK/out/$BUNDLE" "$OUT_ABS/$BUNDLE"

echo "=== Smoke-testing ${BUNDLE} inside offline locked-down python:3.13.17-slim (${ENGINE}) ==="
mkdir -p "$WORK/smoke/files" "$WORK/smoke/input" "$WORK/smoke/scratch/pocl-cache" "$WORK/smoke/out"
tar -xzf "$OUT_ABS/$BUNDLE" -C "$WORK/smoke/files"

printf '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\n' > "$WORK/smoke/input/sha256.hashes"
printf '0192023a7bbd73250516f069df18b500\nffffffffffffffffffffffffffffffff\n' > "$WORK/smoke/input/md5-partial.hashes"
printf 'admin123\npassword\nhunter2\n' > "$WORK/smoke/input/words.txt"

chmod -R a+rX "$WORK/smoke/files" "$WORK/smoke/input"
chmod 0777 "$WORK/smoke/scratch" "$WORK/smoke/scratch/pocl-cache" "$WORK/smoke/out"

common_args=(
	run --rm --platform "linux/${ARCH}" --pull=never
	--network=none --read-only "${podman_extra[@]}"
	--cap-drop=ALL --security-opt=no-new-privileges
	--user=65532:65532 --pids-limit=256 --memory=2048m --memory-swap=2048m
	--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=256m
	--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=64m
	-e HOME=/tmp
	-e OPENCL_VENDOR_PATH=/siegekit/files/hashcat/etc/OpenCL/vendors
	-e POCL_CACHE_DIR=/siegekit/scratch/pocl-cache
	-v "$WORK/smoke/files:/siegekit/files/hashcat:ro"
	-v "$WORK/smoke/input:/siegekit/input:ro"
	-v "$WORK/smoke/scratch:/siegekit/scratch"
	-v "$WORK/smoke/out:/out"
	--workdir /tmp
)

"$ENGINE" "${common_args[@]}" "$PYTHON_RUN_IMAGE" /siegekit/files/hashcat/bin/hashcat --version
"$ENGINE" "${common_args[@]}" "$PYTHON_RUN_IMAGE" /siegekit/files/hashcat/bin/hashcat -I

run_hc_smoke() {
	local out_file=$1
	shift
	"$ENGINE" "${common_args[@]}" "$PYTHON_RUN_IMAGE" python3 -c '
import os, subprocess, sys
out_f = sys.argv[1]
rc = subprocess.call(sys.argv[2:])
if os.path.exists(out_f):
    os.chmod(out_f, 0o644)
sys.exit(rc)
' "$out_file" /siegekit/files/hashcat/bin/hashcat "$@"
}

# Compute valid bcrypt ($2b$05$) hash of "password" via Debian libxcrypt.
"$ENGINE" run --rm --platform "linux/${ARCH}" --pull=never --network=none --cap-drop=ALL "$PYTHON_RUN_IMAGE" \
	python3 -c 'import ctypes; c=ctypes.CDLL("libcrypt.so.1"); c.crypt.argtypes=[ctypes.c_char_p,ctypes.c_char_p]; c.crypt.restype=ctypes.c_char_p; print(c.crypt(b"password", b"$2b$05$abcdefghijklmnopqrstuu").decode())' \
	> "$WORK/smoke/input/bcrypt.hashes"
chmod 0644 "$WORK/smoke/input/bcrypt.hashes"

# 1. All-cracked run (SHA-256, -m 1400) must exit 0.
set +e
run_hc_smoke /out/cracked.txt -a 0 -m 1400 -D 1 \
	--potfile-disable --logfile-disable --hwmon-disable --restore-disable --quiet \
	--outfile=/out/cracked.txt --outfile-format=1,2 \
	/siegekit/input/sha256.hashes /siegekit/input/words.txt
rc_all=$?
set -e
echo "SHA-256 all-cracked exit code: $rc_all"
cat "$WORK/smoke/out/cracked.txt"
[ "$rc_all" -eq 0 ] || { echo "expected exit 0 on all-cracked SHA-256 run, got $rc_all" >&2; exit 1; }
grep -Fxq '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8:password' "$WORK/smoke/out/cracked.txt"

# 2. Exhausted-with-partial-cracks run (MD5, -m 0) must exit 1 and write the cracked line.
set +e
run_hc_smoke /out/cracked-partial.txt -a 0 -m 0 -D 1 \
	--potfile-disable --logfile-disable --hwmon-disable --restore-disable --quiet \
	--outfile=/out/cracked-partial.txt --outfile-format=1,2 \
	/siegekit/input/md5-partial.hashes /siegekit/input/words.txt
rc_partial=$?
set -e
echo "MD5 partial-cracked exit code: $rc_partial"
cat "$WORK/smoke/out/cracked-partial.txt"
[ "$rc_partial" -eq 1 ] || { echo "expected exit 1 on exhausted MD5 run, got $rc_partial" >&2; exit 1; }
grep -Fxq '0192023a7bbd73250516f069df18b500:admin123' "$WORK/smoke/out/cracked-partial.txt"

# 3. Slow hash check (bcrypt cost 5, -m 3200) must exit 0 and crack :password.
set +e
run_hc_smoke /out/cracked-bcrypt.txt -a 0 -m 3200 -D 1 \
	--potfile-disable --logfile-disable --hwmon-disable --restore-disable --quiet \
	--outfile=/out/cracked-bcrypt.txt --outfile-format=1,2 \
	/siegekit/input/bcrypt.hashes /siegekit/input/words.txt
rc_bcrypt=$?
set -e
echo "bcrypt (-m 3200) all-cracked exit code: $rc_bcrypt"
cat "$WORK/smoke/out/cracked-bcrypt.txt"
[ "$rc_bcrypt" -eq 0 ] || { echo "expected exit 0 on all-cracked bcrypt run, got $rc_bcrypt" >&2; exit 1; }
grep -Eq '^(\$2[abxy]\$05\$[^:]+):password$' "$WORK/smoke/out/cracked-bcrypt.txt"

sha256sum "$OUT_ABS/$BUNDLE"
stat -c '%s %n' "$OUT_ABS/$BUNDLE"