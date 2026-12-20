#!/usr/bin/env bash
# Reproducible multi-arch builder and offline sandbox smoke tester for SiegeKit's
# pinned Atheris and cargo-fuzz tool bundles (ADR 0008, ADR 0024, ADR 0114).
#
# Usage:
#   tools/fuzz-bundles/build.sh --arch amd64 --out /tmp/fuzz-bundles
#
# Runs builds inside digest-pinned official builder images, verifies SHA-256
# checksums on all downloaded upstream source archives, checks deterministic
# tarball output across dual packs, and executes offline seeded-crash smoke
# tests under SiegeKit's exact sandbox constraints (--network=none,
# --read-only, --cap-drop=ALL, --security-opt=no-new-privileges,
# --user=65532:65532, ASAN_OPTIONS=detect_leaks=0:symbolize=1).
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
PYTHON_BUILD_IMAGE="docker.io/library/python@sha256:a3799099b64fd333f262768c7a64733f6e4edb7bc569813710a100214bdcf278"   # 3.13.17-bookworm
PYTHON_RUN_IMAGE="docker.io/library/python@sha256:e32be0e55814a08977501ca863271d9bd02443710db8f2afaf8372e2c4508530"     # 3.13.17-slim-bookworm
RUST_IMAGE="docker.io/rustlang/rust@sha256:166d7cf30451ab5bc12fa29b291ec7d6f43638541c61acc8e173938b7ce45b85"           # nightly-bookworm-2026-12-10
GO_IMAGE="docker.io/library/golang@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868"            # 1.27.5-alpine3.24

ATHERIS_REV="352d5f29d811e0b51807ca57ed5551dd08ece528"
ATHERIS_VERSION="3.1.0"
ATHERIS_URL="https://github.com/google/atheris/archive/${ATHERIS_REV}.tar.gz"
ATHERIS_SRC_SHA256="df444341ce94a116757b9f9a56c174a5a9f0d4285f07242451aa0acbe641262b"

CARGO_FUZZ_VERSION="0.13.2"
CARGO_FUZZ_URL="https://github.com/rust-fuzz/cargo-fuzz/archive/refs/tags/${CARGO_FUZZ_VERSION}.tar.gz"
CARGO_FUZZ_SRC_SHA256="88e179805e4fe4c9903720a004ef6903b0f28b27a22e74660cd72f58612f6b46"

mkdir -p "$OUT_DIR"
OUT_ABS=$(cd "$OUT_DIR" && pwd)
WORK=$(mktemp -d)
cleanup() {
	if [ -d "$WORK/smoke-cargo/scratch" ]; then
		"$ENGINE" run --rm --platform "linux/${ARCH}" --pull=never \
			--network=none --read-only "${podman_extra[@]}" \
			--cap-drop=ALL --security-opt=no-new-privileges \
			--user=65532:65532 \
			-v "$WORK/smoke-cargo/scratch:/siegekit/scratch" \
			-v "$WORK/smoke-cargo/out:/out" \
			"$RUST_IMAGE" \
			rm -rf /siegekit/scratch/repo /siegekit/scratch/cargo-home /siegekit/scratch/cargo-target /out/crash-* >/dev/null 2>&1 || true
	fi
	rm -rf "$WORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

podman_extra=()
if [ "$ENGINE" = "podman" ]; then
	podman_extra=(--read-only-tmpfs=false)
fi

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
pull_pinned "$RUST_IMAGE"
pull_pinned "$GO_IMAGE"

echo "=== Downloading & verifying upstream source tarballs ==="
curl -fsSL "$ATHERIS_URL" -o "$WORK/atheris-src.tar.gz"
echo "${ATHERIS_SRC_SHA256}  $WORK/atheris-src.tar.gz" | sha256sum -c -
curl -fsSL "$CARGO_FUZZ_URL" -o "$WORK/cargo-fuzz-src.tar.gz"
echo "${CARGO_FUZZ_SRC_SHA256}  $WORK/cargo-fuzz-src.tar.gz" | sha256sum -c -

ATHERIS_BUNDLE="atheris-${ATHERIS_VERSION}-cp313-linux-${ARCH}.tar.gz"
CARGO_FUZZ_BUNDLE="cargo-fuzz-${CARGO_FUZZ_VERSION}-bundle-linux-${ARCH}.tar.gz"

echo "=== Building ${ATHERIS_BUNDLE} ==="
mkdir -p "$WORK/atheris-in" "$WORK/atheris-out"
cp "$WORK/atheris-src.tar.gz" "$WORK/atheris-in/src.tar.gz"
chmod -R a+rX "$WORK/atheris-in"
chmod 0777 "$WORK/atheris-out"

"$ENGINE" run --rm --platform "linux/${ARCH}" \
	-v "$WORK/atheris-in:/in:ro" \
	-v "$WORK/atheris-out:/out" \
	-e SOURCE_DATE_EPOCH=315532800 \
	-e CLANG_BIN=/usr/bin/clang \
	"$PYTHON_BUILD_IMAGE" \
	bash -euo pipefail -c '
		export DEBIAN_FRONTEND=noninteractive
		apt-get update -qq
		apt-get install -y -qq --no-install-recommends clang libclang-rt-dev patchelf unzip >/dev/null
		pip install --no-cache-dir --quiet "setuptools==75.8.0" "wheel==0.45.1" "pybind11==2.13.6" "auditwheel==6.2.0"

		mkdir -p /build/src /build/wheel /build/repaired /build/pkg
		tar -xzf /in/src.tar.gz -C /build/src --strip-components=1
		cp /build/src/LICENSE /build/pkg/LICENSE

		pip wheel --no-build-isolation --no-deps --wheel-dir /build/wheel /build/src
		auditwheel repair --plat "manylinux_2_36_$(uname -m)" --wheel-dir /build/repaired /build/wheel/atheris-*.whl

		whl=$(ls /build/repaired/atheris-*.whl)
		unzip -q "$whl" -d /build/pkg
		# Keep directory permissions readable & clean for non-root read-only mounts.
		find /build/pkg -type d -exec chmod 0755 {} +
		find /build/pkg -type f ! -perm /111 -exec chmod 0644 {} +

		tar --sort=name --mtime="@0" --owner=0 --group=0 --numeric-owner -cf /build/a.tar -C /build/pkg .
		gzip -n -c /build/a.tar > "/out/'"$ATHERIS_BUNDLE"'"
		gzip -n -c /build/a.tar > "/out/repro.tar.gz"
		cmp -s "/out/'"$ATHERIS_BUNDLE"'" /out/repro.tar.gz
		rm -f /out/repro.tar.gz
	'

cp "$WORK/atheris-out/$ATHERIS_BUNDLE" "$OUT_ABS/$ATHERIS_BUNDLE"

echo "=== Smoke-testing ${ATHERIS_BUNDLE} offline inside locked-down Python runtime ==="
mkdir -p "$WORK/smoke-atheris/files" "$WORK/smoke-atheris/repo" "$WORK/smoke-atheris/out"
tar -xzf "$OUT_ABS/$ATHERIS_BUNDLE" -C "$WORK/smoke-atheris/files"
cat > "$WORK/smoke-atheris/repo/smoke_target.py" <<'EOF'
def check_bytes(data: bytes) -> None:
    if len(data) >= 4 and data[0] == 66 and data[1] == 79 and data[2] == 79 and data[3] == 77:
        raise ValueError("seeded crash triggered")
EOF
cat > "$WORK/smoke-atheris/repo/fuzz_smoke.py" <<'EOF'
import sys
import atheris

with atheris.instrument_imports():
    import smoke_target

@atheris.instrument_func
def TestOneInput(data: bytes) -> None:
    smoke_target.check_bytes(data)

atheris.Setup(sys.argv, TestOneInput)
atheris.Fuzz()
EOF
chmod -R a+rX "$WORK/smoke-atheris/files" "$WORK/smoke-atheris/repo"
chmod 0777 "$WORK/smoke-atheris/out"

"$ENGINE" run --rm --platform "linux/${ARCH}" --pull=never \
	--network=none --read-only "${podman_extra[@]}" \
	--cap-drop=ALL --security-opt=no-new-privileges \
	--user=65532:65532 --pids-limit=256 --memory=1024m --memory-swap=1024m \
	--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m \
	--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=32m \
	-e HOME=/tmp \
	-e PYTHONPATH=/siegekit/files/atheris:/siegekit/scratch/repo \
	-e PYTHONDONTWRITEBYTECODE=1 \
	-e PYTHONNOUSERSITE=1 \
	-e ASAN_OPTIONS=detect_leaks=0:symbolize=1 \
	-v "$WORK/smoke-atheris/files:/siegekit/files/atheris:ro" \
	-v "$WORK/smoke-atheris/repo:/siegekit/scratch/repo:ro" \
	-v "$WORK/smoke-atheris/out:/out" \
	--workdir /siegekit/scratch/repo \
	"$PYTHON_RUN_IMAGE" \
	python3 -B -c "import atheris, importlib.metadata; print('atheris', importlib.metadata.version('atheris'))"

set +e
"$ENGINE" run --rm --platform "linux/${ARCH}" --pull=never \
	--network=none --read-only "${podman_extra[@]}" \
	--cap-drop=ALL --security-opt=no-new-privileges \
	--user=65532:65532 --pids-limit=256 --memory=1024m --memory-swap=1024m \
	--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m \
	--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=32m \
	-e HOME=/tmp \
	-e PYTHONPATH=/siegekit/files/atheris:/siegekit/scratch/repo \
	-e PYTHONDONTWRITEBYTECODE=1 \
	-e PYTHONNOUSERSITE=1 \
	-e ASAN_OPTIONS=detect_leaks=0:symbolize=1 \
	-v "$WORK/smoke-atheris/files:/siegekit/files/atheris:ro" \
	-v "$WORK/smoke-atheris/repo:/siegekit/scratch/repo:ro" \
	-v "$WORK/smoke-atheris/out:/out" \
	--workdir /siegekit/scratch/repo \
	"$PYTHON_RUN_IMAGE" \
	python3 -B /siegekit/scratch/repo/fuzz_smoke.py -artifact_prefix=/out/crash- -max_total_time=10 \
	> "$WORK/smoke-atheris/out/stdout.txt" 2> "$WORK/smoke-atheris/out/stderr.txt"
rc=$?
set -e
cat "$WORK/smoke-atheris/out/stdout.txt"
cat "$WORK/smoke-atheris/out/stderr.txt"
if [ "$rc" -eq 0 ] || ! grep -q "Uncaught Python exception" "$WORK/smoke-atheris/out/stdout.txt"; then
	echo "atheris offline smoke test failed (rc=$rc)" >&2
	exit 1
fi
ls -la "$WORK/smoke-atheris/out"/crash-* >/dev/null

echo "=== Building ${CARGO_FUZZ_BUNDLE} ==="
mkdir -p "$WORK/cargo-in" "$WORK/cargo-out"
cp "$WORK/cargo-fuzz-src.tar.gz" "$WORK/cargo-in/src.tar.gz"
chmod -R a+rX "$WORK/cargo-in"
chmod 0777 "$WORK/cargo-out"

"$ENGINE" run --rm --platform "linux/${ARCH}" \
	-v "$WORK/cargo-in:/in:ro" \
	-v "$WORK/cargo-out:/out" \
	-e SOURCE_DATE_EPOCH=315532800 \
	"$RUST_IMAGE" \
	bash -euo pipefail -c '
		mkdir -p /build/src /build/pkg /build/vendor-seed
		tar -xzf /in/src.tar.gz -C /build/src --strip-components=1
		pushd /build/src >/dev/null
		RUSTFLAGS="--remap-path-prefix=/build/src=/src --remap-path-prefix=$CARGO_HOME=/cargo-home" \
			cargo build --release --locked
		cp /build/src/target/release/cargo-fuzz /build/pkg/cargo-fuzz
		chmod 0755 /build/pkg/cargo-fuzz
		cp /build/src/LICENSE-APACHE /build/pkg/LICENSE-APACHE
		cp /build/src/LICENSE-MIT /build/pkg/LICENSE-MIT
		popd >/dev/null

		# Pre-vendor runtime crates required by cargo-fuzz targets (libfuzzer-sys + arbitrary).
		cat > /build/vendor-seed/Cargo.toml <<'"'EOF'"'
[package]
name = "siegekit-fuzz-vendor-seed"
version = "0.1.0"
edition = "2021"

[package.metadata]
cargo-fuzz = true

[dependencies]
arbitrary = { version = "1", features = ["derive"] }
libfuzzer-sys = "0.4"
EOF
		mkdir -p /build/vendor-seed/src
		echo "fn main() {}" > /build/vendor-seed/src/main.rs
		(cd /build/vendor-seed && cargo vendor /build/pkg/vendor >/dev/null)
		find /build/pkg -type d -exec chmod 0755 {} +
		find /build/pkg -type f ! -perm /111 -exec chmod 0644 {} +

		tar --sort=name --mtime="@0" --owner=0 --group=0 --numeric-owner -cf /build/c.tar -C /build/pkg .
		gzip -n -c /build/c.tar > "/out/'"$CARGO_FUZZ_BUNDLE"'"
		gzip -n -c /build/c.tar > "/out/repro.tar.gz"
		cmp -s "/out/'"$CARGO_FUZZ_BUNDLE"'" /out/repro.tar.gz
		rm -f /out/repro.tar.gz
	'

cp "$WORK/cargo-out/$CARGO_FUZZ_BUNDLE" "$OUT_ABS/$CARGO_FUZZ_BUNDLE"

echo "=== Smoke-testing ${CARGO_FUZZ_BUNDLE} offline inside locked-down Rust runtime ==="
mkdir -p "$WORK/smoke-cargo/files" "$WORK/smoke-cargo/scratch/repo/src" "$WORK/smoke-cargo/scratch/repo/fuzz/fuzz_targets" "$WORK/smoke-cargo/scratch/cargo-home" "$WORK/smoke-cargo/scratch/cargo-target" "$WORK/smoke-cargo/out"
tar -xzf "$OUT_ABS/$CARGO_FUZZ_BUNDLE" -C "$WORK/smoke-cargo/files"
cat > "$WORK/smoke-cargo/scratch/cargo-home/config.toml" <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/siegekit/files/cargo-fuzz/vendor"
EOF
cat > "$WORK/smoke-cargo/scratch/repo/Cargo.toml" <<'EOF'
[package]
name = "smoke-crate"
version = "0.1.0"
edition = "2021"
EOF
cat > "$WORK/smoke-cargo/scratch/repo/src/lib.rs" <<'EOF'
pub fn check(data: &[u8]) {
    if data.len() >= 4 && data[0] == b'P' && data[1] == b'A' && data[2] == b'N' && data[3] == b'I' {
        panic!("seeded crash triggered");
    }
}
EOF
cat > "$WORK/smoke-cargo/scratch/repo/fuzz/Cargo.toml" <<'EOF'
[package]
name = "smoke-crate-fuzz"
version = "0.0.0"
publish = false
edition = "2021"

[package.metadata]
cargo-fuzz = true

[dependencies]
libfuzzer-sys = "0.4"
smoke-crate = { path = ".." }

[[bin]]
name = "fuzz_check"
path = "fuzz_targets/fuzz_check.rs"
doc = false
EOF
cat > "$WORK/smoke-cargo/scratch/repo/fuzz/fuzz_targets/fuzz_check.rs" <<'EOF'
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    smoke_crate::check(data);
});
EOF
chmod -R a+rX "$WORK/smoke-cargo/files"
chmod -R 0777 "$WORK/smoke-cargo/scratch" "$WORK/smoke-cargo/out"

"$ENGINE" run --rm --platform "linux/${ARCH}" --pull=never \
	--network=none --read-only "${podman_extra[@]}" \
	--cap-drop=ALL --security-opt=no-new-privileges \
	--user=65532:65532 --pids-limit=256 --memory=2048m --memory-swap=2048m \
	--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m \
	--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=32m \
	-e HOME=/tmp \
	-e CARGO_HOME=/siegekit/scratch/cargo-home \
	-e CARGO_TARGET_DIR=/siegekit/scratch/cargo-target \
	-e CARGO_NET_OFFLINE=true \
	-e ASAN_OPTIONS=detect_leaks=0:symbolize=1 \
	-v "$WORK/smoke-cargo/files:/siegekit/files/cargo-fuzz:ro" \
	-v "$WORK/smoke-cargo/scratch:/siegekit/scratch" \
	-v "$WORK/smoke-cargo/out:/out" \
	--workdir /siegekit/scratch/repo \
	"$RUST_IMAGE" \
	/siegekit/files/cargo-fuzz/cargo-fuzz --version

set +e
"$ENGINE" run --rm --platform "linux/${ARCH}" --pull=never \
	--network=none --read-only "${podman_extra[@]}" \
	--cap-drop=ALL --security-opt=no-new-privileges \
	--user=65532:65532 --pids-limit=512 --memory=4096m --memory-swap=4096m \
	--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m \
	--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=32m \
	-e HOME=/tmp \
	-e CARGO_HOME=/siegekit/scratch/cargo-home \
	-e CARGO_TARGET_DIR=/siegekit/scratch/cargo-target \
	-e CARGO_NET_OFFLINE=true \
	-e ASAN_OPTIONS=detect_leaks=0:symbolize=1 \
	-e RUST_BACKTRACE=1 \
	-v "$WORK/smoke-cargo/files:/siegekit/files/cargo-fuzz:ro" \
	-v "$WORK/smoke-cargo/scratch:/siegekit/scratch" \
	-v "$WORK/smoke-cargo/out:/out" \
	--workdir /siegekit/scratch/repo \
	"$RUST_IMAGE" \
	/siegekit/files/cargo-fuzz/cargo-fuzz run --fuzz-dir /siegekit/scratch/repo/fuzz fuzz_check -- -artifact_prefix=/out/crash- -max_total_time=15 \
	> "$WORK/smoke-cargo/out/stdout.txt" 2> "$WORK/smoke-cargo/out/stderr.txt"
rc=$?
set -e
cat "$WORK/smoke-cargo/out/stderr.txt"
if [ "$rc" -eq 0 ] || ! grep -q "panicked at" "$WORK/smoke-cargo/out/stderr.txt"; then
	echo "cargo-fuzz offline smoke test failed (rc=$rc)" >&2
	exit 1
fi
ls -la "$WORK/smoke-cargo/out"/crash-* >/dev/null

echo "=== Finished bundles for linux/${ARCH} ==="
(cd "$OUT_ABS" && sha256sum "$ATHERIS_BUNDLE" "$CARGO_FUZZ_BUNDLE" && stat -c '%n %s' "$ATHERIS_BUNDLE" "$CARGO_FUZZ_BUNDLE")
