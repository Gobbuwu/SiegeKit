#!/usr/bin/env bash
# CI upstream OCI image signature verification (ADR 0008, ADR 0107, DoD 1.17).
#
# Runs the digest-pinned Sigstore cosign image via $SIEGEKIT_ENGINE (podman or
# docker) to verify every signed pinned OCI image digest used by SiegeKit, and
# confirms every pinned OCI image across plugins/*/plugin.json and
# sandbox.RelayImage is explicitly accounted for (either verified or listed as
# publisher-unsigned).
set -euo pipefail

COSIGN_IMG="ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769"
WANT_VERSION="v3.1.6"

engine="${SIEGEKIT_ENGINE:-}"
if [ "$engine" != "podman" ] && [ "$engine" != "docker" ]; then
	echo "verify-signatures: SIEGEKIT_ENGINE must be podman or docker, got '$engine'" >&2
	exit 2
fi

extra=()
if [ "$engine" = "podman" ]; then
	# Match Docker's read-only rootfs without implicit writable /run or /var/tmp (ADR 0039).
	extra=(--read-only-tmpfs=false)
fi

cd "$(git rev-parse --show-toplevel)"
KEY_FILE="$(pwd)/.github/keys/gosec-cosign.pub"
[ -f "$KEY_FILE" ] || { echo "verify-signatures: missing $KEY_FILE" >&2; exit 1; }

# Pull the pinned cosign image with bounded retries on transient registry errors (ADR 0081).
pulled=0
for wait_s in 1 2 4 0; do
	if out=$("$engine" pull -q "$COSIGN_IMG" 2>&1); then
		pulled=1
		break
	fi
	echo "verify-signatures: pull $COSIGN_IMG failed: $(printf '%s\n' "$out" | tail -n 1 | sed -E 's#([Hh][Tt][Tt][Pp][Ss]?://[^ "?]*)\?[^ "]*#\1?(query not shown)#g')" >&2
	if [ "$wait_s" -gt 0 ]; then
		sleep "$wait_s"
	fi
done
[ "$pulled" -eq 1 ] || { echo "verify-signatures: could not pull $COSIGN_IMG" >&2; exit 1; }

# Verify the pinned cosign container reports the exact expected version offline.
if ! ver=$("$engine" run --rm --pull=never --network=none --user 65532:65532 \
	--read-only "${extra[@]}" \
	--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m \
	--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=16m \
	-e HOME=/tmp \
	--cap-drop=ALL --security-opt=no-new-privileges \
	"$COSIGN_IMG" version --json 2>&1); then
	echo "verify-signatures: cosign version failed: $ver" >&2
	exit 1
fi
if ! printf '%s\n' "$ver" | jq -e --arg v "$WANT_VERSION" '.gitVersion == $v' >/dev/null; then
	echo "verify-signatures: unexpected cosign version (want $WANT_VERSION): $ver" >&2
	exit 1
fi

run_cosign() {
	local mount_key=$1
	shift
	local mounts=()
	if [ "$mount_key" = "yes" ]; then
		mounts=(-v "$KEY_FILE:/keys/gosec-cosign.pub:ro")
	fi
	local ok=0 out=""
	for wait_s in 1 2 4 0; do
		if out=$("$engine" run --rm --pull=never --user 65532:65532 \
			--read-only "${extra[@]}" \
			--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m \
			--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=16m \
			-e HOME=/tmp \
			--cap-drop=ALL --security-opt=no-new-privileges \
			"${mounts[@]}" \
			"$COSIGN_IMG" "$@" 2>&1); then
			ok=1
			break
		fi
		echo "verify-signatures: attempt failed for $*: $(printf '%s\n' "$out" | tail -n 3 | sed -E 's#([Hh][Tt][Tt][Pp][Ss]?://[^ "?]*)\?[^ "]*#\1?(query not shown)#g')" >&2
		if [ "$wait_s" -gt 0 ]; then
			sleep "$wait_s"
		fi
	done
	if [ "$ok" -ne 1 ]; then
		echo "verify-signatures: verification failed for $*" >&2
		return 1
	fi
}

VERIFIED_IMAGES=(
	"docker.io/aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
	"ghcr.io/pycqa/bandit/bandit@sha256:b405a808f5d50156aee921a77fb17c044d69d90ecef6499447a037678967c936"
	"ghcr.io/securego/gosec@sha256:7bcf1edbab3e80d8006a28d53e7031a9c9775be8eec30679e4adc1f51d272121"
	"docker.io/bridgecrew/checkov@sha256:122602cf32cc72286155d39f1f234b7b594818f7b8d7fdf490701620e521368b"
)

# Pinned images whose upstream publisher does not publish verifiable Cosign or
# SLSA signatures/keys (documented in THIRD_PARTY.md and ADR 0107):
UNSIGNED_IMAGES=(
	"docker.io/zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
	"ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde"
	"docker.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"
	"docker.io/anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c"
	"docker.io/library/alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
	"docker.io/zaproxy/zap-stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"
	"docker.io/projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
	"docker.io/schemathesis/schemathesis@sha256:708d934c8208a8f785bdf1b1610476e691f1efda0b7a3cb9ce7536d0f3280eec"
	"docker.io/library/golang@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868"
	"docker.io/library/python@sha256:e32be0e55814a08977501ca863271d9bd02443710db8f2afaf8372e2c4508530"
	"docker.io/rustlang/rust@sha256:166d7cf30451ab5bc12fa29b291ec7d6f43638541c61acc8e173938b7ce45b85"
	"docker.io/opensecurity/mobile-security-framework-mobsf@sha256:1b45341273da0e3e520a979903b5c75a5814d165e31e3093fe20540ae70dec96"
)

echo "verify-signatures: verifying trivy (Sigstore OCI bundle)"
run_cosign no verify \
	--certificate-oidc-issuer=https://token.actions.githubusercontent.com \
	--certificate-identity=https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.2 \
	"${VERIFIED_IMAGES[0]}"

echo "verify-signatures: verifying bandit (Cosign legacy .sig)"
run_cosign no verify \
	--new-bundle-format=false \
	--certificate-oidc-issuer=https://token.actions.githubusercontent.com \
	--certificate-identity=https://github.com/PyCQA/bandit/.github/workflows/build-publish-image.yml@refs/heads/main \
	"${VERIFIED_IMAGES[1]}"

echo "verify-signatures: verifying gosec (Sigstore OCI bundle + official cosign.pub + Rekor)"
run_cosign yes verify \
	--key /keys/gosec-cosign.pub \
	"${VERIFIED_IMAGES[2]}"

echo "verify-signatures: verifying checkov (Cosign legacy .att CycloneDX attestation)"
run_cosign no verify-attestation \
	--new-bundle-format=false \
	--type=cyclonedx \
	--certificate-oidc-issuer=https://token.actions.githubusercontent.com \
	--certificate-identity=https://github.com/bridgecrewio/gha-reusable-workflows/.github/workflows/publish-image.yaml@refs/heads/main \
	"${VERIFIED_IMAGES[3]}"

# Confirm every pinned OCI image across plugins/*/plugin.json + sandbox.RelayImage is accounted for.
relay_img=$(grep -Eo 'RelayImage[[:space:]]*=[[:space:]]*"[^"]+@sha256:[a-f0-9]{64}"' internal/sandbox/sandbox.go | sed -E 's/.*"([^"]+)".*/\1/')
[ -n "$relay_img" ] || { echo "verify-signatures: could not extract RelayImage" >&2; exit 1; }
mapfile -t pinned < <({ jq -r '.tool.artifacts[] | select(.kind == "oci-image") | .ref' plugins/*/plugin.json; printf '%s\n' "$relay_img"; } | sort -u)
mapfile -t covered < <(printf '%s\n' "${VERIFIED_IMAGES[@]}" "${UNSIGNED_IMAGES[@]}" | sort -u)

if ! diff -u <(printf '%s\n' "${pinned[@]}") <(printf '%s\n' "${covered[@]}"); then
	echo "verify-signatures: pinned images and signature coverage list differ" >&2
	exit 1
fi
echo "verify-signatures: verified ${#VERIFIED_IMAGES[@]} signed image(s); ${#UNSIGNED_IMAGES[@]} publisher-unsigned image(s) accounted for"
