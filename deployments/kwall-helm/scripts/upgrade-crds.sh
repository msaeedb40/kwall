#!/usr/bin/env bash
set -euo pipefail

# Controlled, versioned CRD upgrade script for kWALL.
# Helm installs crds/ on initial install only and does not upgrade or delete them automatically.

CRD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../crds" && pwd)"

echo "Applying kWALL CRDs from ${CRD_DIR}..."
kubectl apply --server-side -R -f "${CRD_DIR}"

echo "Waiting for kWALL CRDs to be Established..."
kubectl get crds -o name | grep 'kwall\.io' | xargs -r kubectl wait --for=condition=Established --timeout=60s

echo "kWALL CRDs upgraded and established."
