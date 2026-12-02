#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IMAGE_NAME="${MAVERIC_IMAGE_NAME:-autonomous-ran-assurance-maveric:latest}"

cd "${REPO_ROOT}"

echo "[maveric-docker] Building ${IMAGE_NAME} from docker/Dockerfile.maveric..."
docker build -f docker/Dockerfile.maveric -t "${IMAGE_NAME}" .

echo "[maveric-docker] Verifying real LF Connectivity MAVERIC imports..."
docker run --rm -v "${REPO_ROOT}:/workspace" "${IMAGE_NAME}" \
  python -c "from radp.digital_twin.rf.bayesian.bayesian_engine import BayesianDigitalTwin; from radp.digital_twin.utils.cell_selection import perform_attachment; from apps.coverage_capacity_optimization.cco_engine import CcoEngine; print('REAL_MAVERIC_IMPORTS_OK')"

echo "[maveric-docker] Running test suite inside container..."
docker run --rm -v "${REPO_ROOT}:/workspace" "${IMAGE_NAME}" \
  python -m unittest discover -s tests -v
