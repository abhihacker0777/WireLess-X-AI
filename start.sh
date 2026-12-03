#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_PID=""
FRONTEND_PID=""

cleanup() {
  echo ""
  echo "Stopping WIRELESS-X AI..."
  [[ -n "${BACKEND_PID}" ]] && kill "${BACKEND_PID}" 2>/dev/null || true
  [[ -n "${FRONTEND_PID}" ]] && kill "${FRONTEND_PID}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "Starting WIRELESS-X AI Backend (FastAPI)..."
"${ROOT_DIR}/backend/.venv/bin/python" "${ROOT_DIR}/backend/main.py" &
BACKEND_PID=$!

echo "Starting WIRELESS-X AI Frontend (Vite)..."
npm --prefix "${ROOT_DIR}/frontend" run dev -- --host 0.0.0.0 --port 5173 &
FRONTEND_PID=$!

echo ""
echo "WIRELESS-X AI is running:"
echo "  Dashboard: http://localhost:5173"
echo "  API Docs:  http://localhost:8000/docs"
echo "Press Ctrl+C to stop both servers."

wait
