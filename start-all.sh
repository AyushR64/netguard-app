#!/usr/bin/env bash
# Starts all three NetGuard services:
#   - ML service   (FastAPI + NFStream)  -> http://127.0.0.1:8000
#   - Backend      (Spring Boot)         -> http://localhost:8080
#   - Frontend     (Vite + React)        -> http://localhost:5173
# Press Ctrl+C to stop everything.

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="$ROOT/logs"
mkdir -p "$LOG_DIR"

ML_LOG="$LOG_DIR/ml-service.log"
BE_LOG="$LOG_DIR/backend.log"
FE_LOG="$LOG_DIR/frontend.log"

PIDS=()

cleanup() {
  echo ""
  echo "Shutting down services..."
  for pid in "${PIDS[@]}"; do
    # Each service runs in its own session/process group via setsid
    kill -- -"$pid" 2>/dev/null
  done
  wait 2>/dev/null
  echo "All services stopped."
}
trap cleanup INT TERM EXIT

wait_for() {
  local name="$1" url="$2" timeout="${3:-180}"
  local elapsed=0
  printf "Waiting for %-10s (%s) " "$name" "$url"
  until curl -sf -o /dev/null "$url"; do
    if ! kill -0 "$4" 2>/dev/null; then
      echo "FAILED — process exited early. See $5"
      return 1
    fi
    if [ "$elapsed" -ge "$timeout" ]; then
      echo "TIMEOUT after ${timeout}s. See $5"
      return 1
    fi
    sleep 2
    elapsed=$((elapsed + 2))
  done
  echo "OK"
}

echo "Starting NetGuard services..."
echo "Logs: $LOG_DIR"

# 1. ML service (FastAPI on :8000)
setsid bash -c "cd '$ROOT/ml-service' && exec ./venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1" \
  >"$ML_LOG" 2>&1 &
ML_PID=$!
PIDS+=("$ML_PID")

# 2. Spring Boot backend (on :8080)
setsid bash -c "cd '$ROOT/backend-springboot' && exec mvn -q spring-boot:run" \
  >"$BE_LOG" 2>&1 &
BE_PID=$!
PIDS+=("$BE_PID")

# 3. React frontend (Vite on :5173)
setsid bash -c "cd '$ROOT/frontend-react' && exec npm run dev" \
  >"$FE_LOG" 2>&1 &
FE_PID=$!
PIDS+=("$FE_PID")

echo ""
echo "Launched:"
echo "  ml-service  pid $ML_PID  log $ML_LOG"
echo "  backend     pid $BE_PID  log $BE_LOG"
echo "  frontend    pid $FE_PID  log $FE_LOG"
echo ""

# Wait for readiness (frontend is quick; Spring Boot is the slow one)
wait_for "frontend"  "http://localhost:5173"        60  "$FE_PID" "$FE_LOG"
wait_for "ml-service" "http://127.0.0.1:8000/health" 120 "$ML_PID" "$ML_LOG"
wait_for "backend"   "http://localhost:8080/api/auth/bootstrap-status" 300 "$BE_PID" "$BE_LOG"

echo ""
echo "All services are up:"
echo "  Frontend : http://localhost:5173"
echo "  Backend  : http://localhost:8080"
echo "  ML       : http://127.0.0.1:8000/docs"
echo ""
echo "Press Ctrl+C to stop all services."

# Keep the script alive so the trap handles shutdown
wait
