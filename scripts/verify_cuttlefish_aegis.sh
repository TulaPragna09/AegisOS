#!/usr/bin/env bash
# Automated ADB verification script for AegisOS running inside Cuttlefish (Plan A).
# Verifies service registration, dumpsys, SELinux Enforcing integrity, and system_server memory.

set -euo pipefail

echo "=== 1. Checking ADB device connectivity ==="
adb wait-for-device
adb devices

echo ""
echo "=== 2. Checking SELinux mode (must be Enforcing) ==="
SE_MODE="$(adb shell getenforce | tr -d '\r')"
echo "SELinux getenforce: $SE_MODE"
if [[ "$SE_MODE" != "Enforcing" ]]; then
  echo "[FAIL] SELinux is not Enforcing!"
  exit 1
fi

echo ""
echo "=== 3. Checking aegis_security in ServiceManager (system_server) ==="
if ! adb shell service list | grep -q "aegis_security"; then
  echo "[FAIL] aegis_security not found in 'adb shell service list'"
  exit 1
fi
adb shell service list | grep "aegis_security"

echo ""
echo "=== 4. Checking dumpsys aegis_security (human + JSON) ==="
adb shell dumpsys aegis_security
adb shell dumpsys aegis_security --json

echo ""
echo "=== 5. Scanning logcat for AegisSecurityService & SELinux denials ==="
adb logcat -d | grep -E "AegisSecurityService|SystemServer" | tail -n 30 || true
if adb logcat -d | grep -E "avc:.*denied.*aegis" ; then
  echo "[FAIL] Found SELinux avc: denied entries related to Aegis!"
  exit 1
fi
echo "[OK] Zero SELinux avc: denied entries for aegis."

echo ""
echo "=== 6. Checking system_server memory usage ==="
adb shell dumpsys meminfo system | head -n 30

echo ""
echo "=== ALL CUTTLEFISH SYSTEM_SERVER CHECKS PASSED ==="
