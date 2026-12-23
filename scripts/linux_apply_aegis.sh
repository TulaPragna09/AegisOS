#!/usr/bin/env bash
# Prepare/stage AegisOS files into a verified AOSP checkout on Linux (Plan A).
# Defaults to --dry-run so nothing is modified unintentionally.

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <AOSP_ROOT> [--apply]"
  exit 1
fi

AOSP_ROOT="$1"
MODE="${2:---dry-run}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "AegisOS Repo : $REPO_ROOT"
echo "AOSP Checkout: $AOSP_ROOT"
echo "Mode         : $MODE"

# Verify expected AOSP paths exist before doing anything
REQUIRED_PATHS=(
  "$AOSP_ROOT/frameworks/base/core/java/android/security"
  "$AOSP_ROOT/frameworks/base/services/core/java/com/android/server"
  "$AOSP_ROOT/frameworks/base/services/java/com/android/server/SystemServer.java"
  "$AOSP_ROOT/frameworks/base/core/java/android/app/SystemServiceRegistry.java"
  "$AOSP_ROOT/frameworks/base/core/java/android/content/Context.java"
  "$AOSP_ROOT/frameworks/base/core/res/AndroidManifest.xml"
  "$AOSP_ROOT/system/sepolicy/private/service.te"
  "$AOSP_ROOT/system/sepolicy/private/service_contexts"
)

for p in "${REQUIRED_PATHS[@]}"; do
  if [[ ! -e "$p" ]]; then
    echo "[ERROR] Missing expected AOSP path: $p"
    exit 2
  fi
done
echo "[OK] All baseline AOSP directory paths verified."

copy_dir() {
  local src="$1"
  local dst="$2"
  echo "  COPY $src -> $dst"
  if [[ "$MODE" == "--apply" ]]; then
    mkdir -p "$dst"
    cp -r "$src"/* "$dst"/
  fi
}

echo ""
echo "Planned Framework & Vendor Staging Operations:"
copy_dir "$REPO_ROOT/aosp-framework/core/java/android/security/aegis" \
  "$AOSP_ROOT/frameworks/base/core/java/android/security/aegis"

copy_dir "$REPO_ROOT/aosp-framework/services/core/java/com/android/server/aegis" \
  "$AOSP_ROOT/frameworks/base/services/core/java/com/android/server/aegis"

copy_dir "$REPO_ROOT/aosp-framework/services/core/resources" \
  "$AOSP_ROOT/vendor/aegis/models"

copy_dir "$REPO_ROOT/aosp-framework/prebuilt" \
  "$AOSP_ROOT/vendor/aegis/prebuilt"

echo "  COPY $REPO_ROOT/client-app/{Android.bp,AndroidManifest.aosp.xml,res,src} -> $AOSP_ROOT/packages/apps/AegisClient"
if [[ "$MODE" == "--apply" ]]; then
  mkdir -p "$AOSP_ROOT/packages/apps/AegisClient"
  cp "$REPO_ROOT/client-app/Android.bp" "$AOSP_ROOT/packages/apps/AegisClient/"
  cp "$REPO_ROOT/client-app/AndroidManifest.aosp.xml" "$AOSP_ROOT/packages/apps/AegisClient/"
  cp -r "$REPO_ROOT/client-app/res" "$AOSP_ROOT/packages/apps/AegisClient/"
  cp -r "$REPO_ROOT/client-app/src" "$AOSP_ROOT/packages/apps/AegisClient/"
fi

echo ""
if [[ "$MODE" == "--apply" ]]; then
  echo "[DONE] Files staged. Next: apply manual framework edits from:"
else
  echo "[DRY-RUN] No files written. Re-run with --apply to copy files, then apply:"
fi
echo "  - aosp-framework/patches/aosp_integration_blueprint.md (Context, SystemServiceRegistry, SystemServer, AndroidManifest)"
echo "  - aosp-framework/sepolicy/* (service.te, service_contexts, file.te, file_contexts, aegis_security.te)"
echo "  - docs/aosp-system-server-integration-guide.md"
