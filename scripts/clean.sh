#!/usr/bin/env bash
set -euo pipefail

# Keep the ntok-scan workspace small without forcing full dependency rebuilds.
# Usage: ./scripts/clean.sh [--mode smart|workspace|release|all] [--days N] [--reports] [--dry-run]

MODE="smart"
DAYS=7
CLEAN_REPORTS=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ./scripts/clean.sh [OPTIONS]

Options:
  --mode <mode>   smart (default) | workspace | release | all
  --days <N>      Age threshold in days for smart mode (default: 7)
  --reports       Also remove generated scan files under reports/
  --dry-run       Show what would be removed without deleting anything
  -h, --help      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:?missing value for --mode}"
      shift 2
      ;;
    --days)
      DAYS="${2:?missing value for --days}"
      shift 2
      ;;
    --reports)
      CLEAN_REPORTS=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET_DIR="$REPO_ROOT/target"
REPORTS_DIR="$REPO_ROOT/reports"

dir_size_human() {
  if [[ -d "$1" ]]; then
    du -sh "$1" 2>/dev/null | awk '{print $1}'
  else
    echo "0B"
  fi
}

cd "$REPO_ROOT"
BEFORE_SIZE="$(dir_size_human "$TARGET_DIR")"
echo "Mode: $MODE | target/ size: $BEFORE_SIZE"
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "(Dry run - no files will be deleted)"
fi

case "$MODE" in
  all)
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] Would run: cargo clean"
    else
      cargo clean
    fi
    ;;
  release)
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] Would run: cargo clean --release && cargo clean --doc"
    else
      cargo clean --release
      cargo clean --doc
    fi
    ;;
  workspace)
    PKGS=(-p ntok-core -p ntok-cli -p ntok-web -p ntok-store -p ntok-desktop -p ntok-mcp)
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] Would run: cargo clean ${PKGS[*]}"
    else
      cargo clean "${PKGS[@]}"
    fi
    ;;
  smart)
    if [[ ! -d "$TARGET_DIR" ]]; then
      echo "No target/ directory found."
    elif command -v cargo-sweep >/dev/null 2>&1; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] Would run: cargo sweep -t $DAYS"
        cargo sweep -t "$DAYS" --dry-run
      else
        cargo sweep -t "$DAYS"
      fi
    else
      for p in "$TARGET_DIR/doc" "$TARGET_DIR/tmp" "$TARGET_DIR"/*/incremental; do
        [[ -e "$p" ]] || continue
        if [[ "$DRY_RUN" -eq 1 ]]; then
          echo "[dry-run] Would remove $p ($(dir_size_human "$p"))"
        else
          rm -rf "$p"
          echo "Removed $p"
        fi
      done

      for profile_dir in "$TARGET_DIR"/*; do
        [[ -d "$profile_dir" ]] || continue
        for sub in deps build .fingerprint examples; do
          sub_path="$profile_dir/$sub"
          [[ -d "$sub_path" ]] || continue
          if [[ "$DRY_RUN" -eq 1 ]]; then
            COUNT="$(find "$sub_path" -type f -mtime +"$DAYS" 2>/dev/null | wc -l | tr -d ' ')"
            echo "[dry-run] Would prune $COUNT stale files in $sub_path (older than $DAYS days)"
          else
            find "$sub_path" -type f -mtime +"$DAYS" -delete 2>/dev/null || true
          fi
        done
      done
    fi
    ;;
  *)
    echo "Invalid mode: $MODE (expected smart, workspace, release, or all)" >&2
    exit 1
    ;;
esac

if [[ "$CLEAN_REPORTS" -eq 1 && -d "$REPORTS_DIR" ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would clean files in $REPORTS_DIR ($(dir_size_human "$REPORTS_DIR"))"
  else
    find "$REPORTS_DIR" -mindepth 1 ! -name '.gitkeep' -exec rm -rf {} +
    echo "Cleaned reports/"
  fi
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  AFTER_SIZE="$(dir_size_human "$TARGET_DIR")"
  echo "Done. target/ is now $AFTER_SIZE (was $BEFORE_SIZE)."
fi

