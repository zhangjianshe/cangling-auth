#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

VERSION_FILE="VERSION"
REMOTE="${REMOTE:-origin}"
BUMP_TYPE="patch"
CUSTOM_MSG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    patch|minor|major|--patch|--minor|--major)
      BUMP_TYPE="${1#--}"
      shift
      ;;
    -m|--message)
      CUSTOM_MSG="${2:-}"
      shift 2
      ;;
    *)
      CUSTOM_MSG="${CUSTOM_MSG:+$CUSTOM_MSG }$1"
      shift
      ;;
  esac
done

CURRENT_VER="$(tr -d '[:space:]' < "$VERSION_FILE")"
IFS='.' read -r MAJOR MINOR PATCH <<< "$CURRENT_VER"
case "$BUMP_TYPE" in
  major) MAJOR=$((MAJOR + 1)); MINOR=0; PATCH=0 ;;
  minor) MINOR=$((MINOR + 1)); PATCH=0 ;;
  patch) PATCH=$((PATCH + 1)) ;;
esac
NEXT_VER="${MAJOR}.${MINOR}.${PATCH}"

echo "$NEXT_VER" > "$VERSION_FILE"
sed -i -E "0,/^version = \"[^\"]+\"/s//version = \"${NEXT_VER}\"/" Cargo.toml

cargo check --workspace
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked -p auth-server

git add -A
MSG="chore(release): v${NEXT_VER}${CUSTOM_MSG:+ - ${CUSTOM_MSG}}"
git commit -m "$MSG"
git tag -a "v${NEXT_VER}" -m "$MSG"

if git remote get-url "$REMOTE" >/dev/null 2>&1; then
  BRANCH="$(git rev-parse --abbrev-ref HEAD)"
  git push -u "$REMOTE" "$BRANCH"
  git push "$REMOTE" "v${NEXT_VER}"
fi

echo "Released v${NEXT_VER}"
