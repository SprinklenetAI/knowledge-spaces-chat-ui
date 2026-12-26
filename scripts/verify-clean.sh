#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FAILURES=0

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  FAILURES=$((FAILURES + 1))
}

# 1. Zero symlinks inside the repository
while IFS= read -r link; do
  fail "Symlink found: $link"
done < <(find . -path './.git' -prune -o -type l -print)

# 2. Zero forbidden secret files or local artifacts
while IFS= read -r secret_file; do
  case "$secret_file" in
    ./.env.example) ;;
    *) fail "Disallowed environment or key file present: $secret_file" ;;
  esac
done < <(find . -path './.git' -prune -o \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name '*.p12' -o -name '*.pfx' \) -print)

if [ -d "./node_modules" ]; then
  fail "node_modules directory must not exist in this zero-dependency repository"
fi

# 3. Verify all self-hosted SIL OFL 1.1 font assets exist and are readable
REQUIRED_FONTS=(
  "public/fonts/PublicSans-Regular.woff2"
  "public/fonts/PublicSans-Medium.woff2"
  "public/fonts/PublicSans-SemiBold.woff2"
  "public/fonts/PublicSans-Black.woff2"
  "public/fonts/IBMPlexMono-Regular.woff2"
  "public/fonts/IBMPlexMono-Medium.woff2"
  "public/fonts/IBMPlexMono-SemiBold.woff2"
)
for f in "${REQUIRED_FONTS[@]}"; do
  if [ ! -f "$f" ]; then
    fail "Missing required self-hosted font: $f"
  fi
done

# 4. Run deterministic Node-based content hygiene checks across text files
node - <<'NODE' || FAILURES=$((FAILURES + 1))
import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const skipDirs = new Set([".git", "node_modules"]);
const textExts = new Set([".mjs", ".js", ".ts", ".html", ".css", ".md", ".json", ".yml", ".yaml", ".sh", ".example", ""]);
const files = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skipDirs.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (textExts.has(ext) || entry.name === "LICENSE" || entry.name === "NOTICE" || entry.name === ".gitignore") {
        files.push(path.relative(root, full));
      }
    }
  }
}

walk(root);

const errors = [];
const liveKeyRe = /ks_live_[0-9a-f]{20,}/i;
const privateKeyRe = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
const externalFontRe = /fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com/i;
const unsafeDomRe = /\b(innerHTML|outerHTML|document\.write)\b/;

for (const rel of files) {
  const content = fs.readFileSync(path.join(root, rel), "utf8");

  if (content.includes("\u2014")) {
    errors.push(`${rel}: contains em dash (U+2014)`);
  }
  if (content.includes("\u2013")) {
    errors.push(`${rel}: contains en dash (U+2013)`);
  }
  if (liveKeyRe.test(content)) {
    errors.push(`${rel}: contains live API key pattern`);
  }
  if (privateKeyRe.test(content)) {
    errors.push(`${rel}: contains PEM private key block`);
  }
  if (rel.startsWith("public/")) {
    if (externalFontRe.test(content)) {
      errors.push(`${rel}: references external font or script CDN`);
    }
    if (unsafeDomRe.test(content)) {
      errors.push(`${rel}: uses unsafe DOM API (innerHTML/outerHTML/document.write)`);
    }
  }
}

const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
  errors.push("package.json: runtime dependencies must be empty");
}

if (errors.length > 0) {
  for (const e of errors) console.error(`FAIL: ${e}`);
  process.exit(1);
}
NODE

if [ "$FAILURES" -gt 0 ]; then
  printf 'verify-clean failed with %d issue(s).\n' "$FAILURES" >&2
  exit 1
fi

printf 'verify-clean passed.\n'
