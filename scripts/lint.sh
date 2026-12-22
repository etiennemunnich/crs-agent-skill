#!/usr/bin/env bash
# Run the same checks locally that CI runs on GitHub.
# Usage: bash scripts/lint.sh
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'
FAILED=0

step() { printf "\n${YELLOW}▶ %s${NC}\n" "$1"; }
pass() { printf "${GREEN}  ✔ %s${NC}\n" "$1"; }
fail() { printf "${RED}  ✘ %s${NC}\n" "$1"; FAILED=1; }

# ── Markdown lint ──────────────────────────────────────────────
step "Markdown lint"
# Match CI: **/*.md excluding research/, incidents/, examples/
if command -v markdownlint-cli2 &>/dev/null; then
    markdownlint-cli2 "**/*.md" "!research/**" "!**/incidents/**" "!**/examples/**" && pass "markdownlint" || fail "markdownlint"
elif command -v npx &>/dev/null; then
    npx markdownlint-cli2 "**/*.md" "!research/**" "!**/incidents/**" "!**/examples/**" && pass "markdownlint (npx)" || fail "markdownlint (npx)"
else
    fail "markdownlint-cli2 not found (npm install -g markdownlint-cli2)"
fi

# ── YAML lint ──────────────────────────────────────────────────
step "YAML lint"
# Match CI: assets/ only (examples/ ignored)
if command -v yamllint &>/dev/null; then
    yamllint -d relaxed src/waf-rule-management/assets/ && pass "yamllint" || fail "yamllint"
else
    fail "yamllint not found (brew install yamllint)"
fi

# ── ShellCheck ─────────────────────────────────────────────────
step "ShellCheck"
if command -v shellcheck &>/dev/null; then
    shellcheck -S warning src/waf-rule-management/scripts/*.sh && pass "shellcheck" || fail "shellcheck"
else
    fail "shellcheck not found (brew install shellcheck)"
fi

# ── Python syntax ──────────────────────────────────────────────
step "Python syntax check"
py_ok=true
for f in src/waf-rule-management/scripts/*.py; do
    python3 -m py_compile "$f" 2>&1 || { fail "py_compile: $f"; py_ok=false; }
done
$py_ok && pass "All .py files compile"

# ── Python --help flags ───────────────────────────────────────
step "Python --help flags"
help_ok=true
for f in src/waf-rule-management/scripts/*.py; do
    python3 "$f" --help >/dev/null 2>&1 || { fail "--help failed: $f"; help_ok=false; }
    # isolated mode (-I), as callers such as cve-rule-triage run the scripts
    python3 -I "$f" --help >/dev/null 2>&1 || { fail "--help failed under python -I: $f"; help_ok=false; }
done
$help_ok && pass "All .py scripts support --help"

# ── Unit tests ────────────────────────────────────────────────
step "Unit tests (pytest)"
# Set CRS_DIR to a coreruleset checkout to also check every CRS rule file.
if python3 -c "import pytest" 2>/dev/null; then
    python3 -m pytest -q tests && pass "pytest" || fail "pytest"
else
    fail "pytest not found (python3 -m pip install pytest)"
fi

# ── Agent Skill validation ────────────────────────────────────
step "Agent Skill validation (skills-ref)"
if command -v skills-ref &>/dev/null; then
    skills-ref validate src/waf-rule-management && pass "skills-ref validate" || fail "skills-ref validate"
else
    fail "skills-ref not found (pip install 'git+https://github.com/agentskills/agentskills.git#subdirectory=skills-ref')"
fi

# ── Summary ────────────────────────────────────────────────────
echo ""
if [ "$FAILED" -eq 0 ]; then
    printf "${GREEN}All checks passed.${NC}\n"
else
    printf "${RED}Some checks failed. Fix before pushing.${NC}\n"
    exit 1
fi
