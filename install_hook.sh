#!/usr/bin/env bash
# Instala el hook pre-commit en .git/hooks/
set -e

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"

if [ ! -d "$REPO_ROOT/.git" ]; then
    echo "ERROR: no es un repositorio git. Ejecuta 'git init' primero."
    exit 1
fi

cp "$REPO_ROOT/hooks/pre-commit" "$REPO_ROOT/.git/hooks/pre-commit"
chmod +x "$REPO_ROOT/.git/hooks/pre-commit"
echo "[OK] Hook pre-commit instalado en $REPO_ROOT/.git/hooks/pre-commit"
echo "    El hook se ejecutará automáticamente en cada 'git commit'."
