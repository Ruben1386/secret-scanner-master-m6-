#!/usr/bin/env bash
# Instala los hooks pre-commit y pre-push en .git/hooks/
set -e

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"

if [ ! -d "$REPO_ROOT/.git" ]; then
    echo "ERROR: no es un repositorio git. Ejecuta 'git init' primero."
    exit 1
fi

for hook in pre-commit pre-push; do
    if [ ! -f "$REPO_ROOT/hooks/$hook" ]; then
        echo "WARN: hooks/$hook no encontrado, saltando"
        continue
    fi
    cp "$REPO_ROOT/hooks/$hook" "$REPO_ROOT/.git/hooks/$hook"
    chmod +x "$REPO_ROOT/.git/hooks/$hook"
    echo "[OK] Hook $hook instalado en $REPO_ROOT/.git/hooks/$hook"
done

echo ""
echo "Defensa en 3 capas activa:"
echo "  1. pre-commit: bloquea secretos antes de entrar al historial local"
echo "  2. pre-push:   bloquea push al servidor (cubre --no-verify)"
echo "  3. GitHub Actions (.github/workflows/secret-scan.yml): backstop server-side"
