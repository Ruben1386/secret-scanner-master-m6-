#!/usr/bin/env bash
# Demo end-to-end del scanner: commit limpio -> commit bloqueado -> FP -> commit OK.
# Ejecutar desde la raíz del repositorio.
set -e

echo "================================================================"
echo "  DEMO Tarea 2 - Detector de secretos + git hook + allowlist"
echo "================================================================"
echo ""
echo "Estado del repositorio:"
git log --oneline | head -5
echo ""
echo "----------------------------------------------------------------"
echo "1. Escanear toda la carpeta examples/"
echo "----------------------------------------------------------------"
python3 secret_scanner.py scan examples/ || true
echo ""
echo "----------------------------------------------------------------"
echo "2. Verificar que el hook está instalado"
echo "----------------------------------------------------------------"
ls -la .git/hooks/pre-commit
echo ""
echo "----------------------------------------------------------------"
echo "3. Estado de la allowlist actual"
echo "----------------------------------------------------------------"
python3 secret_scanner.py allowlist list
echo ""
echo "----------------------------------------------------------------"
echo "4. Probar el hook manualmente (sin commitear)"
echo "----------------------------------------------------------------"
echo "Para reproducir el bloqueo:"
echo "    git add examples/config_with_keys.py"
echo "    git commit -m 'test'   # <-- el hook bloqueará"
echo ""
echo "Capturas reales de cada paso en: docs/DEMO_RESULTS.md"
