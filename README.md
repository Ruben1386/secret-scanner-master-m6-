# Tarea 2 — Módulo 6: Detector de secretos en repositorios Git

Sistema de detección de secretos hardcodeados en código fuente, con hook de Git que bloquea commits y gestión de falsos positivos persistente.

**Asignatura:** Máster en IA Aplicada a la Ciberseguridad
**Módulo:** 6 — SecDevOps / Hardening / IR con ML
**Alumno:** Rubén Jiménez Ormad

**Repositorio público:** https://github.com/Ruben1386/secret-scanner-master-m6-

---

## Cobertura del enunciado

| Criterio | Puntos | Implementación |
|---|---|---|
| Repositorio Git | — | Repo público en GitHub + `.git/` versionado en el ZIP |
| Fichero código de ejemplo | — | `examples/example_app.py` (= FicheroT2.docx) + `config_with_keys.py` + `clean_module.py` |
| **Proceso de escáner** | **6** | `secret_scanner.py` — 19 patrones + entropía Shannon + filtro de placeholders |
| **Git hook** | **2** | Defensa en 3 capas: `pre-commit` + `pre-push` + GitHub Actions |
| **Marcar falso positivo** | **2** | CLI `allowlist add/list/remove` + inline markers (`# IGNORE`, `# noqa: secrets`) |

## Defensa en profundidad — 3 capas para "evitar la subida al servidor"

```
┌─────────────────────────────────────────────────────────────┐
│ Capa 1: pre-commit (local)                                  │
│   Cuándo: en cada 'git commit'                              │
│   Bloquea ANTES de que el secreto entre al historial local  │
│   Más temprano = más seguro                                 │
└─────────────────────────────────────────────────────────────┘
                            │
                            ▼   (si se hace 'git commit --no-verify')
┌─────────────────────────────────────────────────────────────┐
│ Capa 2: pre-push (local)                                    │
│   Cuándo: en cada 'git push'                                │
│   Última verificación local antes de subir al server remoto │
│   Cubre el bypass de pre-commit con --no-verify             │
└─────────────────────────────────────────────────────────────┘
                            │
                            ▼   (si el colaborador no instala los hooks)
┌─────────────────────────────────────────────────────────────┐
│ Capa 3: GitHub Actions (server)                             │
│   Cuándo: en cada push y cada PR                            │
│   El propio servidor ejecuta el scanner — no se puede saltar│
│   Bloqueo del merge si detecta secretos                     │
│   Workflow: .github/workflows/secret-scan.yml               │
└─────────────────────────────────────────────────────────────┘
```

Esta arquitectura cumple literal y figuradamente el requisito *"evitar la subida de ficheros al servidor"*: pre-commit/pre-push impiden que el secreto salga de la máquina; GitHub Actions impide que se merge al `main` aunque alguien sin hooks haga push directo.

---

## Arquitectura de detección (3 capas)

```
                  ┌─────────────────────────────┐
                  │     secret_scanner.py       │
                  │   (Python 3.10+, stdlib)    │
                  └──────────────┬──────────────┘
                                 │
       ┌─────────────────────────┼─────────────────────────┐
       ▼                         ▼                         ▼
┌──────────────┐        ┌──────────────────┐      ┌─────────────────┐
│  Patterns    │        │  Keyword+value   │      │  Entropía       │
│  (regex)     │        │   (asignación)   │      │  (Shannon ≥4.5) │
├──────────────┤        ├──────────────────┤      ├─────────────────┤
│ AWS, GCP,    │        │ password=        │      │ random-like     │
│ GitHub PAT,  │        │ api_key=         │      │ tokens b64/hex  │
│ Stripe, JWT, │        │ secret=          │      │ length ≥ 20     │
│ OpenAI,      │        │ token=           │      └─────────────────┘
│ Anthropic,   │        └──────────────────┘
│ DB strings,  │
│ Private Keys │
└──────────────┘
       │                         │                         │
       └─────────────────────────┴─────────────────────────┘
                                 │
                                 ▼
                  ┌─────────────────────────────┐
                  │ Filtros de falso positivo:  │
                  │  1. inline markers en línea │
                  │  2. .secrets-allowlist.json │
                  │     (SHA256 file|line|val)  │
                  │  3. heurística placeholder  │
                  │     (example, dummy, ...)   │
                  └─────────────────────────────┘
```

### 19 patrones implementados

AWS Access Key ID · AWS Secret Access Key · GitHub Personal Access Token · GitHub OAuth · GitHub App · GitHub Fine-grained · Google API Key · Slack Token · Stripe Live · Stripe Test · OpenAI API Key · Anthropic API Key · JWT · Private Key (RSA/OpenSSH/EC/DSA/PGP) · Generic Password · Generic API Key · Generic Secret · Generic Token · Database Connection String

---

## Uso

### Instalación
```bash
git clone <repo>
cd modulo6_tarea2
bash install_hook.sh   # instala .git/hooks/pre-commit
```

### Comandos

```bash
# Escanear toda la carpeta actual
python3 secret_scanner.py scan

# Escanear fichero o directorio concreto
python3 secret_scanner.py scan examples/

# Solo ficheros staged (modo hook)
python3 secret_scanner.py scan --staged

# Salida JSON
python3 secret_scanner.py scan --json

# Marcar un secreto como falso positivo
python3 secret_scanner.py allowlist add examples/example_app.py:7 --reason "Fichero demo"

# Listar la allowlist
python3 secret_scanner.py allowlist list

# Eliminar una entrada por fingerprint
python3 secret_scanner.py allowlist remove 3bdc984c39530962
```

### Marcar inline (no requiere CLI)
```python
test_password = "testsecret"  # IGNORE
api_key = "xxx"  # noqa: secrets
private_key = "yyy"  # pragma: allowlist
```

---

## Git hook — flujo de bloqueo

El hook `pre-commit` se ejecuta automáticamente en cada `git commit`:

1. Captura los ficheros staged con `git diff --cached --name-only`
2. Llama a `secret_scanner.py scan --staged`
3. Si exit code != 0 → **bloquea el commit** con guía sobre cómo marcar FP
4. Si exit code == 0 → permite el commit

Para saltarse puntualmente (no recomendado): `git commit --no-verify`

---

## Falsos positivos — dos vías

### A) Inline (rápido, en código)
Añade un comentario al final de la línea con uno de estos markers:
- `# IGNORE`
- `# noqa: secrets`
- `# pragma: allowlist`
- `# secret-scanner: ignore`

### B) Persistente (allowlist por hash)
Cada entrada se identifica por `SHA256(file_path | line_number | secret_value)[:16]`.

```bash
python3 secret_scanner.py allowlist add path/to/file.py:42 --reason "..."
```

Esto añade una entrada a `.secrets-allowlist.json`. Si el secreto cambia o se mueve de línea, el hash cambia y vuelve a reportarse — eso es **deliberado** para evitar que un cambio malicioso pase desapercibido.

---

## Estructura del repositorio

```
modulo6_tarea2/
├── .git/                          # Repo Git real
├── .gitignore
├── .secrets-allowlist.json        # Falsos positivos persistentes
├── secret_scanner.py              # CLI + motor de detección
├── install_hook.sh                # Instalador del hook
├── hooks/
│   └── pre-commit                 # Hook versionado en el repo
├── examples/
│   ├── example_app.py             # = FicheroT2.docx (con securepassword123)
│   ├── config_with_keys.py        # Múltiples tipos de secreto sintéticos
│   └── clean_module.py            # Sin secretos (control)
├── docs/
│   └── DEMO_RESULTS.md            # Evidencia capturada del flujo end-to-end
├── demo.sh                        # Script reproducible del demo
├── requirements.txt
└── README.md
```

---

## Demo reproducible

Ejecuta `bash demo.sh` desde un repo limpio para reproducir el flujo completo:
1. Commit con archivos limpios → pasa
2. Intento de commit con secretos → hook bloquea con detalle de cada hallazgo
3. Marcar uno como falso positivo → re-commit pasa

Las capturas reales de la ejecución están en `docs/DEMO_RESULTS.md`.

---

## Decisiones técnicas

- **Sin dependencias externas** — solo stdlib de Python 3.10+. Más portable, menos superficie de ataque, despliegue trivial.
- **Detección híbrida (3 capas)** — los patterns conocidos pillan los formatos típicos; keyword+value pilla las asignaciones genéricas; entropía pilla los random tokens propietarios. Las 3 capas son complementarias.
- **Fingerprint por contenido** — `SHA256(file|line|secret)` permite que el allowlist sobreviva a renames de variables si el secreto y la línea no cambian, pero detecta si el secreto cambia (intencional, evita ataques de "rotar la allowlist").
- **Inline + persistente** — cubre los dos casos típicos: `# IGNORE` para tests y mocks evidentes, allowlist persistente para casos validados manualmente con razón documentada.
- **Filtro de placeholders** — palabras tipo `example`, `dummy`, `your_key`, `placeholder` se filtran para reducir ruido en docstrings y plantillas.
