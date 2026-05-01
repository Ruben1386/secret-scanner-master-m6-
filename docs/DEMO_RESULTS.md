# Evidencia del Demo End-to-End

Capturas reales de la ejecución del scanner + git hook + flujo de falso positivo.

## Paso 1: Commit inicial con archivos limpios (sin secretos)
```
$ git add (ficheros base)
$ git commit -m 'feat: scanner inicial + hook + ejemplo limpio'
[pre-commit] Buscando secretos en ficheros staged...
Ficheros escaneados: 8
[32m[OK] No se han detectado secretos.[0m
[pre-commit] OK
[main (root-commit) 26af344] feat: scanner inicial + hook + ejemplos
 9 files changed, 735 insertions(+)
 create mode 100644 .gitignore
 create mode 100644 .secrets-allowlist.json
 create mode 100644 README.md
 create mode 100755 demo.sh
 create mode 100644 examples/clean_module.py
 create mode 100755 hooks/pre-commit
 create mode 100755 install_hook.sh
 create mode 100644 requirements.txt
 create mode 100755 secret_scanner.py
```

## Paso 2: Intento de commit con secretos -> HOOK BLOQUEA
```
$ git commit -m 'add: ejemplos con secretos'
[pre-commit] Buscando secretos en ficheros staged...
Ficheros escaneados: 2
[31m[FAIL] Se han detectado 12 posibles secretos:[0m

  [1] [33mAWS Access Key ID[0m  (high)
      Fichero:    examples/config_with_keys.py:5:22
      Secreto:    AKIAQ4VXR8M9PZ3JKLBC
      Fingerprint: d5eaf7de748e591e

  [2] [33mAWS Secret Access Key[0m  (high)
      Fichero:    examples/config_with_keys.py:6:1
      Secreto:    AWS_SE...xyz"
      Fingerprint: 2cdcf69eaf2900c1

  [3] [33mOpenAI API Key[0m  (high)
      Fichero:    examples/config_with_keys.py:8:19
      Secreto:    sk-pro...B3cD
      Fingerprint: 687f819afa774be9

  [4] [33mGeneric API Key Assignment[0m  (high)
      Fichero:    examples/config_with_keys.py:8:8
      Secreto:    API_KE...3cD"
      Fingerprint: 463e8552add44062

  [5] [33mGitHub Personal Access Token[0m  (high)
      Fichero:    examples/config_with_keys.py:10:15
      Secreto:    ghp_xY3kK7zP9aBcDeFgHiJkLmNoPqRsTuVwXyZ1
      Fingerprint: d90a0336b52c4a41

  [6] [33mGoogle API Key[0m  (high)
      Fichero:    examples/config_with_keys.py:12:19
      Secreto:    AIzaSyD8L7Zb3Q5vN1kPxRtWfHmCgKjN0X5pYqM
      Fingerprint: 5051f75d8ba5e082

  [7] [33mGeneric API Key Assignment[0m  (high)
      Fichero:    examples/config_with_keys.py:12:8
      Secreto:    API_KE...YqM"
      Fingerprint: f76f0843e40b5b55

  [8] [33mStripe Live Secret Key[0m  (high)
      Fichero:    examples/config_with_keys.py:14:18
      Secreto:    sk_live_kT8nP3xQ2vR9wB7cM5jH4dF6
      Fingerprint: 506ca3af7ec5e07a

  [9] [33mGeneric Secret Assignment[0m  (high)
      Fichero:    examples/config_with_keys.py:14:8
      Secreto:    SECRET...dF6"
      Fingerprint: 74fe628d550dec0d

  [10] [33mHigh-Entropy String[0m  (medium)
      Fichero:    examples/config_with_keys.py:19:5
      Secreto:    SflKxw...sw5c
      Fingerprint: 0a6bedb0e3385d03

  [11] [33mDatabase Connection String[0m  (high)
      Fichero:    examples/config_with_keys.py:22:11
      Secreto:    postgresql://prod_user:R7Bh3nT9pXqLm2v@
      Fingerprint: ffb405964e166f4b

  [12] [33mGeneric Password Assignment[0m  (high)
      Fichero:    examples/example_app.py:7:11
      Secreto:    password = "securepassword123"
      Fingerprint: 3bdc984c39530962

Para marcar como falso positivo:
  python secret_scanner.py allowlist add <fichero>:<linea> --reason "..."

[pre-commit] BLOQUEADO: se han detectado secretos en los ficheros staged.
[pre-commit] Si son falsos positivos, márcalos:
    python secret_scanner.py allowlist add <fichero>:<linea> --reason "..."
[pre-commit] o usa el marker '# noqa: secrets' al final de la línea afectada.
```

## Paso 3: Marcar 'securepassword123' como falso positivo
```
$ python3 secret_scanner.py allowlist add examples/example_app.py:7 --reason '...'
  + Marcado como falso positivo: Generic Password Assignment en examples/example_app.py:7 (fp=3bdc984c39530962)

[OK] 1 entrada(s) añadida(s) a .secrets-allowlist.json
```

## Paso 4: Listar allowlist
```
Allowlist (1 entradas):

  fp=3bdc984c39530962  examples/example_app.py:7
     regla: Generic Password Assignment
     valor: password = "securepassword123"
     razón: Fichero demo del enunciado, secreto intencional para validar el scanner
     añadido: 2026-05-01 17:04:14

```

## Paso 5: Re-escanear -> ya NO se reporta el secreto allowlisteado
```
$ python3 secret_scanner.py scan examples/example_app.py
Ficheros escaneados: 1
[32m[OK] No se han detectado secretos.[0m
     (1 hallazgos suprimidos por allowlist)
```

## Paso 6: Commit de example_app.py + allowlist actualizada -> AHORA PASA
```
Unstaged changes after reset:
M	.secrets-allowlist.json
$ git commit -m 'demo: ejemplo con FP marcado'
[pre-commit] Buscando secretos en ficheros staged...
Ficheros escaneados: 1
[32m[OK] No se han detectado secretos.[0m
     (1 hallazgos suprimidos por allowlist)
[pre-commit] OK
[main 8809016] demo: ejemplo example_app.py con FP de securepassword123 marcado
 2 files changed, 69 insertions(+), 2 deletions(-)
 create mode 100644 examples/example_app.py
```

## Paso 7: Estado final del repositorio
```
$ git log --oneline
8809016 demo: ejemplo example_app.py con FP de securepassword123 marcado
26af344 feat: scanner inicial + hook + ejemplos

$ git status -s
?? examples/config_with_keys.py

$ ls -la .git/hooks/pre-commit
-rwxr-xr-x 1 rnor1 rnor1 1308 May  1 17:03 .git/hooks/pre-commit
```
