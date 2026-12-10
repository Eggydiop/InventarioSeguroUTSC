# Inventario Seguro UTSC
Laboratorio local de Seguridad en el Desarrollo de Aplicaciones. Datos ficticios únicamente.

## Instalación (macOS/Linux)
```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m flask --app app:create_app create-admin
python -m flask --app app:create_app run --port 8000
```
Abre http://127.0.0.1:8000. Crea el administrador con una contraseña de al menos 12 caracteres, sin reutilizar una contraseña personal. El registro web crea únicamente usuarios de consulta. El servidor de Flask es solo para laboratorio.

## Pruebas (otra terminal, dentro de esta carpeta)
```sh
source .venv/bin/activate
mkdir -p reports
python -m pytest -q
bandit -r app.py -f json -o reports/bandit.json
bandit -r app.py
cat instance/audit.log
```

## DAST (Docker Desktop)
Con la app funcionando en puerto 8000 y Docker Desktop iniciado, desde una segunda terminal:
```sh
mkdir -p reports
docker run --rm -v "$PWD/reports:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:8000 -r zap.html -J zap.json
```
Este comando corresponde al laboratorio propio en macOS. El escaneo baseline es pasivo y sin autenticación: no cubre todas las rutas protegidas. Complementarlo con las pruebas de roles y validación. No confundir advertencias con vulnerabilidades confirmadas. Un código de salida 2 puede indicar advertencias y no impide revisar el reporte.

## Controles y límites
- SQLite con parámetros enlazados; Jinja con escape automático; CSRF; hash de contraseñas de Werkzeug; roles verificables en servidor; sesiones con HttpOnly y SameSite; cabeceras de seguridad y logs JSON rotativos sin contraseñas.
- La demo utiliza HTTP local y no cifra el archivo SQLite en reposo. En producción: TLS, HTTPS_ONLY=1, APP_SECRET persistente de un gestor de secretos, cifrado de volumen y respaldos, servidor WSGI, limitación de intentos de login y control de acceso al archivo de logs.
- CORS no se habilita: la aplicación web funciona desde el mismo origen. No hay endpoints JWT.
- No publicar la carpeta instance/ ni los informes con datos sensibles. El workflow CI ejecuta pytest y Bandit; el DAST se ejecuta manualmente en entorno autorizado.
