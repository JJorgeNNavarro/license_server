# Hermes POS — Servidor de Licencias

## Despliegue gratuito en Render.com

1. Crea una cuenta en https://render.com
2. **New → Web Service → "Build and deploy from a Git repo"**
3. Sube esta carpeta a GitHub (solo `license_server/`)
4. Configura el servicio:
   - **Build command:** `pip install -r requirements.txt`
   - **Start command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Agrega estas **Environment Variables** en Render:

| Variable                 | Valor                              |
|--------------------------|------------------------------------|
| `HERMES_LICENSE_SECRET`  | (mismo que pones en el POS)        |
| `HERMES_ADMIN_USER`      | admin                              |
| `HERMES_ADMIN_PASSWORD`  | (contraseña segura que elijas)     |

6. Una vez desplegado, copia la URL (ej. `https://hermes-licencias.onrender.com`)

---

## Configurar el POS para usar el servidor

En la computadora donde corre el POS, agrega la variable de entorno antes de arrancar:

```bash
set HERMES_LICENSE_SERVER=https://hermes-licencias.onrender.com
```

O en `start.bat`:
```bat
set HERMES_LICENSE_SERVER=https://hermes-licencias.onrender.com
cd backend && uvicorn main:app ...
```

---

## Panel de administración

Visita: `https://hermes-licencias.onrender.com/admin`
- Usuario: el valor de `HERMES_ADMIN_USER`
- Contraseña: el valor de `HERMES_ADMIN_PASSWORD`

Desde ahí puedes:
- Generar claves V1 o V2 (con nota del cliente)
- Ver cuáles están disponibles y cuáles ya fueron activadas
- Ver fecha de activación y datos del cliente

---

## Cómo funciona

1. Generates una clave en el panel admin (queda en la BD del servidor)
2. Le mandas la clave al cliente (WhatsApp, email, etc.)
3. El cliente la ingresa en **Configuración → Plan activo**
4. El POS llama al servidor, que verifica la firma HMAC + que no fue usada
5. El servidor la marca como usada (un solo uso para siempre)
6. El plan se activa en el POS

## Sin internet (modo local)

Si NO configuras `HERMES_LICENSE_SERVER`, el POS valida con HMAC local (multi-uso).
Las claves generadas con `generate_license.py` del backend funcionan en modo local.
