import os
import json
import hashlib
from datetime import datetime, timedelta
from typing import Optional
import requests
from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import base64
from cryptography.fernet import Fernet
_secret_raw = os.getenv("ENCRYPTION_SECRET", "FacturadorArcaSeguro2026Clave32=").encode("utf-8")
_fernet_key = base64.urlsafe_b64encode(hashlib.sha256(_secret_raw).digest())
cifrador = Fernet(_fernet_key)

def cifrar_dato(texto: str) -> str:
    if not texto:
        return ""
    return cifrador.encrypt(texto.encode("utf-8")).decode("utf-8")

def descifrar_dato(texto: str) -> str:
    if not texto:
        return ""
    try:
        return cifrador.decrypt(texto.encode("utf-8")).decode("utf-8")
    except Exception:
        return texto

from arca_ws import generar_clave_y_csr, obtener_ticket_wsaa, emitir_factura_c_arca, emitir_nota_credito_c_arca

app = FastAPI(title="Facturador ARCA SaaS")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

TURSO_URL = os.getenv("TURSO_URL", "").replace("libsql://", "https://")
TURSO_TOKEN = os.getenv("TURSO_TOKEN", "")
CLAVE_DUENO = os.getenv("ADMIN_PASSWORD", "admin1234")
PRECIO_SUSCRIPCION = float(os.getenv("PRECIO_ABONO", "8500"))
MP_ACCESS_TOKEN = os.getenv("MP_ACCESS_TOKEN", "").strip()
sesion_http = requests.Session()

class TursoCursor:
    def __init__(self):
        self.rows = []
        self.cols = []

    def execute(self, sql: str, params: tuple = ()):
        if not TURSO_URL:
            raise HTTPException(status_code=500, detail="Falta configurar TURSO_URL en Render")
        args = []
        for p in params:
            if p is None:
                args.append({"type": "null"})
            elif isinstance(p, int):
                args.append({"type": "integer", "value": str(p)})
            elif isinstance(p, float):
                args.append({"type": "float", "value": p})
            else:
                args.append({"type": "text", "value": str(p)})

        res = sesion_http.post(
            f"{TURSO_URL}/v2/pipeline",
            headers={"Authorization": f"Bearer {TURSO_TOKEN}", "Content-Type": "application/json"},
            json={"requests": [{"type": "execute", "stmt": {"sql": sql, "args": args}}, {"type": "close"}]},
            timeout=10
        )
        data = res.json()
        resultado = data["results"][0]
        if resultado["type"] == "error":
            raise Exception(resultado["error"]["message"])
        resp = resultado["response"]["result"]
        self.cols = [c["name"] for c in resp.get("cols", [])]
        self.rows = []
        for r in resp.get("rows", []):
            fila = {}
            for i, col_name in enumerate(self.cols):
                celda = r[i]
                if celda["type"] == "null":
                    fila[col_name] = None
                elif celda["type"] == "integer":
                    fila[col_name] = int(celda["value"])
                elif celda["type"] == "float":
                    fila[col_name] = float(celda["value"])
                else:
                    fila[col_name] = celda["value"]
            self.rows.append(fila)
        return self

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

def iniciar_db():
    if not TURSO_URL:
        return
    c = TursoCursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            cuit TEXT DEFAULT '',
            punto_venta INTEGER DEFAULT 1,
            categoria TEXT DEFAULT 'A',
            vence_abono TEXT NOT NULL,
            fecha_alta TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS comprobantes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            numero_comprobante INTEGER NOT NULL,
            fecha TEXT NOT NULL,
            concepto TEXT NOT NULL,
            receptor_doc TEXT DEFAULT 'Consumidor Final',
            receptor_nombre TEXT DEFAULT 'Consumidor Final',
            importe REAL NOT NULL,
            cae TEXT NOT NULL,
            vto_cae TEXT NOT NULL
        )
    """)
    for col_sql in [
        "ALTER TABLE usuarios ADD COLUMN modo_arca TEXT DEFAULT 'simulado'",
        "ALTER TABLE usuarios ADD COLUMN cert_pem TEXT DEFAULT ''",
        "ALTER TABLE usuarios ADD COLUMN key_pem TEXT DEFAULT ''",
        "ALTER TABLE usuarios ADD COLUMN wsaa_token TEXT DEFAULT ''",
        "ALTER TABLE usuarios ADD COLUMN wsaa_sign TEXT DEFAULT ''",
        "ALTER TABLE usuarios ADD COLUMN wsaa_exp TEXT DEFAULT ''"
        "ALTER TABLE comprobantes ADD COLUMN tipo_cbte INTEGER DEFAULT 11",
        "ALTER TABLE comprobantes ADD COLUMN anulada INTEGER DEFAULT 0",
        
    ]:
        try:
            c.execute(col_sql)
        except Exception:
            pass

try:
    iniciar_db()
except Exception as e:
    print("Aviso DB:", e)

def hash_pass(p: str) -> str:
    return hashlib.sha256(p.encode()).hexdigest()

class RegistroUsuario(BaseModel):
    nombre: str
    email: str
    password: str
    cuit: str = ""

class LoginUsuario(BaseModel):
    email: str
    password: str

class DatosFiscales(BaseModel):
    cuit: str
    punto_venta: int
    categoria: str

class NuevoComprobante(BaseModel):
    usuario_id: int
    concepto: str
    receptor_doc: str = "0"
    receptor_nombre: str = "Consumidor Final"
    importe: float

@app.get("/")
def inicio():
    return FileResponse("app.html")

@app.post("/registro")
def registrar(datos: RegistroUsuario):
    c = TursoCursor()
    vence = (datetime.now() + timedelta(days=7)).strftime("%Y-%m-%d")
    hoy = datetime.now().strftime("%Y-%m-%d")
    try:
        c.execute(
            "INSERT INTO usuarios (nombre, email, password_hash, cuit, vence_abono, fecha_alta) VALUES (?, ?, ?, ?, ?, ?)",
            (datos.nombre.strip(), datos.email.strip().lower(), hash_pass(datos.password), datos.cuit.strip(), vence, hoy)
        )
    except Exception:
        raise HTTPException(status_code=400, detail="Ese correo ya está registrado")
    return {"mensaje": "Cuenta creada con 7 días de prueba gratis", "vence_abono": vence}

@app.post("/login")
def login(datos: LoginUsuario):
    c = TursoCursor()
    c.execute("SELECT * FROM usuarios WHERE email = ? AND password_hash = ?", (datos.email.strip().lower(), hash_pass(datos.password)))
    u = c.fetchone()
    if not u:
        raise HTTPException(status_code=401, detail="Correo o contraseña incorrectos")
    return {
        "id": u["id"],
        "nombre": u["nombre"],
        "email": u["email"],
        "cuit": u["cuit"],
        "punto_venta": u["punto_venta"],
        "categoria": u["categoria"],
        "vence_abono": u["vence_abono"],
        "precio_abono": PRECIO_SUSCRIPCION
    }

@app.put("/usuarios/{uid}/fiscal")
def actualizar_fiscal(uid: int, datos: DatosFiscales):
    c = TursoCursor()
    c.execute("UPDATE usuarios SET cuit = ?, punto_venta = ?, categoria = ? WHERE id = ?", (datos.cuit.strip(), datos.punto_venta, datos.categoria, uid))
    return {"ok": True}

@app.get("/usuarios/{uid}/resumen")
def obtener_resumen(uid: int):
    c = TursoCursor()
    c.execute("SELECT * FROM usuarios WHERE id = ?", (uid,))
    u = c.fetchone()
    if not u:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    c.execute("SELECT * FROM comprobantes WHERE usuario_id = ? ORDER BY id DESC", (uid,))
    lista = c.fetchall()
    total_facturado = sum((-item["importe"] if (item.get("tipo_cbte") or 11) == 13 else item["importe"]) for item in lista)
    hoy = datetime.now().strftime("%Y-%m-%d")
    activo = u["vence_abono"] >= hoy
    return {
        "usuario": {
            "id": u["id"],
            "nombre": u["nombre"],
            "cuit": u["cuit"],
            "punto_venta": u["punto_venta"],
            "categoria": u["categoria"],
            "vence_abono": u["vence_abono"],
            "activo": activo,
            "precio_abono": PRECIO_SUSCRIPCION,
             "modo_arca": u.get("modo_arca") or "simulado",
            "tiene_cert": bool(u.get("cert_pem"))    
        },
        "total_facturado": total_facturado,
        "comprobantes": lista
    }

@app.post("/comprobantes")
def emitir_comprobante(comp: NuevoComprobante):
    c = TursoCursor()
    c.execute("SELECT * FROM usuarios WHERE id = ?", (comp.usuario_id,))
    u = c.fetchone()
    if not u:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    hoy = datetime.now().strftime("%Y-%m-%d")
    if u["vence_abono"] < hoy:
        raise HTTPException(status_code=403, detail="Tu abono mensual está vencido. Renuévalo para seguir facturando.")

    modo = u.get("modo_arca") or "simulado"
    if modo in ("homologacion", "produccion"):
        if not u.get("cuit") or not u.get("cert_pem") or not u.get("key_pem"):
            raise HTTPException(status_code=400, detail="Falta cargar tu CUIT, Clave Privada o Certificado (.crt) de ARCA")
        try:
            token, sign = u.get("wsaa_token") or "", u.get("wsaa_sign") or ""
            exp = u.get("wsaa_exp") or ""
            ahora_iso = datetime.now().isoformat()
            if not token or not exp or exp[:19] <= ahora_iso[:19]:
                token, sign, exp = obtener_ticket_wsaa(u["cert_pem"], descifrar_dato(u["key_pem"]), modo)

                c.execute("UPDATE usuarios SET wsaa_token = ?, wsaa_sign = ?, wsaa_exp = ? WHERE id = ?", (token, sign, exp, comp.usuario_id))
            nro, cae_final, vto_cae = emitir_factura_c_arca(
                u["cuit"], int(u.get("punto_venta") or 1), token, sign, comp.importe, comp.receptor_doc, modo
            )
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))
    else:
        c.execute("SELECT COUNT(*) as cant FROM comprobantes WHERE usuario_id = ? AND COALESCE(tipo_cbte, 11) = 11", (comp.usuario_id,))
        nro = c.fetchone()["cant"] + 1
        cae_final = f"74{datetime.now().strftime('%m%d%H%M%S')}"
        vto_cae = (datetime.now() + timedelta(days=10)).strftime("%Y-%m-%d")

    c.execute(
        "INSERT INTO comprobantes (usuario_id, numero_comprobante, fecha, concepto, receptor_doc, receptor_nombre, importe, cae, vto_cae) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (comp.usuario_id, nro, hoy, comp.concepto.strip(), comp.receptor_doc.strip(), comp.receptor_nombre.strip(), comp.importe, cae_final, vto_cae)
    )
    return {"mensaje": f"Factura C emitida ({modo})", "numero": nro, "cae": cae_final}

@app.put("/admin/renovar/{uid}")
def renovar_manual(uid: int, x_admin_key: Optional[str] = Header(None)):
    if x_admin_key != CLAVE_DUENO:
        raise HTTPException(status_code=401, detail="Clave de dueño inválida")
    c = TursoCursor()
    nuevo_vto = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")
    c.execute("UPDATE usuarios SET vence_abono = ? WHERE id = ?", (nuevo_vto, uid))
    return {"ok": True, "vence_abono": nuevo_vto}
@app.post("/pagos/crear/{uid}")
def crear_link_pago(uid: int, request: Request):
    if not MP_ACCESS_TOKEN:
        raise HTTPException(status_code=500, detail="Falta configurar MP_ACCESS_TOKEN en Render")
    c = TursoCursor()
    c.execute("SELECT email, nombre FROM usuarios WHERE id = ?", (uid,))
    u = c.fetchone()
    if not u:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    base_url = str(request.base_url).rstrip("/").replace("http://", "https://")
    payload = {
        "items": [{
            "title": "Abono Mensual Facturador ARCA (30 días)",
            "quantity": 1,
            "unit_price": PRECIO_SUSCRIPCION,
            "currency_id": "ARS"
        }],
        "payer": {"email": u["email"]},
        "external_reference": str(uid),
        "back_urls": {"success": base_url, "failure": base_url, "pending": base_url},
        "auto_return": "approved",
        "notification_url": f"{base_url}/webhook/mercadopago"
    }
    res = sesion_http.post(
        "https://api.mercadopago." + "com/checkout/preferences",
        headers={"Authorization": f"Bearer {MP_ACCESS_TOKEN}", "Content-Type": "application/json"},
        json=payload,
        timeout=10
    )
    if res.status_code not in (200, 201):
        raise HTTPException(status_code=400, detail=f"Mercado Pago ({res.status_code}): {res.text[:150]}")
    data = res.json()
    return {"init_point": data.get("init_point")}

@app.post("/webhook/mercadopago")
async def webhook_mercadopago(request: Request):
    params = dict(request.query_params)
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass

    payment_id = params.get("data.id") or params.get("id") or (body.get("data") or {}).get("id")
    tipo = params.get("type") or params.get("topic") or body.get("type")

    if tipo == "payment" and payment_id and MP_ACCESS_TOKEN:
        res = sesion_http.get(
            "https://api.mercadopago." + f"com/v1/payments/{payment_id}",
            headers={"Authorization": f"Bearer {MP_ACCESS_TOKEN}"},
            timeout=10
        )
        if res.status_code == 200:
            pago = res.json()
            if pago.get("status") == "approved" and pago.get("external_reference"):
                uid = int(pago["external_reference"])
                c = TursoCursor()
                c.execute("SELECT vence_abono FROM usuarios WHERE id = ?", (uid,))
                u = c.fetchone()
                if u:
                    hoy = datetime.now().strftime("%Y-%m-%d")
                    base_fecha = datetime.strptime(max(u["vence_abono"], hoy), "%Y-%m-%d")
                    nuevo_vto = (base_fecha + timedelta(days=30)).strftime("%Y-%m-%d")
                    c.execute("UPDATE usuarios SET vence_abono = ? WHERE id = ?", (nuevo_vto, uid))
    return {"ok": True}
class ConfigArca(BaseModel):
    modo_arca: str
    cert_pem: str = ""

@app.post("/usuarios/{uid}/arca/generar-csr")
def crear_csr_usuario(uid: int):
    c = TursoCursor()
    c.execute("SELECT nombre, cuit FROM usuarios WHERE id = ?", (uid,))
    u = c.fetchone()
    if not u or not u.get("cuit"):
        raise HTTPException(status_code=400, detail="Primero guardá tu CUIT en Mis Datos Fiscales")
    key_pem, csr_pem = generar_clave_y_csr(u["cuit"], u["nombre"])
    c.execute("UPDATE usuarios SET key_pem = ?, wsaa_token = '', wsaa_sign = '', wsaa_exp = '' WHERE id = ?", (cifrar_dato(key_pem), uid))
    return {"csr": csr_pem}

@app.put("/usuarios/{uid}/arca/certificado")
def guardar_certificado_arca(uid: int, datos: ConfigArca):
    c = TursoCursor()
    if datos.cert_pem.strip():
        c.execute(
            "UPDATE usuarios SET modo_arca = ?, cert_pem = ?, wsaa_token = '', wsaa_sign = '', wsaa_exp = '' WHERE id = ?",
            (datos.modo_arca, datos.cert_pem.strip(), uid)
        )
    else:
        c.execute("UPDATE usuarios SET modo_arca = ? WHERE id = ?", (datos.modo_arca, uid))
    return {"ok": True}

class RecuperoPass(BaseModel):
    email: str
    cuit: str
    nueva_password: str

class ResetAdminPass(BaseModel):
    nueva_password: str

@app.post("/recuperar-password")
def recuperar_password(datos: RecuperoPass):
    cuit_limpio = "".join(filter(str.isdigit, datos.cuit))
    if len(cuit_limpio) < 8:
        raise HTTPException(status_code=400, detail="Ingresá un CUIT válido")
    c = TursoCursor()
    c.execute("SELECT id, cuit FROM usuarios WHERE email = ?", (datos.email.strip().lower(),))
    u = c.fetchone()
    if not u or "".join(filter(str.isdigit, u["cuit"] or "")) != cuit_limpio:
        raise HTTPException(status_code=400, detail="El correo y el CUIT no coinciden con ninguna cuenta")
    c.execute("UPDATE usuarios SET password_hash = ? WHERE id = ?", (hash_pass(datos.nueva_password), u["id"]))
    return {"mensaje": "✅ Contraseña actualizada. Ya podés ingresar."}

@app.put("/admin/reset-pass/{uid}")
def reset_pass_admin(uid: int, datos: ResetAdminPass, x_admin_key: Optional[str] = Header(None)):
    if x_admin_key != CLAVE_DUENO:
        raise HTTPException(status_code=401, detail="Clave de dueño inválida")
    c = TursoCursor()
    c.execute("UPDATE usuarios SET password_hash = ? WHERE id = ?", (hash_pass(datos.nueva_password), uid))
    return {"ok": True}

    return {"ok": True}
@app.get("/admin")
def ver_panel_admin_saas():
    return FileResponse("admin.html")

@app.get("/admin/datos")
def obtener_datos_admin(x_admin_key: Optional[str] = Header(None)):
    if x_admin_key != CLAVE_DUENO:
        raise HTTPException(status_code=401, detail="Clave de dueño inválida")
    c = TursoCursor()
    c.execute("SELECT id, nombre, email, cuit, punto_venta, categoria, vence_abono, fecha_alta, modo_arca, cert_pem FROM usuarios ORDER BY id DESC")
    usuarios = c.fetchall()
    c.execute("SELECT usuario_id, COUNT(*) as cant, COALESCE(SUM(importe), 0) as total FROM comprobantes GROUP BY usuario_id")
    stats_comp = {row["usuario_id"]: row for row in c.fetchall()}

    hoy = datetime.now().strftime("%Y-%m-%d")
    lista = []
    activos = 0
    for u in usuarios:
        es_activo = (u["vence_abono"] or "") >= hoy
        if es_activo:
            activos += 1
        st = stats_comp.get(u["id"], {"cant": 0, "total": 0})
        lista.append({
            "id": u["id"],
            "nombre": u["nombre"],
            "email": u["email"],
            "cuit": u["cuit"] or "-",
            "categoria": u["categoria"] or "A",
            "vence_abono": u["vence_abono"],
            "fecha_alta": u["fecha_alta"],
            "activo": es_activo,
            "modo_arca": u.get("modo_arca") or "simulado",
            "tiene_cert": bool(u.get("cert_pem")),
            "cant_facturas": st["cant"],
            "monto_facturado": st["total"]
        })

    return {
        "precio_abono": PRECIO_SUSCRIPCION,
        "total_usuarios": len(lista),
        "activos": activos,
        "vencidos": len(lista) - activos,
        "ingresos_mensuales_est": activos * PRECIO_SUSCRIPCION,
        "usuarios": lista
    }
@app.post("/comprobantes/{cid}/anular")
def anular_comprobante(cid: int):
    c = TursoCursor()
    for sql_mig in [
        "ALTER TABLE comprobantes ADD COLUMN tipo_cbte INTEGER DEFAULT 11",
        "ALTER TABLE comprobantes ADD COLUMN anulada INTEGER DEFAULT 0"
    ]:
        try:
            c.execute(sql_mig)
        except Exception:
            pass

    c.execute("SELECT * FROM comprobantes WHERE id = ?", (cid,))
    orig = c.fetchone()
    if not orig:
        raise HTTPException(status_code=404, detail="Comprobante no encontrado")
    if (orig.get("tipo_cbte") or 11) == 13 or orig.get("anulada") == 1:
        raise HTTPException(status_code=400, detail="Este comprobante ya fue anulado")

    c.execute("SELECT * FROM usuarios WHERE id = ?", (orig["usuario_id"],))
    u = c.fetchone()
    hoy = datetime.now().strftime("%Y-%m-%d")
    if u["vence_abono"] < hoy:
        raise HTTPException(status_code=403, detail="Tu abono mensual está vencido")

    modo = u.get("modo_arca") or "simulado"
    if modo in ("homologacion", "produccion"):
        try:
            token, sign = u.get("wsaa_token") or "", u.get("wsaa_sign") or ""
            exp = u.get("wsaa_exp") or ""
            if not token or not exp or exp[:19] <= datetime.now().isoformat()[:19]:
                token, sign, exp = obtener_ticket_wsaa(u["cert_pem"], descifrar_dato(u["key_pem"]), modo)
                c.execute("UPDATE usuarios SET wsaa_token = ?, wsaa_sign = ?, wsaa_exp = ? WHERE id = ?", (token, sign, exp, u["id"]))
            nro_nc, cae_nc, vto_nc = emitir_nota_credito_c_arca(
                u["cuit"], int(u.get("punto_venta") or 1), token, sign,
                float(orig["importe"]), orig["receptor_doc"], int(orig["numero_comprobante"]), orig["fecha"], modo
            )
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))
    else:
        c.execute("SELECT COUNT(*) as cant FROM comprobantes WHERE usuario_id = ? AND tipo_cbte = 13", (u["id"],))
        nro_nc = c.fetchone()["cant"] + 1
        cae_nc = f"74{datetime.now().strftime('%m%d%H%M%S')}"
        vto_nc = (datetime.now() + timedelta(days=10)).strftime("%Y-%m-%d")

    concepto_nc = f"Anulación Factura C #{str(u.get('punto_venta') or 1).zfill(4)}-{str(orig['numero_comprobante']).zfill(8)}"
    c.execute(
        "INSERT INTO comprobantes (usuario_id, numero_comprobante, fecha, concepto, receptor_doc, receptor_nombre, importe, cae, vto_cae, tipo_cbte, anulada) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 13, 0)",
        (u["id"], nro_nc, hoy, concepto_nc, orig["receptor_doc"], orig["receptor_nombre"], orig["importe"], cae_nc, vto_nc)
    )
    c.execute("UPDATE comprobantes SET anulada = 1 WHERE id = ?", (cid,))
    return {"mensaje": "✅ Nota de Crédito C emitida correctamente", "numero": nro_nc, "cae": cae_nc}
