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
    total_facturado = sum(item["importe"] for item in lista)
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
            "precio_abono": PRECIO_SUSCRIPCION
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

    c.execute("SELECT COUNT(*) as cant FROM comprobantes WHERE usuario_id = ?", (comp.usuario_id,))
    nro = c.fetchone()["cant"] + 1
    cae_simulado = f"74{datetime.now().strftime('%m%d%H%M%S')}"
    vto_cae = (datetime.now() + timedelta(days=10)).strftime("%Y-%m-%d")

    c.execute(
        "INSERT INTO comprobantes (usuario_id, numero_comprobante, fecha, concepto, receptor_doc, receptor_nombre, importe, cae, vto_cae) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (comp.usuario_id, nro, hoy, comp.concepto.strip(), comp.receptor_doc.strip(), comp.receptor_nombre.strip(), comp.importe, cae_simulado, vto_cae)
    )
    return {"mensaje": "Factura C emitida", "numero": nro, "cae": cae_simulado}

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
