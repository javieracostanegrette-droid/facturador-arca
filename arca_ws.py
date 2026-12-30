import base64
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
import requests
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7

URLS_ARCA = {
    "homologacion": {
        "wsaa": "https://wsaahomo.afip." + "gov.ar/ws/services/LoginCms",
        "wsfe": "https://wswhomo.afip." + "gov.ar/wsfev1/service.asmx"
    },
    "produccion": {
        "wsaa": "https://wsaa.afip." + "gov.ar/ws/services/LoginCms",
        "wsfe": "https://servicios1.afip." + "gov.ar/wsfev1/service.asmx"
    }
}

NS_SOAP = "http://schemas.xmlsoap." + "org/soap/envelope/"
NS_WSAA = "http://desein.afip." + "gov"
NS_AR = "http://afip.dif." + "FEV1/"

def generar_clave_y_csr(cuit: str, nombre: str):
    cuit_limpio = "".join(filter(str.isdigit, cuit))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, nombre[:40] or "Monotributista"),
        x509.NameAttribute(NameOID.COMMON_NAME, f"Facturador-{cuit_limpio}"),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, f"CUIT {cuit_limpio}")
    ])
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return key_pem, csr_pem

def obtener_ticket_wsaa(cert_pem: str, key_pem: str, entorno: str = "homologacion"):
    tz_ar = timezone(timedelta(hours=-3))
    ahora = datetime.now(tz_ar)
    gen_time = (ahora - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S-03:00")
    exp_time = (ahora + timedelta(hours=10)).strftime("%Y-%m-%dT%H:%M:%S-03:00")
    unique_id = str(int(ahora.timestamp()))

    tra_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<loginTicketRequest version="1.0">
  <header>
    <uniqueId>{unique_id}</uniqueId>
    <generationTime>{gen_time}</generationTime>
    <expirationTime>{exp_time}</expirationTime>
  </header>
  <service>wsfe</service>
</loginTicketRequest>""".encode("utf-8")

    cert = x509.load_pem_x509_certificate(cert_pem.strip().encode("utf-8"))
    key = serialization.load_pem_private_key(key_pem.strip().encode("utf-8"), password=None)

    cms_der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(tra_xml)
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [])
    )
    cms_b64 = base64.b64encode(cms_der).decode("utf-8")

    soap_wsaa = f"""<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="{NS_SOAP}" xmlns:wsaa="{NS_WSAA}">
  <soapenv:Body>
    <wsaa:loginCms>
      <wsaa:in0>{cms_b64}</wsaa:in0>
    </wsaa:loginCms>
  </soapenv:Body>
</soapenv:Envelope>"""

    res = requests.post(
        URLS_ARCA[entorno]["wsaa"],
        data=soap_wsaa.encode("utf-8"),
        headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": ""},
        timeout=15
    )
    root = ET.fromstring(res.text)
    fault = root.find(f".//{{{NS_SOAP}}}Fault")
    if fault is not None:
        msg = fault.findtext("faultstring") or "Error de autenticación en ARCA WSAA"
        raise Exception(msg)

    login_return = root.findtext(".//loginCmsReturn")
    ticket_xml = ET.fromstring(login_return)
    token = ticket_xml.findtext(".//token")
    sign = ticket_xml.findtext(".//sign")
    exp = ticket_xml.findtext(".//expirationTime")
    return token, sign, exp

def emitir_factura_c_arca(cuit: str, punto_venta: int, token: str, sign: str, importe: float, receptor_doc: str, entorno: str = "homologacion"):
    cuit_num = int("".join(filter(str.isdigit, cuit)))
    url_wsfe = URLS_ARCA[entorno]["wsfe"]

    soap_ultimo = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:ar="{NS_AR}">
  <soap:Body>
    <ar:FECompUltimoAutorizado>
      <ar:Auth><ar:Token>{token}</ar:Token><ar:Sign>{sign}</ar:Sign><ar:Cuit>{cuit_num}</ar:Cuit></ar:Auth>
      <ar:PtoVta>{punto_venta}</ar:PtoVta>
      <ar:CbteTipo>11</ar:CbteTipo>
    </ar:FECompUltimoAutorizado>
  </soap:Body>
</soap:Envelope>"""

    r_ult = requests.post(
        url_wsfe,
        data=soap_ultimo.encode("utf-8"),
        headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f"{NS_AR}FECompUltimoAutorizado"},
        timeout=15
    )
    xml_ult = ET.fromstring(r_ult.text)
    ultimo_nro = int(xml_ult.findtext(f".//{{{NS_AR}}}CbteNro") or "0")
    nuevo_nro = ultimo_nro + 1

    tz_ar = timezone(timedelta(hours=-3))
    hoy_str = datetime.now(tz_ar).strftime("%Y%m%d")
    doc_limpio = "".join(filter(str.isdigit, receptor_doc or ""))
    if len(doc_limpio) == 11:
        doc_tipo, doc_nro = 80, int(doc_limpio)
    elif len(doc_limpio) >= 7:
        doc_tipo, doc_nro = 96, int(doc_limpio)
    else:
        doc_tipo, doc_nro = 99, 0

    soap_cae = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:ar="{NS_AR}">
  <soap:Body>
    <ar:FECAESolicitar>
      <ar:Auth><ar:Token>{token}</ar:Token><ar:Sign>{sign}</ar:Sign><ar:Cuit>{cuit_num}</ar:Cuit></ar:Auth>
      <ar:FeCAEReq>
        <ar:FeCabReq><ar:CantReg>1</ar:CantReg><ar:PtoVta>{punto_venta}</ar:PtoVta><ar:CbteTipo>11</ar:CbteTipo></ar:FeCabReq>
        <ar:FeDetReq>
          <ar:FECAEDetRequest>
            <ar:Concepto>2</ar:Concepto>
            <ar:DocTipo>{doc_tipo}</ar:DocTipo>
            <ar:DocNro>{doc_nro}</ar:DocNro>
            <ar:CbteDesde>{nuevo_nro}</ar:CbteDesde>
            <ar:CbteHasta>{nuevo_nro}</ar:CbteHasta>
            <ar:CbteFch>{hoy_str}</ar:CbteFch>
            <ar:ImpTotal>{importe:.2f}</ar:ImpTotal>
            <ar:ImpTotConc>0.00</ar:ImpTotConc>
            <ar:ImpNeto>{importe:.2f}</ar:ImpNeto>
            <ar:ImpOpEx>0.00</ar:ImpOpEx>
            <ar:ImpTrib>0.00</ar:ImpTrib>
            <ar:ImpIVA>0.00</ar:ImpIVA>
            <ar:FchServDesde>{hoy_str}</ar:FchServDesde>
            <ar:FchServHasta>{hoy_str}</ar:FchServHasta>
            <ar:FchVtoPago>{hoy_str}</ar:FchVtoPago>
            <ar:MonId>PES</ar:MonId>
            <ar:MonCotiz>1</ar:MonCotiz>
          </ar:FECAEDetRequest>
        </ar:FeDetReq>
      </ar:FeCAEReq>
    </ar:FECAESolicitar>
  </soap:Body>
</soap:Envelope>"""

    r_cae = requests.post(
        url_wsfe,
        data=soap_cae.encode("utf-8"),
        headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f"{NS_AR}FECAESolicitar"},
        timeout=15
    )
    xml_cae = ET.fromstring(r_cae.text)
    resultado = xml_cae.findtext(f".//{{{NS_AR}}}Resultado")

    if resultado != "A":
        obs = [o.text for o in xml_cae.findall(f".//{{{NS_AR}}}Msg") if o.text]
        raise Exception("ARCA rechazó el comprobante: " + (" | ".join(obs) if obs else "Revisá Punto de Venta y Certificado"))

    cae = xml_cae.findtext(f".//{{{NS_AR}}}CAE")
    vto_raw = xml_cae.findtext(f".//{{{NS_AR}}}CAEFchVto") or ""
    vto_fmt = f"{vto_raw[:4]}-{vto_raw[4:6]}-{vto_raw[6:8]}" if len(vto_raw) == 8 else vto_raw
    return nuevo_nro, cae, vto_fmt
    def emitir_nota_credito_c_arca(cuit: str, punto_venta: int, token: str, sign: str, importe: float, receptor_doc: str, nro_factura_asociada: int, fecha_factura_asociada: str, entorno: str = "homologacion"):
    cuit_num = int("".join(filter(str.isdigit, cuit)))
    url_wsfe = URLS_ARCA[entorno]["wsfe"]

    soap_ultimo = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:ar="{NS_AR}">
  <soap:Body>
    <ar:FECompUltimoAutorizado>
      <ar:Auth><ar:Token>{token}</ar:Token><ar:Sign>{sign}</ar:Sign><ar:Cuit>{cuit_num}</ar:Cuit></ar:Auth>
      <ar:PtoVta>{punto_venta}</ar:PtoVta>
      <ar:CbteTipo>13</ar:CbteTipo>
    </ar:FECompUltimoAutorizado>
  </soap:Body>
</soap:Envelope>"""

    r_ult = requests.post(
        url_wsfe,
        data=soap_ultimo.encode("utf-8"),
        headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f"{NS_AR}FECompUltimoAutorizado"},
        timeout=15
    )
    xml_ult = ET.fromstring(r_ult.text)
    ultimo_nro = int(xml_ult.findtext(f".//{{{NS_AR}}}CbteNro") or "0")
    nuevo_nro = ultimo_nro + 1

    tz_ar = timezone(timedelta(hours=-3))
    hoy_str = datetime.now(tz_ar).strftime("%Y%m%d")
    fch_asoc_str = fecha_factura_asociada.replace("-", "") if fecha_factura_asociada else hoy_str
    doc_limpio = "".join(filter(str.isdigit, receptor_doc or ""))
    if len(doc_limpio) == 11:
        doc_tipo, doc_nro = 80, int(doc_limpio)
    elif len(doc_limpio) >= 7:
        doc_tipo, doc_nro = 96, int(doc_limpio)
    else:
        doc_tipo, doc_nro = 99, 0

    soap_cae = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:ar="{NS_AR}">
  <soap:Body>
    <ar:FECAESolicitar>
      <ar:Auth><ar:Token>{token}</ar:Token><ar:Sign>{sign}</ar:Sign><ar:Cuit>{cuit_num}</ar:Cuit></ar:Auth>
      <ar:FeCAEReq>
        <ar:FeCabReq><ar:CantReg>1</ar:CantReg><ar:PtoVta>{punto_venta}</ar:PtoVta><ar:CbteTipo>13</ar:CbteTipo></ar:FeCabReq>
        <ar:FeDetReq>
          <ar:FECAEDetRequest>
            <ar:Concepto>2</ar:Concepto>
            <ar:DocTipo>{doc_tipo}</ar:DocTipo>
            <ar:DocNro>{doc_nro}</ar:DocNro>
            <ar:CbteDesde>{nuevo_nro}</ar:CbteDesde>
            <ar:CbteHasta>{nuevo_nro}</ar:CbteHasta>
            <ar:CbteFch>{hoy_str}</ar:CbteFch>
            <ar:ImpTotal>{importe:.2f}</ar:ImpTotal>
            <ar:ImpTotConc>0.00</ar:ImpTotConc>
            <ar:ImpNeto>{importe:.2f}</ar:ImpNeto>
            <ar:ImpOpEx>0.00</ar:ImpOpEx>
            <ar:ImpTrib>0.00</ar:ImpTrib>
            <ar:ImpIVA>0.00</ar:ImpIVA>
            <ar:FchServDesde>{hoy_str}</ar:FchServDesde>
            <ar:FchServHasta>{hoy_str}</ar:FchServHasta>
            <ar:FchVtoPago>{hoy_str}</ar:FchVtoPago>
            <ar:MonId>PES</ar:MonId>
            <ar:MonCotiz>1</ar:MonCotiz>
            <ar:CbtesAsoc>
              <ar:CbteAsoc>
                <ar:Tipo>11</ar:Tipo>
                <ar:PtoVta>{punto_venta}</ar:PtoVta>
                <ar:Nro>{nro_factura_asociada}</ar:Nro>
                <ar:Cuit>{cuit_num}</ar:Cuit>
                <ar:CbteFch>{fch_asoc_str}</ar:CbteFch>
              </ar:CbteAsoc>
            </ar:CbtesAsoc>
          </ar:FECAEDetRequest>
        </ar:FeDetReq>
      </ar:FeCAEReq>
    </ar:FECAESolicitar>
  </soap:Body>
</soap:Envelope>"""

    r_cae = requests.post(
        url_wsfe,
        data=soap_cae.encode("utf-8"),
        headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f"{NS_AR}FECAESolicitar"},
        timeout=15
    )
    xml_cae = ET.fromstring(r_cae.text)
    resultado = xml_cae.findtext(f".//{{{NS_AR}}}Resultado")

    if resultado != "A":
        obs = [o.text for o in xml_cae.findall(f".//{{{NS_AR}}}Msg") if o.text]
        raise Exception("ARCA rechazó la Nota de Crédito: " + (" | ".join(obs) if obs else "Revisá datos"))

    cae = xml_cae.findtext(f".//{{{NS_AR}}}CAE")
    vto_raw = xml_cae.findtext(f".//{{{NS_AR}}}CAEFchVto") or ""
    vto_fmt = f"{vto_raw[:4]}-{vto_raw[4:6]}-{vto_raw[6:8]}" if len(vto_raw) == 8 else vto_raw
    return nuevo_nro, cae, vto_fmt

