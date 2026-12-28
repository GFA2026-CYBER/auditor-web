import io
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests
from flask import Flask, render_template, request, send_file
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

app = Flask(__name__)

# Cabeceras HTTP de seguridad que evaluamos (peso total: 55 pts)
CABECERAS_OBJETIVO = {
    "Content-Security-Policy": 20,
    "Strict-Transport-Security": 15,
    "X-Frame-Options": 10,
    "X-Content-Type-Options": 10,
}


def limpiar_dominio(entrada: str) -> str:
    """Normaliza la entrada del usuario a un nombre de dominio limpio."""
    texto = (entrada or "").strip().lower()
    if not texto:
        return ""
    if not texto.startswith(("http://", "https://")):
        texto = "https://" + texto
    parsed = urlparse(texto)
    host = (parsed.hostname or "").strip(".")
    if not host or "." not in host:
        return ""
    if not re.match(r"^[a-z0-9.-]+$", host):
        return ""
    return host


def dominio_raiz(dominio: str) -> str:
    """Obtiene el dominio raíz aproximado (ej. www.tutienda.com -> tutienda.com)."""
    partes = dominio.split(".")
    if len(partes) <= 2:
        return dominio
    # Casos comunes como .co.uk, .com.es, .org.es
    if len(partes[-1]) == 2 and len(partes[-2]) <= 3 and len(partes) >= 3:
        return ".".join(partes[-3:])
    return ".".join(partes[-2:])


def resolver_ip_publica(dominio: str):
    """Devuelve la IP pública del dominio o None si no resuelve o es privada."""
    try:
        ip_str = socket.gethostbyname(dominio)
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global:
            return None
        return ip_str
    except Exception:
        return None


def revisar_ssl(dominio: str) -> dict:
    """Comprueba el certificado SSL/TLS público en el puerto 443."""
    datos = {
        "valido": False,
        "dias_restantes": None,
        "emisor": None,
        "error": None,
    }
    contexto = ssl.create_default_context()
    try:
        with socket.create_connection((dominio, 443), timeout=6) as sock:
            with contexto.wrap_socket(sock, server_hostname=dominio) as ssock:
                cert = ssock.getpeercert()
                datos["valido"] = True

                # Fecha de caducidad
                not_after = cert.get("notAfter")
                if not_after:
                    expira = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    ahora = datetime.now(timezone.utc)
                    datos["dias_restantes"] = max(0, (expira - ahora).days)

                # Emisor
                issuer = dict(x[0] for x in cert.get("issuer", []))
                datos["emisor"] = issuer.get("organizationName") or issuer.get("commonName")
    except Exception as exc:
        datos["error"] = f"No se pudo validar SSL: {exc}"
    return datos


def revisar_http(dominio: str) -> dict:
    """Lee las cabeceras HTTP de respuesta por HTTPS."""
    datos = {"ok": False, "cabeceras": {}, "error": None}
    headers_req = {"User-Agent": "AuditorWeb/1.0 (+https://auditorweb.es)"}
    try:
        resp = requests.get(
            f"https://{dominio}",
            headers=headers_req,
            timeout=8,
            allow_redirects=True,
        )
        datos["ok"] = True
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        for nombre in CABECERAS_OBJETIVO:
            valor = resp_headers.get(nombre.lower())
            datos["cabeceras"][nombre] = {
                "presente": valor is not None,
                "valor": valor,
            }
    except Exception:
        # Reintento por HTTP si HTTPS falla
        try:
            resp = requests.get(
                f"http://{dominio}",
                headers=headers_req,
                timeout=8,
                allow_redirects=True,
            )
            datos["ok"] = True
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            for nombre in CABECERAS_OBJETIVO:
                valor = resp_headers.get(nombre.lower())
                datos["cabeceras"][nombre] = {
                    "presente": valor is not None,
                    "valor": valor,
                }
        except Exception as exc:
            datos["error"] = f"No se pudo conectar por HTTP/HTTPS: {exc}"
    return datos


def revisar_dns(dominio: str) -> dict:
    """Consulta registros TXT de SPF y DMARC en el dominio raíz."""
    raiz = dominio_raiz(dominio)
    datos = {
        "raiz": raiz,
        "spf": {"presente": False, "valor": None},
        "dmarc": {"presente": False, "valor": None},
    }

    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 4

    # SPF
    try:
        respuestas = resolver.resolve(raiz, "TXT")
        for rdata in respuestas:
            txt = "".join(
                parte.decode("utf-8", errors="ignore") if isinstance(parte, bytes) else str(parte)
                for parte in rdata.strings
            )
            if txt.lower().startswith("v=spf1"):
                datos["spf"]["presente"] = True
                datos["spf"]["valor"] = txt
                break
    except Exception:
        pass

    # DMARC
    try:
        respuestas = resolver.resolve(f"_dmarc.{raiz}", "TXT")
        for rdata in respuestas:
            txt = "".join(
                parte.decode("utf-8", errors="ignore") if isinstance(parte, bytes) else str(parte)
                for parte in rdata.strings
            )
            if txt.lower().startswith("v=dmarc1"):
                datos["dmarc"]["presente"] = True
                datos["dmarc"]["valor"] = txt
                break
    except Exception:
        pass

    return datos


def calcular_nota(puntuacion: int) -> str:
    if puntuacion >= 95:
        return "A+"
    if puntuacion >= 85:
        return "A"
    if puntuacion >= 70:
        return "B"
    if puntuacion >= 55:
        return "C"
    if puntuacion >= 40:
        return "D"
    return "F"


def generar_soluciones(resultado: dict) -> list:
    """
    Genera bloques de código listos para copiar y pegar según
    los fallos reales detectados en SSL, HTTP Headers y DNS.
    """
    dominio = resultado.get("dominio", "tudominio.com")
    raiz = resultado.get("dns", {}).get("raiz") or dominio_raiz(dominio)
    soluciones = []

    # 1. SSL / HTTPS
    ssl_data = resultado.get("ssl", {})
    if not ssl_data.get("valido"):
        soluciones.append({
            "titulo": "Activar o renovar certificado SSL/TLS",
            "categoria": "SSL / HTTPS",
            "descripcion": "Instala un certificado válido (gratuito con Let's Encrypt) y fuerza la redirección a HTTPS.",
            "codigo": (
                "# Con Certbot en Ubuntu/Debian (Nginx):\n"
                "sudo apt install certbot python3-certbot-nginx\n"
                f"sudo certbot --nginx -d {raiz} -d www.{raiz}"
            ),
        })
    elif ssl_data.get("dias_restantes") is not None and ssl_data["dias_restantes"] < 15:
        soluciones.append({
            "titulo": "Renovar certificado SSL próximo a caducar",
            "categoria": "SSL / HTTPS",
            "descripcion": f"Tu certificado caduca en {ssl_data['dias_restantes']} días. Fuerza la renovación automática.",
            "codigo": "sudo certbot renew --force-renewal\nsudo systemctl reload nginx",
        })

    # 2. Cabeceras HTTP faltantes
    http_data = resultado.get("http", {})
    cabeceras = http_data.get("cabeceras", {}) if http_data.get("ok") else {}

    nginx_lines = []
    apache_lines = []

    if cabeceras and not cabeceras.get("Strict-Transport-Security", {}).get("presente", True):
        nginx_lines.append('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;')
        apache_lines.append('Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"')

    if cabeceras and not cabeceras.get("Content-Security-Policy", {}).get("presente", True):
        nginx_lines.append('add_header Content-Security-Policy "default-src \'self\';" always;')
        apache_lines.append('Header always set Content-Security-Policy "default-src \'self\';"')

    if cabeceras and not cabeceras.get("X-Frame-Options", {}).get("presente", True):
        nginx_lines.append('add_header X-Frame-Options "DENY" always;')
        apache_lines.append('Header always set X-Frame-Options "DENY"')

    if cabeceras and not cabeceras.get("X-Content-Type-Options", {}).get("presente", True):
        nginx_lines.append('add_header X-Content-Type-Options "nosniff" always;')
        apache_lines.append('Header always set X-Content-Type-Options "nosniff"')

    if nginx_lines:
        bloque_http = (
            "# --- Opción A: Nginx (dentro del bloque server { ... }) ---\n"
            + "\n".join(nginx_lines)
            + "\n\n# --- Opción B: Apache / .htaccess ---\n"
            + "<IfModule mod_headers.c>\n  "
            + "\n  ".join(apache_lines)
            + "\n</IfModule>"
        )
        soluciones.append({
            "titulo": "Añadir cabeceras de seguridad HTTP faltantes",
            "categoria": "HTTP Headers",
            "descripcion": "Pega el bloque correspondiente en la configuración de tu servidor y recárgalo.",
            "codigo": bloque_http,
        })

    # 3. DNS: SPF y DMARC
    dns_data = resultado.get("dns", {})
    if not dns_data.get("spf", {}).get("presente"):
        soluciones.append({
            "titulo": "Crear registro SPF en tu DNS",
            "categoria": "DNS · Correo",
            "descripcion": "Añade este registro TXT en el panel de tu dominio raíz (@) para evitar envíos falsos.",
            "codigo": (
                "Tipo:   TXT\n"
                "Nombre: @\n"
                'Valor:  v=spf1 include:_spf.tu-proveedor-correo.com ~all\n'
                "\n# Nota: sustituye '_spf.tu-proveedor-correo.com' por el de Google Workspace, Microsoft 365, Ionos, etc."
            ),
        })

    if not dns_data.get("dmarc", {}).get("presente"):
        soluciones.append({
            "titulo": "Crear registro DMARC en tu DNS",
            "categoria": "DNS · Correo",
            "descripcion": "Empieza en modo monitorización/cuarentena y, cuando confirmes que todo llega bien, pásalo a p=reject.",
            "codigo": (
                "Tipo:   TXT\n"
                "Nombre: _dmarc\n"
                f'Valor:  v=DMARC1; p=quarantine; rua=mailto:seguridad@{raiz}; adkim=r; aspf=r;'
            ),
        })

    return soluciones


def analizar_dominio(dominio: str, ip: str) -> dict:
    """Ejecuta el análisis completo y calcula la puntuación (0-100)."""
    ssl_res = revisar_ssl(dominio)
    http_res = revisar_http(dominio)
    dns_res = revisar_dns(dominio)

    puntuacion = 0
    fallos = []

    # SSL (20 pts)
    if ssl_res["valido"]:
        if ssl_res["dias_restantes"] is None or ssl_res["dias_restantes"] >= 15:
            puntuacion += 20
        else:
            puntuacion += 10
            fallos.append(f"El certificado SSL caduca pronto ({ssl_res['dias_restantes']} días).")
    else:
        fallos.append("No se pudo validar un certificado SSL/HTTPS activo.")

    # Cabeceras HTTP (55 pts)
    if http_res["ok"]:
        for nombre, peso in CABECERAS_OBJETIVO.items():
            if http_res["cabeceras"].get(nombre, {}).get("presente"):
                puntuacion += peso
            else:
                fallos.append(f"Falta la cabecera de seguridad HTTP: {nombre}.")
    else:
        fallos.append("No se pudieron leer las cabeceras HTTP del servidor.")

    # DNS / Correo (25 pts)
    if dns_res["dmarc"]["presente"]:
        puntuacion += 15
    else:
        fallos.append(f"Falta el registro DMARC en _dmarc.{dns_res['raiz']}.")

    if dns_res["spf"]["presente"]:
        puntuacion += 10
    else:
        fallos.append(f"Falta el registro SPF en el dominio raíz ({dns_res['raiz']}).")

    resultado = {
        "dominio": dominio,
        "ip": ip,
        "ssl": ssl_res,
        "http": http_res,
        "dns": dns_res,
        "puntuacion": puntuacion,
        "nota": calcular_nota(puntuacion),
        "fallos": fallos,
        "fecha": datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC"),
    }
    resultado["soluciones"] = generar_soluciones(resultado)
    return resultado


def construir_pdf(resultado: dict) -> io.BytesIO:
    """Genera el informe PDF en memoria."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )
    styles = getSampleStyleSheet()
    titulo_style = ParagraphStyle(
        "Titulo",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#065f46"),
        spaceAfter=8,
    )
    sub_style = ParagraphStyle(
        "Sub",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "H2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=14,
        spaceAfter=6,
    )

    elementos = [
        Paragraph("Informe de Seguridad — AuditorWeb", titulo_style),
        Paragraph(
            f"Dominio: <b>{resultado['dominio']}</b> | IP: {resultado['ip']} | Fecha: {resultado['fecha']}",
            sub_style,
        ),
    ]

    # Tabla resumen de nota
    resumen = Table(
        [["Nota global", "Puntuación"], [resultado["nota"], f"{resultado['puntuacion']} / 100"]],
        colWidths=[6 * cm, 6 * cm],
    )
    resumen.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("FONTSIZE", (0, 1), (-1, 1), 16),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 10),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ])
    )
    elementos.append(resumen)
    elementos.append(Spacer(1, 14))

    # Fallos detectados
    elementos.append(Paragraph("Fallos detectados", h2_style))
    if resultado["fallos"]:
        for f in resultado["fallos"]:
            elementos.append(Paragraph(f"• {f}", styles["Normal"]))
            elementos.append(Spacer(1, 4))
    else:
        elementos.append(
            Paragraph("No se detectaron fallos básicos en SSL, cabeceras HTTP ni DNS.", styles["Normal"])
        )

    # Soluciones recomendadas
    if resultado.get("soluciones"):
        elementos.append(Paragraph("Soluciones recomendadas", h2_style))
        for sol in resultado["soluciones"]:
            elementos.append(Paragraph(f"<b>{sol['categoria']} — {sol['titulo']}</b>", styles["Normal"]))
            elementos.append(Paragraph(sol["descripcion"], sub_style))

    doc.build(elementos)
    buffer.seek(0)
    return buffer


@app.route("/", methods=["GET", "POST"])
def index():
    resultado = None
    error = None
    dominio_input = ""

    if request.method == "POST":
        dominio_input = request.form.get("dominio", "").strip()
        dominio = limpiar_dominio(dominio_input)
        if not dominio:
            error = "Introduce un dominio válido (por ejemplo: tutienda.com)."
        else:
            ip = resolver_ip_publica(dominio)
            if not ip:
                error = "No se pudo resolver una IP pública válida para ese dominio."
            else:
                resultado = analizar_dominio(dominio, ip)

    return render_template(
        "index.html",
        resultado=resultado,
        error=error,
        dominio_input=dominio_input,
    )


@app.route("/descargar-pdf", methods=["POST"])
def descargar_pdf():
    dominio = limpiar_dominio(request.form.get("dominio", ""))
    if not dominio:
        return "Dominio no válido", 400
    ip = resolver_ip_publica(dominio)
    if not ip:
        return "No se pudo resolver el dominio", 400

    resultado = analizar_dominio(dominio, ip)
    pdf_buffer = construir_pdf(resultado)
    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=f"auditoria-{dominio}.pdf",
        mimetype="application/pdf",
    )


@app.route("/guia")
def guia():
    return render_template("guia.html")


@app.route("/metodologia")
def metodologia():
    return render_template("metodologia.html")


@app.route("/ejemplos")
def ejemplos():
    return render_template("ejemplos.html")


if __name__ == "__main__":
    app.run(debug=True)
