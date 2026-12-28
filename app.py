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
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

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

                not_after = cert.get("notAfter")
                if not_after:
                    expira = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    ahora = datetime.now(timezone.utc)
                    datos["dias_restantes"] = max(0, (expira - ahora).days)

                issuer = dict(x[0] for x in cert.get("issuer", []))
                datos["emisor"] = issuer.get("organizationName") or issuer.get("commonName")
    except Exception as exc:
        datos["error"] = f"No se pudo validar SSL: {exc}"
    return datos


def revisar_http(dominio: str) -> dict:
    """Lee las cabeceras HTTP de respuesta por HTTPS (o HTTP si falla)."""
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
                "\n# Nota: sustituye '_spf.tu-proveedor-correo.com' por el de tu proveedor."
            ),
        })

    if not dns_data.get("dmarc", {}).get("presente"):
        soluciones.append({
            "titulo": "Crear registro DMARC en tu DNS",
            "categoria": "DNS · Correo",
            "descripcion": "Empieza en modo cuarentena y, cuando confirmes que todo llega bien, pásalo a p=reject.",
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

    pts_ssl = 0
    pts_http = 0
    pts_dns = 0
    fallos = []

    if ssl_res["valido"]:
        if ssl_res["dias_restantes"] is None or ssl_res["dias_restantes"] >= 15:
            pts_ssl = 20
        else:
            pts_ssl = 10
            fallos.append(f"El certificado SSL caduca pronto ({ssl_res['dias_restantes']} días).")
    else:
        fallos.append("No se pudo validar un certificado SSL/HTTPS activo.")

    if http_res["ok"]:
        for nombre, peso in CABECERAS_OBJETIVO.items():
            if http_res["cabeceras"].get(nombre, {}).get("presente"):
                pts_http += peso
            else:
                fallos.append(f"Falta la cabecera de seguridad HTTP: {nombre}.")
    else:
        fallos.append("No se pudieron leer las cabeceras HTTP del servidor.")

    if dns_res["dmarc"]["presente"]:
        pts_dns += 15
    else:
        fallos.append(f"Falta el registro DMARC en _dmarc.{dns_res['raiz']}.")

    if dns_res["spf"]["presente"]:
        pts_dns += 10
    else:
        fallos.append(f"Falta el registro SPF en el dominio raíz ({dns_res['raiz']}).")

    puntuacion = pts_ssl + pts_http + pts_dns

    resultado = {
        "dominio": dominio,
        "ip": ip,
        "ssl": ssl_res,
        "http": http_res,
        "dns": dns_res,
        "desglose": {
            "ssl": pts_ssl,
            "http": pts_http,
            "dns": pts_dns,
        },
        "puntuacion": puntuacion,
        "nota": calcular_nota(puntuacion),
        "fallos": fallos,
        "fecha": datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC"),
    }
    resultado["soluciones"] = generar_soluciones(resultado)
    return resultado


def construir_pdf(resultado: dict) -> io.BytesIO:
    """Genera un informe PDF limpio, nítido y legible con estética Grafito y Esmeralda."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=1.8 * cm,
        leftMargin=1.8 * cm,
        topMargin=1.6 * cm,
        bottomMargin=2.0 * cm,
        title=f"Informe de seguridad — {resultado['dominio']}",
        author="AuditorWeb",
    )

    # Paleta de alto contraste para máxima nitidez
    C_DARK = colors.HexColor("#0f172a")
    C_SURFACE = colors.HexColor("#1e293b")
    C_EMERALD = colors.HexColor("#10b981")
    C_EMERALD_SOFT = colors.HexColor("#ecfdf5")
    C_CODE_BG = colors.HexColor("#0f172a")
    C_CODE_TEXT = colors.HexColor("#f8fafc")
    C_TEXT = colors.HexColor("#0f172a")
    C_MUTED = colors.HexColor("#475569")
    C_OK = colors.HexColor("#15803d")
    C_BAD = colors.HexColor("#b91c1c")
    C_BAD_BG = colors.HexColor("#fef2f2")
    C_ROW_ALT = colors.HexColor("#f8fafc")

    nota = resultado["nota"]
    if nota in ("A+", "A"):
        color_nota = C_EMERALD
        fondo_nota = colors.HexColor("#064e3b")
    elif nota in ("B", "C"):
        color_nota = colors.HexColor("#f59e0b")
        fondo_nota = colors.HexColor("#78350f")
    else:
        color_nota = colors.HexColor("#ef4444")
        fondo_nota = colors.HexColor("#7f1d1d")

    styles = getSampleStyleSheet()
    s_brand = ParagraphStyle(
        "Brand",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11,
        textColor=C_EMERALD,
        leading=14,
        spaceAfter=4,
    )
    s_header_title = ParagraphStyle(
        "HeaderTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=17,
        textColor=colors.white,
        leading=22,
        spaceAfter=4,
    )
    s_header_domain = ParagraphStyle(
        "HeaderDomain",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=12.5,
        textColor=colors.HexColor("#6ee7b7"),
        leading=17,
        spaceAfter=8,
    )
    s_header_sub = ParagraphStyle(
        "HeaderSub",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        textColor=colors.HexColor("#cbd5e1"),
        leading=13,
    )
    s_grade_letter = ParagraphStyle(
        "GradeLetter",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=28,
        textColor=colors.white,
        alignment=1,
        leading=32,
    )
    s_grade_pts = ParagraphStyle(
        "GradePts",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9.5,
        textColor=colors.HexColor("#e2e8f0"),
        alignment=1,
        leading=12,
    )
    s_h2 = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12.5,
        textColor=C_DARK,
        leading=16,
        spaceBefore=16,
        spaceAfter=7,
    )
    s_body = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9.5,
        textColor=C_TEXT,
        leading=14,
    )
    s_muted = ParagraphStyle(
        "Muted",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.8,
        textColor=C_MUTED,
        leading=13,
    )
    s_sol_cat = ParagraphStyle(
        "SolCat",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.8,
        textColor=colors.HexColor("#059669"),
        leading=11,
        spaceAfter=2,
    )
    s_sol_title = ParagraphStyle(
        "SolTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=10.5,
        textColor=C_DARK,
        leading=14,
        spaceAfter=3,
    )
    s_code = ParagraphStyle(
        "CodeBlock",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=8.1,
        textColor=C_CODE_TEXT,
        leading=12.4,
    )

    def pie_de_pagina(canvas, doc_obj):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
        canvas.setLineWidth(0.5)
        canvas.line(1.8 * cm, 1.35 * cm, A4[0] - 1.8 * cm, 1.35 * cm)
        canvas.setFont("Helvetica", 7.8)
        canvas.setFillColor(C_MUTED)
        canvas.drawString(
            1.8 * cm,
            0.9 * cm,
            f"AuditorWeb · Auditoría pasiva de seguridad web · {resultado['fecha']}",
        )
        canvas.drawRightString(
            A4[0] - 1.8 * cm,
            0.9 * cm,
            f"Página {doc_obj.page}",
        )
        canvas.restoreState()

    elementos = []
    ancho_util = A4[0] - 3.6 * cm

    # 1. Cabecera limpia con dominio separado en su propia línea
    cab_izq = [
        Paragraph("AUDITORWEB", s_brand),
        Paragraph("Informe de seguridad", s_header_title),
        Paragraph(resultado["dominio"], s_header_domain),
        Paragraph(
            f"IP pública: <b>{resultado['ip']}</b> &nbsp;&nbsp;|&nbsp;&nbsp; Fecha: {resultado['fecha']}",
            s_header_sub,
        ),
    ]
    cab_der_inner = Table(
        [
            [Paragraph(nota, s_grade_letter)],
            [Paragraph(f"{resultado['puntuacion']} / 100 pts", s_grade_pts)],
        ],
        colWidths=[3.2 * cm],
    )
    cab_der_inner.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), fondo_nota),
            ("BOX", (0, 0), (-1, -1), 1.5, color_nota),
            ("TOPPADDING", (0, 0), (-1, 0), 9),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 3),
            ("TOPPADDING", (0, 1), (-1, 1), 0),
            ("BOTTOMPADDING", (0, 1), (-1, 1), 9),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ])
    )

    banner = Table(
        [[cab_izq, cab_der_inner]],
        colWidths=[ancho_util - 3.7 * cm, 3.7 * cm],
    )
    banner.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), C_DARK),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN", (1, 0), (1, 0), "RIGHT"),
            ("LEFTPADDING", (0, 0), (-1, -1), 18),
            ("RIGHTPADDING", (0, 0), (-1, -1), 18),
            ("TOPPADDING", (0, 0), (-1, -1), 18),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 18),
            ("LINEBELOW", (0, 0), (-1, -1), 3, C_EMERALD),
        ])
    )
    elementos.append(banner)
    elementos.append(Spacer(1, 14))

    # 2. Resumen por categoría
    desg = resultado.get("desglose", {"ssl": 0, "http": 0, "dns": 0})
    elementos.append(Paragraph("Resumen por categoría", s_h2))

    tabla_cat = Table(
        [
            ["Categoría", "Estado", "Puntuación"],
            [
                "Certificado SSL / TLS",
                "Válido" if resultado["ssl"]["valido"] else "Error",
                f"{desg['ssl']} / 20 pts",
            ],
            [
                "Cabeceras HTTP de seguridad",
                "OK" if desg["http"] == 55 else ("Parcial" if desg["http"] > 0 else "Faltan"),
                f"{desg['http']} / 55 pts",
            ],
            [
                "Seguridad de correo DNS (SPF + DMARC)",
                "OK" if desg["dns"] == 25 else ("Parcial" if desg["dns"] > 0 else "Faltan"),
                f"{desg['dns']} / 25 pts",
            ],
        ],
        colWidths=[ancho_util * 0.56, ancho_util * 0.22, ancho_util * 0.22],
    )
    tabla_cat.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), C_SURFACE),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9.2),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, C_ROW_ALT]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (0, -1), 10),
        ])
    )
    elementos.append(tabla_cat)
    elementos.append(Spacer(1, 10))

    # 3. Diagnóstico y fallos
    elementos.append(Paragraph("Diagnóstico y fallos detectados", s_h2))
    if resultado["fallos"]:
        filas_fallos = [
            [Paragraph(f"<b>•</b> &nbsp;{f}", s_body)]
            for f in resultado["fallos"]
        ]
        caja_fallos = Table(filas_fallos, colWidths=[ancho_util])
        caja_fallos.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), C_BAD_BG),
                ("LINEBEFORE", (0, 0), (0, -1), 3, C_BAD),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#fecaca")),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ])
        )
        elementos.append(caja_fallos)
    else:
        caja_ok = Table(
            [[Paragraph("<b>Excelente:</b> No se detectaron fallos básicos en SSL, cabeceras HTTP ni registros DNS.", s_body)]],
            colWidths=[ancho_util],
        )
        caja_ok.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), C_EMERALD_SOFT),
                ("LINEBEFORE", (0, 0), (0, -1), 3, C_OK),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#a7f3d0")),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ])
        )
        elementos.append(caja_ok)

    # 4. Soluciones con código de alto contraste y máxima legibilidad
    if resultado.get("soluciones"):
        elementos.append(Paragraph("Soluciones recomendadas (código listo para aplicar)", s_h2))
        elementos.append(
            Paragraph(
                "Comparte esta sección con tu desarrollador o aplícala en el panel de tu servidor y DNS para mejorar tu nota.",
                s_muted,
            )
        )
        elementos.append(Spacer(1, 8))

        for sol in resultado["soluciones"]:
            bloque_code = Table(
                [[Preformatted(sol["codigo"], s_code)]],
                colWidths=[ancho_util],
            )
            bloque_code.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), C_CODE_BG),
                    ("LINEBEFORE", (0, 0), (0, -1), 3, C_EMERALD),
                    ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#334155")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 12),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                    ("TOPPADDING", (0, 0), (-1, -1), 10),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ])
            )

            grupo = KeepTogether([
                Paragraph(sol["categoria"].upper(), s_sol_cat),
                Paragraph(sol["titulo"], s_sol_title),
                Paragraph(sol["descripcion"], s_muted),
                Spacer(1, 5),
                bloque_code,
                Spacer(1, 12),
            ])
            elementos.append(grupo)

    elementos.append(Spacer(1, 6))
    elementos.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cbd5e1")))
    elementos.append(Spacer(1, 6))
    elementos.append(
        Paragraph(
            "<b>Nota:</b> Este informe se ha generado mediante una lectura pasiva y no intrusiva de datos públicos "
            "(certificado SSL/TLS, cabeceras HTTP de respuesta y registros DNS TXT). No se han realizado pruebas de ataque ni acceso privado.",
            s_muted,
        )
    )

    doc.build(elementos, onFirstPage=pie_de_pagina, onLaterPages=pie_de_pagina)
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
