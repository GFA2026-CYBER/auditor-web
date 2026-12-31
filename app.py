import io
import ipaddress
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests
from flask import Flask, redirect, render_template, request, send_file, session, url_for
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_sqlalchemy import SQLAlchemy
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
from werkzeug.security import check_password_hash, generate_password_hash

# Dominios propios que no se deben auto-escanear (evita deadlock en Render)
DOMINIOS_BLOQUEADOS = {
    "auditor-web-rl7s.onrender.com",
    "localhost",
    "127.0.0.1",
}

# Cabeceras simulando un navegador real moderno para reducir respuestas distintas / bloqueos
HEADERS_NAVEGADOR = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "es-ES,es;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
    "Upgrade-Insecure-Requests": "1",
}


def es_dominio_propio(url: str) -> bool:
    """Devuelve True si la URL apunta a nuestra propia app o localhost."""
    limpia = (url or "").strip()
    if not limpia.startswith(("http://", "https://")):
        limpia = "https://" + limpia
    host = (urlparse(limpia).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host in DOMINIOS_BLOQUEADOS


app = Flask(__name__)
# Seguridad de cookies de sesión (evita robo de sesión por JS o CSRF)
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


@app.after_request
def agregar_cabeceras_seguridad(response):
    """Añade cabeceras HTTP de seguridad a todas las respuestas de AuditorWeb."""
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:;"
    )
    return response


app.secret_key = os.environ.get("SECRET_KEY", "cambia-esta-clave-en-render-2026")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "auditor2026")

# --- Configuración de Base de Datos (PostgreSQL en Neon) ---
db_url = os.environ.get("DATABASE_URL", "")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)

# En local sin DATABASE_URL, usa SQLite temporal para no romper pruebas
app.config["SQLALCHEMY_DATABASE_URI"] = db_url or "sqlite:///auditorweb_local.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    plan = db.Column(db.String(20), default="gratis", nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    domains = db.relationship(
        "Domain", backref="owner", lazy=True, cascade="all, delete-orphan"
    )

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class Domain(db.Model):
    __tablename__ = "domains"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    url = db.Column(db.String(255), nullable=False)
    last_score = db.Column(db.Integer, nullable=True)
    last_scan_at = db.Column(db.DateTime, nullable=True)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# Crea las tablas automáticamente en Neon si no existen
with app.app_context():
    db.create_all()

# Cabeceras HTTP de seguridad que evaluamos (peso total: 40 pts)
CABECERAS_OBJETIVO = {
    "Content-Security-Policy": 12,
    "Strict-Transport-Security": 10,
    "X-Frame-Options": 6,
    "X-Content-Type-Options": 4,
    "Referrer-Policy": 4,
    "Permissions-Policy": 4,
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


def revisar_redireccion_https(dominio: str) -> bool:
    """Comprueba si el puerto HTTP redirige automáticamente a HTTPS."""
    try:
        resp = requests.get(
            f"http://{dominio}",
            headers=HEADERS_NAVEGADOR,
            timeout=5,
            allow_redirects=False,
        )
        location = resp.headers.get("Location", "").lower()
        return resp.status_code in (301, 302, 307, 308) and location.startswith("https://")
    except Exception:
        return False


def revisar_http(dominio: str) -> dict:
    """Lee cabeceras HTTP, cookies de sesión y exposición de versión del servidor."""
    datos = {
        "ok": False,
        "waf_bloqueo": False,
        "status_code": None,
        "cabeceras": {},
        "cookies_inseguras": [],
        "server_expuesto": None,
        "x_powered_by": None,
        "error": None,
    }
    resp = None
    try:
        resp = requests.get(
            f"https://{dominio}",
            headers=HEADERS_NAVEGADOR,
            timeout=8,
            allow_redirects=True,
        )
    except Exception:
        try:
            resp = requests.get(
                f"http://{dominio}",
                headers=HEADERS_NAVEGADOR,
                timeout=8,
                allow_redirects=True,
            )
        except Exception as exc:
            datos["error"] = f"No se pudo conectar por HTTP/HTTPS: {exc}"
            return datos

    datos["status_code"] = resp.status_code
    print(f"[DEBUG] {dominio} -> URL final: {resp.url} | HTTP {resp.status_code}")
    print(f"[DEBUG] {dominio} -> Cabeceras: {dict(resp.headers)}")

    # Detectar bloqueo WAF / antibots por código HTTP o por página de desafío (HTTP 200)
    cuerpo_low = (resp.text or "")[:3000].lower()
    csp_header = (resp.headers.get("Content-Security-Policy") or "").lower()
    es_desafio_waf = (
        "default-src 'none'" in csp_header and "nonce-" in csp_header
    )
    es_captcha = es_desafio_waf or any(
        frase in cuerpo_low
        for frase in (
            "robot check",
            "api-services-support@amazon.com",
            "captcha",
            "cf-browser-verification",
            "just a moment...",
            "checking your browser",
            "ddos protection",
        )
    )

    if resp.status_code in (403, 429, 503) or es_captcha:
        datos["waf_bloqueo"] = True
        datos["error"] = (
            f"El servidor devolvió HTTP {resp.status_code} "
            "(posible WAF, CAPTCHA o desafío antibots)."
        )
        return datos

    datos["ok"] = True
    resp_headers = {k.lower(): v for k, v in resp.headers.items()}

    for nombre in CABECERAS_OBJETIVO:
        valor = resp_headers.get(nombre.lower())
        datos["cabeceras"][nombre] = {
            "presente": valor is not None,
            "valor": valor,
        }

    server_val = resp_headers.get("server")
    if server_val and re.search(r"\d+\.\d+", server_val):
        datos["server_expuesto"] = server_val

    powered_val = resp_headers.get("x-powered-by")
    if powered_val:
        datos["x_powered_by"] = powered_val

    set_cookie_raw = resp.headers.get("Set-Cookie")
    if set_cookie_raw:
        try:
            cookie_headers = resp.raw.headers.getlist("Set-Cookie")
        except Exception:
            cookie_headers = [set_cookie_raw]

        for ck in cookie_headers:
            ck_low = ck.lower()
            nombre_ck = ck.split("=", 1)[0].strip()[:40]
            faltan = []
            if "secure" not in ck_low:
                faltan.append("Secure")
            if "httponly" not in ck_low:
                faltan.append("HttpOnly")
            if "samesite" not in ck_low:
                faltan.append("SameSite")
            if faltan:
                datos["cookies_inseguras"].append(f"{nombre_ck} (sin {', '.join(faltan)})")

    return datos


def revisar_exposicion_archivos(dominio: str) -> dict:
    """Comprueba de forma pasiva (GET simple) archivos críticos y security.txt."""
    hallazgos = {
        "env_expuesto": False,
        "git_expuesto": False,
        "security_txt": False,
    }

    try:
        r = requests.get(f"https://{dominio}/.env", headers=HEADERS_NAVEGADOR, timeout=4, allow_redirects=False)
        if r.status_code == 200 and re.search(r"^[A-Z0-9_]+=", r.text[:400], re.MULTILINE):
            hallazgos["env_expuesto"] = True
    except Exception:
        pass

    try:
        r = requests.get(f"https://{dominio}/.git/config", headers=HEADERS_NAVEGADOR, timeout=4, allow_redirects=False)
        if r.status_code == 200 and "[core]" in r.text[:300].lower():
            hallazgos["git_expuesto"] = True
    except Exception:
        pass

    try:
        r = requests.get(
            f"https://{dominio}/.well-known/security.txt",
            headers=HEADERS_NAVEGADOR,
            timeout=4,
            allow_redirects=True,
        )
        if r.status_code == 200 and "contact:" in r.text[:500].lower():
            hallazgos["security_txt"] = True
    except Exception:
        pass

    return hallazgos


def revisar_dns(dominio: str) -> dict:
    """Consulta registros TXT de SPF, DMARC y CAA en el dominio raíz."""
    raiz = dominio_raiz(dominio)
    datos = {
        "raiz": raiz,
        "spf": {"presente": False, "valor": None, "modo": None},
        "dmarc": {"presente": False, "valor": None, "politica": None},
        "caa": {"presente": False},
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
                txt_low = txt.lower()
                if "-all" in txt_low:
                    datos["spf"]["modo"] = "strict"
                elif "~all" in txt_low:
                    datos["spf"]["modo"] = "softfail"
                elif "+all" in txt_low:
                    datos["spf"]["modo"] = "unsafe"
                else:
                    datos["spf"]["modo"] = "neutral"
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
                match = re.search(r"\bp\s*=\s*([a-z]+)", txt.lower())
                datos["dmarc"]["politica"] = match.group(1) if match else "none"
                break
    except Exception:
        pass

    try:
        respuestas = resolver.resolve(raiz, "CAA")
        if len(respuestas) > 0:
            datos["caa"]["presente"] = True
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
    los fallos reales y riesgos de negocio detectados.
    """
    dominio = resultado.get("dominio", "tudominio.com")
    raiz = resultado.get("dns", {}).get("raiz") or dominio_raiz(dominio)
    soluciones = []

    exp = resultado.get("exposicion", {})
    if exp.get("env_expuesto") or exp.get("git_expuesto"):
        soluciones.append({
            "titulo": "Bloquear inmediatamente el acceso a archivos sensibles (.env / .git)",
            "categoria": "CRÍTICO · Fuga de credenciales",
            "descripcion": "Evita que cualquiera descargue contraseñas de base de datos, claves de Stripe o tu código fuente.",
            "codigo": (
                "# --- Nginx ---\n"
                "location ~ /\\.(env|git|htaccess) {\n"
                "    deny all;\n"
                "    return 404;\n"
                "}\n\n"
                "# --- Apache / .htaccess ---\n"
                "RedirectMatch 404 /\\.(env|git)"
            ),
        })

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

    if http_data.get("server_expuesto"):
        nginx_lines.append("server_tokens off;")
        apache_lines.append("ServerTokens Prod\n  ServerSignature Off")

    if http_data.get("x_powered_by"):
        nginx_lines.append("fastcgi_hide_header X-Powered-By;")
        apache_lines.append("Header unset X-Powered-By")

    if cabeceras and not cabeceras.get("Strict-Transport-Security", {}).get("presente", True):
        nginx_lines.append('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;')
        apache_lines.append('Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"')

    csp_val = (cabeceras.get("Content-Security-Policy", {}).get("valor") or "").lower()
    if cabeceras and (not cabeceras.get("Content-Security-Policy", {}).get("presente", True) or "unsafe-inline" in csp_val or "unsafe-eval" in csp_val):
        nginx_lines.append('add_header Content-Security-Policy "default-src \'self\';" always;')
        apache_lines.append('Header always set Content-Security-Policy "default-src \'self\';"')

    if cabeceras and not cabeceras.get("X-Frame-Options", {}).get("presente", True):
        nginx_lines.append('add_header X-Frame-Options "DENY" always;')
        apache_lines.append('Header always set X-Frame-Options "DENY"')

    if cabeceras and not cabeceras.get("X-Content-Type-Options", {}).get("presente", True):
        nginx_lines.append('add_header X-Content-Type-Options "nosniff" always;')
        apache_lines.append('Header always set X-Content-Type-Options "nosniff"')

    if cabeceras and not cabeceras.get("Referrer-Policy", {}).get("presente", True):
        nginx_lines.append('add_header Referrer-Policy "strict-origin-when-cross-origin" always;')
        apache_lines.append('Header always set Referrer-Policy "strict-origin-when-cross-origin"')

    if cabeceras and not cabeceras.get("Permissions-Policy", {}).get("presente", True):
        nginx_lines.append('add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;')
        apache_lines.append('Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"')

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
            "titulo": "Endurecer cabeceras HTTP y ocultar versión del servidor",
            "categoria": "HTTP Headers · Pagos y Sesiones",
            "descripcion": "Reduce el riesgo de inyección de scripts en pagos (Magecart), clickjacking y robo de sesión.",
            "codigo": bloque_http,
        })

    dns_data = resultado.get("dns", {})
    if not dns_data.get("spf", {}).get("presente") or dns_data.get("spf", {}).get("modo") != "strict":
        soluciones.append({
            "titulo": "Configurar registro SPF estricto (-all)",
            "categoria": "DNS · Fraude en facturas",
            "descripcion": "Usa '-all' (hardfail) para que los servidores rechacen correos falsos enviados en nombre de tu empresa.",
            "codigo": (
                "Tipo:   TXT\n"
                "Nombre: @\n"
                "Valor:  v=spf1 include:_spf.tu-proveedor-correo.com -all\n"
                "\n# Sustituye '_spf.tu-proveedor-correo.com' por el de tu proveedor."
            ),
        })

    if not dns_data.get("dmarc", {}).get("presente") or dns_data.get("dmarc", {}).get("politica") == "none":
        soluciones.append({
            "titulo": "Activar política DMARC real (quarantine / reject)",
            "categoria": "DNS · Fraude en facturas",
            "descripcion": "Sin DMARC o con p=none cualquiera puede suplantar tus correos de facturación sin que sean bloqueados.",
            "codigo": (
                "Tipo:   TXT\n"
                "Nombre: _dmarc\n"
                f"Valor:  v=DMARC1; p=reject; rua=mailto:seguridad@{raiz}; adkim=s; aspf=s;"
            ),
        })

    if not dns_data.get("caa", {}).get("presente"):
        soluciones.append({
            "titulo": "Añadir registro DNS CAA",
            "categoria": "DNS · Certificados",
            "descripcion": "Restringe qué autoridades pueden emitir certificados SSL para tu dominio.",
            "codigo": (
                "Tipo:   CAA\n"
                "Nombre: @\n"
                'Valor:  0 issue "letsencrypt.org"'
            ),
        })

    return soluciones


def analizar_dominio(dominio: str, ip: str) -> dict:
    """Ejecuta el análisis pasivo completo con escala exigente (0-100)."""
    ssl_res = revisar_ssl(dominio)
    redir_https = revisar_redireccion_https(dominio)
    http_res = revisar_http(dominio)
    dns_res = revisar_dns(dominio)
    exp_res = revisar_exposicion_archivos(dominio)

    pts_ssl = 0
    pts_http = 0
    pts_dns = 0
    pts_higiene = 0
    fallos = []

    if ssl_res["valido"]:
        if ssl_res["dias_restantes"] is None or ssl_res["dias_restantes"] >= 15:
            pts_ssl += 12
        else:
            pts_ssl += 6
            fallos.append(f"[SSL] El certificado caduca pronto ({ssl_res['dias_restantes']} días).")
    else:
        fallos.append("[CRÍTICO · Interceptación] No se pudo validar un certificado SSL/HTTPS activo.")

    if redir_https:
        pts_ssl += 4
    else:
        fallos.append("[Interceptación] HTTP no redirige directamente a HTTPS (riesgo de SSL Stripping en Wi-Fi pública).")

    if dns_res["caa"]["presente"]:
        pts_ssl += 4
    else:
        fallos.append(f"[SSL] Falta el registro DNS CAA en {dns_res['raiz']}.")

    if http_res["ok"]:
        for nombre, peso in CABECERAS_OBJETIVO.items():
            info = http_res["cabeceras"].get(nombre, {})
            presente = info.get("presente", False)
            val = (info.get("valor") or "").lower()

            if not presente:
                if nombre == "Content-Security-Policy":
                    fallos.append("[Pagos / Magecart] Falta Content-Security-Policy (facilita inyección de scripts en formularios).")
                elif nombre == "Strict-Transport-Security":
                    fallos.append("[Interceptación] Falta Strict-Transport-Security (HSTS).")
                else:
                    fallos.append(f"[Cabeceras] Falta {nombre}.")
                continue

            if nombre == "Content-Security-Policy":
                if "unsafe-inline" in val or "unsafe-eval" in val:
                    pts_http += int(peso * 0.4)
                    fallos.append("[Pagos / Magecart] Content-Security-Policy permite 'unsafe-inline' o 'unsafe-eval' (protección débil).")
                else:
                    pts_http += peso
            elif nombre == "Strict-Transport-Security":
                match_age = re.search(r"max-age\s*=\s*(\d+)", val)
                age = int(match_age.group(1)) if match_age else 0
                if age < 15552000 or "includesubdomains" not in val:
                    pts_http += int(peso * 0.5)
                    fallos.append("[Interceptación] HSTS incompleto (max-age corto o sin includeSubDomains).")
                else:
                    pts_http += peso
            else:
                pts_http += peso
    elif http_res.get("waf_bloqueo"):
        fallos.append(
            f"[Aviso WAF] El servidor devolvió HTTP {http_res.get('status_code')} "
            "(protección antibots activa). No se evaluaron las cabeceras reales."
        )
    else:
        fallos.append("[Conexión] No se pudieron leer las cabeceras HTTP del servidor.")

    if dns_res["dmarc"]["presente"]:
        pol = dns_res["dmarc"]["politica"]
        if pol in ("reject", "quarantine"):
            pts_dns += 15
        else:
            pts_dns += 5
            fallos.append(f"[Fraude de facturas] DMARC en modo solo observación (p={pol}): no bloquea correos falsos.")
    else:
        fallos.append(f"[Fraude de facturas] Falta registro DMARC en _dmarc.{dns_res['raiz']} (riesgo alto de suplantación).")

    if dns_res["spf"]["presente"]:
        modo = dns_res["spf"]["modo"]
        if modo == "strict":
            pts_dns += 10
        elif modo == "softfail":
            pts_dns += 5
            fallos.append("[Fraude de facturas] Registro SPF débil (~all en vez de -all).")
        elif modo == "unsafe":
            fallos.append("[CRÍTICO · Fraude de facturas] Registro SPF inseguro (+all permite enviar a cualquiera).")
        else:
            pts_dns += 3
            fallos.append("[Fraude de facturas] Registro SPF incompleto o neutral.")
    else:
        fallos.append(f"[Fraude de facturas] Falta registro SPF en {dns_res['raiz']}.")

    if not exp_res["env_expuesto"]:
        pts_higiene += 4
    else:
        fallos.append("[CRÍTICO · Robo de credenciales] Archivo /.env accesible públicamente.")

    if not exp_res["git_expuesto"]:
        pts_higiene += 4
    else:
        fallos.append("[CRÍTICO · Código fuente] Archivo /.git/config accesible públicamente.")

    if http_res["ok"] and not http_res["server_expuesto"] and not http_res["x_powered_by"]:
        pts_higiene += 3
    else:
        if http_res["server_expuesto"]:
            fallos.append(f"[Higiene] Versión del servidor expuesta (Server: {http_res['server_expuesto']}).")
        if http_res["x_powered_by"]:
            fallos.append(f"[Higiene] Tecnología expuesta (X-Powered-By: {http_res['x_powered_by']}).")

    if http_res["ok"] and not http_res["cookies_inseguras"]:
        pts_higiene += 2
    elif http_res["cookies_inseguras"]:
        fallos.append(f"[Robo de cuentas] Cookies sin banderas seguras: {'; '.join(http_res['cookies_inseguras'][:2])}.")

    if exp_res["security_txt"]:
        pts_higiene += 2
    else:
        fallos.append("[Higiene] Falta archivo /.well-known/security.txt para reporte de fallos.")

    # Si hubo bloqueo WAF/antibots, no penalizamos los 45 pts que no se pudieron medir
    # (40 pts de cabeceras HTTP + 3 pts de versión de servidor + 2 pts de cookies)
    if http_res.get("waf_bloqueo"):
        puntos_obtenidos = pts_ssl + pts_dns + pts_higiene
        puntos_evaluables = 55
        puntuacion = min(100, round((puntos_obtenidos / puntos_evaluables) * 100))
    else:
        puntuacion = min(100, pts_ssl + pts_http + pts_dns + pts_higiene)

    resultado = {
        "dominio": dominio,
        "ip": ip,
        "ssl": ssl_res,
        "http": http_res,
        "dns": dns_res,
        "exposicion": exp_res,
        "redir_https": redir_https,
        "desglose": {
            "ssl": pts_ssl,
            "http": pts_http,
            "dns": pts_dns,
            "higiene": pts_higiene,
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
        fontSize=9.3,
        textColor=C_TEXT,
        leading=13.5,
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

    desg = resultado.get("desglose", {"ssl": 0, "http": 0, "dns": 0, "higiene": 0})
    elementos.append(Paragraph("Resumen por categoría", s_h2))

    tabla_cat = Table(
        [
            ["Categoría", "Estado", "Puntuación"],
            [
                "SSL / TLS, redirección HTTPS y CAA",
                "OK" if desg["ssl"] >= 18 else ("Parcial" if desg["ssl"] > 0 else "Riesgo"),
                f"{desg['ssl']} / 20 pts",
            ],
            [
                "Cabeceras HTTP estrictas (pagos y sesiones)",
                "OK" if desg["http"] >= 34 else ("Parcial" if desg["http"] > 0 else "Faltan"),
                f"{desg['http']} / 40 pts",
            ],
            [
                "Correo DNS (DMARC estricto + SPF -all)",
                "OK" if desg["dns"] == 25 else ("Parcial" if desg["dns"] > 0 else "Faltan"),
                f"{desg['dns']} / 25 pts",
            ],
            [
                "Higiene (cookies, .env/.git, versiones, security.txt)",
                "OK" if desg["higiene"] >= 13 else ("Parcial" if desg["higiene"] >= 7 else "Riesgo"),
                f"{desg['higiene']} / 15 pts",
            ],
        ],
        colWidths=[ancho_util * 0.58, ancho_util * 0.20, ancho_util * 0.22],
    )
    tabla_cat.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), C_SURFACE),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, C_ROW_ALT]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ("LEFTPADDING", (0, 0), (0, -1), 10),
        ])
    )
    elementos.append(tabla_cat)
    elementos.append(Spacer(1, 10))

    elementos.append(Paragraph("Diagnóstico y riesgos detectados", s_h2))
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
            [[Paragraph("<b>Excelente:</b> No se detectaron fallos en las comprobaciones pasivas realizadas.", s_body)]],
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
            "(SSL/TLS, redirección HTTPS, cabeceras HTTP, cookies públicas, registros DNS TXT/CAA y archivos públicos). "
            "No se han realizado pruebas de ataque ni acceso privado.",
            s_muted,
        )
    )

    doc.build(elementos, onFirstPage=pie_de_pagina, onLaterPages=pie_de_pagina)
    buffer.seek(0)
    return buffer


@app.route("/admin/plan", methods=["POST"])
def admin_cambiar_plan():
    """Permite solo al admin autenticado cambiar el plan simulado."""
    if not session.get("es_admin"):
        return "No autorizado", 403
    nuevo_plan = request.form.get("plan", "gratis")
    if nuevo_plan in ("gratis", "basico", "agencia"):
        session["plan_activo"] = nuevo_plan
    return redirect(url_for("index"))


@app.route("/registro", methods=["GET", "POST"])
def registro():
    error = None
    email = ""
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        if not email or "@" not in email:
            error = "Introduce un correo electrónico válido."
        elif len(password) < 6:
            error = "La contraseña debe tener al menos 6 caracteres."
        elif User.query.filter_by(email=email).first():
            error = "Ese correo ya está registrado. Prueba a iniciar sesión."
        else:
            nuevo_usuario = User(email=email, plan="gratis")
            nuevo_usuario.set_password(password)
            db.session.add(nuevo_usuario)
            db.session.commit()
            login_user(nuevo_usuario)
            return redirect(url_for("index"))

    return render_template("registro.html", error=error, email=email)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    email = ""
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        usuario = User.query.filter_by(email=email).first()
        if not usuario or not usuario.check_password(password):
            error = "Correo o contraseña incorrectos."
        else:
            login_user(usuario)
            return redirect(url_for("index"))

    return render_template("login.html", error=error, email=email)


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("index"))


@app.route("/panel")
@login_required
def panel():
    # Obtiene los dominios del usuario ordenados por el escaneo más reciente
    dominios = (
        Domain.query.filter_by(user_id=current_user.id)
        .order_by(Domain.last_scan_at.desc().nullslast())
        .all()
    )

    total_dominios = len(dominios)
    puntuaciones = [d.last_score for d in dominios if d.last_score is not None]
    media_score = round(sum(puntuaciones) / len(puntuaciones)) if puntuaciones else 0
    nota_media = calcular_nota(media_score) if puntuaciones else "—"
    criticos = sum(1 for s in puntuaciones if s < 55)
    seguros = sum(1 for s in puntuaciones if s >= 85)

    # Plan activo (permite al admin probar cómo se ve cada nivel desde la sesión)
    es_admin = bool(session.get("es_admin"))
    plan_activo = session.get("plan_activo", current_user.plan) if es_admin else current_user.plan

    # Límites por plan
    limites = {"gratis": 3, "basico": 15, "agencia": 100}
    limite_dominios = limites.get(plan_activo, 3)

    return render_template(
        "panel.html",
        dominios=dominios,
        total_dominios=total_dominios,
        media_score=media_score,
        nota_media=nota_media,
        criticos=criticos,
        seguros=seguros,
        plan_activo=plan_activo,
        limite_dominios=limite_dominios,
        es_admin=es_admin,
    )


@app.route("/panel/eliminar/<int:domain_id>", methods=["POST"])
@login_required
def eliminar_dominio(domain_id):
    dom = Domain.query.filter_by(id=domain_id, user_id=current_user.id).first()
    if dom:
        db.session.delete(dom)
        db.session.commit()
    return redirect(url_for("panel"))


@app.route("/", methods=["GET", "POST"])
def index():
    # Activación privada del modo admin con /?admin=TU_CLAVE
    if request.args.get("admin") == ADMIN_KEY:
        session["es_admin"] = True
        session.setdefault("plan_activo", "gratis")
        return redirect(url_for("index"))
    if request.args.get("salir_admin") == "1":
        session.pop("es_admin", None)
        session.pop("plan_activo", None)
        return redirect(url_for("index"))

    es_admin = bool(session.get("es_admin"))
    if current_user.is_authenticated:
        plan_activo = current_user.plan
    else:
        plan_activo = session.get("plan_activo", "gratis") if es_admin else "gratis"

    resultado = None
    error = None
    dominio_input = ""

    if request.method == "POST":
        dominio_input = request.form.get("dominio", "").strip()
        dominio = limpiar_dominio(dominio_input)
        if not dominio:
            error = "Introduce un dominio válido (por ejemplo: tutienda.com)."
        elif es_dominio_propio(dominio):
            error = "Por seguridad y estabilidad, AuditorWeb no puede analizarse a sí mismo. Prueba con un dominio externo (por ejemplo: github.com)."
        else:
            ip = resolver_ip_publica(dominio)
            if not ip:
                error = "No se pudo resolver una IP pública válida para ese dominio."
            else:
                resultado = analizar_dominio(dominio, ip)
                # Guardamos el resultado exacto en sesión para que el PDF coincida siempre
                session["ultimo_resultado"] = resultado

                # Si el usuario ha iniciado sesión, guardamos el historial en Neon
                if current_user.is_authenticated:
                    dom_reg = Domain.query.filter_by(
                        user_id=current_user.id, url=dominio
                    ).first()
                    if not dom_reg:
                        dom_reg = Domain(user_id=current_user.id, url=dominio)
                        db.session.add(dom_reg)
                    dom_reg.last_score = resultado["puntuacion"]
                    dom_reg.last_scan_at = datetime.now(timezone.utc)
                    db.session.commit()

    return render_template(
        "index.html",
        resultado=resultado,
        error=error,
        dominio_input=dominio_input,
        es_admin=es_admin,
        plan_activo=plan_activo,
    )


@app.route("/descargar-pdf", methods=["POST"])
def descargar_pdf():
    dominio = limpiar_dominio(request.form.get("dominio", ""))
    if not dominio:
        return "Dominio no válido", 400
    if es_dominio_propio(dominio):
        return "No se permite el auto-escaneo de AuditorWeb.", 400

    # Reutiliza el resultado exacto que el usuario acaba de ver en pantalla
    ultimo = session.get("ultimo_resultado")
    if ultimo and ultimo.get("dominio") == dominio:
        resultado = ultimo
    else:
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
