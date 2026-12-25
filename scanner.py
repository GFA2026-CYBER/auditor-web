import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests


def limpiar_dominio(entrada: str) -> str:
    """Extrae el hostname limpio de una URL o dominio."""
    entrada = entrada.strip().lower()
    if not entrada.startswith(("http://", "https://")):
        entrada = "https://" + entrada
    parsed = urlparse(entrada)
    dominio = parsed.hostname or ""
    if not dominio or "." not in dominio:
        raise ValueError("Introduce un dominio válido (ej. tutienda.com).")
    return dominio


def validar_ip_publica(dominio: str) -> str:
    """Protección anti-SSRF: bloquea IPs privadas, locales o reservadas."""
    try:
        ip_str = socket.gethostbyname(dominio)
        ip = ipaddress.ip_address(ip_str)
    except Exception:
        raise ValueError(f"No se pudo resolver el dominio '{dominio}'.")

    if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local or ip.is_multicast:
        raise ValueError("El dominio apunta a una dirección IP no permitida.")
    return ip_str


def auditar_ssl(dominio: str) -> dict:
    """Comprueba la validez y caducidad del certificado SSL."""
    resultado = {"valido": False, "dias_restantes": None, "emisor": None, "error": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((dominio, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=dominio) as ssock:
                cert = ssock.getpeercert()
                expira_str = cert["notAfter"]
                expira = datetime.strptime(expira_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                dias = (expira - datetime.now(timezone.utc)).days
                emisor = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "Desconocido")
                resultado.update({
                    "valido": dias > 0,
                    "dias_restantes": dias,
                    "emisor": emisor,
                })
    except Exception as e:
        resultado["error"] = f"Sin SSL válido ({type(e).__name__})"
    return resultado


def auditar_cabeceras(dominio: str) -> dict:
    """Analiza cabeceras HTTP de seguridad en la respuesta final."""
    cabeceras_clave = {
        "strict-transport-security": {"nombre": "HSTS", "peso": 15},
        "content-security-policy": {"nombre": "CSP", "peso": 20},
        "x-frame-options": {"nombre": "X-Frame-Options", "peso": 10},
        "x-content-type-options": {"nombre": "X-Content-Type-Options", "peso": 10},
    }
    hallazgos = {}
    url = f"https://{dominio}"
    headers_peticion = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/122.0.0.0 Safari/537.36"
        )
    }
    try:
        resp = requests.get(url, timeout=6, allow_redirects=True, headers=headers_peticion)
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        for key, info in cabeceras_clave.items():
            hallazgos[info["nombre"]] = {
                "presente": key in headers_lower,
                "valor": headers_lower.get(key, None),
                "peso": info["peso"],
            }
        return {"ok": True, "status_code": resp.status_code, "cabeceras": hallazgos}
    except Exception as e:
        return {"ok": False, "error": f"No se pudo conectar por HTTPS ({type(e).__name__})", "cabeceras": hallazgos}


def auditar_dns_correo(dominio: str) -> dict:
    """Comprueba registros SPF y DMARC en el dominio raíz (sin www.)."""
    dominio_raiz = dominio.removeprefix("www.")
    spf = {"presente": False, "valor": None}
    dmarc = {"presente": False, "valor": None}

    try:
        for rdata in dns.resolver.resolve(dominio_raiz, "TXT", lifetime=4):
            txt = rdata.to_text().strip('"')
            if txt.lower().startswith("v=spf1"):
                spf = {"presente": True, "valor": txt}
                break
    except Exception:
        pass

    try:
        for rdata in dns.resolver.resolve(f"_dmarc.{dominio_raiz}", "TXT", lifetime=4):
            txt = rdata.to_text().strip('"')
            if txt.lower().startswith("v=dmarc1"):
                dmarc = {"presente": True, "valor": txt}
                break
    except Exception:
        pass

    return {"spf": spf, "dmarc": dmarc}


def calcular_nota(ssl_info: dict, http_info: dict, dns_info: dict) -> tuple[int, str]:
    """Calcula una puntuación 0-100 y la nota de la A+ a la F."""
    puntos = 0

    # SSL (20 pts)
    if ssl_info.get("valido"):
        dias = ssl_info.get("dias_restantes") or 0
        puntos += 20 if dias >= 15 else 10

    # Cabeceras HTTP (55 pts)
    for info in http_info.get("cabeceras", {}).values():
        if info["presente"]:
            puntos += info["peso"]

    # Correo DNS (25 pts)
    if dns_info["spf"]["presente"]:
        puntos += 10
    if dns_info["dmarc"]["presente"]:
        puntos += 15

    if puntos >= 90:
        nota = "A+"
    elif puntos >= 80:
        nota = "A"
    elif puntos >= 65:
        nota = "B"
    elif puntos >= 50:
        nota = "C"
    elif puntos >= 35:
        nota = "D"
    else:
        nota = "F"

    return puntos, nota


def escanear_dominio(entrada: str) -> dict:
    """Función principal que orquesta la auditoría completa."""
    dominio = limpiar_dominio(entrada)
    ip = validar_ip_publica(dominio)

    ssl_info = auditar_ssl(dominio)
    http_info = auditar_cabeceras(dominio)
    dns_info = auditar_dns_correo(dominio)
    puntos, nota = calcular_nota(ssl_info, http_info, dns_info)

    fallos = []
    if not ssl_info["valido"]:
        fallos.append("Certificado SSL ausente o caducado.")
    elif (ssl_info["dias_restantes"] or 0) < 15:
        fallos.append(f"El certificado SSL caduca en {ssl_info['dias_restantes']} días.")

    for nombre, data in http_info.get("cabeceras", {}).items():
        if not data["presente"]:
            fallos.append(f"Falta la cabecera de seguridad {nombre}.")

    if not dns_info["spf"]["presente"]:
        fallos.append("Falta registro SPF (riesgo de suplantación de correo).")
    if not dns_info["dmarc"]["presente"]:
        fallos.append("Falta registro DMARC (tu dominio puede usarse para phishing).")

    return {
        "dominio": dominio,
        "ip": ip,
        "puntuacion": puntos,
        "nota": nota,
        "ssl": ssl_info,
        "http": http_info,
        "dns": dns_info,
        "fallos": fallos,
    }
