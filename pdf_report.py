from datetime import datetime
from fpdf import FPDF


def _limpiar(texto: str) -> str:
    """Evita errores de codificación con caracteres especiales en fuentes estándar."""
    return str(texto).encode("latin-1", "replace").decode("latin-1")


def generar_pdf_informe(resultado: dict) -> bytes:
    """Genera un informe de auditoría en PDF y devuelve los bytes del archivo."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Encabezado oscuro
    pdf.set_fill_color(11, 15, 25)
    pdf.rect(0, 0, 210, 32, "F")
    pdf.set_text_color(56, 189, 248)
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_xy(14, 10)
    pdf.cell(0, 8, "AuditorWeb - Informe de Seguridad Web")

    pdf.set_text_color(203, 213, 225)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_xy(14, 20)
    fecha = datetime.now().strftime("%d/%m/%Y %H:%M")
    pdf.cell(0, 6, _limpiar(f"Dominio analizado: {resultado['dominio']}  |  Fecha: {fecha}"))

    # Bloque de nota global
    pdf.set_y(42)
    nota = resultado["nota"]
    pts = resultado["puntuacion"]
    if nota in ("A+", "A"):
        pdf.set_fill_color(220, 252, 231)
        pdf.set_text_color(22, 101, 52)
    elif nota in ("B", "C"):
        pdf.set_fill_color(254, 243, 199)
        pdf.set_text_color(146, 64, 14)
    else:
        pdf.set_fill_color(254, 226, 226)
        pdf.set_text_color(153, 27, 27)

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 14, _limpiar(f"  Puntuacion global: {nota} ({pts}/100)"), fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # IP
    pdf.set_text_color(71, 85, 105)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _limpiar(f"IP publica detectada: {resultado['ip']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(6)

    # Sección SSL
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "1. Certificado SSL / HTTPS", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    ssl_info = resultado["ssl"]
    estado_ssl = "Valido" if ssl_info.get("valido") else "No valido / Error"
    pdf.cell(0, 6, _limpiar(f"- Estado: {estado_ssl}"), new_x="LMARGIN", new_y="NEXT")
    if ssl_info.get("dias_restantes") is not None:
        pdf.cell(0, 6, _limpiar(f"- Caducidad: {ssl_info['dias_restantes']} dias restantes"), new_x="LMARGIN", new_y="NEXT")
    if ssl_info.get("emisor"):
        pdf.cell(0, 6, _limpiar(f"- Emisor: {ssl_info['emisor']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    # Sección Cabeceras HTTP
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "2. Cabeceras de Seguridad HTTP", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    http_info = resultado["http"]
    if http_info.get("ok"):
        for nombre, data in http_info.get("cabeceras", {}).items():
            estado = "Activa" if data.get("presente") else "FALTA"
            pdf.cell(0, 6, _limpiar(f"- {nombre}: {estado}"), new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.cell(0, 6, _limpiar(f"- Error: {http_info.get('error', 'No disponible')}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    # Sección DNS
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "3. Seguridad de Correo Electronico (DNS)", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    dns_info = resultado["dns"]
    spf_estado = "Activo" if dns_info["spf"]["presente"] else "FALTA"
    dmarc_estado = "Activo" if dns_info["dmarc"]["presente"] else "FALTA"
    pdf.cell(0, 6, _limpiar(f"- Registro SPF: {spf_estado}"), new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 6, _limpiar(f"- Registro DMARC: {dmarc_estado}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(6)

    # Hallazgos / Fallos
    pdf.set_font("Helvetica", "B", 13)
    fallos = resultado.get("fallos", [])
    pdf.cell(0, 8, _limpiar(f"4. Fallos detectados ({len(fallos)})"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    if fallos:
        for f in fallos:
            pdf.multi_cell(0, 6, _limpiar(f"- {f}"), new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.cell(0, 6, _limpiar("No se detectaron fallos basicos. Configuracion correcta."), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(10)
    pdf.set_text_color(100, 116, 139)
    pdf.set_font("Helvetica", "I", 9)
    pdf.multi_cell(
        0,
        5,
        _limpiar(
            "Generado automaticamente por AuditorWeb. Este informe recoge exclusivamente "
            "informacion publica accesible (certificado SSL, cabeceras HTTP y registros DNS)."
        ),
    )

    return bytes(pdf.output())
