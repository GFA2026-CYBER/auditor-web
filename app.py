import io
from flask import Flask, render_template, request, send_file
from scanner import escanear_dominio
from pdf_report import generar_pdf_informe

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def index():
    resultado = None
    error = None
    dominio_input = ""

    if request.method == "POST":
        dominio_input = request.form.get("dominio", "").strip()
        try:
            resultado = escanear_dominio(dominio_input)
        except ValueError as e:
            error = str(e)
        except Exception:
            error = "Ocurrió un error inesperado al analizar el dominio."

    return render_template("index.html", resultado=resultado, error=error, dominio_input=dominio_input)


@app.route("/descargar-pdf", methods=["POST"])
def descargar_pdf():
    dominio = request.form.get("dominio", "").strip()
    try:
        resultado = escanear_dominio(dominio)
        pdf_bytes = generar_pdf_informe(resultado)
        nombre_archivo = f"informe-{resultado['dominio']}.pdf"
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=nombre_archivo,
        )
    except Exception:
        return "No se pudo generar el PDF para este dominio.", 400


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
