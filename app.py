from flask import Flask, render_template, request
from scanner import escanear_dominio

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


if __name__ == "__main__":
    app.run(debug=True)
