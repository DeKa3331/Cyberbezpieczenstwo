import random
import string
import secrets
from flask import Flask, request, make_response
from markupsafe import escape  # POPRAWKA: kodowanie wyjscia


# Function to generate a secure random string (for cookie value)
def generate_random_cookie_value():
    return secrets.token_hex(16)  # Generates a random 32-character hex string

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def home():
    user_input = request.form.get("user_input", "")  # Pobieramy dane od uzytkownika

    # Generate a random cookie value and set it in the response
    random_cookie_value = generate_random_cookie_value()

    # POPRAWKA 1: escape() koduje < > " ' & -> input staje sie nieszkodliwym tekstem
    response = make_response(f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Flask XSS Demo (Naprawione)</title>
    </head>
    <body>
        <h1>Witaj w serwerze (juz NIE podatnym na XSS)</h1>
        <form method="POST">
            <label for="user_input">Wprowadz tekst:</label>
            <input type="text" id="user_input" name="user_input" />
            <button type="submit">Wyslij</button>
        </form>
        <h2>Twoje dane:</h2>
        <div>{escape(user_input)}</div> <!-- Bezpieczne: output encoding -->
    </body>
    </html>
    """)

    # POPRAWKA 2: HttpOnly (JS nie odczyta cookie) + SameSite
    response.set_cookie('session_id', random_cookie_value,
                        httponly=True, samesite='Lax')
    return response

if __name__ == "__main__":
    # POPRAWKA 3: debug=False w srodowisku docelowym
    app.run(host="0.0.0.0", debug=False, port=9901)
