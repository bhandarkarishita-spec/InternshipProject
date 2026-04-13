from flask import Flask, render_template, request, redirect, url_for
import mysql.connector
import pyotp
import qrcode
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)


# ================= DATABASE CONNECTION =================
def get_db_connection():

    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="Bhandarkar@1901",
        database="UserProfile",
        auth_plugin="mysql_native_password"
    )


# ================= HOME =================
@app.route("/")
def home():
    return render_template("home.html")


# ================= LOGIN PAGE =================
@app.route("/login")
def login():
    return render_template("login.html")


# ================= SIGNUP PAGE =================
@app.route("/signup")
def signup():
    return render_template("signup.html")


# ================= LOGOUT =================
@app.route("/logout")
def logout():
    return render_template("home.html")


# ================= LOGIN SUBMIT =================
@app.route("/loginsubmit", methods=["POST"])
def loginsubmit():

    username = request.form["username"]
    password = request.form["password"]

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute(
        "SELECT * FROM users WHERE username=%s",
        (username,)
    )

    user = cursor.fetchone()

    cursor.close()
    conn.close()

    if user and check_password_hash(user["password"], password):

        return render_template(
            "verify_otp.html",
            username=username,
            msg=""
        )

    return render_template(
        "login.html",
        msg="Invalid username or password"
    )


# ================= VERIFY OTP =================
@app.route("/verify-otp", methods=["POST"])
def verify_otp():

    username = request.form["username"]
    otp = request.form["otp"]

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute(
        "SELECT SECRET_KEY FROM users WHERE username=%s",
        (username,)
    )

    user = cursor.fetchone()

    cursor.close()
    conn.close()

    if not user:

        return render_template(
            "verify_otp.html",
            username=username,
            msg="User not found"
        )

    totp = pyotp.TOTP(user["SECRET_KEY"])

    if totp.verify(otp, valid_window=1):

        return redirect(url_for("home"))

    return render_template(
        "verify_otp.html",
        username=username,
        msg="Invalid OTP"
    )


# ================= CREATE ACCOUNT =================
@app.route("/createuser", methods=["POST"])
def create_user():

    fullname = request.form["name"]
    username = request.form["username"]
    email = request.form["email"]
    password = request.form["password"]
    confirm_password = request.form["confirm_password"]

    if password != confirm_password:

        return render_template(
            "signup.html",
            msg="Passwords do not match"
        )

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute(
        "SELECT username FROM users WHERE username=%s",
        (username,)
    )

    existing_user = cursor.fetchone()

    if existing_user:

        cursor.close()
        conn.close()

        return render_template(
            "signup.html",
            msg="Username already exists"
        )

    secret_key = pyotp.random_base32()

    hashed_password = generate_password_hash(password)

    cursor.execute(
        """
        INSERT INTO users
        (Name, username, password, emailid, SECRET_KEY)
        VALUES (%s,%s,%s,%s,%s)
        """,
        (fullname, username, hashed_password, email, secret_key)
    )

    conn.commit()

    cursor.close()
    conn.close()

    return redirect(url_for("showqr", username=username))


# ================= SHOW QR =================
@app.route("/showqr/<username>")
def showqr(username):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute(
        "SELECT SECRET_KEY FROM users WHERE username=%s",
        (username,)
    )

    user = cursor.fetchone()

    cursor.close()
    conn.close()

    if not user:
        return redirect(url_for("signup"))

    totp = pyotp.TOTP(user["SECRET_KEY"])

    otp_url = totp.provisioning_uri(
        name=username,
        issuer_name="Flask OTP Login"
    )

    img = qrcode.make(otp_url)

    qr_path = f"static/qr_{username}.png"

    img.save(qr_path)

    return render_template(
        "showqr.html",
        qr_image=qr_path,
        secret=user["SECRET_KEY"]
    )


# ================= FORGOT USERNAME =================
@app.route("/forgot-username", methods=["GET", "POST"])
def forgot_username():

    msg = ""
    found_username = None

    if request.method == "POST":

        email = request.form["email"]

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute(
            "SELECT username FROM users WHERE emailid=%s",
            (email,)
        )

        user = cursor.fetchone()

        cursor.close()
        conn.close()

        if user:
            found_username = user["username"]

        else:
            msg = "No account found"

    return render_template(
        "forgotusername.html",
        msg=msg,
        username=found_username
    )


# ================= FORGOT PASSWORD =================
@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    msg = ""
    success = False

    if request.method == "POST":

        username = request.form["username"]
        new_password = request.form["new_password"]

        hashed_password = generate_password_hash(new_password)

        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT id FROM users WHERE username=%s",
            (username,)
        )

        user = cursor.fetchone()

        if not user:

            msg = "User not found"

        else:

            cursor.execute(
                "UPDATE users SET password=%s WHERE username=%s",
                (hashed_password, username)
            )

            conn.commit()

            success = True
            msg = "Password updated successfully"

        cursor.close()
        conn.close()

    return render_template(
        "forgotpassword.html",
        msg=msg,
        success=success
    )


# ================= RUN SERVER =================
if __name__ == "__main__":
    app.run(debug=True)