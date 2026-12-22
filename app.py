import os
import sqlite3
from datetime import datetime
from functools import wraps
from flask import (Flask, abort, flash, redirect, render_template,
                   request, session, url_for, send_from_directory)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev_secret_change_me")

DATA_DIR = "/data" if os.path.exists("/data") else "."
DB = os.path.join(DATA_DIR, "mvp.db")
UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)


# ---------- База данных ----------
def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        company TEXT NOT NULL,
        country TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS listings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        culture TEXT NOT NULL,
        grade TEXT,
        moisture TEXT,
        volume TEXT NOT NULL,
        price TEXT NOT NULL,
        region TEXT NOT NULL,
        description TEXT,
        company TEXT NOT NULL,
        contact TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        views INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS market_data (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        type TEXT NOT NULL,
        name TEXT NOT NULL,
        price TEXT NOT NULL,
        change_val TEXT,
        trend TEXT
    );
    CREATE TABLE IF NOT EXISTS crm_clients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        company TEXT,
        phone TEXT,
        email TEXT,
        status TEXT DEFAULT 'new',
        deal_stage TEXT DEFAULT 'lead',
        notes TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (agent_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        filename TEXT NOT NULL,
        uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)

    # Миграция для старых баз: добавляем новые колонки в listings
    cols = [r[1] for r in conn.execute("PRAGMA table_info(listings)").fetchall()]
    for col, col_type in [("contact_email", "TEXT"), ("contact_telegram", "TEXT"), ("photo", "TEXT")]:
        if col not in cols:
            conn.execute(f"ALTER TABLE listings ADD COLUMN {col} {col_type}")

    if not conn.execute("SELECT * FROM users WHERE is_admin=1").fetchone():
        conn.execute("INSERT INTO users (company, country, email, password_hash, is_admin) VALUES (?, ?, ?, ?, ?)",
                     ("Администрация", "Россия", "admin@grainex.pro", generate_password_hash("admin"), 1))

    if not conn.execute("SELECT * FROM market_data").fetchone():
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('currency', 'USD', '90,45', '+0,15', 'up'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('currency', 'EUR', '98,20', '-0,30', 'down'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('currency', 'CNY', '12,48', '+0,05', 'up'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('grain', 'Пшеница 3 кл.', '15 200 ₽/т', '+1,2%', 'up'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('grain', 'Пшеница 4 кл.', '13 800 ₽/т', '-0,5%', 'down'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('grain', 'Кукуруза', '12 800 ₽/т', '0,0%', 'flat'))

    conn.commit()
    conn.close()


# ---------- Хелперы ----------
def get_current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return user


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user or not user["is_admin"]:
            flash("Access denied / Доступ запрещен", "error")
            return redirect("/")
        return f(*args, **kwargs)
    return decorated_function


@app.context_processor
def inject_globals():
    return dict(current_user=get_current_user(), lang=session.get('lang', 'ru'))


@app.route("/set_lang/<lang_code>")
def set_lang(lang_code):
    if lang_code in ['ru', 'en']:
        session['lang'] = lang_code
    return redirect(request.referrer or "/")


# ---------- Витрина и лоты ----------
@app.route("/")
def index():
    filter_culture = request.args.get("culture", "").strip()
    search_q = request.args.get("q", "").strip()

    conn = get_db()
    query = "SELECT * FROM listings WHERE 1=1"
    params = []
    if filter_culture:
        query += " AND culture = ?"
        params.append(filter_culture)
    if search_q:
        query += " AND (region LIKE ? OR company LIKE ? OR description LIKE ?)"
        like = f"%{search_q}%"
        params.extend([like, like, like])
    query += " ORDER BY id DESC"
    listings = conn.execute(query, params).fetchall()
    currencies = conn.execute("SELECT * FROM market_data WHERE type = 'currency'").fetchall()
    grains = conn.execute("SELECT * FROM market_data WHERE type = 'grain'").fetchall()
    conn.close()

    today = datetime.now().strftime("%d.%m.%Y")
    return render_template("index.html", listings=listings, current_filter=filter_culture,
                           search_q=search_q, today=today, currencies=currencies, grains=grains)


@app.route("/listing/<int:listing_id>")
def listing_detail(listing_id):
    conn = get_db()
    conn.execute("UPDATE listings SET views = views + 1 WHERE id = ?", (listing_id,))
    conn.commit()
    listing = conn.execute("SELECT * FROM listings WHERE id = ?", (listing_id,)).fetchone()
    conn.close()
    if not listing:
        abort(404)
    return render_template("detail.html", listing=listing)


@app.route("/add_listing", methods=["GET", "POST"])
def add_listing():
    user = get_current_user()
    if not user:
        return redirect("/login")

    if request.method == "POST":
        form = request.form
        contact = (form.get("contact") or "").strip()
        contact_email = (form.get("contact_email") or "").strip()
        contact_telegram = (form.get("contact_telegram") or "").strip()

        if not (contact or contact_email or contact_telegram):
            flash("Укажите хотя бы один способ связи / Provide at least one contact", "error")
            return render_template("add_listing.html", form=form)

        photo = request.files.get("photo")
        if not photo or not photo.filename:
            flash("Загрузите фото / Upload a photo", "error")
            return render_template("add_listing.html", form=form)

        ext = photo.filename.rsplit(".", 1)[-1].lower()
        if ext not in ("png", "jpg", "jpeg", "webp", "gif"):
            flash("Разрешены только JPG, PNG, WEBP / Only images allowed", "error")
            return render_template("add_listing.html", form=form)

        filename = f"lot_{user['id']}_{int(datetime.now().timestamp())}.{ext}"
        photo.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

        conn = get_db()
        conn.execute("""INSERT INTO listings
            (culture, grade, moisture, volume, price, region, description, company,
             contact, contact_email, contact_telegram, photo, user_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (form["culture"], form.get("grade"), form.get("moisture"), form["volume"],
             form["price"], form["region"], form.get("description"), user["company"],
             contact or contact_email or contact_telegram,
             contact_email, contact_telegram, filename, user["id"]))
        conn.commit()
        conn.close()
        flash("Объявление опубликовано / Listing published", "success")
        return redirect("/dashboard")

    return render_template("add_listing.html", form={})


@app.route("/edit/<int:listing_id>", methods=["GET", "POST"])
def edit_listing(listing_id):
    user = get_current_user()
    if not user:
        return redirect("/login")

    conn = get_db()
    listing = conn.execute("SELECT * FROM listings WHERE id = ? AND user_id = ?",
                           (listing_id, user["id"])).fetchone()
    if not listing:
        conn.close()
        flash("Объявление не найдено / Listing not found", "error")
        return redirect("/dashboard")

    if request.method == "POST":
        form = request.form
        conn.execute("""UPDATE listings SET culture=?, grade=?, moisture=?, volume=?,
                        price=?, region=?, description=?, contact=? WHERE id=?""",
                     (form["culture"], form.get("grade"), form.get("moisture"), form["volume"],
                      form["price"], form["region"], form.get("description"), form["contact"],
                      listing_id))
        conn.commit()
        conn.close()
        flash("Изменения сохранены / Changes saved", "success")
        return redirect("/dashboard")

    conn.close()
    return render_template("edit_listing.html", listing=listing)


@app.route("/delete/<int:listing_id>")
def delete_listing(listing_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    conn.execute("DELETE FROM listings WHERE id = ? AND user_id = ?", (listing_id, user["id"]))
    conn.commit()
    conn.close()
    flash("Объявление удалено / Listing deleted", "info")
    return redirect("/dashboard")


# ---------- Инкотермс, документы, загрузки ----------
@app.route("/incoterms")
def incoterms():
    return render_template("incoterms.html")


@app.route("/documents")
def documents():
    conn = get_db()
    docs = conn.execute("SELECT * FROM documents ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("documents.html", documents=docs)


@app.route("/download/<filename>")
def download_file(filename):
    if not get_current_user():
        flash("Для скачивания документов необходимо зарегистрироваться / Please register to download documents", "info")
        return redirect("/register")
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, as_attachment=True)


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


# ---------- Авторизация ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        form = request.form
        email = (form.get("email") or "").strip().lower()
        password = form.get("password") or ""
        if len(password) < 6:
            flash("Пароль должен быть не короче 6 символов / Password must be at least 6 characters", "error")
            return render_template("register.html", form=form)
        try:
            conn = get_db()
            conn.execute("INSERT INTO users (company, country, email, password_hash) VALUES (?, ?, ?, ?)",
                         (form.get("company"), form.get("country"), email, generate_password_hash(password)))
            conn.commit()
            conn.close()
            flash("Аккаунт создан / Account created", "success")
            return redirect("/login")
        except sqlite3.IntegrityError:
            flash("Этот email уже зарегистрирован / Email already registered", "error")
            return render_template("register.html", form=form)
    return render_template("register.html", form={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            flash(f"Добро пожаловать / Welcome, {user['company']}!", "success")
            return redirect("/dashboard")
        flash("Неверный email или пароль / Invalid email or password", "error")
        return render_template("login.html", form=request.form)
    return render_template("login.html", form={})


@app.route("/logout")
def logout():
    session.pop("user_id", None)
    flash("Вы вышли / Logged out", "info")
    return redirect("/")


# ---------- Личный кабинет ----------
@app.route("/dashboard")
def dashboard():
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    listings = conn.execute("SELECT * FROM listings WHERE user_id = ? ORDER BY id DESC",
                            (user["id"],)).fetchall()
    conn.close()
    return render_template("dashboard.html", listings=listings)


# ---------- CRM ----------
@app.route("/crm")
def crm():
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    clients = conn.execute("SELECT * FROM crm_clients WHERE agent_id = ? ORDER BY id DESC",
                           (user["id"],)).fetchall()
    conn.close()
    return render_template("crm.html", clients=clients)


@app.route("/crm/update_client_status/<int:client_id>", methods=["POST"])
def update_client_status(client_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    new_status = request.form.get("status")
    conn = get_db()
    conn.execute("UPDATE crm_clients SET status = ? WHERE id = ? AND agent_id = ?",
                 (new_status, client_id, user["id"]))
    conn.commit()
    conn.close()
    flash("Статус связи обновлен / Status updated", "success")
    return redirect("/crm")


@app.route("/crm/update_deal_stage/<int:client_id>/<stage>")
def update_deal_stage(client_id, stage):
    user = get_current_user()
    if not user:
        return redirect("/login")
    if stage in ['lead', 'negotiation', 'contract', 'shipping', 'closed']:
        conn = get_db()
        conn.execute("UPDATE crm_clients SET deal_stage = ? WHERE id = ? AND agent_id = ?",
                     (stage, client_id, user["id"]))
        conn.commit()
        conn.close()
        flash("Этап сделки обновлен / Deal stage updated", "success")
    return redirect(f"/crm/client/{client_id}")


@app.route("/crm/add_client", methods=["GET", "POST"])
def add_client():
    user = get_current_user()
    if not user:
        return redirect("/login")
    if request.method == "POST":
        form = request.form
        conn = get_db()
        conn.execute("""INSERT INTO crm_clients
            (agent_id, name, company, phone, email, status, deal_stage, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (user["id"], form["name"], form.get("company"), form.get("phone"),
             form.get("email"), form.get("status", "new"), form.get("deal_stage", "lead"),
             form.get("notes")))
        conn.commit()
        conn.close()
        flash("Клиент добавлен / Client added", "success")
        return redirect("/crm")
    return render_template("add_client.html", form={})


@app.route("/crm/client/<int:client_id>")
def view_client(client_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    client = conn.execute("SELECT * FROM crm_clients WHERE id = ? AND agent_id = ?",
                          (client_id, user["id"])).fetchone()
    conn.close()
    if not client:
        flash("Клиент не найден / Client not found", "error")
        return redirect("/crm")
    return render_template("client_card.html", client=client)


@app.route("/crm/edit_client/<int:client_id>", methods=["GET", "POST"])
def edit_client(client_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    client = conn.execute("SELECT * FROM crm_clients WHERE id = ? AND agent_id = ?",
                          (client_id, user["id"])).fetchone()
    if not client:
        conn.close()
        flash("Клиент не найден / Client not found", "error")
        return redirect("/crm")

    if request.method == "POST":
        form = request.form
        conn.execute("""UPDATE crm_clients SET name=?, company=?, phone=?, email=?,
                        status=?, deal_stage=?, notes=? WHERE id=?""",
                     (form["name"], form.get("company"), form.get("phone"), form.get("email"),
                      form.get("status"), form.get("deal_stage"), form.get("notes"), client_id))
        conn.commit()
        conn.close()
        flash("Данные клиента обновлены / Client updated", "success")
        return redirect(f"/crm/client/{client_id}")

    conn.close()
    return render_template("edit_client.html", client=client)


@app.route("/crm/delete_client/<int:client_id>")
def delete_client(client_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    conn.execute("DELETE FROM crm_clients WHERE id = ? AND agent_id = ?", (client_id, user["id"]))
    conn.commit()
    conn.close()
    flash("Клиент удален / Client deleted", "info")
    return redirect("/crm")


@app.route("/crm/add_from_listing/<int:listing_id>")
def add_client_from_listing(listing_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    listing = conn.execute("SELECT * FROM listings WHERE id = ?", (listing_id,)).fetchone()
    client_id = None
    if listing:
        cursor = conn.cursor()
        cursor.execute("""INSERT INTO crm_clients
            (agent_id, name, company, phone, email, status, deal_stage, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (user["id"], listing["contact"], listing["company"], listing["contact"],
             listing["contact_email"] if "contact_email" in listing.keys() else "",
             "new", "lead", f"Добавлен из лота ID {listing['id']}"))
        client_id = cursor.lastrowid
        conn.commit()
        flash("Клиент добавлен в CRM / Client added to CRM", "success")
    conn.close()
    if client_id:
        return redirect(f"/crm/client/{client_id}")
    return redirect("/crm")


# ---------- Админка ----------
@app.route("/admin")
@admin_required
def admin():
    conn = get_db()
    market_data = conn.execute("SELECT * FROM market_data ORDER BY type, id").fetchall()
    documents = conn.execute("SELECT * FROM documents ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("admin.html", market_data=market_data, documents=documents)


@app.route("/admin/add_market", methods=["POST"])
@admin_required
def admin_add_market():
    type_ = request.form.get("type")
    name = request.form.get("name")
    price = request.form.get("price")
    change_val = request.form.get("change_val")
    trend = request.form.get("trend")
    if name and price:
        conn = get_db()
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)",
                     (type_, name, price, change_val, trend))
        conn.commit()
        conn.close()
        flash("Котировка добавлена / Quote added", "success")
    return redirect("/admin")


@app.route("/admin/delete_market/<int:id>")
@admin_required
def admin_delete_market(id):
    conn = get_db()
    conn.execute("DELETE FROM market_data WHERE id = ?", (id,))
    conn.commit()
    conn.close()
    flash("Котировка удалена / Quote deleted", "info")
    return redirect("/admin")


@app.route("/admin/upload_document", methods=["POST"])
@admin_required
def admin_upload_document():
    title = request.form.get("title")
    description = request.form.get("description")
    file = request.files.get("file")

    if file and title:
        filename = secure_filename(file.filename)
        filename = f"{int(datetime.now().timestamp())}_{filename}"
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

        conn = get_db()
        conn.execute("INSERT INTO documents (title, description, filename) VALUES (?, ?, ?)",
                     (title, description, filename))
        conn.commit()
        conn.close()
        flash("Документ загружен / Document uploaded", "success")
    return redirect("/admin")


@app.route("/admin/delete_document/<int:id>")
@admin_required
def admin_delete_document(id):
    conn = get_db()
    doc = conn.execute("SELECT * FROM documents WHERE id = ?", (id,)).fetchone()
    if doc:
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], doc['filename'])
        if os.path.exists(filepath):
            os.remove(filepath)
        conn.execute("DELETE FROM documents WHERE id = ?", (id,))
        conn.commit()
    conn.close()
    flash("Документ удален / Document deleted", "info")
    return redirect("/admin")


init_db()

if __name__ == "__main__":
    app.run(debug=False)