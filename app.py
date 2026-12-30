import os
import random
import sqlite3
import time
import hmac
import secrets
from collections import defaultdict, deque
from datetime import datetime
from functools import wraps
from flask import (Flask, abort, flash, redirect, render_template,
                   request, session, url_for, send_from_directory)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev_secret_change_me")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
)

DATA_DIR = "/data" if os.path.exists("/data") else "."
DB = os.path.join(DATA_DIR, "mvp.db")
UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
DOCS_FOLDER = os.path.join(DATA_DIR, "private_docs")
CRM_DOCS_FOLDER = os.path.join(DATA_DIR, "crm_docs")
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['DOCS_FOLDER'] = DOCS_FOLDER
app.config['CRM_DOCS_FOLDER'] = CRM_DOCS_FOLDER

for d in (UPLOAD_FOLDER, DOCS_FOLDER, CRM_DOCS_FOLDER):
    if not os.path.exists(d):
        os.makedirs(d)


# ---------- Rate limit ----------
_rate_buckets = defaultdict(deque)


def client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "unknown"


def rate_limit(key, limit, window=60):
    now = time.time()
    q = _rate_buckets[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


# ---------- CSRF ----------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(32)
    return session["_csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf")
        form_token = request.form.get("_csrf")
        if not token or not form_token or not hmac.compare_digest(token, form_token):
            abort(400, description="CSRF token missing or invalid")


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
        is_banned INTEGER DEFAULT 0,
        ban_reason TEXT,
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
    CREATE TABLE IF NOT EXISTS crm_documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_id INTEGER NOT NULL,
        agent_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        doc_type TEXT,
        filename TEXT NOT NULL,
        original_name TEXT,
        uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (client_id) REFERENCES crm_clients(id),
        FOREIGN KEY (agent_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        filename TEXT NOT NULL,
        uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        content TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_id INTEGER NOT NULL,
        recipient_id INTEGER NOT NULL,
        body TEXT NOT NULL,
        is_read INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (sender_id) REFERENCES users(id),
        FOREIGN KEY (recipient_id) REFERENCES users(id)
    );
    """)

    user_cols = [r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
    if "is_banned" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN is_banned INTEGER DEFAULT 0")
    if "ban_reason" not in user_cols:
        conn.execute("ALTER TABLE users ADD COLUMN ban_reason TEXT")

    cols = [r[1] for r in conn.execute("PRAGMA table_info(listings)").fetchall()]
    for col, col_type in [
        ("contact_email", "TEXT"), ("contact_telegram", "TEXT"),
        ("photo", "TEXT"), ("photo2", "TEXT"), ("photo3", "TEXT"), ("photo4", "TEXT"),
        ("status", "TEXT DEFAULT 'active'"),
        ("deal_type", "TEXT DEFAULT 'sell'"), ("base", "TEXT")
    ]:
        if col not in cols:
            conn.execute(f"ALTER TABLE listings ADD COLUMN {col} {col_type}")

    conn.execute("UPDATE listings SET status = 'active' WHERE status IS NULL")
    conn.execute("UPDATE listings SET deal_type = 'sell' WHERE deal_type IS NULL OR deal_type = ''")

    doc_cols = [r[1] for r in conn.execute("PRAGMA table_info(documents)").fetchall()]
    if "original_name" not in doc_cols:
        conn.execute("ALTER TABLE documents ADD COLUMN original_name TEXT")

    admin_pass_env = os.environ.get("ADMIN_PASSWORD")
    admin = conn.execute("SELECT * FROM users WHERE is_admin=1").fetchone()
    if not admin:
        conn.execute(
            "INSERT INTO users (company, country, email, password_hash, is_admin) VALUES (?, ?, ?, ?, ?)",
            ("Администрация", "Россия", "admin@grainex.pro",
             generate_password_hash(admin_pass_env or "admin"), 1)
        )
    elif admin_pass_env:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(admin_pass_env), admin["id"])
        )

    if not conn.execute("SELECT * FROM market_data").fetchone():
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('currency', 'USD', '81,90', '-0,14', 'down'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('currency', 'EUR', '87,60', '-0,01', 'down'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('currency', 'CNY', '12,24', '-0,02', 'down'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('grain', 'Пшеница 3 кл.', '11 485 ₽/т (центр, EXW)', '+230 ₽', 'up'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('grain', 'Пшеница 4 кл.', '10 215 ₽/т (EXW)', '+155 ₽', 'up'))
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)", ('grain', 'Кукуруза', '9 890 ₽/т (центр, EXW)', '+150 ₽', 'up'))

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
    if not user:
        session.pop("user_id", None)
        return None
    if "is_banned" in user.keys() and user["is_banned"]:
        session.pop("user_id", None)
        return None
    return user


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user or not user["is_admin"]:
            flash("Доступ запрещен. Требуются права администратора.", "error")
            return redirect("/")
        return f(*args, **kwargs)
    return decorated_function


@app.context_processor
def inject_globals():
    user = get_current_user()
    unread = 0
    if user:
        conn = get_db()
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM messages WHERE recipient_id = ? AND is_read = 0",
            (user["id"],)
        ).fetchone()
        unread = row["c"] if row else 0
        conn.close()
    return dict(current_user=user, csrf_token=csrf_token, unread_messages=unread)


def is_valid_image(file):
    if not file or not file.filename:
        return False
    ext = file.filename.rsplit(".", 1)[-1].lower()
    if ext not in ("png", "jpg", "jpeg", "webp", "gif"):
        return False
    head = file.stream.read(16)
    file.stream.seek(0)
    if ext in ("jpg", "jpeg"):
        return head.startswith(b"\xff\xd8\xff")
    if ext == "png":
        return head.startswith(b"\x89PNG\r\n\x1a\n")
    if ext == "gif":
        return head[:6] in (b"GIF87a", b"GIF89a")
    if ext == "webp":
        return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    return False


def save_photo(file, prefix):
    if not is_valid_image(file):
        return None
    ext = file.filename.rsplit(".", 1)[-1].lower()
    filename = f"{prefix}_{int(datetime.now().timestamp())}_{random.randint(1000, 9999)}.{ext}"
    file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
    return filename


def delete_photo_file(filename):
    if not filename:
        return
    path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    if os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass


def delete_user_and_data(conn, user_id):
    listings = conn.execute("SELECT * FROM listings WHERE user_id = ?", (user_id,)).fetchall()
    for l in listings:
        for col in ("photo", "photo2", "photo3", "photo4"):
            delete_photo_file(l[col])
    conn.execute("DELETE FROM listings WHERE user_id = ?", (user_id,))

    crm_docs = conn.execute("SELECT * FROM crm_documents WHERE agent_id = ?", (user_id,)).fetchall()
    for d in crm_docs:
        filepath = os.path.join(app.config['CRM_DOCS_FOLDER'], d["filename"])
        if os.path.exists(filepath):
            try:
                os.remove(filepath)
            except OSError:
                pass
    conn.execute("DELETE FROM crm_documents WHERE agent_id = ?", (user_id,))
    conn.execute("DELETE FROM crm_clients WHERE agent_id = ?", (user_id,))
    conn.execute("DELETE FROM messages WHERE sender_id = ? OR recipient_id = ?", (user_id, user_id))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


# ---------- Документы: безопасные имена и расширения ----------
ALLOWED_DOC_EXTS = {"doc", "docx", "pdf", "xls", "xlsx", "txt", "rtf", "odt", "csv"}


def clean_download_name(name):
    name = (name or "").strip()
    name = name.replace("\\", "_").replace("/", "_")
    for ch in '<>:"|?*':
        name = name.replace(ch, " ")
    name = " ".join(name.split())
    return name[:180]


def infer_doc_ext(filename, filepath=None, original_name=None):
    if original_name and "." in original_name:
        ext = original_name.rsplit(".", 1)[-1].lower()
        if ext in ALLOWED_DOC_EXTS:
            return ext
    if filename and "." in filename:
        ext = filename.rsplit(".", 1)[-1].lower()
        if ext in ALLOWED_DOC_EXTS:
            return ext
    if filename:
        fn_low = filename.lower()
        for ext in ALLOWED_DOC_EXTS:
            if fn_low.endswith(ext):
                return ext
    if filepath and os.path.exists(filepath):
        try:
            with open(filepath, "rb") as f:
                head = f.read(8)
            if head.startswith(b"%PDF"):
                return "pdf"
            if head.startswith(b"PK\x03\x04"):
                return "docx"
        except OSError:
            pass
    return "docx"


def guess_mimetype(ext):
    return {
        "pdf": "application/pdf",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "doc": "application/msword",
        "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "xls": "application/vnd.ms-excel",
        "txt": "text/plain; charset=utf-8",
        "rtf": "application/rtf",
        "odt": "application/vnd.oasis.opendocument.text",
        "csv": "text/csv; charset=utf-8",
    }.get(ext, "application/octet-stream")


def normalize_culture(value):
    value = " ".join((value or "").strip().split())
    if value:
        value = value[0].upper() + value[1:]
    return value


@app.after_request
def add_security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    if app.config.get("SESSION_COOKIE_SECURE"):
        resp.headers.setdefault("Strict-Transport-Security", "max-age=15552000; includeSubDomains")
    return resp


@app.errorhandler(413)
def too_large(e):
    flash("Файл слишком большой (максимум 8 МБ).", "error")
    return redirect(request.referrer or "/dashboard")


# ---------- Витрина и лоты ----------
@app.route("/")
def index():
    filter_culture = request.args.get("culture", "").strip()
    search_q = request.args.get("q", "").strip()
    region = request.args.get("region", "").strip()
    grade_f = request.args.get("grade", "").strip()
    price_min = request.args.get("price_min", "").strip()
    price_max = request.args.get("price_max", "").strip()
    sort = request.args.get("sort", "new").strip()

    conn = get_db()
    query = "SELECT * FROM listings WHERE (status IS NULL OR status = 'active')"
    params = []

    if filter_culture:
        query += " AND LOWER(culture) = LOWER(?)"
        params.append(filter_culture)
    if search_q:
        query += " AND (region LIKE ? OR company LIKE ? OR description LIKE ?)"
        like = f"%{search_q}%"
        params.extend([like, like, like])
    if region:
        query += " AND region LIKE ?"
        params.append(f"%{region}%")
    if grade_f:
        query += " AND grade LIKE ?"
        params.append(f"%{grade_f}%")
    if price_min:
        try:
            pmin = float(price_min.replace(",", "."))
            query += " AND CAST(REPLACE(price, ' ', '') AS REAL) >= ?"
            params.append(pmin)
        except ValueError:
            pass
    if price_max:
        try:
            pmax = float(price_max.replace(",", "."))
            query += " AND CAST(REPLACE(price, ' ', '') AS REAL) <= ?"
            params.append(pmax)
        except ValueError:
            pass

    if sort == "price_asc":
        query += " ORDER BY CAST(REPLACE(price, ' ', '') AS REAL) ASC"
    elif sort == "price_desc":
        query += " ORDER BY CAST(REPLACE(price, ' ', '') AS REAL) DESC"
    else:
        query += " ORDER BY id DESC"

    listings = conn.execute(query, params).fetchall()
    currencies = conn.execute("SELECT * FROM market_data WHERE type = 'currency'").fetchall()
    grains = conn.execute("SELECT * FROM market_data WHERE type = 'grain'").fetchall()

    base_cultures = [
        "Пшеница", "Кукуруза", "Ячмень", "Подсолнечник", "Овёс", "Рожь",
        "Рапс", "Горох", "Нут", "Чечевица", "Лён", "Просо", "Сорго",
        "Гречиха", "Тритикале", "Соя", "Рис", "Смесь зерновых"
    ]
    db_cultures = [r["culture"] for r in conn.execute(
        "SELECT DISTINCT culture FROM listings WHERE (status IS NULL OR status = 'active') AND culture IS NOT NULL AND culture != '' ORDER BY culture"
    ).fetchall()]
    cultures = list(base_cultures)
    existing_lower = {c.lower() for c in cultures}
    for c in db_cultures:
        if c and c.lower() not in existing_lower:
            cultures.append(c)
            existing_lower.add(c.lower())

    conn.close()

    today = datetime.now().strftime("%d.%m.%Y")
    return render_template(
        "index.html",
        listings=listings,
        current_filter=filter_culture,
        search_q=search_q,
        region=region,
        grade_filter=grade_f,
        price_min=price_min,
        price_max=price_max,
        sort=sort,
        today=today,
        currencies=currencies,
        grains=grains,
        cultures=cultures,
    )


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
        if not rate_limit(f"add_listing:{client_ip()}", 20, 60):
            flash("Слишком много попыток. Попробуйте чуть позже.", "error")
            return redirect("/add_listing")

        form = request.form
        contact = (form.get("contact") or "").strip()
        contact_email = (form.get("contact_email") or "").strip()
        contact_telegram = (form.get("contact_telegram") or "").strip()

        if not (contact or contact_email or contact_telegram):
            flash("Укажите хотя бы один способ связи", "error")
            return render_template("add_listing.html", form=form)

        no_photo = form.get("no_photo") == "1"
        photo_filename = None
        extra_filenames = [None, None, None]

        if not no_photo:
            photo = request.files.get("photo")
            if not photo or not photo.filename:
                flash("Загрузите главное фото или отметьте «Опубликовать без фото»", "error")
                return render_template("add_listing.html", form=form)
            photo_filename = save_photo(photo, f"lot_{user['id']}")
            if not photo_filename:
                flash("Разрешены только JPG, PNG, WEBP (и файл должен быть настоящим изображением)", "error")
                return render_template("add_listing.html", form=form)

            extras = request.files.getlist("extra_photos")
            for i, f in enumerate(extras[:3]):
                if f and f.filename:
                    fn = save_photo(f, f"lot_{user['id']}_extra")
                    if fn:
                        extra_filenames[i] = fn

        deal_type = form.get("deal_type") if form.get("deal_type") in ("sell", "buy") else "sell"
        culture = normalize_culture(form.get("culture"))
        base = (form.get("base") or "").strip() or None

        conn = get_db()
        conn.execute("""INSERT INTO listings
            (culture, grade, moisture, volume, price, region, description, company,
             contact, contact_email, contact_telegram, photo, photo2, photo3, photo4,
             deal_type, base, user_id, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')""",
            (culture, form.get("grade"), form.get("moisture"), form["volume"],
             form["price"], form["region"], form.get("description"), user["company"],
             contact or contact_email or contact_telegram,
             contact_email, contact_telegram,
             photo_filename, extra_filenames[0], extra_filenames[1], extra_filenames[2],
             deal_type, base, user["id"]))
        conn.commit()
        conn.close()
        flash("Объявление опубликовано", "success")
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
        flash("Объявление не найдено", "error")
        return redirect("/dashboard")

    if request.method == "POST":
        form = request.form
        contact = (form.get("contact") or "").strip()
        contact_email = (form.get("contact_email") or "").strip()
        contact_telegram = (form.get("contact_telegram") or "").strip()

        if not (contact or contact_email or contact_telegram):
            conn.close()
            flash("Укажите хотя бы один способ связи", "error")
            return redirect(f"/edit/{listing_id}")

        remove_photo = form.get("remove_photo") == "1"

        if remove_photo:
            for col in ("photo", "photo2", "photo3", "photo4"):
                delete_photo_file(listing[col])
            photo_filename = None
            extra_filenames = [None, None, None]
        else:
            new_main = request.files.get("photo")
            if new_main and new_main.filename:
                fn = save_photo(new_main, f"lot_{user['id']}")
                if not fn:
                    conn.close()
                    flash("Разрешены только JPG, PNG, WEBP", "error")
                    return redirect(f"/edit/{listing_id}")
                delete_photo_file(listing["photo"])
                photo_filename = fn
            else:
                photo_filename = listing["photo"]

            new_extras = request.files.getlist("extra_photos")
            if any(f and f.filename for f in new_extras):
                for col in ("photo2", "photo3", "photo4"):
                    delete_photo_file(listing[col])
                extra_filenames = [None, None, None]
                for i, f in enumerate(new_extras[:3]):
                    if f and f.filename:
                        fn = save_photo(f, f"lot_{user['id']}_extra")
                        if fn:
                            extra_filenames[i] = fn
            else:
                extra_filenames = [listing["photo2"], listing["photo3"], listing["photo4"]]

        deal_type = form.get("deal_type") if form.get("deal_type") in ("sell", "buy") else "sell"
        culture = normalize_culture(form.get("culture"))
        base = (form.get("base") or "").strip() or None

        conn.execute("""UPDATE listings SET culture=?, grade=?, moisture=?, volume=?,
                        price=?, region=?, description=?, contact=?, contact_email=?,
                        contact_telegram=?, photo=?, photo2=?, photo3=?, photo4=?,
                        deal_type=?, base=? WHERE id=?""",
                     (culture, form.get("grade"), form.get("moisture"), form["volume"],
                      form["price"], form["region"], form.get("description"),
                      contact or contact_email or contact_telegram,
                      contact_email, contact_telegram,
                      photo_filename, extra_filenames[0], extra_filenames[1], extra_filenames[2],
                      deal_type, base, listing_id))
        conn.commit()
        conn.close()
        flash("Изменения сохранены", "success")
        return redirect("/dashboard")

    conn.close()
    return render_template("edit_listing.html", listing=listing)


@app.route("/set_status/<int:listing_id>/<status>", methods=["POST"])
def set_status(listing_id, status):
    user = get_current_user()
    if not user:
        return redirect("/login")
    if status not in ("active", "archived"):
        abort(400)
    conn = get_db()
    conn.execute("UPDATE listings SET status = ? WHERE id = ? AND user_id = ?",
                 (status, listing_id, user["id"]))
    conn.commit()
    conn.close()
    if status == "archived":
        flash("Объявление перенесено в архив", "info")
        return redirect("/dashboard#archive")
    else:
        flash("Объявление опубликовано снова", "success")
        return redirect("/dashboard")


@app.route("/delete/<int:listing_id>", methods=["POST"])
def delete_listing(listing_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    listing = conn.execute("SELECT * FROM listings WHERE id = ? AND user_id = ?",
                           (listing_id, user["id"])).fetchone()
    if listing:
        for col in ("photo", "photo2", "photo3", "photo4"):
            delete_photo_file(listing[col])
        conn.execute("DELETE FROM listings WHERE id = ? AND user_id = ?", (listing_id, user["id"]))
        conn.commit()
    conn.close()
    flash("Объявление удалено", "info")
    return redirect(request.referrer or "/dashboard")


# ---------- Инкотермс, документы, калькулятор, котировки, база знаний ----------
@app.route("/incoterms")
def incoterms():
    return render_template("incoterms.html")


@app.route("/calculator")
def calculator():
    return render_template("calculator.html")


@app.route("/documents")
def documents():
    conn = get_db()
    docs = conn.execute("SELECT * FROM documents ORDER BY id DESC").fetchall()
    articles = conn.execute("SELECT id, title, description, created_at FROM articles ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("documents.html", documents=docs, articles=articles)


@app.route("/knowledge/<int:article_id>")
def article_detail(article_id):
    conn = get_db()
    article = conn.execute("SELECT * FROM articles WHERE id = ?", (article_id,)).fetchone()
    conn.close()
    if not article:
        abort(404)
    return render_template("article.html", article=article)


@app.route("/quotes")
def quotes():
    conn = get_db()
    currencies = conn.execute("SELECT * FROM market_data WHERE type = 'currency' ORDER BY id").fetchall()
    grains = conn.execute("SELECT * FROM market_data WHERE type = 'grain' ORDER BY id").fetchall()
    conn.close()
    today = datetime.now().strftime("%d.%m.%Y")
    return render_template("quotes.html", currencies=currencies, grains=grains, today=today)


@app.route("/download/<filename>")
def download_file(filename):
    if not get_current_user():
        flash("Для скачивания документов необходимо зарегистрироваться", "info")
        return redirect("/register")

    conn = get_db()
    doc = conn.execute("SELECT * FROM documents WHERE filename = ?", (filename,)).fetchone()
    conn.close()

    filepath = os.path.join(app.config['DOCS_FOLDER'], filename)
    if not os.path.exists(filepath):
        abort(404)

    original_name = doc["original_name"] if doc and "original_name" in doc.keys() else None
    ext = infer_doc_ext(filename, filepath, original_name)

    if original_name:
        download_name = clean_download_name(original_name)
        if not download_name.lower().endswith("." + ext):
            download_name = f"{download_name}.{ext}"
    elif doc and doc["title"]:
        base = clean_download_name(doc["title"])
        download_name = base if base.lower().endswith("." + ext) else f"{base}.{ext}"
    else:
        base = filename.rsplit("_", 1)[0] if "_" in filename else filename
        base = clean_download_name(base)
        download_name = f"{base}.{ext}"

    return send_from_directory(
        app.config['DOCS_FOLDER'],
        filename,
        as_attachment=True,
        download_name=download_name,
        mimetype=guess_mimetype(ext),
    )


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


# ---------- Авторизация ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if not rate_limit(f"register:{client_ip()}", 5, 600):
            flash("Слишком много попыток регистрации. Попробуйте позже.", "error")
            return render_template("register.html", form=request.form)

        form = request.form
        email = (form.get("email") or "").strip().lower()
        password = form.get("password") or ""
        if len(password) < 6:
            flash("Пароль должен быть не короче 6 символов", "error")
            return render_template("register.html", form=form)
        try:
            conn = get_db()
            conn.execute("INSERT INTO users (company, country, email, password_hash) VALUES (?, ?, ?, ?)",
                         (form.get("company"), form.get("country"), email, generate_password_hash(password)))
            conn.commit()
            conn.close()
            flash("Аккаунт создан. Войдите в систему.", "success")
            return redirect("/login")
        except sqlite3.IntegrityError:
            flash("Этот email уже зарегистрирован", "error")
            return render_template("register.html", form=form)
    return render_template("register.html", form={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if not rate_limit(f"login:{client_ip()}", 10, 60):
            flash("Слишком много попыток входа. Подождите минуту.", "error")
            return render_template("login.html", form=request.form)

        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            if "is_banned" in user.keys() and user["is_banned"]:
                reason = user["ban_reason"] or "не указана"
                flash(f"Ваш аккаунт заблокирован. Причина: {reason}", "error")
                return render_template("login.html", form=request.form)
            session["user_id"] = user["id"]
            flash(f"Добро пожаловать, {user['company']}!", "success")
            return redirect("/dashboard")
        flash("Неверный email или пароль", "error")
        return render_template("login.html", form=request.form)
    return render_template("login.html", form={})


@app.route("/logout")
def logout():
    session.pop("user_id", None)
    flash("Вы вышли из системы", "info")
    return redirect("/")


# ---------- Личный кабинет ----------
@app.route("/dashboard")
def dashboard():
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    listings = conn.execute(
        "SELECT * FROM listings WHERE user_id = ? AND (status IS NULL OR status = 'active') ORDER BY id DESC",
        (user["id"],)
    ).fetchall()
    archived_listings = conn.execute(
        "SELECT * FROM listings WHERE user_id = ? AND status = 'archived' ORDER BY id DESC",
        (user["id"],)
    ).fetchall()
    conn.close()
    return render_template("dashboard.html", listings=listings, archived_listings=archived_listings)


@app.route("/delete_account", methods=["POST"])
def delete_account():
    user = get_current_user()
    if not user:
        return redirect("/login")
    if user["is_admin"]:
        flash("Аккаунт администратора удалить нельзя.", "error")
        return redirect("/dashboard")

    conn = get_db()
    delete_user_and_data(conn, user["id"])
    conn.commit()
    conn.close()

    session.pop("user_id", None)
    flash("Аккаунт и все ваши данные удалены.", "info")
    return redirect("/")


# ---------- Сообщения / чат ----------
@app.route("/messages")
def messages_inbox():
    user = get_current_user()
    if not user:
        return redirect("/login")

    conn = get_db()
    msgs = conn.execute(
        "SELECT * FROM messages WHERE sender_id = ? OR recipient_id = ? ORDER BY id DESC",
        (user["id"], user["id"])
    ).fetchall()

    conv = {}
    for m in msgs:
        other_id = m["recipient_id"] if m["sender_id"] == user["id"] else m["sender_id"]
        if other_id not in conv:
            conv[other_id] = {"last": m, "unread": 0}
        if m["recipient_id"] == user["id"] and not m["is_read"]:
            conv[other_id]["unread"] += 1

    users_map = {}
    if conv:
        ids = list(conv.keys())
        placeholders = ",".join("?" * len(ids))
        rows = conn.execute(
            f"SELECT id, company, country, email, is_admin, is_banned FROM users WHERE id IN ({placeholders})",
            ids
        ).fetchall()
        for r in rows:
            users_map[r["id"]] = r

    admin = conn.execute("SELECT id, company FROM users WHERE is_admin = 1 ORDER BY id LIMIT 1").fetchone()
    conn.close()

    conversations = []
    for oid, data in conv.items():
        u = users_map.get(oid)
        if u:
            conversations.append({"user": u, "last": data["last"], "unread": data["unread"]})
    conversations.sort(key=lambda x: x["last"]["id"], reverse=True)

    return render_template("messages.html", conversations=conversations, admin=admin)


@app.route("/messages/<int:user_id>", methods=["GET", "POST"])
def chat(user_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    if user_id == user["id"]:
        flash("Нельзя написать самому себе.", "info")
        return redirect("/messages")

    conn = get_db()
    other = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not other:
        conn.close()
        flash("Пользователь не найден.", "error")
        return redirect("/messages")

    if request.method == "POST":
        if "is_banned" in other.keys() and other["is_banned"]:
            conn.close()
            flash("Пользователь заблокирован — отправка сообщений недоступна.", "error")
            return redirect(f"/messages/{user_id}")

        body = (request.form.get("body") or "").strip()
        if not body:
            conn.close()
            flash("Введите текст сообщения.", "error")
            return redirect(f"/messages/{user_id}")
        if len(body) > 4000:
            body = body[:4000]

        conn.execute(
            "INSERT INTO messages (sender_id, recipient_id, body) VALUES (?, ?, ?)",
            (user["id"], user_id, body)
        )
        conn.commit()
        conn.close()
        return redirect(f"/messages/{user_id}")

    conn.execute(
        "UPDATE messages SET is_read = 1 WHERE sender_id = ? AND recipient_id = ? AND is_read = 0",
        (user_id, user["id"])
    )
    conn.commit()

    msgs = conn.execute(
        "SELECT * FROM messages WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?) ORDER BY id ASC",
        (user["id"], user_id, user_id, user["id"])
    ).fetchall()
    conn.close()

    return render_template("chat.html", other=other, msgs=msgs)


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
    if new_status not in ("new", "in_progress", "callback", "failed", "agreed"):
        new_status = "new"
    conn = get_db()
    conn.execute("UPDATE crm_clients SET status = ? WHERE id = ? AND agent_id = ?",
                 (new_status, client_id, user["id"]))
    conn.commit()
    conn.close()
    flash("Статус связи обновлен", "success")
    return redirect(request.referrer or "/crm")


@app.route("/crm/update_deal_stage/<int:client_id>/<stage>", methods=["POST"])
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
        flash("Этап сделки обновлен", "success")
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
        flash("Клиент добавлен", "success")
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
    if not client:
        conn.close()
        flash("Клиент не найден", "error")
        return redirect("/crm")
    docs = conn.execute(
        "SELECT * FROM crm_documents WHERE client_id = ? AND agent_id = ? ORDER BY id DESC",
        (client_id, user["id"])
    ).fetchall()
    conn.close()
    return render_template("client_card.html", client=client, docs=docs)


@app.route("/crm/client/<int:client_id>/upload_doc", methods=["POST"])
def crm_upload_doc(client_id):
    user = get_current_user()
    if not user:
        return redirect("/login")

    conn = get_db()
    client = conn.execute("SELECT * FROM crm_clients WHERE id = ? AND agent_id = ?",
                          (client_id, user["id"])).fetchone()
    if not client:
        conn.close()
        flash("Клиент не найден", "error")
        return redirect("/crm")

    title = (request.form.get("title") or "").strip()
    doc_type = (request.form.get("doc_type") or "").strip()
    file = request.files.get("file")

    if not (title and file and file.filename):
        conn.close()
        flash("Укажите название и выберите файл", "error")
        return redirect(f"/crm/client/{client_id}#deal-docs")

    original_name = os.path.basename(file.filename).strip()
    ext = original_name.rsplit(".", 1)[-1].lower() if "." in original_name else ""
    if ext not in ALLOWED_DOC_EXTS:
        conn.close()
        flash("Недопустимый формат файла. Разрешены: doc, docx, pdf, xls, xlsx, txt, rtf, odt, csv.", "error")
        return redirect(f"/crm/client/{client_id}#deal-docs")

    disk_filename = f"crm_{client_id}_{int(datetime.now().timestamp())}_{secrets.token_hex(4)}.{ext}"
    file.save(os.path.join(app.config['CRM_DOCS_FOLDER'], disk_filename))

    conn.execute(
        "INSERT INTO crm_documents (client_id, agent_id, title, doc_type, filename, original_name) VALUES (?, ?, ?, ?, ?, ?)",
        (client_id, user["id"], title, doc_type, disk_filename, original_name)
    )
    conn.commit()
    conn.close()
    flash("Документ загружен", "success")
    return redirect(f"/crm/client/{client_id}#deal-docs")


@app.route("/crm/doc/<int:doc_id>/download")
def crm_download_doc(doc_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    doc = conn.execute("SELECT * FROM crm_documents WHERE id = ? AND agent_id = ?",
                       (doc_id, user["id"])).fetchone()
    conn.close()
    if not doc:
        abort(404)

    filepath = os.path.join(app.config['CRM_DOCS_FOLDER'], doc["filename"])
    if not os.path.exists(filepath):
        abort(404)

    original_name = doc["original_name"] or doc["filename"]
    ext = infer_doc_ext(doc["filename"], filepath, doc["original_name"])
    download_name = clean_download_name(original_name)
    if not download_name.lower().endswith("." + ext):
        download_name = f"{download_name}.{ext}"

    return send_from_directory(
        app.config['CRM_DOCS_FOLDER'],
        doc["filename"],
        as_attachment=True,
        download_name=download_name,
        mimetype=guess_mimetype(ext),
    )


@app.route("/crm/doc/<int:doc_id>/delete", methods=["POST"])
def crm_delete_doc(doc_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    doc = conn.execute("SELECT * FROM crm_documents WHERE id = ? AND agent_id = ?",
                       (doc_id, user["id"])).fetchone()
    if doc:
        filepath = os.path.join(app.config['CRM_DOCS_FOLDER'], doc["filename"])
        if os.path.exists(filepath):
            try:
                os.remove(filepath)
            except OSError:
                pass
        client_id = doc["client_id"]
        conn.execute("DELETE FROM crm_documents WHERE id = ?", (doc_id,))
        conn.commit()
        conn.close()
        flash("Документ удален", "info")
        return redirect(f"/crm/client/{client_id}#deal-docs")
    conn.close()
    return redirect("/crm")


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
        flash("Клиент не найден", "error")
        return redirect("/crm")

    if request.method == "POST":
        form = request.form
        conn.execute("""UPDATE crm_clients SET name=?, company=?, phone=?, email=?,
                        status=?, deal_stage=?, notes=? WHERE id=?""",
                     (form["name"], form.get("company"), form.get("phone"), form.get("email"),
                      form.get("status"), form.get("deal_stage"), form.get("notes"), client_id))
        conn.commit()
        conn.close()
        flash("Данные клиента обновлены", "success")
        return redirect(f"/crm/client/{client_id}")

    conn.close()
    return render_template("edit_client.html", client=client)


@app.route("/crm/delete_client/<int:client_id>", methods=["POST"])
def delete_client(client_id):
    user = get_current_user()
    if not user:
        return redirect("/login")
    conn = get_db()
    docs = conn.execute("SELECT * FROM crm_documents WHERE client_id = ? AND agent_id = ?",
                        (client_id, user["id"])).fetchall()
    for d in docs:
        filepath = os.path.join(app.config['CRM_DOCS_FOLDER'], d["filename"])
        if os.path.exists(filepath):
            try:
                os.remove(filepath)
            except OSError:
                pass
    conn.execute("DELETE FROM crm_documents WHERE client_id = ? AND agent_id = ?", (client_id, user["id"]))
    conn.execute("DELETE FROM crm_clients WHERE id = ? AND agent_id = ?", (client_id, user["id"]))
    conn.commit()
    conn.close()
    flash("Клиент удален", "info")
    return redirect("/crm")


@app.route("/crm/add_from_listing/<int:listing_id>", methods=["POST"])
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
        flash("Клиент добавлен в CRM", "success")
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
    articles = conn.execute("SELECT id, title, description, created_at FROM articles ORDER BY id DESC").fetchall()
    users = conn.execute("""
        SELECT u.id, u.company, u.country, u.email, u.is_admin, u.is_banned, u.ban_reason, u.created_at,
               COUNT(l.id) AS listings_count
        FROM users u
        LEFT JOIN listings l ON l.user_id = u.id
        GROUP BY u.id
        ORDER BY u.id DESC
    """).fetchall()
    conn.close()
    return render_template(
        "admin.html",
        market_data=market_data,
        documents=documents,
        articles=articles,
        users=users,
    )


@app.route("/admin/update_market_bulk", methods=["POST"])
@admin_required
def admin_update_market_bulk():
    conn = get_db()

    if request.form.get("delete_id"):
        try:
            del_id = int(request.form.get("delete_id"))
            conn.execute("DELETE FROM market_data WHERE id = ?", (del_id,))
            conn.commit()
            flash("Котировка удалена", "info")
        except ValueError:
            pass
        conn.close()
        return redirect("/admin#market")

    rows = conn.execute("SELECT id FROM market_data").fetchall()
    updated = 0
    for row in rows:
        rid = row["id"]
        price_key = f"price_{rid}"
        if price_key in request.form:
            price = (request.form.get(price_key) or "").strip()
            change_val = (request.form.get(f"change_{rid}") or "").strip()
            trend = request.form.get(f"trend_{rid}")
            if trend not in ("up", "down", "flat"):
                trend = "flat"
            if price:
                conn.execute(
                    "UPDATE market_data SET price = ?, change_val = ?, trend = ? WHERE id = ?",
                    (price, change_val, trend, rid)
                )
                updated += 1

    conn.commit()
    conn.close()
    if updated:
        flash(f"Котировки обновлены ({updated})", "success")
    else:
        flash("Нет изменений для сохранения", "info")
    return redirect("/admin#market")


@app.route("/admin/add_market", methods=["POST"])
@admin_required
def admin_add_market():
    type_ = request.form.get("type")
    name = (request.form.get("name") or "").strip()
    price = (request.form.get("price") or "").strip()
    change_val = (request.form.get("change_val") or "").strip()
    trend = request.form.get("trend")
    if trend not in ("up", "down", "flat"):
        trend = "flat"
    if name and price:
        conn = get_db()
        conn.execute("INSERT INTO market_data (type, name, price, change_val, trend) VALUES (?, ?, ?, ?, ?)",
                     (type_, name, price, change_val, trend))
        conn.commit()
        conn.close()
        flash("Котировка добавлена", "success")
    return redirect("/admin#market")


@app.route("/admin/delete_market/<int:id>", methods=["POST"])
@admin_required
def admin_delete_market(id):
    conn = get_db()
    conn.execute("DELETE FROM market_data WHERE id = ?", (id,))
    conn.commit()
    conn.close()
    flash("Котировка удалена", "info")
    return redirect("/admin#market")


@app.route("/admin/upload_document", methods=["POST"])
@admin_required
def admin_upload_document():
    title = (request.form.get("title") or "").strip()
    description = (request.form.get("description") or "").strip()
    file = request.files.get("file")

    if file and file.filename and title:
        original_name = os.path.basename(file.filename).strip()
        ext = original_name.rsplit(".", 1)[-1].lower() if "." in original_name else ""
        if ext not in ALLOWED_DOC_EXTS:
            flash("Недопустимый формат файла. Разрешены: doc, docx, pdf, xls, xlsx, txt, rtf, odt, csv.", "error")
            return redirect("/admin#documents")

        disk_filename = f"{int(datetime.now().timestamp())}_{secrets.token_hex(4)}.{ext}"
        file.save(os.path.join(app.config['DOCS_FOLDER'], disk_filename))

        conn = get_db()
        conn.execute(
            "INSERT INTO documents (title, description, filename, original_name) VALUES (?, ?, ?, ?)",
            (title, description, disk_filename, original_name)
        )
        conn.commit()
        conn.close()
        flash("Документ загружен", "success")
    else:
        flash("Укажите название и выберите файл", "error")
    return redirect("/admin#documents")


@app.route("/admin/delete_document/<int:id>", methods=["POST"])
@admin_required
def admin_delete_document(id):
    conn = get_db()
    doc = conn.execute("SELECT * FROM documents WHERE id = ?", (id,)).fetchone()
    if doc:
        filepath = os.path.join(app.config['DOCS_FOLDER'], doc['filename'])
        if os.path.exists(filepath):
            os.remove(filepath)
        conn.execute("DELETE FROM documents WHERE id = ?", (id,))
        conn.commit()
    conn.close()
    flash("Документ удален", "info")
    return redirect("/admin#documents")


@app.route("/admin/add_article", methods=["POST"])
@admin_required
def admin_add_article():
    title = (request.form.get("title") or "").strip()
    description = (request.form.get("description") or "").strip()
    content = (request.form.get("content") or "").strip()
    if title and content:
        conn = get_db()
        conn.execute(
            "INSERT INTO articles (title, description, content) VALUES (?, ?, ?)",
            (title, description, content)
        )
        conn.commit()
        conn.close()
        flash("Статья добавлена", "success")
    else:
        flash("Заполните заголовок и текст статьи", "error")
    return redirect("/admin#knowledge")


@app.route("/admin/delete_article/<int:id>", methods=["POST"])
@admin_required
def admin_delete_article(id):
    conn = get_db()
    conn.execute("DELETE FROM articles WHERE id = ?", (id,))
    conn.commit()
    conn.close()
    flash("Статья удалена", "info")
    return redirect("/admin#knowledge")


@app.route("/admin/ban_user/<int:user_id>", methods=["POST"])
@admin_required
def admin_ban_user(user_id):
    conn = get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        conn.close()
        flash("Пользователь не найден", "error")
        return redirect("/admin#users")
    if target["is_admin"]:
        conn.close()
        flash("Нельзя заблокировать администратора", "error")
        return redirect("/admin#users")
    reason = (request.form.get("reason") or "").strip()
    conn.execute(
        "UPDATE users SET is_banned = 1, ban_reason = ? WHERE id = ?",
        (reason or "Нарушение правил площадки", user_id)
    )
    conn.commit()
    conn.close()
    flash("Пользователь заблокирован", "success")
    return redirect("/admin#users")


@app.route("/admin/unban_user/<int:user_id>", methods=["POST"])
@admin_required
def admin_unban_user(user_id):
    conn = get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        conn.close()
        flash("Пользователь не найден", "error")
        return redirect("/admin#users")
    if target["is_admin"]:
        conn.close()
        flash("Администратор не заблокирован", "info")
        return redirect("/admin#users")
    conn.execute("UPDATE users SET is_banned = 0, ban_reason = NULL WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    flash("Пользователь разблокирован", "success")
    return redirect("/admin#users")


@app.route("/admin/delete_user/<int:user_id>", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    conn = get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        conn.close()
        flash("Пользователь не найден", "error")
        return redirect("/admin#users")
    if target["is_admin"]:
        conn.close()
        flash("Нельзя удалить администратора", "error")
        return redirect("/admin#users")
    delete_user_and_data(conn, user_id)
    conn.commit()
    conn.close()
    flash("Пользователь и все его данные удалены", "info")
    return redirect("/admin#users")


init_db()

if __name__ == "__main__":
    app.run(debug=False)