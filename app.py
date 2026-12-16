import html
import math
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime
from functools import wraps
from urllib.parse import parse_qs, urlparse

from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
import bleach
import markdown

try:
    import psycopg
    from psycopg.rows import dict_row
    HAS_PSYCOPG = True
except ImportError:
    HAS_PSYCOPG = False

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # Limite de 8 MB por upload

# Segurança dos cookies de sessão
IS_PROD = os.environ.get("FLASK_ENV") == "production" or bool(os.environ.get("FLY_APP_NAME"))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_PROD,
)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DB_PATH = os.environ.get("DB_PATH", "fydelistech.db")

ALLOW_REGISTER = os.environ.get("ALLOW_REGISTER", "true").strip().lower() in ("1", "true", "yes")
REGISTER_TOKEN = os.environ.get("REGISTER_TOKEN", "").strip()

# Configuração de Upload de Imagens
UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Controle simples de tentativas de login por IP (Rate Limit)
LOGIN_ATTEMPTS = {}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 300  # 5 minutos


def allowed_image_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_IMAGE_EXTENSIONS


def extract_youtube_id(raw_input: str) -> str:
    """Extrai o ID de 11 caracteres de qualquer link do YouTube ou valida um ID direto."""
    if not raw_input:
        return ""
    value = raw_input.strip()

    # Caso já seja apenas o ID (11 caracteres válidos)
    if re.fullmatch(r"[A-Za-z0-9_-]{11}", value):
        return value

    parsed = urlparse(value)
    host = (parsed.netloc or "").lower()

    if "youtu.be" in host:
        candidate = parsed.path.lstrip("/").split("/")[0]
        if re.fullmatch(r"[A-Za-z0-9_-]{11}", candidate):
            return candidate

    if "youtube.com" in host or "youtube-nocookie.com" in host:
        if parsed.path == "/watch":
            v = parse_qs(parsed.query).get("v", [""])[0]
            if re.fullmatch(r"[A-Za-z0-9_-]{11}", v):
                return v
        for prefix in ("/embed/", "/shorts/", "/live/", "/v/"):
            if parsed.path.startswith(prefix):
                candidate = parsed.path[len(prefix):].split("/")[0]
                if re.fullmatch(r"[A-Za-z0-9_-]{11}", candidate):
                    return candidate

    return ""


def iframe_src_filter(tag, name, value):
    """Permite iframes exclusivamente do domínio youtube-nocookie.com/embed/."""
    if name in ("title", "loading", "allow", "referrerpolicy"):
        return True
    if name == "allowfullscreen":
        return True
    if name == "src":
        return bool(
            re.fullmatch(
                r"https://www\.youtube-nocookie\.com/embed/[A-Za-z0-9_-]{11}(\?rel=0)?",
                value or "",
            )
        )
    return False


ALLOWED_TAGS = list(bleach.sanitizer.ALLOWED_TAGS) + [
    "p",
    "br",
    "hr",
    "pre",
    "code",
    "h1",
    "h2",
    "h3",
    "h4",
    "blockquote",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
    "img",
    "div",
    "span",
    "ul",
    "ol",
    "li",
    "strong",
    "em",
    "del",
    "input",
    "iframe",
]

ALLOWED_ATTRIBUTES = {
    **bleach.sanitizer.ALLOWED_ATTRIBUTES,
    "img": ["src", "alt", "title", "width", "height", "style"],
    "div": ["style", "align", "class"],
    "p": ["style", "align"],
    "th": ["align", "style"],
    "td": ["align", "style"],
    "code": ["class"],
    "pre": ["class"],
    "a": ["href", "title", "target", "rel"],
    "input": ["type", "checked", "disabled"],
    "iframe": iframe_src_filter,
}

ALLOWED_PROTOCOLS = ["http", "https", "data"]


# =========================================================
# SEGURANÇA: CSRF, REDIRECT SEGURO, RATE LIMIT E HEADERS
# =========================================================
def generate_csrf_token() -> str:
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


app.jinja_env.globals["csrf_token"] = generate_csrf_token


def is_safe_redirect_url(target: str) -> bool:
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(target)
    return (not test_url.scheme and not test_url.netloc) or (
        test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc
    )


def get_client_ip() -> str:
    forwarded = request.headers.get("Fly-Client-IP") or request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def check_rate_limit(ip: str):
    now = time.time()
    record = LOGIN_ATTEMPTS.get(ip)
    if not record:
        return False, 0
    if record["locked_until"] > now:
        return True, int(record["locked_until"] - now)
    if record["locked_until"] != 0 and record["locked_until"] <= now:
        LOGIN_ATTEMPTS.pop(ip, None)
    return False, 0


def register_failed_login(ip: str):
    now = time.time()
    record = LOGIN_ATTEMPTS.get(ip, {"count": 0, "locked_until": 0})
    record["count"] += 1
    if record["count"] >= MAX_LOGIN_ATTEMPTS:
        record["locked_until"] = now + LOCKOUT_SECONDS
    LOGIN_ATTEMPTS[ip] = record


def clear_login_attempts(ip: str):
    LOGIN_ATTEMPTS.pop(ip, None)


@app.before_request
def validate_csrf():
    if request.method == "POST":
        session_token = session.get("_csrf_token")
        form_token = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
        if not session_token or not form_token or not secrets.compare_digest(session_token, form_token):
            if request.path == "/upload-image":
                return jsonify({"error": "Token CSRF inválido. Recarregue a página."}), 403
            flash("Sessão expirada ou requisição inválida. Tente novamente.", "error")
            return redirect(request.referrer or url_for("index"))


@app.after_request
def set_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


# =========================================================
# BANCO DE DADOS (PostgreSQL / SQLite)
# =========================================================
class DBConnection:
    """Wrapper simples para aceitar placeholders '?' tanto no PostgreSQL quanto no SQLite."""

    def __init__(self):
        self.is_pg = bool(DATABASE_URL)
        if self.is_pg:
            if not HAS_PSYCOPG:
                raise RuntimeError("Instale 'psycopg[binary]' no requirements.txt para usar PostgreSQL.")
            self.conn = psycopg.connect(DATABASE_URL, row_factory=dict_row)
        else:
            db_dir = os.path.dirname(DB_PATH)
            if db_dir:
                os.makedirs(db_dir, exist_ok=True)
            self.conn = sqlite3.connect(DB_PATH)
            self.conn.row_factory = sqlite3.Row

    def _sql(self, query: str) -> str:
        if self.is_pg:
            return query.replace("?", "%s")
        return query

    def execute(self, query: str, params=()):
        sql = self._sql(query)
        if self.is_pg:
            cur = self.conn.cursor()
            cur.execute(sql, params)
            return cur
        return self.conn.execute(sql, params)

    def commit(self):
        self.conn.commit()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type:
            self.conn.rollback()
        else:
            self.conn.commit()
        self.close()


def get_db():
    return DBConnection()


def init_db():
    with get_db() as conn:
        if conn.is_pg:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS posts (
                    id SERIAL PRIMARY KEY,
                    title TEXT NOT NULL,
                    subtitle TEXT,
                    category TEXT NOT NULL,
                    tags TEXT,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS videos (
                    id SERIAL PRIMARY KEY,
                    youtube_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT,
                    category TEXT NOT NULL,
                    duration TEXT,
                    created_at TEXT NOT NULL
                )
            """)
        else:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS posts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    subtitle TEXT,
                    category TEXT NOT NULL,
                    tags TEXT,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS videos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    youtube_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT,
                    category TEXT NOT NULL,
                    duration TEXT,
                    created_at TEXT NOT NULL
                )
            """)

        row = conn.execute("SELECT COUNT(*) AS cnt FROM posts").fetchone()
        count = row["cnt"] if conn.is_pg else row[0]
        if count == 0:
            conn.execute(
                """
                INSERT INTO posts (title, subtitle, category, tags, content, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "FydelisTechOS: Markdown, Tabelas e Arquitetura Bare-Metal",
                    "Notas técnicas sobre desenvolvimento x86_64, FydelTerm, FYFIRE e fluxo de publicação.",
                    "Kernel & Assembly",
                    "x86_64, NASM, Markdown, FydelisTechOS",
                    "Bem-vindo ao portal **FydelisTechOS**.\n\n"
                    "Agora o editor suporta **Markdown** completo, *itálico*, listas, **tabelas**, imagens e alinhamento.\n\n"
                    "### Exemplo de Tabela de Módulos\n\n"
                    "| Módulo | Linguagem | Função |\n"
                    "| :--- | :--- | :--- |\n"
                    "| FydelTerm | Assembly / C | Terminal nativo |\n"
                    "| FYFIRE | Assembly / C | Firewall do sistema |\n"
                    "| FYCRYPTO | Assembly / C | Criptografia nativa |\n\n"
                    "### Exemplo em x86_64 NASM\n\n"
                    "```nasm\n"
                    "section .text\n"
                    "global _start\n"
                    "_start:\n"
                    "    cli\n"
                    "    mov rsp, stack_top\n"
                    "    call kernel_main\n"
                    "    hlt\n"
                    "```\n",
                    datetime.now().strftime("%d/%m/%Y %H:%M"),
                ),
            )

        v_row = conn.execute("SELECT COUNT(*) AS cnt FROM videos").fetchone()
        v_count = v_row["cnt"] if conn.is_pg else v_row[0]
        if v_count == 0:
            conn.execute(
                """
                INSERT INTO videos (youtube_id, title, description, category, duration, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "k1X6F4AcfRg",
                    "FydelisTech - construindo um bootloader do zero",
                    "Kernel bare-metal x86 com Multiboot, Hello World direto na memória de vídeo VGA (0xB8000), rodando no QEMU.",
                    "Bootloader & VGA",
                    "Demo",
                    datetime.now().strftime("%d/%m/%Y %H:%M"),
                ),
            )


init_db()


def users_count():
    with get_db() as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        return row["cnt"] if conn.is_pg else row[0]


def can_register():
    if users_count() == 0:
        return True
    if not ALLOW_REGISTER:
        return False
    if REGISTER_TOKEN:
        token = request.args.get("token", "") or request.form.get("token", "")
        return secrets.compare_digest(token, REGISTER_TOKEN)
    return True


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("logged_in"):
            if request.accept_mimetypes.best == "application/json" or request.path == "/upload-image":
                return jsonify({"error": "Sessão expirada. Faça login novamente."}), 401
            flash("Faça login para acessar o painel administrativo.", "error")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)

    return decorated_function


# =========================================================
# SEO: ROBOTS & SITEMAP
# =========================================================
BASE_URL = "https://fydelistech.com.br"


@app.route("/robots.txt")
def robots_txt():
    content = (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /login\n"
        "Disallow: /cadastro\n"
        "Disallow: /novo\n"
        "Disallow: /editar/\n"
        "Disallow: /excluir/\n"
        "Disallow: /videos/novo\n"
        "Disallow: /videos/editar/\n"
        "Disallow: /videos/excluir/\n"
        "Disallow: /upload-image\n"
        f"Sitemap: {BASE_URL}/sitemap.xml\n"
    )
    return Response(content, mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    with get_db() as conn:
        posts = conn.execute("SELECT id, created_at FROM posts ORDER BY id DESC").fetchall()

    urls = [
        f"  <url><loc>{BASE_URL}/</loc><changefreq>daily</changefreq><priority>1.0</priority></url>",
        f"  <url><loc>{BASE_URL}/videos</loc><changefreq>weekly</changefreq><priority>0.9</priority></url>",
    ]
    for p in posts:
        lastmod_tag = ""
        try:
            dt = datetime.strptime(p["created_at"], "%d/%m/%Y %H:%M")
            lastmod_tag = f"<lastmod>{dt.strftime('%Y-%m-%d')}</lastmod>"
        except (ValueError, TypeError):
            pass

        urls.append(
            f"  <url><loc>{BASE_URL}/post/{p['id']}</loc>{lastmod_tag}<changefreq>weekly</changefreq><priority>0.8</priority></url>"
        )

    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "\n".join(urls)
        + "\n</urlset>"
    )
    return Response(xml, mimetype="application/xml")


# =========================================================
# AUTENTICAÇÃO
# =========================================================
@app.route("/cadastro", methods=["GET", "POST"])
def register():
    if not can_register():
        flash("Cadastro desativado ou token inválido.", "error")
        return redirect(url_for("login"))

    token_param = request.args.get("token", "") or request.form.get("token", "")

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")
        cipher_method = request.form.get("cipher_method", "scrypt")

        if len(username) < 3:
            flash("O usuário deve ter pelo menos 3 caracteres.", "error")
            return render_template("register.html", token=token_param)

        if len(password) < 6:
            flash("A senha deve ter pelo menos 6 caracteres.", "error")
            return render_template("register.html", token=token_param)

        if password != password_confirm:
            flash("As senhas não conferem.", "error")
            return render_template("register.html", token=token_param)

        method = "pbkdf2:sha256" if cipher_method == "pbkdf2" else "scrypt"
        password_hash = generate_password_hash(password, method=method)

        try:
            with get_db() as conn:
                conn.execute(
                    """
                    INSERT INTO users (username, password_hash, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (username, password_hash, datetime.now().strftime("%d/%m/%Y %H:%M")),
                )
        except Exception:
            flash("Esse nome de usuário já está em uso.", "error")
            return render_template("register.html", token=token_param)

        flash("Conta criada com senha criptografada! Faça login para postar.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", token=token_param)


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("index"))

    if request.method == "POST":
        ip = get_client_ip()
        is_locked, remaining = check_rate_limit(ip)
        if is_locked:
            flash(f"Muitas tentativas falhas. Tente novamente em {remaining}s.", "error")
            return render_template("login.html", can_register=can_register(), register_token=REGISTER_TOKEN), 429

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        raw_next = request.args.get("next", "")
        next_url = raw_next if is_safe_redirect_url(raw_next) else url_for("index")

        with get_db() as conn:
            user = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            clear_login_attempts(ip)
            session.clear()
            session["logged_in"] = True
            session["username"] = user["username"]
            generate_csrf_token()
            flash("Sessão iniciada com sucesso.", "success")
            return redirect(next_url)
        else:
            register_failed_login(ip)
            flash("Usuário ou senha inválidos.", "error")

    return render_template("login.html", can_register=can_register(), register_token=REGISTER_TOKEN)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Sessão encerrada.", "success")
    return redirect(url_for("index"))


# =========================================================
# ROTAS DO BLOG E EDITOR DE POSTS
# =========================================================
@app.route("/")
def index():
    category = request.args.get("categoria", "").strip()
    search = request.args.get("q", "").strip()
    page = request.args.get("page", 1, type=int)
    per_page = 6  # Múltiplo de 3 para manter o grid sempre alinhado

    if page < 1:
        page = 1

    where_clause = " WHERE 1=1"
    params = []

    if category:
        where_clause += " AND category = ?"
        params.append(category)

    if search:
        where_clause += " AND (title LIKE ? OR content LIKE ? OR tags LIKE ?)"
        like_term = f"%{search}%"
        params.extend([like_term, like_term, like_term])

    with get_db() as conn:
        count_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM posts{where_clause}",
            params,
        ).fetchone()
        total_posts = count_row["cnt"] if conn.is_pg else count_row[0]

        total_pages = max(1, math.ceil(total_posts / per_page))
        if page > total_pages:
            page = total_pages

        offset = (page - 1) * per_page

        posts = conn.execute(
            f"SELECT * FROM posts{where_clause} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [per_page, offset],
        ).fetchall()

        categories = [
            row["category"]
            for row in conn.execute(
                "SELECT DISTINCT category FROM posts ORDER BY category ASC"
            ).fetchall()
        ]

        featured_videos = conn.execute(
            "SELECT * FROM videos ORDER BY id DESC LIMIT 3"
        ).fetchall()

        vid_count_row = conn.execute("SELECT COUNT(*) AS cnt FROM videos").fetchone()
        total_videos = vid_count_row["cnt"] if conn.is_pg else vid_count_row[0]

    return render_template(
        "index.html",
        posts=posts,
        categories=categories,
        active_category=category,
        search=search,
        page=page,
        total_pages=total_pages,
        total_posts=total_posts,
        featured_videos=featured_videos,
        total_videos=total_videos,
    )


@app.route("/post/<int:post_id>")
def view_post(post_id):
    with get_db() as conn:
        post = conn.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        flash("Publicação não encontrada.", "error")
        return redirect(url_for("index"))
    return render_template("post.html", post=post)


@app.route("/upload-image", methods=["POST"])
@login_required
def upload_image():
    if "image" not in request.files:
        return jsonify({"error": "Nenhum arquivo enviado."}), 400

    file = request.files["image"]
    if not file or file.filename == "":
        return jsonify({"error": "Arquivo vazio."}), 400

    if not allowed_image_file(file.filename):
        return jsonify({"error": "Formato não suportado. Use PNG, JPG, GIF ou WEBP."}), 400

    safe_name = secure_filename(file.filename)
    ext = safe_name.rsplit(".", 1)[1].lower()
    unique_filename = f"{uuid.uuid4().hex[:12]}.{ext}"
    save_path = os.path.join(UPLOAD_FOLDER, unique_filename)
    file.save(save_path)

    image_url = url_for("static", filename=f"uploads/{unique_filename}", _external=True)
    return jsonify({"url": image_url}), 200


@app.route("/novo", methods=["GET", "POST"])
@login_required
def create_post():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        subtitle = request.form.get("subtitle", "").strip()
        category = request.form.get("category", "Artigos").strip()
        tags = request.form.get("tags", "").strip()
        content = request.form.get("content", "").strip()

        if not title or not content:
            flash("Título e conteúdo são obrigatórios.", "error")
            return render_template("editor.html", post=request.form, mode="create")

        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO posts (title, subtitle, category, tags, content, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    title,
                    subtitle,
                    category,
                    tags,
                    content,
                    datetime.now().strftime("%d/%m/%Y %H:%M"),
                ),
            )

        flash("Publicação gravada com sucesso!", "success")
        return redirect(url_for("index"))

    return render_template("editor.html", post=None, mode="create")


@app.route("/editar/<int:post_id>", methods=["GET", "POST"])
@login_required
def edit_post(post_id):
    with get_db() as conn:
        post = conn.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()

    if not post:
        flash("Publicação não encontrada.", "error")
        return redirect(url_for("index"))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        subtitle = request.form.get("subtitle", "").strip()
        category = request.form.get("category", "Artigos").strip()
        tags = request.form.get("tags", "").strip()
        content = request.form.get("content", "").strip()

        if not title or not content:
            flash("Título e conteúdo são obrigatórios.", "error")
            return render_template("editor.html", post=request.form, mode="edit")

        with get_db() as conn:
            conn.execute(
                """
                UPDATE posts
                SET title = ?, subtitle = ?, category = ?, tags = ?, content = ?
                WHERE id = ?
                """,
                (title, subtitle, category, tags, content, post_id),
            )

        flash("Publicação atualizada!", "success")
        return redirect(url_for("view_post", post_id=post_id))

    return render_template("editor.html", post=post, mode="edit")


def cleanup_local_uploads(content: str):
    """Remove arquivos de static/uploads/ referenciados no post excluído."""
    if not content:
        return
    matches = re.findall(r"/static/uploads/([a-f0-9]+\.(?:png|jpg|jpeg|gif|webp))", content)
    for filename in set(matches):
        filepath = os.path.join(UPLOAD_FOLDER, filename)
        if os.path.isfile(filepath):
            try:
                os.remove(filepath)
            except OSError:
                pass


@app.route("/excluir/<int:post_id>", methods=["POST"])
@login_required
def delete_post(post_id):
    with get_db() as conn:
        post = conn.execute("SELECT content FROM posts WHERE id = ?", (post_id,)).fetchone()
        if post:
            cleanup_local_uploads(post["content"])
        conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    flash("Publicação removida.", "success")
    return redirect(url_for("index"))


# =========================================================
# ROTAS DE VÍDEOS DO YOUTUBE (PÚBLICO + ADMIN CRUD)
# =========================================================
@app.route("/videos")
def videos():
    category = request.args.get("categoria", "").strip()
    search = request.args.get("q", "").strip()
    page = request.args.get("page", 1, type=int)
    per_page = 6

    if page < 1:
        page = 1

    where_clause = " WHERE 1=1"
    params = []

    if category:
        where_clause += " AND category = ?"
        params.append(category)

    if search:
        where_clause += " AND (title LIKE ? OR description LIKE ? OR category LIKE ?)"
        like_term = f"%{search}%"
        params.extend([like_term, like_term, like_term])

    with get_db() as conn:
        count_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM videos{where_clause}",
            params,
        ).fetchone()
        total_videos = count_row["cnt"] if conn.is_pg else count_row[0]

        total_pages = max(1, math.ceil(total_videos / per_page))
        if page > total_pages:
            page = total_pages

        offset = (page - 1) * per_page

        paginated_videos = conn.execute(
            f"SELECT * FROM videos{where_clause} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [per_page, offset],
        ).fetchall()

        categories = [
            row["category"]
            for row in conn.execute(
                "SELECT DISTINCT category FROM videos ORDER BY category ASC"
            ).fetchall()
        ]

    return render_template(
        "videos.html",
        videos=paginated_videos,
        categories=categories,
        active_category=category,
        search=search,
        page=page,
        total_pages=total_pages,
        total_videos=total_videos,
    )


@app.route("/videos/novo", methods=["GET", "POST"])
@login_required
def create_video():
    if request.method == "POST":
        raw_youtube = request.form.get("youtube_url", "").strip()
        youtube_id = extract_youtube_id(raw_youtube)
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        category = request.form.get("category", "Devlog").strip() or "Devlog"
        duration = request.form.get("duration", "").strip()

        if not youtube_id:
            flash("Link ou ID do YouTube inválido. Cole a URL completa ou o código de 11 caracteres.", "error")
            return render_template("video_editor.html", video=request.form, mode="create")

        if not title:
            flash("O título do vídeo é obrigatório.", "error")
            return render_template("video_editor.html", video=request.form, mode="create")

        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO videos (youtube_id, title, description, category, duration, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    youtube_id,
                    title,
                    description,
                    category,
                    duration,
                    datetime.now().strftime("%d/%m/%Y %H:%M"),
                ),
            )

        flash("Vídeo publicado com sucesso!", "success")
        return redirect(url_for("videos"))

    return render_template("video_editor.html", video=None, mode="create")


@app.route("/videos/editar/<int:video_id>", methods=["GET", "POST"])
@login_required
def edit_video(video_id):
    with get_db() as conn:
        video = conn.execute("SELECT * FROM videos WHERE id = ?", (video_id,)).fetchone()

    if not video:
        flash("Vídeo não encontrado.", "error")
        return redirect(url_for("videos"))

    if request.method == "POST":
        raw_youtube = request.form.get("youtube_url", "").strip()
        youtube_id = extract_youtube_id(raw_youtube)
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        category = request.form.get("category", "Devlog").strip() or "Devlog"
        duration = request.form.get("duration", "").strip()

        if not youtube_id:
            flash("Link ou ID do YouTube inválido.", "error")
            return render_template("video_editor.html", video=request.form, mode="edit", video_id=video_id)

        if not title:
            flash("O título do vídeo é obrigatório.", "error")
            return render_template("video_editor.html", video=request.form, mode="edit", video_id=video_id)

        with get_db() as conn:
            conn.execute(
                """
                UPDATE videos
                SET youtube_id = ?, title = ?, description = ?, category = ?, duration = ?
                WHERE id = ?
                """,
                (youtube_id, title, description, category, duration, video_id),
            )

        flash("Vídeo atualizado com sucesso!", "success")
        return redirect(url_for("videos"))

    return render_template("video_editor.html", video=video, mode="edit", video_id=video_id)


@app.route("/videos/excluir/<int:video_id>", methods=["POST"])
@login_required
def delete_video(video_id):
    with get_db() as conn:
        conn.execute("DELETE FROM videos WHERE id = ?", (video_id,))
    flash("Vídeo removido com sucesso.", "success")
    return redirect(url_for("videos"))


# =========================================================
# FILTROS JINJA2
# =========================================================
def _build_youtube_embed_html(video_id: str) -> str:
    return (
        f'<div class="video-embed-post">'
        f'<iframe src="https://www.youtube-nocookie.com/embed/{video_id}?rel=0" '
        f'title="Vídeo do YouTube" loading="lazy" '
        f'allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture" '
        f'allowfullscreen referrerpolicy="strict-origin-when-cross-origin"></iframe>'
        f"</div>"
    )


@app.template_filter("render_markdown")
def render_markdown(text):
    processed = text or ""

    # 1. Converte @[youtube](URL_OU_ID) em player incorporado
    def _replace_shortcode(match):
        vid = extract_youtube_id(match.group(1))
        return _build_youtube_embed_html(vid) if vid else match.group(0)

    processed = re.sub(r"@\[youtube\]\(([^\)]+)\)", _replace_shortcode, processed)

    # 2. Converte links do YouTube colados sozinhos em uma linha
    def _replace_standalone_url(match):
        vid = extract_youtube_id(match.group(1))
        return _build_youtube_embed_html(vid) if vid else match.group(0)

    processed = re.sub(
        r"(?m)^\s*(https?://(?:www\.)?(?:youtube\.com/(?:watch\?v=|shorts/|live/|embed/)|youtu\.be/)[A-Za-z0-9_-]{11}[^\s]*)\s*$",
        _replace_standalone_url,
        processed,
    )

    # 3. Checkboxes estilo GitHub Markdown
    processed = re.sub(
        r"^(\s*[-*+]\s)\[ \]\s+",
        r'\1<input type="checkbox" disabled> ',
        processed,
        flags=re.MULTILINE,
    )
    processed = re.sub(
        r"^(\s*[-*+]\s)\[[xX]\]\s+",
        r'\1<input type="checkbox" checked disabled> ',
        processed,
        flags=re.MULTILINE,
    )

    html_output = markdown.markdown(
        processed,
        extensions=["fenced_code", "tables", "nl2br", "sane_lists"],
    )
    clean_html = bleach.clean(
        html_output,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        protocols=ALLOWED_PROTOCOLS,
        strip=True,
    )
    return clean_html


@app.template_filter("first_image")
def first_image(text):
    if not text:
        return ""
    md_match = re.search(r"!\[[^\]]*\]\(((?:https?://|/)[^\s\)]+)\)", text)
    if md_match:
        return md_match.group(1)
    html_match = re.search(r'<img[^>]+src=["\']((?:https?://|/)[^"\']+)["\']', text, flags=re.IGNORECASE)
    if html_match:
        return html_match.group(1)
    return ""


@app.template_filter("clean_excerpt")
def clean_excerpt(text, limit=140):
    if not text:
        return ""
    cleaned = re.sub(r"@\[youtube\]\([^\)]*\)", "", text)
    cleaned = re.sub(r"!\[[^\]]*\]\([^\)]*\)", "", cleaned)
    cleaned = re.sub(r"```.*?```", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"\$\$.*?\$\$", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"[#>*`]+", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit].rsplit(" ", 1)[0] + "..."


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
