import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    func,
    or_,
)
from sqlalchemy.orm import declarative_base, relationship, scoped_session, sessionmaker
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# App & Database Setup
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)

raw_db_url = os.environ.get("DATABASE_URL", "sqlite:///atlas_local.db")
if raw_db_url.startswith("postgres://"):
    raw_db_url = raw_db_url.replace("postgres://", "postgresql://", 1)

connect_args = {"check_same_thread": False} if raw_db_url.startswith("sqlite") else {}
engine = create_engine(raw_db_url, connect_args=connect_args, pool_pre_ping=True, pool_recycle=240)
SessionLocal = scoped_session(sessionmaker(bind=engine, autoflush=False, autocommit=False))
Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


def password_is_valid(pw: str) -> bool:
    """Enforce agreed password policy: >=10 chars, >=1 number, >=1 symbol."""
    return (
        len(pw) >= 10
        and bool(re.search(r"\d", pw))
        and bool(re.search(r"[^A-Za-z0-9]", pw))
    )


def generate_temp_password() -> str:
    return f"Atlas#{secrets.randbelow(9000) + 1000}!"


# ---------------------------------------------------------------------------
# Database Models
# ---------------------------------------------------------------------------
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    username = Column(String(120), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    is_super_admin = Column(Boolean, default=False, nullable=False)
    must_change_password = Column(Boolean, default=True, nullable=False)
    can_search = Column(Boolean, default=True, nullable=False)
    can_edit = Column(Boolean, default=False, nullable=False)
    can_link = Column(Boolean, default=False, nullable=False)
    can_graph = Column(Boolean, default=True, nullable=False)
    can_export = Column(Boolean, default=False, nullable=False)
    can_phones = Column(Boolean, default=False, nullable=False)
    can_sanitize = Column(Boolean, default=False, nullable=False)
    role_title = Column(String(120), default="", nullable=False)
    badge_number = Column(String(40), default="", nullable=False)
    date_of_birth = Column(String(40), default="", nullable=False)
    gender = Column(String(30), default="", nullable=False)
    blood_group = Column(String(16), default="", nullable=False)
    permanent_address = Column(Text, default="", nullable=False)
    present_address = Column(Text, default="", nullable=False)
    email = Column(String(160), default="", nullable=False)
    mobile = Column(String(60), default="", nullable=False)
    phone = Column(String(60), default="", nullable=False)
    id_card = Column(String(60), default="", nullable=False)
    passport = Column(String(60), default="", nullable=False)
    department = Column(String(160), default="", nullable=False)
    account_number = Column(String(60), default="", nullable=False)
    license_number = Column(String(60), default="", nullable=False)
    license_categories = Column(String(120), default="", nullable=False)
    show_stat_collection = Column(Boolean, default=True, nullable=False)
    show_stat_sanitized = Column(Boolean, default=True, nullable=False)
    show_stat_pending = Column(Boolean, default=True, nullable=False)
    stat_collection = Column(Integer, default=0, nullable=False)
    stat_sanitized = Column(Integer, default=0, nullable=False)
    stat_pending = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=utcnow)
    last_login_at = Column(DateTime, nullable=True)

    devices = relationship("Device", back_populates="user", cascade="all, delete-orphan")


class Device(Base):
    __tablename__ = "devices"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    device_label = Column(String(160), nullable=False)
    token = Column(String(64), unique=True, nullable=False, index=True)
    status = Column(String(20), default="pending", nullable=False)  # pending/approved/rejected
    created_at = Column(DateTime, default=utcnow)
    reviewed_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="devices")


class Person(Base):
    __tablename__ = "persons"
    id = Column(Integer, primary_key=True)
    code = Column(String(32), unique=True, nullable=False, index=True)
    name = Column(String(180), nullable=False, index=True)
    region = Column(String(140), default="", nullable=False)
    nickname = Column(String(140), default="", nullable=False, index=True)
    common_name = Column(String(180), default="", nullable=False, index=True)
    birthdate = Column(String(60), default="", nullable=False)
    id_card = Column(String(80), default="", nullable=False, index=True)
    phone = Column(String(120), default="", nullable=False, index=True)
    workplace = Column(String(200), default="", nullable=False)
    address = Column(Text, default="", nullable=False)
    father = Column(String(180), default="", nullable=False)
    mother = Column(String(180), default="", nullable=False)
    notes = Column(Text, default="", nullable=False)
    sex = Column(String(40), default="", nullable=False)
    house_name = Column(String(180), default="", nullable=False, index=True)
    island = Column(String(140), default="", nullable=False, index=True)
    source = Column(String(140), default="", nullable=False)
    atoll = Column(String(100), default="", nullable=False, index=True)
    district = Column(String(140), default="", nullable=False)
    tag = Column(String(60), default="Active", nullable=False)
    status = Column(String(30), default="verified", nullable=False)  # verified / flagged
    summary = Column(Text, default="", nullable=False)
    created_at = Column(DateTime, default=utcnow)

    accounts = relationship("PersonAccount", back_populates="person", cascade="all, delete-orphan")
    phones = relationship(
        "PersonPhone",
        back_populates="person",
        cascade="all, delete-orphan",
        order_by="PersonPhone.is_primary.desc(), PersonPhone.id.desc()",
    )


class ExternalAccount(Base):
    __tablename__ = "external_accounts"
    id = Column(Integer, primary_key=True)
    platform = Column(String(50), nullable=False)
    external_id = Column(String(120), unique=True, nullable=False, index=True)
    current_username = Column(String(120), nullable=False, index=True)
    profile_url = Column(String(255), default="", nullable=False)
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow)

    history = relationship("UsernameHistory", back_populates="account", cascade="all, delete-orphan")


class UsernameHistory(Base):
    __tablename__ = "username_history"
    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey("external_accounts.id"), nullable=False)
    old_username = Column(String(120), nullable=False)
    changed_at = Column(DateTime, default=utcnow)

    account = relationship("ExternalAccount", back_populates="history")


class PersonAccount(Base):
    __tablename__ = "person_accounts"
    id = Column(Integer, primary_key=True)
    person_id = Column(Integer, ForeignKey("persons.id"), nullable=False)
    account_id = Column(Integer, ForeignKey("external_accounts.id"), nullable=False)
    linked_by = Column(String(120), default="Super Admin", nullable=False)
    linked_at = Column(DateTime, default=utcnow)

    person = relationship("Person", back_populates="accounts")
    account = relationship("ExternalAccount")


class PersonPhone(Base):
    __tablename__ = "person_phones"
    id = Column(Integer, primary_key=True)
    person_id = Column(Integer, ForeignKey("persons.id"), nullable=False, index=True)
    phone_number = Column(String(60), nullable=False, index=True)
    label = Column(String(40), default="Mobile", nullable=False)
    is_primary = Column(Boolean, default=False, nullable=False)
    note = Column(String(255), default="", nullable=False)
    phone_digits = Column(String(40), default="", nullable=False, index=True)
    status = Column(String(20), default="verified", nullable=False, index=True)  # verified / pending / rejected
    submitted_by_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    sanitized_by_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    source = Column(String(200), default="", nullable=False)
    added_by = Column(String(120), default="Super Admin", nullable=False)
    created_at = Column(DateTime, default=utcnow)

    person = relationship("Person", back_populates="phones")


class AccountRelationship(Base):
    __tablename__ = "account_relationships"
    id = Column(Integer, primary_key=True)
    source_account_id = Column(Integer, ForeignKey("external_accounts.id"), nullable=False)
    target_account_id = Column(Integer, ForeignKey("external_accounts.id"), nullable=False)
    relation_type = Column(String(40), default="follows", nullable=False)
    created_at = Column(DateTime, default=utcnow)


class PersonRelationship(Base):
    __tablename__ = "person_relationships"
    id = Column(Integer, primary_key=True)
    # Stored as: person_a IS <relation_type> OF person_b
    person_a_id = Column(Integer, ForeignKey("persons.id"), nullable=False, index=True)
    person_b_id = Column(Integer, ForeignKey("persons.id"), nullable=False, index=True)
    relation_type = Column(String(30), nullable=False)  # father / mother / spouse / sibling / child
    note = Column(String(255), default="", nullable=False)
    created_by = Column(String(120), default="Super Admin", nullable=False)
    created_at = Column(DateTime, default=utcnow)

    person_a = relationship("Person", foreign_keys=[person_a_id])
    person_b = relationship("Person", foreign_keys=[person_b_id])


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    actor_name = Column(String(120), nullable=False)
    category = Column(String(40), nullable=False)  # auth / search / edit / admin / device
    action = Column(Text, nullable=False)
    created_at = Column(DateTime, default=utcnow)


class PhoneImportEntry(Base):
    __tablename__ = "phone_import_entries"
    id = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False, index=True)
    phone = Column(String(60), nullable=False, index=True)
    address = Column(Text, default="", nullable=False)
    extra_data = Column(Text, default="", nullable=False)
    source = Column(String(200), default="", nullable=False)
    status = Column(String(30), default="needs_search", nullable=False, index=True)  # exact / needs_search / already_in_db / merged / skipped
    linked_person_id = Column(Integer, ForeignKey("persons.id"), nullable=True, index=True)
    added_by = Column(String(120), default="Super Admin", nullable=False)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow)

    linked_person = relationship("Person", foreign_keys=[linked_person_id])


Base.metadata.create_all(bind=engine)


def run_light_migrations():
    """Safely upgrade older databases without deleting any existing records."""
    from sqlalchemy import inspect, text
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())

    if "users" in tables:
        ucols = {c["name"] for c in inspector.get_columns("users")}
        with engine.begin() as conn:
            if "username" not in ucols:
                conn.execute(text("ALTER TABLE users ADD COLUMN username VARCHAR(120)"))
                if "email" in ucols:
                    conn.execute(text("UPDATE users SET username = email WHERE username IS NULL"))
                try:
                    conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_username ON users (username)"))
                except Exception:
                    pass
            if "email" in ucols and not raw_db_url.startswith("sqlite"):
                try:
                    conn.execute(text("ALTER TABLE users ALTER COLUMN email DROP NOT NULL"))
                except Exception:
                    pass
                # Drop legacy unique constraint/index on email so multiple users can leave email blank
                for stmt in (
                    "ALTER TABLE users DROP CONSTRAINT IF EXISTS ix_users_email",
                    "ALTER TABLE users DROP CONSTRAINT IF EXISTS users_email_key",
                    "DROP INDEX IF EXISTS ix_users_email",
                ):
                    try:
                        conn.execute(text(stmt))
                    except Exception:
                        pass
            user_add_cols = [
                ("role_title", "VARCHAR(120) DEFAULT ''"),
                ("badge_number", "VARCHAR(40) DEFAULT ''"),
                ("date_of_birth", "VARCHAR(40) DEFAULT ''"),
                ("gender", "VARCHAR(30) DEFAULT ''"),
                ("blood_group", "VARCHAR(16) DEFAULT ''"),
                ("permanent_address", "TEXT DEFAULT ''"),
                ("present_address", "TEXT DEFAULT ''"),
                ("email", "VARCHAR(160) DEFAULT ''"),
                ("mobile", "VARCHAR(60) DEFAULT ''"),
                ("phone", "VARCHAR(60) DEFAULT ''"),
                ("id_card", "VARCHAR(60) DEFAULT ''"),
                ("passport", "VARCHAR(60) DEFAULT ''"),
                ("department", "VARCHAR(160) DEFAULT ''"),
                ("account_number", "VARCHAR(60) DEFAULT ''"),
                ("license_number", "VARCHAR(60) DEFAULT ''"),
                ("license_categories", "VARCHAR(120) DEFAULT ''"),
                ("show_stat_collection", "BOOLEAN DEFAULT TRUE"),
                ("show_stat_sanitized", "BOOLEAN DEFAULT TRUE"),
                ("show_stat_pending", "BOOLEAN DEFAULT TRUE"),
                ("stat_collection", "INTEGER DEFAULT 0"),
                ("stat_sanitized", "INTEGER DEFAULT 0"),
                ("stat_pending", "INTEGER DEFAULT 0"),
                ("can_phones", "BOOLEAN DEFAULT FALSE"),
                ("can_sanitize", "BOOLEAN DEFAULT FALSE"),
            ]
            for col, coltype in user_add_cols:
                if col not in ucols:
                    conn.execute(text(f"ALTER TABLE users ADD COLUMN {col} {coltype}"))

    if "person_phones" in tables:
        ppcols = {c["name"] for c in inspector.get_columns("person_phones")}
        pp_add = [
            ("phone_digits", "VARCHAR(40) DEFAULT ''"),
            ("status", "VARCHAR(20) DEFAULT 'verified'"),
            ("submitted_by_id", "INTEGER"),
            ("sanitized_by_id", "INTEGER"),
            ("source", "VARCHAR(200) DEFAULT ''"),
        ]
        with engine.begin() as conn:
            for col, coltype in pp_add:
                if col not in ppcols:
                    conn.execute(text(f"ALTER TABLE person_phones ADD COLUMN {col} {coltype}"))
            if "status" not in ppcols:
                try:
                    conn.execute(text("UPDATE person_phones SET status = 'verified' WHERE status IS NULL OR status = ''"))
                except Exception:
                    pass

    if "phone_import_entries" in tables:
        piecols = {c["name"] for c in inspector.get_columns("phone_import_entries")}
        with engine.begin() as conn:
            for col, coltype in [("address", "TEXT DEFAULT ''"), ("extra_data", "TEXT DEFAULT ''"), ("source", "VARCHAR(200) DEFAULT ''")]:
                if col not in piecols:
                    conn.execute(text(f"ALTER TABLE phone_import_entries ADD COLUMN {col} {coltype}"))

    if "persons" in tables:
        pcols = {c["name"] for c in inspector.get_columns("persons")}
        add_cols = [
            ("nickname", "VARCHAR(140) DEFAULT ''"),
            ("common_name", "VARCHAR(180) DEFAULT ''"),
            ("birthdate", "VARCHAR(60) DEFAULT ''"),
            ("id_card", "VARCHAR(80) DEFAULT ''"),
            ("phone", "VARCHAR(120) DEFAULT ''"),
            ("workplace", "VARCHAR(200) DEFAULT ''"),
            ("address", "TEXT DEFAULT ''"),
            ("father", "VARCHAR(180) DEFAULT ''"),
            ("mother", "VARCHAR(180) DEFAULT ''"),
            ("notes", "TEXT DEFAULT ''"),
            ("sex", "VARCHAR(40) DEFAULT ''"),
            ("house_name", "VARCHAR(180) DEFAULT ''"),
            ("island", "VARCHAR(140) DEFAULT ''"),
            ("source", "VARCHAR(140) DEFAULT ''"),
            ("atoll", "VARCHAR(100) DEFAULT ''"),
            ("district", "VARCHAR(140) DEFAULT ''"),
        ]
        with engine.begin() as conn:
            for col, coltype in add_cols:
                if col not in pcols:
                    conn.execute(text(f"ALTER TABLE persons ADD COLUMN {col} {coltype}"))
        # Fast fuzzy search indexes (pg_trgm) so searches stay instant on 270k+ rows
        if not raw_db_url.startswith("sqlite"):
            try:
                with engine.begin() as conn:
                    conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
                    for col in ["name", "common_name", "nickname", "id_card", "phone", "house_name", "island", "atoll", "district", "code", "region"]:
                        conn.execute(text(
                            f"CREATE INDEX IF NOT EXISTS ix_persons_{col}_trgm ON persons USING gin ({col} gin_trgm_ops)"
                        ))
            except Exception as exc:
                print("Skipped pg_trgm index setup:", exc)


run_light_migrations()
# ---------------------------------------------------------------------------
# Helpers & Security Decorators
# ---------------------------------------------------------------------------
@app.teardown_appcontext
def shutdown_session(exception=None):
    SessionLocal.remove()


def get_db():
    return SessionLocal()


def log_audit(db, category: str, action: str, actor: str | None = None):
    who = actor or session.get("user_name") or "System"
    db.add(AuditLog(actor_name=who, category=category, action=action))
    db.commit()


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    return get_db().get(User, uid)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        if user.must_change_password and request.endpoint not in ("change_password", "logout"):
            return redirect(url_for("change_password"))
        return fn(*args, **kwargs)
    return wrapper


def perm_required(perm_attr: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login"))
            if not (user.is_super_admin or getattr(user, perm_attr, False)):
                flash("You do not have permission to access that section.", "warn")
                return redirect(url_for("dashboard"))
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def super_admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        if not user.is_super_admin:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


_pending_devices_cache = {"ts": 0.0, "count": 0}


@app.context_processor
def inject_globals():
    import time
    user = current_user()
    pending_count = 0
    if user and user.is_super_admin:
        now = time.time()
        if now - _pending_devices_cache["ts"] < 30:
            pending_count = _pending_devices_cache["count"]
        else:
            pending_count = get_db().query(Device).filter_by(status="pending").count()
            _pending_devices_cache["ts"] = now
            _pending_devices_cache["count"] = pending_count
    return {"user": user, "pending_devices_count": pending_count}


# ---------------------------------------------------------------------------
# Routes: First-Time Super Admin Setup & Login
# ---------------------------------------------------------------------------
@app.route("/setup", methods=["GET", "POST"])
def setup():
    db = get_db()
    if db.query(User).count() > 0:
        return redirect(url_for("login"))
    if request.method == "POST":
        name = request.form.get("name", "").strip() or "Super Admin"
        username = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        if not username or not password_is_valid(pw):
            flash("Enter a username and a password with 10+ chars, 1 number, and 1 symbol.", "warn")
            return render_template("setup.html")
        admin = User(
            name=name,
            username=username,
            password_hash=generate_password_hash(pw),
            is_super_admin=True,
            must_change_password=False,
            can_search=True,
            can_edit=True,
            can_link=True,
            can_graph=True,
            can_export=True,
            last_login_at=utcnow(),
        )
        db.add(admin)
        db.commit()
        token = secrets.token_hex(24)
        db.add(Device(user_id=admin.id, device_label="Initial Admin Browser", token=token, status="approved", reviewed_at=utcnow()))
        db.commit()
        session.permanent = True
        session["user_id"] = admin.id
        session["user_name"] = admin.name
        session["device_token"] = token
        log_audit(db, "auth", f"Initial Super Admin account created ({admin.username})", actor=admin.name)
        flash("Super Admin account created. Public setup is now locked.", "success")
        return redirect(url_for("dashboard"))
    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    db = get_db()
    if db.query(User).count() == 0:
        return redirect(url_for("setup"))
    if current_user():
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        pw = request.form.get("password", "")
        user = db.query(User).filter_by(username=username).first()
        if not user or not check_password_hash(user.password_hash, pw):
            log_audit(db, "auth", f"Failed login attempt for {username or 'unknown'}", actor="Anonymous")
            flash("Incorrect username or password.", "warn")
            return render_template("login.html")

        # Allow immediate login on any device with valid credentials (no admin approval step)
        device_token = request.cookies.get("atlas_device_token") or session.get("device_token")
        device = db.query(Device).filter_by(user_id=user.id, token=device_token).first() if device_token else None
        if not device:
            new_token = secrets.token_hex(24)
            device = Device(user_id=user.id, device_label=request.headers.get("User-Agent", "Browser")[:120], token=new_token, status="approved", reviewed_at=utcnow())
            db.add(device)
            db.commit()
        elif device.status != "approved":
            device.status = "approved"
            device.reviewed_at = utcnow()
            db.commit()

        user.last_login_at = utcnow()
        db.commit()
        session.permanent = bool(request.form.get("remember"))
        session["user_id"] = user.id
        session["user_name"] = user.name
        session["device_token"] = device.token
        log_audit(db, "auth", "Signed in successfully", actor=user.name)

        resp = redirect(url_for("change_password" if user.must_change_password else "dashboard"))
        resp.set_cookie("atlas_device_token", device.token, max_age=60 * 60 * 24 * 365, httponly=True, samesite="Lax")
        return resp

    return render_template("login.html")


@app.route("/account")
@login_required
def account_profile():
    db = get_db()
    user = current_user()
    col_cnt = db.query(func.count(PersonPhone.id)).filter(PersonPhone.submitted_by_id == user.id).scalar() or 0
    pen_cnt = db.query(func.count(PersonPhone.id)).filter(
        PersonPhone.submitted_by_id == user.id,
        PersonPhone.status == "pending",
    ).scalar() or 0
    san_by_user = db.query(func.count(PersonPhone.id)).filter(
        PersonPhone.sanitized_by_id == user.id,
        PersonPhone.status == "verified",
    ).scalar() or 0
    san_own = db.query(func.count(PersonPhone.id)).filter(
        PersonPhone.submitted_by_id == user.id,
        PersonPhone.status == "verified",
    ).scalar() or 0
    auto_stats = {
        "collection": int(col_cnt),
        "sanitized": int(san_by_user if (user.is_super_admin or user.can_sanitize) else san_own),
        "pending": int(pen_cnt),
    }
    return render_template("account.html", profile_user=user, auto_stats=auto_stats)


@app.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    db = get_db()
    user = current_user()
    if request.method == "POST":
        new_pw = request.form.get("new_password", "")
        if not password_is_valid(new_pw):
            flash("Password needs at least 10 characters, 1 number, and 1 special character.", "warn")
            return render_template("change_password.html")
        user.password_hash = generate_password_hash(new_pw)
        user.must_change_password = False
        db.commit()
        log_audit(db, "auth", "Updated temporary password")
        flash("Password updated! Welcome to ATLAS.", "success")
        return redirect(url_for("dashboard"))
    return render_template("change_password.html")


@app.route("/logout", methods=["POST"])
def logout():
    if session.get("user_name"):
        log_audit(get_db(), "auth", "Signed out")
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Route: Dashboard
# ---------------------------------------------------------------------------
_stats_cache = {"ts": 0.0, "data": None}


def invalidate_people_count_cache():
    _stats_cache["ts"] = 0.0
    _stats_cache["data"] = None


def fast_people_count(db):
    """Exact count of persons (cached for 60s via get_cached_total_people)."""
    return int(db.query(func.count(Person.id)).scalar() or 0)


def get_cached_total_people(db):
    import time
    now = time.time()
    if _stats_cache["data"] and (now - _stats_cache["ts"] < 60) and "people" in _stats_cache["data"]:
        return _stats_cache["data"]["people"]
    total = fast_people_count(db)
    _stats_cache["ts"] = now
    _stats_cache["data"] = {"people": total}
    return total


@app.route("/health")
def health():
    """Lightweight keep-alive endpoint for uptime pingers (does NOT wake Neon)."""
    return "ok", 200


@app.route("/")
@login_required
def dashboard():
    # Dashboard body is intentionally empty for now—skip unused heavy queries.
    return render_template("dashboard.html", stats={}, recent=[])


# ---------------------------------------------------------------------------
# Routes: Person Search & Profile + Linked Accounts
# ---------------------------------------------------------------------------
@app.route("/people")
@login_required
@perm_required("can_search")
def people():
    db = get_db()
    # Keep old ?id=<id> links working by redirecting to the separate profile page
    legacy_id = request.args.get("id", type=int)
    if legacy_id:
        return redirect(url_for("person_profile", person_id=legacy_id))

    q = request.args.get("q", "").strip()
    flt = request.args.get("filter", "all").strip()
    atoll = request.args.get("atoll", "").strip()
    island = request.args.get("island", "").strip()
    house = request.args.get("house", "").strip()
    adv_open = bool(atoll or island or house or flt != "all")
    searched = bool(q or atoll or island or house or flt != "all")
    total_people = get_cached_total_people(db)

    rows = []
    link_counts = {}

    if searched:
        query = db.query(Person)
        if q:
            like = f"%{q}%"
            query = query.filter(
                or_(
                    Person.name.ilike(like),
                    Person.common_name.ilike(like),
                    Person.nickname.ilike(like),
                    Person.id_card.ilike(like),
                    Person.phone.ilike(like),
                    Person.house_name.ilike(like),
                    Person.island.ilike(like),
                    Person.atoll.ilike(like),
                    Person.district.ilike(like),
                    Person.code.ilike(like),
                    Person.region.ilike(like),
                )
            )
            log_audit(db, "search", f"Searched people for '{q}'")
        if atoll:
            query = query.filter(Person.atoll.ilike(f"%{atoll}%"))
        if island:
            query = query.filter(Person.island.ilike(f"%{island}%"))
        if house:
            query = query.filter(Person.house_name.ilike(f"%{house}%"))
        if flt == "flagged":
            query = query.filter_by(status="flagged")
        elif flt == "linked":
            linked_ids = db.query(PersonAccount.person_id).distinct().subquery()
            query = query.filter(Person.id.in_(linked_ids))

        rows = query.order_by(Person.id.desc()).limit(50).all()

        # Check linked social accounts in a separate query so Postgres uses GIN indexes on persons
        if q and len(rows) < 50 and not (atoll or island or house):
            like = f"%{q}%"
            acct_pids = [
                pid for (pid,) in (
                    db.query(PersonAccount.person_id)
                    .join(ExternalAccount)
                    .filter(or_(ExternalAccount.current_username.ilike(like), ExternalAccount.external_id.ilike(like)))
                    .distinct()
                    .limit(50)
                    .all()
                )
            ]
            existing_ids = {r.id for r in rows}
            extra_ids = [pid for pid in acct_pids if pid not in existing_ids]
            if extra_ids:
                extra_q = db.query(Person).filter(Person.id.in_(extra_ids))
                if flt == "flagged":
                    extra_q = extra_q.filter_by(status="flagged")
                rows.extend(extra_q.limit(50 - len(rows)).all())

        # Also check linked phone numbers in a separate query
        if q and len(rows) < 50 and not (atoll or island or house):
            like = f"%{q}%"
            phone_pids = [
                pid for (pid,) in (
                    db.query(PersonPhone.person_id)
                    .filter(PersonPhone.phone_number.ilike(like))
                    .distinct()
                    .limit(50)
                    .all()
                )
            ]
            existing_ids = {r.id for r in rows}
            extra_phone_ids = [pid for pid in phone_pids if pid not in existing_ids]
            if extra_phone_ids:
                extra_pq = db.query(Person).filter(Person.id.in_(extra_phone_ids))
                if flt == "flagged":
                    extra_pq = extra_pq.filter_by(status="flagged")
                rows.extend(extra_pq.limit(50 - len(rows)).all())

        if rows:
            from sqlalchemy import func
            ids = [r.id for r in rows]
            for pid, cnt in (
                db.query(PersonAccount.person_id, func.count(PersonAccount.id))
                .filter(PersonAccount.person_id.in_(ids))
                .group_by(PersonAccount.person_id)
                .all()
            ):
                link_counts[pid] = cnt

    return render_template(
        "people.html",
        people=rows,
        link_counts=link_counts,
        total_people=total_people,
        searched=searched,
        adv_open=adv_open,
        q=q,
        flt=flt,
        atoll=atoll,
        island=island,
        house=house,
        atolls=get_cached_atolls(db),
    )


def get_profile_counts(db, person):
    rel_count = (
        db.query(PersonRelationship)
        .filter(
            or_(
                PersonRelationship.person_a_id == person.id,
                PersonRelationship.person_b_id == person.id,
            )
        )
        .count()
    )
    tracked_nums = {p.phone_number.strip() for p in person.phones}
    legacy_extra = 1 if (person.phone and person.phone.strip() not in tracked_nums) else 0
    return {
        "family": rel_count,
        "phones": len(person.phones) + legacy_extra,
        "socials": len(person.accounts),
    }


@app.route("/people/<int:person_id>")
@login_required
@perm_required("can_search")
def person_profile(person_id):
    db = get_db()
    selected = db.get(Person, person_id)
    if not selected:
        abort(404)
    return render_template(
        "person_overview.html",
        selected=selected,
        active_tab="overview",
        counts=get_profile_counts(db, selected),
    )


@app.route("/people/<int:person_id>/family")
@login_required
@perm_required("can_search")
def person_family(person_id):
    db = get_db()
    selected = db.get(Person, person_id)
    if not selected:
        abort(404)
    family = get_family_tree(db, selected)
    return render_template(
        "person_family.html",
        selected=selected,
        family=family,
        active_tab="family",
        counts=get_profile_counts(db, selected),
    )


@app.route("/people/<int:person_id>/phones")
@login_required
@perm_required("can_search")
def person_phones(person_id):
    db = get_db()
    selected = db.get(Person, person_id)
    if not selected:
        abort(404)
    tracked_nums = {p.phone_number.strip() for p in selected.phones}
    legacy_phone = (
        selected.phone.strip()
        if (selected.phone and selected.phone.strip() not in tracked_nums)
        else ""
    )
    return render_template(
        "person_phones.html",
        selected=selected,
        legacy_phone=legacy_phone,
        active_tab="phones",
        counts=get_profile_counts(db, selected),
    )


@app.route("/people/<int:person_id>/socials")
@login_required
@perm_required("can_search")
def person_socials(person_id):
    db = get_db()
    selected = db.get(Person, person_id)
    if not selected:
        abort(404)
    return render_template(
        "person_socials.html",
        selected=selected,
        active_tab="socials",
        counts=get_profile_counts(db, selected),
    )


@app.route("/people/<int:person_id>/phones/add", methods=["POST"])
@login_required
@perm_required("can_edit")
def add_phone(person_id):
    db = get_db()
    person = db.get(Person, person_id)
    if not person:
        abort(404)
    phone_number = request.form.get("phone_number", "").strip()[:60]
    label = request.form.get("label", "Mobile").strip()[:40] or "Mobile"
    note = request.form.get("note", "").strip()[:255]
    is_primary = bool(request.form.get("is_primary"))
    if not phone_number:
        flash("Phone number is required.", "warn")
        return redirect(url_for("person_phones", person_id=person.id))

    exists = db.query(PersonPhone).filter_by(person_id=person.id, phone_number=phone_number).first()
    if exists:
        flash("That phone number is already linked to this person.", "warn")
        return redirect(url_for("person_phones", person_id=person.id))

    if is_primary or not person.phones:
        db.query(PersonPhone).filter_by(person_id=person.id, is_primary=True).update({"is_primary": False})
        is_primary = True

    db.add(PersonPhone(
        person_id=person.id,
        phone_number=phone_number,
        label=label,
        is_primary=is_primary,
        note=note,
        added_by=session.get("user_name", "Member"),
    ))
    db.commit()
    log_audit(db, "edit", f"Added {label} phone {phone_number} to {person.code}")
    flash(f"Added {phone_number} ({label}).", "success")
    return redirect(url_for("person_phones", person_id=person.id))


@app.route("/people/<int:person_id>/phones/<int:phone_id>/primary", methods=["POST"])
@login_required
@perm_required("can_edit")
def set_primary_phone(person_id, phone_id):
    db = get_db()
    phone = db.query(PersonPhone).filter_by(id=phone_id, person_id=person_id).first()
    if phone:
        db.query(PersonPhone).filter_by(person_id=person_id, is_primary=True).update({"is_primary": False})
        phone.is_primary = True
        db.commit()
        log_audit(db, "edit", f"Set primary phone {phone.phone_number} for person #{person_id}")
        flash(f"Set {phone.phone_number} as primary.", "success")
    return redirect(url_for("person_phones", person_id=person_id))


@app.route("/people/<int:person_id>/phones/<int:phone_id>/remove", methods=["POST"])
@login_required
@perm_required("can_edit")
def remove_phone(person_id, phone_id):
    db = get_db()
    phone = db.query(PersonPhone).filter_by(id=phone_id, person_id=person_id).first()
    if phone:
        num = phone.phone_number
        was_primary = phone.is_primary
        db.delete(phone)
        db.commit()
        if was_primary:
            next_phone = db.query(PersonPhone).filter_by(person_id=person_id).order_by(PersonPhone.id.desc()).first()
            if next_phone:
                next_phone.is_primary = True
                db.commit()
        log_audit(db, "edit", f"Removed phone {num} from person #{person_id}")
        flash("Phone number removed.", "info")
    return redirect(url_for("person_phones", person_id=person_id))


def _extract_year(bday: str):
    if not bday:
        return None
    m = re.search(r"\b(19\d{2}|20\d{2})\b", str(bday))
    return int(m.group(1)) if m else None


def _norm_name(val: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (val or "").lower()).strip()


def _parent_label_from_sex(sex: str) -> str:
    s = (sex or "").strip().lower()
    if s.startswith("m"):
        return "Father"
    if s.startswith("f"):
        return "Mother"
    return "Parent"


def get_family_tree(db, person):
    """Build two-way family tree groups + smart ranked same-address suggestions."""
    rels = (
        db.query(PersonRelationship)
        .filter(
            or_(
                PersonRelationship.person_a_id == person.id,
                PersonRelationship.person_b_id == person.id,
            )
        )
        .all()
    )
    parents, spouses, siblings, children = [], [], [], []
    seen_ids = {person.id}

    def add_unique(target_list, other, label, rel_id, note):
        if not other:
            return
        seen_ids.add(other.id)
        if any(item["person"].id == other.id for item in target_list):
            return
        target_list.append({"person": other, "label": label, "rel_id": rel_id, "note": note})

    for r in rels:
        if r.person_b_id == person.id:
            other = r.person_a
            if r.relation_type == "father":
                add_unique(parents, other, "Father", r.id, r.note)
            elif r.relation_type == "mother":
                add_unique(parents, other, "Mother", r.id, r.note)
            elif r.relation_type == "child":
                add_unique(children, other, "Child", r.id, r.note)
            elif r.relation_type == "spouse":
                add_unique(spouses, other, "Spouse", r.id, r.note)
            elif r.relation_type == "sibling":
                add_unique(siblings, other, "Sibling", r.id, r.note)
        else:
            other = r.person_b
            if r.relation_type in ("father", "mother"):
                add_unique(children, other, "Child", r.id, r.note)
            elif r.relation_type == "child":
                add_unique(parents, other, _parent_label_from_sex(other.sex), r.id, r.note)
            elif r.relation_type == "spouse":
                add_unique(spouses, other, "Spouse", r.id, r.note)
            elif r.relation_type == "sibling":
                add_unique(siblings, other, "Sibling", r.id, r.note)

    # Smart same-address / same-household suggestions
    candidates = []
    if person.house_name:
        hq = db.query(Person).filter(
            Person.house_name == person.house_name,
            Person.id != person.id,
        )
        if person.island:
            hq = hq.filter(Person.island == person.island)
        candidates = hq.limit(45).all()
    elif person.address:
        candidates = (
            db.query(Person)
            .filter(Person.address == person.address, Person.id != person.id)
            .limit(45)
            .all()
        )

    p_year = _extract_year(person.birthdate)
    p_father = _norm_name(person.father)
    p_mother = _norm_name(person.mother)

    household = []
    for h in candidates:
        if h.id in seen_ids:
            continue
        h_name = _norm_name(h.name)
        h_common = _norm_name(h.common_name)
        h_father = _norm_name(h.father)
        h_mother = _norm_name(h.mother)
        h_year = _extract_year(h.birthdate)

        diff = (p_year - h_year) if (p_year and h_year) else None
        age_tag = f"{diff:+d}y" if diff is not None else ""

        hint = ""
        score = 0
        if p_father and (p_father in h_name or p_father in h_common):
            hint = "Likely Father"
            score = 100
        elif p_mother and (p_mother in h_name or p_mother in h_common):
            hint = "Likely Mother"
            score = 100
        elif (p_father and h_father and p_father == h_father) or (p_mother and h_mother and p_mother == h_mother):
            hint = "Likely Sibling"
            score = 80
        elif diff is not None and diff >= 18:
            hint = "Likely Parent"
            score = 50
        elif diff is not None and diff <= -18:
            hint = "Likely Child"
            score = 45
        elif diff is not None and abs(diff) <= 15:
            hint = "Peer / Sibling"
            score = 30

        household.append({
            "person": h,
            "hint": hint,
            "age_tag": age_tag,
            "birth_year": h_year or 9999,
            "score": score,
        })

    household.sort(key=lambda x: (-x["score"], x["birth_year"], x["person"].name.lower()))

    return {
        "parents": parents,
        "spouses": spouses,
        "siblings": siblings,
        "children": children,
        "household": household,
    }


def _role_with_sex(sex: str, male: str, female: str, neutral: str) -> str:
    s = (sex or "").strip().lower()
    if s.startswith("m"):
        return male
    if s.startswith("f"):
        return female
    return neutral


def get_extended_family_tree(db, root_person, max_hops: int = 4, max_nodes: int = 160):
    """BFS across all indexed family links to build a full multi-generation clan tree."""
    from collections import deque

    root_id = root_person.id
    max_hops = max(1, min(int(max_hops or 4), 6))

    # 1. Discover subgraph edges layer by layer (fast indexed IN queries)
    visited = {root_id}
    frontier = {root_id}
    edges_by_id = {}
    truncated = False

    for _hop in range(max_hops):
        if not frontier or len(visited) >= max_nodes:
            break
        batch = list(frontier)
        rels = (
            db.query(PersonRelationship)
            .filter(
                or_(
                    PersonRelationship.person_a_id.in_(batch),
                    PersonRelationship.person_b_id.in_(batch),
                )
            )
            .all()
        )
        next_frontier = set()
        for r in rels:
            edges_by_id[r.id] = r
            for nid in (r.person_a_id, r.person_b_id):
                if nid not in visited:
                    if len(visited) >= max_nodes:
                        truncated = True
                        break
                    visited.add(nid)
                    next_frontier.add(nid)
        frontier = next_frontier

    # Load all discovered Person records in one query
    persons = {
        p.id: p
        for p in db.query(Person).filter(Person.id.in_(list(visited))).all()
    }

    # Build directed adjacency helpers for generation + relationship inference
    # For each edge: parent_of[p] -> set(child), child_of[c] -> set(parent), spouse_of[a] -> set(b), sibling_of[a] -> set(b)
    parents_of = {pid: set() for pid in persons}
    children_of = {pid: set() for pid in persons}
    spouses_of = {pid: set() for pid in persons}
    siblings_of = {pid: set() for pid in persons}
    direct_rel = {}  # other_id -> (label, rel_id)

    adj = {pid: [] for pid in persons}  # (other_id, gen_delta, edge_kind)

    for r in edges_by_id.values():
        a, b = r.person_a_id, r.person_b_id
        if a not in persons or b not in persons:
            continue
        t = (r.relation_type or "").lower()
        if t in ("father", "mother"):
            # a is parent of b
            parents_of[b].add(a)
            children_of[a].add(b)
            adj[b].append((a, -1, t))
            adj[a].append((b, +1, "child"))
            if b == root_id:
                direct_rel[a] = ("Father" if t == "father" else "Mother", r.id)
            elif a == root_id:
                direct_rel[b] = ("Child", r.id)
        elif t == "child":
            # a is child of b
            children_of[b].add(a)
            parents_of[a].add(b)
            adj[b].append((a, +1, "child"))
            adj[a].append((b, -1, "parent"))
            if b == root_id:
                direct_rel[a] = ("Child", r.id)
            elif a == root_id:
                direct_rel[b] = (_parent_label_from_sex(persons[b].sex), r.id)
        elif t == "spouse":
            spouses_of[a].add(b)
            spouses_of[b].add(a)
            adj[a].append((b, 0, "spouse"))
            adj[b].append((a, 0, "spouse"))
            if a == root_id:
                direct_rel[b] = ("Spouse", r.id)
            elif b == root_id:
                direct_rel[a] = ("Spouse", r.id)
        elif t == "sibling":
            siblings_of[a].add(b)
            siblings_of[b].add(a)
            adj[a].append((b, 0, "sibling"))
            adj[b].append((a, 0, "sibling"))
            if a == root_id:
                direct_rel[b] = ("Sibling", r.id)
            elif b == root_id:
                direct_rel[a] = ("Sibling", r.id)

    # 2. BFS shortest path & generation offset from root
    dist = {root_id: 0}
    gen = {root_id: 0}
    parent_hop = {root_id: None}
    q = deque([root_id])
    while q:
        curr = q.popleft()
        for nxt, delta, kind in adj.get(curr, []):
            if nxt not in dist:
                dist[nxt] = dist[curr] + 1
                gen[nxt] = gen[curr] + delta
                parent_hop[nxt] = (curr, kind)
                q.append(nxt)

    # 3. Compute smart kinship labels (grandparents, aunts/uncles, cousins, half/step, in-laws, nieces/nephews)
    root_parents = parents_of.get(root_id, set())
    root_spouses = spouses_of.get(root_id, set())
    root_siblings = set(siblings_of.get(root_id, set()))
    # Include inferred siblings (share at least 1 parent with root)
    for par in root_parents:
        for ch in children_of.get(par, set()):
            if ch != root_id:
                root_siblings.add(ch)

    grandparents = set()
    aunts_uncles = set()
    step_parents = set()
    for par in root_parents:
        grandparents.update(parents_of.get(par, set()))
        for sp in spouses_of.get(par, set()):
            if sp != root_id and sp not in root_parents:
                step_parents.add(sp)
        for sib in siblings_of.get(par, set()):
            if sib != par and sib not in root_parents:
                aunts_uncles.add(sib)
        for gp in parents_of.get(par, set()):
            for ch in children_of.get(gp, set()):
                if ch != par and ch not in root_parents:
                    aunts_uncles.add(ch)

    # Also include spouses of aunts/uncles
    aunt_uncle_spouses = set()
    for au in aunts_uncles:
        for sp in spouses_of.get(au, set()):
            if sp not in root_parents and sp != root_id:
                aunt_uncle_spouses.add(sp)

    cousins = set()
    for au in aunts_uncles:
        for ch in children_of.get(au, set()):
            if ch != root_id and ch not in root_siblings:
                cousins.add(ch)

    step_siblings = set()
    for sp in step_parents:
        for ch in children_of.get(sp, set()):
            if ch != root_id and ch not in root_siblings:
                step_siblings.add(ch)

    nieces_nephews = set()
    for sib in root_siblings:
        nieces_nephews.update(children_of.get(sib, set()))

    root_children = children_of.get(root_id, set())
    grandchildren = set()
    for ch in root_children:
        grandchildren.update(children_of.get(ch, set()))

    step_children = set()
    in_law_parents = set()
    in_law_siblings = set()
    for sp in root_spouses:
        for ch in children_of.get(sp, set()):
            if ch != root_id and ch not in root_children:
                step_children.add(ch)
        in_law_parents.update(parents_of.get(sp, set()))
        in_law_siblings.update(siblings_of.get(sp, set()))

    def classify(pid: int):
        p = persons[pid]
        if pid == root_id:
            return "Selected", "center", "", True
        if pid in direct_rel:
            lbl, rid = direct_rel[pid]
            if lbl == "Sibling" and root_parents and parents_of.get(pid):
                shared = root_parents & parents_of[pid]
                if len(shared) == 1 and len(root_parents) >= 2 and len(parents_of[pid]) >= 2:
                    s_name = persons[next(iter(shared))].name.split()[0]
                    return "Half-Sibling", "half", f"shares {s_name}", True
            return lbl, lbl.lower(), "", True

        # Inferred relationships
        if pid in step_parents:
            return _role_with_sex(p.sex, "Step-Father", "Step-Mother", "Step-Parent"), "step", "spouse of parent", False
        if pid in grandparents:
            return _role_with_sex(p.sex, "Grandfather", "Grandmother", "Grandparent"), "grandparent", "parent of parent", False
        if pid in root_siblings:
            shared = root_parents & parents_of.get(pid, set())
            if shared and len(shared) == 1 and (len(root_parents) >= 2 or len(parents_of.get(pid, set())) >= 2):
                s_name = persons[next(iter(shared))].name.split()[0]
                return "Half-Sibling", "half", f"shares {s_name}", False
            if shared:
                return "Sibling", "sibling", "same parents", False
        if pid in step_siblings:
            return "Step-Sibling", "step", "child of step-parent", False
        if pid in aunts_uncles:
            return _role_with_sex(p.sex, "Uncle", "Aunt", "Aunt/Uncle"), "extended", "sibling of parent", False
        if pid in aunt_uncle_spouses:
            return _role_with_sex(p.sex, "Uncle", "Aunt", "Aunt/Uncle"), "extended", "spouse of aunt/uncle", False
        if pid in cousins:
            return "Cousin", "cousin", "child of aunt/uncle", False
        if pid in step_children:
            return "Step-Child", "step", "child of spouse", False
        if pid in nieces_nephews:
            return _role_with_sex(p.sex, "Nephew", "Niece", "Niece/Nephew"), "extended", "child of sibling", False
        if pid in grandchildren:
            return "Grandchild", "grandchild", "child of child", False
        if pid in in_law_parents:
            return _role_with_sex(p.sex, "Father-in-Law", "Mother-in-Law", "Parent-in-Law"), "inlaw", "parent of spouse", False
        if pid in in_law_siblings:
            return _role_with_sex(p.sex, "Brother-in-Law", "Sister-in-Law", "Sibling-in-Law"), "inlaw", "sibling of spouse", False

        g = gen.get(pid, 0)
        via_info = parent_hop.get(pid)
        via_txt = f"via {persons[via_info[0]].name.split()[0]}" if (via_info and via_info[0] in persons) else ""
        if g <= -3:
            return "Great-Grandparent", "grandparent", via_txt, False
        if g == -2:
            return _role_with_sex(p.sex, "Grandfather", "Grandmother", "Grandparent"), "grandparent", via_txt, False
        if g >= 3:
            return "Great-Grandchild", "grandchild", via_txt, False
        if g == 2:
            return "Grandchild", "grandchild", via_txt, False
        return "Relative", "extended", via_txt, False

    nodes = []
    for pid, p in persons.items():
        if pid not in gen:
            continue
        role, category, via, is_direct = classify(pid)
        nodes.append({
            "id": p.id,
            "name": p.name,
            "code": p.code,
            "id_card": p.id_card,
            "house_name": p.house_name,
            "island": p.island,
            "sex": p.sex,
            "birthdate": p.birthdate,
            "gen": gen[pid],
            "dist": dist[pid],
            "role": role,
            "category": category,
            "via": via,
            "is_direct": is_direct,
            "is_center": pid == root_id,
            "profile_url": url_for("person_profile", person_id=p.id),
            "family_url": url_for("person_family", person_id=p.id),
        })

    # Sort cleanly inside each generation
    cat_order = {
        "center": 0, "spouse": 1, "sibling": 2, "half": 3, "step": 4,
        "inlaw": 5, "father": 0, "mother": 1, "parent": 2, "grandparent": 0,
        "child": 0, "extended": 6, "cousin": 7, "grandchild": 0,
    }
    nodes.sort(key=lambda n: (n["gen"], cat_order.get(n["category"], 9), n["name"].lower()))

    edges = []
    for r in edges_by_id.values():
        if r.person_a_id in gen and r.person_b_id in gen:
            edges.append({
                "id": r.id,
                "source": r.person_a_id,
                "target": r.person_b_id,
                "type": (r.relation_type or "").lower(),
                "is_direct": (r.person_a_id == root_id or r.person_b_id == root_id),
            })

    return {
        "ok": True,
        "center_id": root_id,
        "nodes": nodes,
        "edges": edges,
        "truncated": truncated,
        "max_hops": max_hops,
    }


@app.route("/api/people/<int:person_id>/family/extended")
@login_required
@perm_required("can_search")
def api_family_extended(person_id):
    db = get_db()
    person = db.get(Person, person_id)
    if not person:
        return jsonify({"ok": False, "error": "Person not found."}), 404
    hops = request.args.get("hops", default=4, type=int)
    return jsonify(get_extended_family_tree(db, person, max_hops=hops))


# ---------------------------------------------------------------------------
# Cascading Location Dropdown APIs (Atoll -> Island -> House Name)
# ---------------------------------------------------------------------------
_loc_cache = {"atolls_ts": 0.0, "atolls": [], "islands": {}}


def get_cached_atolls(db):
    import time
    now = time.time()
    if _loc_cache["atolls"] and (now - _loc_cache["atolls_ts"] < 600):
        return _loc_cache["atolls"]
    rows = (
        db.query(Person.atoll)
        .filter(Person.atoll.isnot(None), Person.atoll != "")
        .distinct()
        .order_by(Person.atoll.asc())
        .all()
    )
    vals = [r[0].strip() for r in rows if r[0] and r[0].strip()]
    vals = sorted(set(vals))
    _loc_cache["atolls"] = vals
    _loc_cache["atolls_ts"] = now
    return vals


@app.route("/api/locations/atolls")
@login_required
@perm_required("can_search")
def api_location_atolls():
    return jsonify(get_cached_atolls(get_db()))


@app.route("/api/locations/islands")
@login_required
@perm_required("can_search")
def api_location_islands():
    import time
    atoll = request.args.get("atoll", "").strip()
    if not atoll:
        return jsonify([])
    now = time.time()
    cached = _loc_cache["islands"].get(atoll.lower())
    if cached and (now - cached["ts"] < 600):
        return jsonify(cached["vals"])
    db = get_db()
    rows = (
        db.query(Person.island)
        .filter(Person.atoll == atoll, Person.island.isnot(None), Person.island != "")
        .distinct()
        .order_by(Person.island.asc())
        .all()
    )
    vals = sorted({r[0].strip() for r in rows if r[0] and r[0].strip()})
    _loc_cache["islands"][atoll.lower()] = {"ts": now, "vals": vals}
    return jsonify(vals)


@app.route("/api/locations/houses")
@login_required
@perm_required("can_search")
def api_location_houses():
    island = request.args.get("island", "").strip()
    atoll = request.args.get("atoll", "").strip()
    q = request.args.get("q", "").strip()
    if not island:
        return jsonify([])
    db = get_db()
    qry = db.query(Person.house_name).filter(
        Person.island == island,
        Person.house_name.isnot(None),
        Person.house_name != "",
    )
    if atoll:
        qry = qry.filter(Person.atoll == atoll)
    if q:
        # Prefix match so typing "L" -> starts with L, "Lu" -> starts with Lu, etc.
        qry = qry.filter(Person.house_name.ilike(f"{q}%"))
    rows = qry.distinct().order_by(Person.house_name.asc()).limit(40).all()
    return jsonify([r[0].strip() for r in rows if r[0] and r[0].strip()])


@app.route("/api/people/search")
@login_required
@perm_required("can_search")
def api_people_search():
    db = get_db()
    q = request.args.get("q", "").strip()
    exclude_id = request.args.get("exclude", type=int)
    if len(q) < 2:
        return jsonify([])
    like = f"%{q}%"
    qry = db.query(Person).filter(
        or_(
            Person.name.ilike(like),
            Person.common_name.ilike(like),
            Person.id_card.ilike(like),
            Person.house_name.ilike(like),
            Person.phone.ilike(like),
            Person.code.ilike(like),
        )
    )
    if exclude_id:
        qry = qry.filter(Person.id != exclude_id)
    rows = qry.limit(12).all()
    return jsonify([
        {
            "id": p.id,
            "name": p.name,
            "code": p.code,
            "id_card": p.id_card,
            "house_name": p.house_name,
            "island": p.island,
            "sex": p.sex,
            "birthdate": p.birthdate,
        }
        for p in rows
    ])


def _rel_exists(db, id_a: int, id_b: int) -> bool:
    return (
        db.query(PersonRelationship)
        .filter(
            or_(
                (PersonRelationship.person_a_id == id_a) & (PersonRelationship.person_b_id == id_b),
                (PersonRelationship.person_a_id == id_b) & (PersonRelationship.person_b_id == id_a),
            )
        )
        .first()
        is not None
    )


@app.route("/api/people/<int:person_id>/relative/add", methods=["POST"])
@login_required
@perm_required("can_edit")
def api_add_relative(person_id):
    db = get_db()
    person = db.get(Person, person_id)
    if not person:
        return jsonify({"ok": False, "error": "Person not found."}), 404

    payload = request.get_json(silent=True) or {}
    try:
        other_id = int(payload.get("other_id") or 0)
    except (TypeError, ValueError):
        other_id = 0
    raw_type = str(payload.get("relation_type") or "").strip().lower()
    note = str(payload.get("note") or "").strip()[:255]
    auto_prop = bool(payload.get("auto_propagate", False))

    allowed = {"parent", "father", "mother", "spouse", "sibling", "child"}
    if not other_id or other_id == person.id or raw_type not in allowed:
        return jsonify({"ok": False, "error": "Invalid person or relationship type."}), 400

    other = db.get(Person, other_id)
    if not other:
        return jsonify({"ok": False, "error": "Selected relative was not found."}), 404

    if _rel_exists(db, other.id, person.id):
        return jsonify({"ok": False, "error": "Already connected in the family tree."}), 409

    actor = session.get("user_name", "Member")
    # Resolve generic 'parent' using sex if available
    if raw_type == "parent":
        plabel = _parent_label_from_sex(other.sex)
        if plabel == "Father":
            rel = PersonRelationship(person_a_id=other.id, person_b_id=person.id, relation_type="father", note=note, created_by=actor)
            resolved_type = "father"
        elif plabel == "Mother":
            rel = PersonRelationship(person_a_id=other.id, person_b_id=person.id, relation_type="mother", note=note, created_by=actor)
            resolved_type = "mother"
        else:
            rel = PersonRelationship(person_a_id=person.id, person_b_id=other.id, relation_type="child", note=note, created_by=actor)
            resolved_type = "parent"
    else:
        rel = PersonRelationship(person_a_id=other.id, person_b_id=person.id, relation_type=raw_type, note=note, created_by=actor)
        resolved_type = raw_type

    db.add(rel)
    db.flush()

    propagated = 0
    if auto_prop:
        fam = get_family_tree(db, person)
        if resolved_type == "sibling":
            # Link existing parents -> new sibling
            for item in fam["parents"]:
                par = item["person"]
                if par.id == other.id or _rel_exists(db, par.id, other.id):
                    continue
                plabel = _parent_label_from_sex(par.sex)
                if plabel in ("Father", "Mother"):
                    db.add(PersonRelationship(person_a_id=par.id, person_b_id=other.id, relation_type=plabel.lower(), note="Auto-linked via sibling", created_by=actor))
                else:
                    db.add(PersonRelationship(person_a_id=other.id, person_b_id=par.id, relation_type="child", note="Auto-linked via sibling", created_by=actor))
                propagated += 1
        elif resolved_type in ("father", "mother", "parent"):
            # Link new parent -> existing siblings
            for item in fam["siblings"]:
                sib = item["person"]
                if sib.id == other.id or _rel_exists(db, other.id, sib.id):
                    continue
                if resolved_type in ("father", "mother"):
                    db.add(PersonRelationship(person_a_id=other.id, person_b_id=sib.id, relation_type=resolved_type, note="Auto-linked via sibling", created_by=actor))
                else:
                    db.add(PersonRelationship(person_a_id=sib.id, person_b_id=other.id, relation_type="child", note="Auto-linked via sibling", created_by=actor))
                propagated += 1
        elif resolved_type == "child":
            # Link existing spouses -> new child
            for item in fam["spouses"]:
                sp = item["person"]
                if sp.id == other.id or _rel_exists(db, sp.id, other.id):
                    continue
                plabel = _parent_label_from_sex(sp.sex)
                if plabel in ("Father", "Mother"):
                    db.add(PersonRelationship(person_a_id=sp.id, person_b_id=other.id, relation_type=plabel.lower(), note="Auto-linked via spouse", created_by=actor))
                else:
                    db.add(PersonRelationship(person_a_id=other.id, person_b_id=sp.id, relation_type="child", note="Auto-linked via spouse", created_by=actor))
                propagated += 1

    db.commit()
    msg = f"Linked {other.name} as {resolved_type}"
    if propagated:
        msg += f" (+{propagated} auto-link{'s' if propagated > 1 else ''})"
    log_audit(db, "edit", f"{msg} for {person.name}")
    return jsonify({"ok": True, "message": msg, "relation_type": resolved_type, "propagated": propagated})


@app.route("/people/<int:person_id>/relative", methods=["POST"])
@login_required
@perm_required("can_edit")
def add_relative(person_id):
    db = get_db()
    person = db.get(Person, person_id)
    other_id = request.form.get("other_id", type=int)
    rel_type = request.form.get("relation_type", "").strip().lower()
    note = request.form.get("note", "").strip()[:255]
    allowed = {"father", "mother", "spouse", "sibling", "child"}
    if not person or not other_id or other_id == person.id or rel_type not in allowed:
        flash("Pick a valid person and relationship type.", "warn")
        return redirect(url_for("person_family", person_id=person_id))

    other = db.get(Person, other_id)
    if not other:
        flash("Selected relative was not found.", "warn")
        return redirect(url_for("person_family", person_id=person_id))

    # Avoid exact duplicates in either direction
    exists = (
        db.query(PersonRelationship)
        .filter(
            or_(
                (PersonRelationship.person_a_id == other.id) & (PersonRelationship.person_b_id == person.id),
                (PersonRelationship.person_a_id == person.id) & (PersonRelationship.person_b_id == other.id),
            )
        )
        .first()
    )
    if exists:
        flash("Those two people are already connected in the family tree.", "warn")
        return redirect(url_for("person_family", person_id=person_id))

    db.add(PersonRelationship(
        person_a_id=other.id,
        person_b_id=person.id,
        relation_type=rel_type,
        note=note,
        created_by=session.get("user_name", "Member"),
    ))
    db.commit()
    log_audit(db, "edit", f"Linked {other.name} as {rel_type} of {person.name}")
    flash(f"Added {other.name} as {rel_type} of {person.name}.", "success")
    return redirect(url_for("person_family", person_id=person_id))



@app.route("/people/<int:person_id>/relatives/bulk", methods=["POST"])
@login_required
@perm_required("can_edit")
def add_relatives_bulk(person_id):
    db = get_db()
    person = db.get(Person, person_id)
    rel_type = request.form.get("relation_type", "").strip().lower()
    note = request.form.get("note", "").strip()[:255]
    raw_ids = request.form.getlist("other_ids")
    allowed = {"father", "mother", "spouse", "sibling", "child"}
    if not person or rel_type not in allowed or not raw_ids:
        flash("Pick a relationship type and at least one person.", "warn")
        return redirect(url_for("person_family", person_id=person_id))

    added = 0
    skipped = 0
    actor = session.get("user_name", "Member")
    for rid in raw_ids:
        try:
            other_id = int(rid)
        except ValueError:
            continue
        if other_id == person.id:
            continue
        other = db.get(Person, other_id)
        if not other:
            continue
        exists = (
            db.query(PersonRelationship)
            .filter(
                or_(
                    (PersonRelationship.person_a_id == other.id) & (PersonRelationship.person_b_id == person.id),
                    (PersonRelationship.person_a_id == person.id) & (PersonRelationship.person_b_id == other.id),
                )
            )
            .first()
        )
        if exists:
            skipped += 1
            continue
        db.add(PersonRelationship(
            person_a_id=other.id,
            person_b_id=person.id,
            relation_type=rel_type,
            note=note,
            created_by=actor,
        ))
        added += 1

    if added:
        db.commit()
        log_audit(db, "edit", f"Bulk linked {added} {rel_type}(s) to {person.name}")
        msg = f"Added {added} {rel_type}(s) to {person.name}."
        if skipped:
            msg += f" ({skipped} already linked)"
        flash(msg, "success")
    else:
        flash("Those people were already linked.", "warn")
    return redirect(url_for("person_family", person_id=person_id))


@app.route("/people/<int:person_id>/relative/<int:rel_id>/remove", methods=["POST"])
@login_required
@perm_required("can_edit")
def remove_relative(person_id, rel_id):
    db = get_db()
    rel = db.get(PersonRelationship, rel_id)
    if rel and (rel.person_a_id == person_id or rel.person_b_id == person_id):
        db.delete(rel)
        db.commit()
        log_audit(db, "edit", f"Removed family link #{rel_id} from person #{person_id}")
        flash("Family link removed.", "info")
    return redirect(url_for("person_family", person_id=person_id))


@app.route("/people/create", methods=["POST"])
@login_required
@perm_required("can_edit")
def create_person():
    db = get_db()
    name = request.form.get("name", "").strip()
    region = request.form.get("region", "").strip()
    tag = request.form.get("tag", "Active").strip()
    summary = request.form.get("summary", "").strip()
    if not name:
        flash("Name is required.", "warn")
        return redirect(url_for("people"))
    next_num = fast_people_count(db) + 1001
    code = f"P-{next_num}"
    while db.query(Person).filter_by(code=code).first():
        next_num += 1
        code = f"P-{next_num}"
    person = Person(code=code, name=name, region=region, tag=tag, summary=summary)
    db.add(person)
    db.commit()
    invalidate_people_count_cache()
    log_audit(db, "edit", f"Created person record {code} ({name})")
    flash(f"Added {name} ({code}).", "success")
    return redirect(url_for("person_profile", person_id=person.id))


@app.route("/people/<int:person_id>/link", methods=["POST"])
@login_required
@perm_required("can_link")
def link_account(person_id):
    db = get_db()
    person = db.get(Person, person_id)
    if not person:
        abort(404)
    platform = request.form.get("platform", "Instagram").strip()
    username = request.form.get("username", "").strip()
    external_id = request.form.get("external_id", "").strip()
    if not username or not external_id:
        flash("Username and permanent external ID are both required.", "warn")
        return redirect(url_for("person_socials", person_id=person.id))
    if not username.startswith("@"):
        username = "@" + username

    account = db.query(ExternalAccount).filter_by(external_id=external_id).first()
    if account:
        if account.current_username != username:
            db.add(UsernameHistory(account_id=account.id, old_username=account.current_username))
            account.current_username = username
        account.last_seen = utcnow()
    else:
        url_guess = f"https://instagram.com/{username.lstrip('@')}" if platform == "Instagram" else ""
        account = ExternalAccount(
            platform=platform,
            external_id=external_id,
            current_username=username,
            profile_url=url_guess,
        )
        db.add(account)
        db.commit()

    exists = db.query(PersonAccount).filter_by(person_id=person.id, account_id=account.id).first()
    if not exists:
        db.add(PersonAccount(person_id=person.id, account_id=account.id, linked_by=session.get("user_name", "Member")))
        db.commit()
        log_audit(db, "edit", f"Linked {platform} {username} ({external_id}) to {person.code}")
        flash(f"Linked {username} to {person.name}.", "success")
    else:
        flash("That account is already linked to this person.", "warn")
    return redirect(url_for("person_socials", person_id=person.id))


@app.route("/people/<int:person_id>/unlink/<int:link_id>", methods=["POST"])
@login_required
@perm_required("can_link")
def unlink_account(person_id, link_id):
    db = get_db()
    link = db.query(PersonAccount).filter_by(id=link_id, person_id=person_id).first()
    if link:
        uname = link.account.current_username
        db.delete(link)
        db.commit()
        log_audit(db, "edit", f"Unlinked {uname} from person #{person_id}")
        flash("Account unlinked.", "info")
    return redirect(url_for("person_socials", person_id=person_id))


# ---------------------------------------------------------------------------
# Routes: Graph Explorer
# ---------------------------------------------------------------------------
@app.route("/graph")
@login_required
@perm_required("can_graph")
def graph():
    db = get_db()
    accounts = db.query(ExternalAccount).order_by(ExternalAccount.current_username).all()
    edges = db.query(AccountRelationship).all()
    return render_template("graph.html", accounts=accounts, edge_count=len(edges))


@app.route("/api/graph")
@login_required
@perm_required("can_graph")
def api_graph():
    db = get_db()
    accounts = db.query(ExternalAccount).all()
    edges = db.query(AccountRelationship).all()
    nodes = [
        {
            "id": a.id,
            "label": a.current_username,
            "platform": a.platform,
            "external_id": a.external_id,
        }
        for a in accounts
    ]
    links = [
        {
            "source": e.source_account_id,
            "target": e.target_account_id,
            "relation": e.relation_type,
        }
        for e in edges
    ]
    return jsonify({"nodes": nodes, "edges": links})


@app.route("/graph/connect", methods=["POST"])
@login_required
@perm_required("can_link")
def graph_connect():
    db = get_db()
    src = request.form.get("source_id", type=int)
    tgt = request.form.get("target_id", type=int)
    rel = request.form.get("relation_type", "follows").strip()
    if src and tgt and src != tgt:
        db.add(AccountRelationship(source_account_id=src, target_account_id=tgt, relation_type=rel))
        db.commit()
        log_audit(db, "edit", f"Connected account #{src} -> #{tgt} ({rel})")
        flash("Connection added to graph.", "success")
    return redirect(url_for("graph"))


# ---------------------------------------------------------------------------
# Routes: Admin Panel (Super Admin Only)
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Helpers: Phone Normalization
# ---------------------------------------------------------------------------
_ADDR_STOP_WORDS = {
    "male", "kaafu", "atoll", "magu", "road", "huv", "flat", "floor",
    "no", "rs", "dhaftharu", "house", "ge", "maldives",
}

def _normalize_house_part(addr):
    s = (addr or "").strip().lower()
    s = s.replace("é", "e").replace("'", "").replace("’", "")
    # Take the house/building part before the first comma or slash
    house = re.split(r"[,/]", s, maxsplit=1)[0].strip()
    # Normalize Maldivian ward prefixes like "m. anfa" -> "m anfa"
    house = re.sub(r"[^a-z0-9]+", " ", house).strip()
    return house

def addresses_match(imported_addr, person_addr):
    a = (imported_addr or "").strip().lower().replace("é", "e").replace("'", "").replace("’", "")
    b = (person_addr or "").strip().lower().replace("é", "e").replace("'", "").replace("’", "")
    if not a or not b:
        return False
    if a == b:
        return True

    ha = _normalize_house_part(a)
    hb = _normalize_house_part(b)
    if not ha or not hb:
        return False

    # Require matching house name (never match on "male" / island / generic words alone)
    if ha == hb:
        # Ensure it's not just a generic word like "male"
        ha_sig = [t for t in ha.split() if len(t) >= 2 and t not in _ADDR_STOP_WORDS]
        return bool(ha_sig)

    # Allow match if full house name without ward prefix matches AND contains a distinctive name/number
    ha_toks = [t for t in ha.split() if len(t) >= 3 and t not in _ADDR_STOP_WORDS]
    hb_toks = [t for t in hb.split() if len(t) >= 3 and t not in _ADDR_STOP_WORDS]
    if not ha_toks or not hb_toks:
        return False
    return ha_toks == hb_toks


def normalize_phone_digits(raw):
    return "".join(ch for ch in str(raw or "") if ch.isdigit())


def normalize_e164_phone(raw):
    """Strip Excel leading apostrophe and formatting, returning e.g. '+9609488300'."""
    s = str(raw or "").strip().lstrip("'").strip()
    if not s:
        return ""
    has_plus = s.startswith("+")
    digits = "".join(ch for ch in s if ch.isdigit())
    return f"+{digits}" if has_plus else digits


def is_valid_phone_with_cc(raw):
    """Require a leading '+' country code and 7-15 digits."""
    norm = normalize_e164_phone(raw)
    return bool(re.match(r"^\+[1-9][0-9]{6,14}$", norm))


# ---------------------------------------------------------------------------
# Routes: Phone Numbers Search (/phones)
# ---------------------------------------------------------------------------
@app.route("/phones")
@login_required
@perm_required("can_phones")
def phones_page():
    db = get_db()
    q = request.args.get("q", "").strip()
    digits = normalize_phone_digits(q)
    verified_cards = []
    pending_cards = []
    unlinked_leads = []

    if q:
        like = f"%{q}%"
        # Search PersonPhone links (both verified and pending)
        pp_filters = [
            PersonPhone.phone_number.ilike(like),
            Person.name.ilike(like),
            Person.id_card.ilike(like),
        ]
        if len(digits) >= 3:
            pp_filters.append(PersonPhone.phone_digits.ilike(f"%{digits}%"))
        rows = (
            db.query(PersonPhone, Person)
            .join(Person, PersonPhone.person_id == Person.id)
            .filter(PersonPhone.status.in_(["verified", "pending"]), or_(*pp_filters))
            .order_by(PersonPhone.status.asc(), Person.name.asc())
            .limit(120)
            .all()
        )
        seen_keys = set()
        for pp, p in rows:
            addr = (p.address or "").strip()
            if not addr:
                parts = [x.strip() for x in [p.house_name, p.island, p.atoll] if x and x.strip()]
                addr = ", ".join(parts)
            card = {
                "person_id": p.id,
                "name": p.name,
                "code": p.code,
                "id_card": p.id_card or "",
                "address": addr,
                "phone": pp.phone_number,
                "label": pp.label or "Mobile",
                "status": pp.status,
                "source": pp.source or "",
                "added_by": pp.added_by or "",
            }
            seen_keys.add((p.id, normalize_phone_digits(pp.phone_number) or pp.phone_number.strip()))
            if pp.status == "verified":
                verified_cards.append(card)
            else:
                pending_cards.append(card)

        # Also check legacy Person.phone column so nothing is missed
        p_filters = [Person.phone.ilike(like), Person.name.ilike(like), Person.id_card.ilike(like)]
        for p in db.query(Person).filter(Person.phone != "", or_(*p_filters)).limit(80).all():
            key = (p.id, normalize_phone_digits(p.phone) or p.phone.strip())
            if key in seen_keys:
                continue
            addr = (p.address or "").strip()
            if not addr:
                parts = [x.strip() for x in [p.house_name, p.island, p.atoll] if x and x.strip()]
                addr = ", ".join(parts)
            verified_cards.append({
                "person_id": p.id,
                "name": p.name,
                "code": p.code,
                "id_card": p.id_card or "",
                "address": addr,
                "phone": p.phone,
                "label": "Primary",
                "status": "verified",
                "source": p.source or "Database",
                "added_by": "Database",
            })

        # Unlinked / imported leads (not yet approved)
        lead_q = db.query(PhoneImportEntry).filter(
            PhoneImportEntry.status.in_(["exact", "needs_search"]),
            or_(PhoneImportEntry.phone.ilike(like), PhoneImportEntry.name.ilike(like)),
        ).limit(40).all()
        for e in lead_q:
            unlinked_leads.append({
                "id": e.id,
                "name": e.name,
                "phone": e.phone,
                "status": e.status,
            })

    total_links = db.query(func.count(PersonPhone.id)).filter_by(status="verified").scalar() or 0
    return render_template(
        "phones.html",
        q=q,
        searched=bool(q),
        verified_cards=verified_cards,
        pending_cards=pending_cards,
        unlinked_leads=unlinked_leads,
        total_links=int(total_links),
    )


@app.route("/api/phones/propose-link", methods=["POST"])
@login_required
@perm_required("can_phones")
def api_phones_propose_link():
    db = get_db()
    user = current_user()
    payload = request.get_json(silent=True) or {}
    person_id = payload.get("person_id")
    phone = normalize_e164_phone(payload.get("phone", ""))[:60]
    label = str(payload.get("label", "Mobile")).strip()[:40] or "Mobile"
    source = str(payload.get("source", "")).strip()[:200]
    if not person_id or not phone:
        return jsonify({"ok": False, "error": "person_id and phone are required"}), 400
    if not is_valid_phone_with_cc(phone):
        return jsonify({"ok": False, "error": "Rejected: phone number must include a country code (e.g. +9609488300)."}), 400
    p = db.get(Person, int(person_id))
    if not p:
        return jsonify({"ok": False, "error": "Person not found"}), 404

    digits = normalize_phone_digits(phone)
    dup = db.query(PersonPhone).filter_by(person_id=p.id, phone_number=phone).first()
    if dup:
        return jsonify({"ok": True, "duplicate": True, "status": dup.status, "person_name": p.name})

    is_sanitizer = bool(user.is_super_admin or user.can_sanitize)
    status = "verified" if is_sanitizer else "pending"
    has_any = db.query(PersonPhone).filter_by(person_id=p.id).first() is not None
    pp = PersonPhone(
        person_id=p.id,
        phone_number=phone,
        phone_digits=digits,
        label=label,
        is_primary=not has_any,
        status=status,
        submitted_by_id=user.id,
        sanitized_by_id=user.id if is_sanitizer else None,
        note="Submitted via Phone Numbers page",
        source=source,
        added_by=user.name or user.username,
    )
    db.add(pp)
    if is_sanitizer and not (p.phone or "").strip():
        p.phone = phone
    db.commit()
    log_audit(db, "edit", f"{'Verified' if is_sanitizer else 'Proposed'} phone link {phone} -> {p.name} ({p.code})")
    return jsonify({"ok": True, "duplicate": False, "status": status, "person_name": p.name})


# ---------------------------------------------------------------------------
# Routes: Sanitization Queue (/sanitization) — can_sanitize + Super Admin
# ---------------------------------------------------------------------------
@app.route("/sanitization")
@login_required
@perm_required("can_sanitize")
def sanitization_page():
    db = get_db()
    tab = request.args.get("tab", "proposed").strip()
    if tab not in ("proposed", "exact", "needs_search", "already_in_db", "merged", "skipped"):
        tab = "proposed"
    q = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int) or 1)
    per_page = 40

    counts = {
        "proposed": db.query(func.count(PersonPhone.id)).filter_by(status="pending").scalar() or 0,
        "exact": db.query(func.count(PhoneImportEntry.id)).filter_by(status="exact").scalar() or 0,
        "needs_search": db.query(func.count(PhoneImportEntry.id)).filter_by(status="needs_search").scalar() or 0,
        "already_in_db": db.query(func.count(PhoneImportEntry.id)).filter_by(status="already_in_db").scalar() or 0,
        "merged": db.query(func.count(PhoneImportEntry.id)).filter_by(status="merged").scalar() or 0,
        "skipped": db.query(func.count(PhoneImportEntry.id)).filter_by(status="skipped").scalar() or 0,
    }

    proposed_items = []
    entries = []
    matches_by_entry = {}
    total_filtered = 0

    if tab == "proposed":
        pq = db.query(PersonPhone, Person).join(Person, PersonPhone.person_id == Person.id).filter(PersonPhone.status == "pending")
        if q:
            like = f"%{q}%"
            pq = pq.filter(or_(PersonPhone.phone_number.ilike(like), Person.name.ilike(like), Person.id_card.ilike(like)))
        total_filtered = pq.count()
        rows = pq.order_by(PersonPhone.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
        for pp, p in rows:
            addr = (p.address or "").strip()
            if not addr:
                parts = [x.strip() for x in [p.house_name, p.island, p.atoll] if x and x.strip()]
                addr = ", ".join(parts)
            proposed_items.append({
                "id": pp.id,
                "phone": pp.phone_number,
                "label": pp.label or "Mobile",
                "added_by": pp.added_by or "Collector",
                "created_at": pp.created_at,
                "person_id": p.id,
                "person_name": p.name,
                "person_code": p.code,
                "person_id_card": p.id_card or "",
                "person_address": addr,
            })
    else:
        query = db.query(PhoneImportEntry).filter_by(status=tab)
        if q:
            like = f"%{q}%"
            query = query.filter(or_(PhoneImportEntry.name.ilike(like), PhoneImportEntry.phone.ilike(like)))
        total_filtered = query.count()
        entries = query.order_by(PhoneImportEntry.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
        if tab == "exact" and entries:
            uniq_names = list({(e.name or "").strip().lower() for e in entries if (e.name or "").strip()})
            if uniq_names:
                people = db.query(Person).filter(func.lower(func.trim(Person.name)).in_(uniq_names)).all()
                by_name = {}
                for p in people:
                    key = (p.name or "").strip().lower()
                    bucket = by_name.setdefault(key, [])
                    if len(bucket) < 8:
                        addr = (p.address or "").strip()
                        if not addr:
                            parts = [x.strip() for x in [p.house_name, p.island, p.atoll] if x and x.strip()]
                            addr = ", ".join(parts)
                        bucket.append({"id": p.id, "code": p.code, "name": p.name, "id_card": p.id_card or "", "address": addr, "phone": p.phone or ""})
                for e in entries:
                    cands = []
                    for c in by_name.get((e.name or "").strip().lower(), []):
                        c_copy = dict(c)
                        c_copy["address_match"] = addresses_match(e.address, c["address"])
                        cands.append(c_copy)
                    cands.sort(key=lambda x: (not x["address_match"], x["name"]))
                    matches_by_entry[e.id] = cands

    return render_template(
        "sanitization.html",
        tab=tab,
        q=q,
        page=page,
        total_filtered=total_filtered,
        total_pages=max(1, (total_filtered + per_page - 1) // per_page),
        counts=counts,
        proposed_items=proposed_items,
        entries=entries,
        matches_by_entry=matches_by_entry,
    )


@app.route("/api/sanitization/proposed/<int:pp_id>/<action>", methods=["POST"])
@login_required
@perm_required("can_sanitize")
def api_sanitization_proposed_action(pp_id, action):
    if action not in ("approve", "reject"):
        return jsonify({"ok": False, "error": "Invalid action"}), 400
    db = get_db()
    user = current_user()
    pp = db.get(PersonPhone, pp_id)
    if not pp:
        return jsonify({"ok": False, "error": "Proposed link not found"}), 404
    p = db.get(Person, pp.person_id)
    pp.status = "verified" if action == "approve" else "rejected"
    pp.sanitized_by_id = user.id
    if action == "approve" and p and not (p.phone or "").strip():
        p.phone = pp.phone_number
    db.commit()
    log_audit(db, "edit", f"{'Approved' if action == 'approve' else 'Rejected'} phone link {pp.phone_number} -> {p.name if p else pp.person_id}")
    return jsonify({"ok": True, "status": pp.status})


@app.route("/api/phones/import", methods=["POST"])
@login_required
@perm_required("can_sanitize")
def api_phones_import():
    try:
        db = get_db()
        payload = request.get_json(silent=True) or {}
        rows = payload.get("rows") or []
        batch_source = str(payload.get("source", "")).strip()[:200]

        import json as _json
        clean_rows = []
        unique_names = set()
        unique_phones = set()
        for r in rows[:500]:
            name = str(r.get("name", "")).strip()[:200]
            phone = normalize_e164_phone(r.get("phone", ""))[:60]
            address = str(r.get("address", "")).strip()
            extra = r.get("extra") if isinstance(r.get("extra"), dict) else {}
            extra_str = _json.dumps(extra, ensure_ascii=False) if extra else ""
            if not name or not phone:
                continue
            clean_rows.append((name, phone, address, extra_str))
            unique_names.add(name.lower())
            unique_phones.add(phone)

        if not clean_rows:
            return jsonify({"added": 0, "skipped_existing": 0})

        existing_entries = {
            ((e.name or "").strip().lower(), (e.phone or "").strip())
            for e in db.query(PhoneImportEntry.name, PhoneImportEntry.phone)
            .filter(PhoneImportEntry.phone.in_(list(unique_phones)))
            .all()
        }

        phone_to_person_id = {}
        for pid, ph in db.query(Person.id, Person.phone).filter(Person.phone.in_(list(unique_phones))).all():
            if ph:
                phone_to_person_id.setdefault(ph.strip(), pid)
        for pid, ph in db.query(PersonPhone.person_id, PersonPhone.phone_number).filter(PersonPhone.phone_number.in_(list(unique_phones))).all():
            if ph:
                phone_to_person_id.setdefault(ph.strip(), pid)

        # Bulk-load full Person rows for exact-name matches so we can auto-merge unique Name + Address matches
        matched_people = (
            db.query(Person)
            .filter(func.lower(func.trim(Person.name)).in_(list(unique_names)))
            .all()
        )
        people_by_name = {}
        matched_pids = []
        for p in matched_people:
            nkey = (p.name or "").strip().lower()
            people_by_name.setdefault(nkey, []).append(p)
            matched_pids.append(p.id)

        pids_with_phone = set()
        if matched_pids:
            for (pid,) in db.query(PersonPhone.person_id).filter(PersonPhone.person_id.in_(matched_pids)).distinct().all():
                pids_with_phone.add(pid)

        user = current_user()
        who = (user.name if user else None) or session.get("user_name") or "User"
        added = 0
        skipped_existing = 0
        auto_merged = 0
        flagged_no_cc = 0
        for name, phone, address, extra_str in clean_rows:
            key = (name.lower(), phone)
            if key in existing_entries:
                skipped_existing += 1
                continue
            existing_entries.add(key)

            if not is_valid_phone_with_cc(phone):
                status = "skipped"
                linked_pid = None
                flagged_no_cc += 1
            elif phone in phone_to_person_id:
                status = "already_in_db"
                linked_pid = phone_to_person_id[phone]
            elif name.lower() in people_by_name:
                candidates = people_by_name[name.lower()]
                addr_hits = []
                if address:
                    for cp in candidates:
                        caddr = (cp.address or "").strip()
                        if not caddr:
                            parts = [x.strip() for x in [cp.house_name, cp.island, cp.atoll] if x and x.strip()]
                            caddr = ", ".join(parts)
                        if addresses_match(address, caddr):
                            addr_hits.append(cp)

                if len(addr_hits) == 1:
                    target = addr_hits[0]
                    status = "merged"
                    linked_pid = target.id
                    has_any = target.id in pids_with_phone
                    pids_with_phone.add(target.id)
                    db.add(PersonPhone(
                        person_id=target.id,
                        phone_number=phone,
                        phone_digits=normalize_phone_digits(phone),
                        label="Mobile",
                        is_primary=not has_any,
                        status="verified",
                        submitted_by_id=user.id if user else None,
                        sanitized_by_id=user.id if user else None,
                        note="Auto-merged (Name + Address match)",
                        source=batch_source,
                        added_by=who,
                    ))
                    if not (target.phone or "").strip():
                        target.phone = phone
                    phone_to_person_id[phone] = target.id
                    auto_merged += 1
                else:
                    status = "exact"
                    linked_pid = None
            else:
                status = "needs_search"
                linked_pid = None

            db.add(PhoneImportEntry(name=name, phone=phone, address=address, extra_data=extra_str, source=batch_source, status=status, linked_person_id=linked_pid, added_by=who))
            added += 1

        if auto_merged:
            log_audit(db, "edit", f"Auto-merged {auto_merged} phone numbers via unique Name + Address match")
        db.commit()
        return jsonify({"added": added, "skipped_existing": skipped_existing, "auto_merged": auto_merged, "flagged_no_cc": flagged_no_cc})
    except Exception as exc:
        import traceback
        traceback.print_exc()
        return jsonify({"error": f"{type(exc).__name__}: {exc}"}), 500


@app.route("/api/phones/search-person")
@login_required
@perm_required("can_phones")
def api_phones_search_person():
    db = get_db()
    q = request.args.get("q", "").strip()
    if len(q) < 2:
        return jsonify({"results": []})
    like = f"%{q}%"
    people = (
        db.query(Person)
        .filter(
            or_(
                Person.name.ilike(like),
                Person.common_name.ilike(like),
                Person.nickname.ilike(like),
                Person.id_card.ilike(like),
                Person.house_name.ilike(like),
                Person.island.ilike(like),
            )
        )
        .limit(15)
        .all()
    )
    out = []
    for p in people:
        addr = (p.address or "").strip()
        if not addr:
            parts = [x.strip() for x in [p.house_name, p.island, p.atoll] if x and x.strip()]
            addr = ", ".join(parts)
        out.append({"id": p.id, "code": p.code, "name": p.name, "id_card": p.id_card or "", "address": addr, "phone": p.phone or ""})
    return jsonify({"results": out})


@app.route("/api/phones/<int:entry_id>/merge", methods=["POST"])
@login_required
@perm_required("can_sanitize")
def api_phones_merge(entry_id):
    db = get_db()
    user = current_user()
    entry = db.get(PhoneImportEntry, entry_id)
    if not entry:
        return jsonify({"ok": False, "error": "Entry not found"}), 404
    payload = request.get_json(silent=True) or {}
    person_id = payload.get("person_id")
    if not person_id:
        return jsonify({"ok": False, "error": "person_id is required"}), 400
    p = db.get(Person, int(person_id))
    if not p:
        return jsonify({"ok": False, "error": "Person not found"}), 404

    existing = db.query(PersonPhone).filter_by(person_id=p.id, phone_number=entry.phone).first()
    duplicate = existing is not None
    if not existing:
        has_any = db.query(PersonPhone).filter_by(person_id=p.id).first() is not None
        db.add(PersonPhone(
            person_id=p.id,
            phone_number=entry.phone,
            phone_digits=normalize_phone_digits(entry.phone),
            label="Mobile",
            is_primary=not has_any,
            status="verified",
            submitted_by_id=user.id,
            sanitized_by_id=user.id,
            note="Merged via Sanitization Queue",
            source=entry.source or "",
            added_by=user.name or "Sanitizer",
        ))
    if not (p.phone or "").strip():
        p.phone = entry.phone

    entry.status = "already_in_db" if duplicate else "merged"
    entry.linked_person_id = p.id
    entry.updated_at = utcnow()
    db.commit()
    log_audit(db, "edit", f"Merged phone {entry.phone} into {p.name} ({p.code})")
    return jsonify({"ok": True, "duplicate": duplicate, "person_name": p.name, "status": entry.status})


@app.route("/api/phones/<int:entry_id>/status", methods=["POST"])
@login_required
@perm_required("can_sanitize")
def api_phones_status(entry_id):
    db = get_db()
    entry = db.get(PhoneImportEntry, entry_id)
    if not entry:
        return jsonify({"ok": False, "error": "Entry not found"}), 404
    payload = request.get_json(silent=True) or {}
    action = str(payload.get("action", "")).strip()
    if action == "skip":
        entry.status = "skipped"
    elif action == "restore":
        has_exact = db.query(Person.id).filter(func.lower(func.trim(Person.name)) == (entry.name or "").strip().lower()).first() is not None
        entry.status = "exact" if has_exact else "needs_search"
        entry.linked_person_id = None
    else:
        return jsonify({"ok": False, "error": "Invalid action"}), 400
    entry.updated_at = utcnow()
    db.commit()
    return jsonify({"ok": True, "status": entry.status})


@app.route("/admin")
@login_required
@super_admin_required
def admin():
    db = get_db()
    tab = request.args.get("tab", "members")
    af = request.args.get("af", "all")
    members = db.query(User).order_by(User.id).all()
    devices = db.query(Device).order_by(Device.status.asc(), Device.created_at.desc()).all()
    logs_q = db.query(AuditLog).order_by(AuditLog.created_at.desc())
    if af != "all":
        logs_q = logs_q.filter_by(category=af)
    logs = logs_q.limit(200).all()
    return render_template("admin.html", tab=tab, af=af, members=members, devices=devices, logs=logs)


def find_person_by_id_card(db, id_card):
    cleaned = (id_card or "").strip()
    if not cleaned:
        return None
    return db.query(Person).filter(func.upper(Person.id_card) == cleaned.upper()).first()


def person_to_profile_dict(db, person):
    perm_addr = (person.address or "").strip()
    if not perm_addr:
        parts = [p.strip() for p in [person.house_name, person.island, person.atoll] if p and p.strip()]
        perm_addr = ", ".join(parts)
    mobile = (person.phone or "").strip()
    if not mobile:
        primary_phone = (
            db.query(PersonPhone)
            .filter_by(person_id=person.id)
            .order_by(PersonPhone.is_primary.desc(), PersonPhone.id.asc())
            .first()
        )
        if primary_phone:
            mobile = (primary_phone.phone_number or "").strip()
    return {
        "id": person.id,
        "code": person.code,
        "name": (person.name or "").strip(),
        "date_of_birth": (person.birthdate or "").strip(),
        "gender": (person.sex or "").strip(),
        "permanent_address": perm_addr,
        "mobile": mobile,
        "id_card": (person.id_card or "").strip(),
    }


def sync_user_to_person(db, user):
    """Ensure a Person record exists for user.id_card and sync provided fields."""
    id_card = (user.id_card or "").strip()
    if not id_card:
        return None
    person = find_person_by_id_card(db, id_card)
    if person:
        changed = False
        if user.name and not (person.name or "").strip():
            person.name = user.name
            changed = True
        if user.date_of_birth and user.date_of_birth != (person.birthdate or "").strip():
            person.birthdate = user.date_of_birth
            changed = True
        if user.gender and user.gender != (person.sex or "").strip():
            person.sex = user.gender
            changed = True
        if user.permanent_address and user.permanent_address != (person.address or "").strip():
            person.address = user.permanent_address
            changed = True
        if user.mobile and not (person.phone or "").strip():
            person.phone = user.mobile
            changed = True
        return "updated" if changed else "matched"

    next_num = fast_people_count(db) + 1001
    code = f"P-{next_num}"
    while db.query(Person).filter_by(code=code).first():
        next_num += 1
        code = f"P-{next_num}"
    person = Person(
        code=code,
        name=user.name or id_card,
        id_card=id_card,
        birthdate=user.date_of_birth or "",
        sex=user.gender or "",
        address=user.permanent_address or "",
        phone=user.mobile or "",
        tag="Active",
        status="verified",
    )
    db.add(person)
    invalidate_people_count_cache()
    return "created"


@app.route("/api/admin/person-by-id-card")
@login_required
@super_admin_required
def api_admin_person_by_id_card():
    db = get_db()
    id_card = request.args.get("id_card", "").strip()
    if not id_card:
        return jsonify({"found": False})
    person = find_person_by_id_card(db, id_card)
    if not person:
        return jsonify({"found": False})
    return jsonify({"found": True, "person": person_to_profile_dict(db, person)})


@app.route("/admin/members/create", methods=["POST"])
@login_required
@super_admin_required
def admin_create_member():
    db = get_db()
    id_card = request.form.get("id_card", "").strip()[:60]
    person = find_person_by_id_card(db, id_card) if id_card else None
    pdata = person_to_profile_dict(db, person) if person else {}

    name = request.form.get("name", "").strip()[:120] or pdata.get("name", "")
    username = request.form.get("username", "").strip().lower()[:120]
    if not name or not username:
        flash("Full name and username are required (or enter an existing ID Card number).", "warn")
        return redirect(url_for("admin", tab="members"))
    if db.query(User).filter_by(username=username).first():
        flash("A member with that username already exists.", "warn")
        return redirect(url_for("admin", tab="members"))

    temp_pw = generate_temp_password()
    m = User(
        name=name,
        username=username,
        password_hash=generate_password_hash(temp_pw),
        is_super_admin=False,
        must_change_password=True,
        can_search=True,
        can_graph=True,
        id_card=id_card or pdata.get("id_card", ""),
        date_of_birth=request.form.get("date_of_birth", "").strip()[:40] or pdata.get("date_of_birth", ""),
        gender=request.form.get("gender", "").strip()[:30] or pdata.get("gender", ""),
        blood_group=request.form.get("blood_group", "").strip()[:16],
        permanent_address=request.form.get("permanent_address", "").strip() or pdata.get("permanent_address", ""),
        present_address=request.form.get("present_address", "").strip(),
        email=request.form.get("email", "").strip()[:160],
        mobile=request.form.get("mobile", "").strip()[:60] or pdata.get("mobile", ""),
        phone=request.form.get("phone", "").strip()[:60],
        account_number=request.form.get("account_number", "").strip()[:60],
        license_number=request.form.get("license_number", "").strip()[:60],
        license_categories=request.form.get("license_categories", "").strip()[:120],
    )
    db.add(m)
    sync_status = sync_user_to_person(db, m)
    db.commit()

    sync_note = ""
    if sync_status == "created":
        sync_note = " New profile created in People database."
    elif sync_status == "updated":
        sync_note = " Linked People profile updated."
    elif sync_status == "matched":
        sync_note = " Auto-filled from existing People profile."

    log_audit(db, "admin", f"Created member account {name} ({username})")
    flash(f"Created {name}! Temporary password (share privately): {temp_pw}.{sync_note}", "success")
    return redirect(url_for("admin", tab="members"))


@app.route("/admin/members/<int:user_id>/edit", methods=["POST"])
@login_required
@super_admin_required
def admin_edit_member(user_id):
    db = get_db()
    m = db.get(User, user_id)
    if not m:
        abort(404)

    new_name = request.form.get("name", "").strip()[:120]
    new_username = request.form.get("username", "").strip().lower()[:120]
    if not new_name or not new_username:
        flash("Full name and username are required.", "warn")
        return redirect(url_for("admin", tab="members"))

    conflict = db.query(User).filter(User.username == new_username, User.id != m.id).first()
    if conflict:
        flash("That username is already taken by another member.", "warn")
        return redirect(url_for("admin", tab="members"))

    m.name = new_name
    m.username = new_username
    m.id_card = request.form.get("id_card", "").strip()[:60]
    m.date_of_birth = request.form.get("date_of_birth", "").strip()[:40]
    m.gender = request.form.get("gender", "").strip()[:30]
    m.blood_group = request.form.get("blood_group", "").strip()[:16]
    m.permanent_address = request.form.get("permanent_address", "").strip()
    m.present_address = request.form.get("present_address", "").strip()
    m.email = request.form.get("email", "").strip()[:160]
    m.mobile = request.form.get("mobile", "").strip()[:60]
    m.phone = request.form.get("phone", "").strip()[:60]
    m.account_number = request.form.get("account_number", "").strip()[:60]
    m.license_number = request.form.get("license_number", "").strip()[:60]
    m.license_categories = request.form.get("license_categories", "").strip()[:120]
    m.show_stat_collection = request.form.get("show_stat_collection") == "1"
    m.show_stat_sanitized = request.form.get("show_stat_sanitized") == "1"
    m.show_stat_pending = request.form.get("show_stat_pending") == "1"

    def _parse_int(val):
        try:
            return max(0, int((val or "").strip()))
        except ValueError:
            return 0

    m.stat_collection = _parse_int(request.form.get("stat_collection"))
    m.stat_sanitized = _parse_int(request.form.get("stat_sanitized"))
    m.stat_pending = _parse_int(request.form.get("stat_pending"))

    sync_status = sync_user_to_person(db, m)
    db.commit()

    if session.get("user_id") == m.id:
        session["user_name"] = m.name

    sync_note = ""
    if sync_status == "created":
        sync_note = " New profile created in People database."
    elif sync_status == "updated":
        sync_note = " Linked People profile updated."

    log_audit(db, "admin", f"Updated profile details for {m.name} (@{m.username})")
    flash(f"Updated profile for {m.name}.{sync_note}", "success")
    return redirect(url_for("admin", tab="members"))


@app.route("/admin/members/<int:user_id>/toggle/<perm>", methods=["POST"])
@login_required
@super_admin_required
def admin_toggle_perm(user_id, perm):
    if perm not in {"can_search", "can_edit", "can_link", "can_graph", "can_export", "can_phones", "can_sanitize"}:
        abort(400)
    db = get_db()
    m = db.get(User, user_id)
    if not m or m.is_super_admin:
        abort(404)
    setattr(m, perm, not getattr(m, perm))
    db.commit()
    log_audit(db, "admin", f"Toggled {perm} to {getattr(m, perm)} for {m.name}")
    return redirect(url_for("admin", tab="members"))


@app.route("/admin/members/<int:user_id>/reset-password", methods=["POST"])
@login_required
@super_admin_required
def admin_reset_password(user_id):
    db = get_db()
    m = db.get(User, user_id)
    if not m:
        abort(404)
    temp_pw = generate_temp_password()
    m.password_hash = generate_password_hash(temp_pw)
    m.must_change_password = True
    db.commit()
    log_audit(db, "admin", f"Reset password for {m.name}")
    flash(f"New temporary password for {m.name}: {temp_pw}", "success")
    return redirect(url_for("admin", tab="members"))


@app.route("/admin/devices/<int:device_id>/<action>", methods=["POST"])
@login_required
@super_admin_required
def admin_device_action(device_id, action):
    if action not in ("approved", "rejected"):
        abort(400)
    db = get_db()
    d = db.get(Device, device_id)
    if d:
        d.status = action
        d.reviewed_at = utcnow()
        db.commit()
        log_audit(db, "device", f"{action.title()} device '{d.device_label}' for {d.user.name}")
        flash(f"Device {action}.", "success")
    return redirect(url_for("admin", tab="devices"))




@app.route("/api/admin/phone-import/match", methods=["POST"])
@login_required
@super_admin_required
def api_admin_phone_import_match():
    try:
        db = get_db()
        payload = request.get_json(silent=True) or {}
        rows = payload.get("rows") or []

        clean_rows = []
        unique_names = set()
        for r in rows[:200]:
            name = str(r.get("name", "")).strip()
            phone = str(r.get("phone", "")).strip()
            if not name or not phone:
                continue
            clean_rows.append((name, phone))
            unique_names.add(name.lower())

        if not clean_rows:
            return jsonify({"results": []})

        # Single bulk query for all names in the batch (avoids N+1 timeouts on 270k+ rows)
        all_matches = (
            db.query(Person)
            .filter(func.lower(func.trim(Person.name)).in_(list(unique_names)))
            .all()
        )
        by_name = {}
        matched_ids = []
        for p in all_matches:
            key = (p.name or "").strip().lower()
            bucket = by_name.setdefault(key, [])
            if len(bucket) < 10:
                bucket.append(p)
                matched_ids.append(p.id)

        # Single bulk query for existing phones on all matched people
        phones_by_person = {}
        if matched_ids:
            for ph in db.query(PersonPhone).filter(PersonPhone.person_id.in_(matched_ids)).all():
                phones_by_person.setdefault(ph.person_id, set()).add((ph.phone_number or "").strip())

        results = []
        for name, phone in clean_rows:
            match_list = []
            for p in by_name.get(name.lower(), []):
                addr = (p.address or "").strip()
                if not addr:
                    parts = [x.strip() for x in [p.house_name, p.island, p.atoll] if x and x.strip()]
                    addr = ", ".join(parts)
                existing_phones = set(phones_by_person.get(p.id, set()))
                if (p.phone or "").strip():
                    existing_phones.add((p.phone or "").strip())
                match_list.append({
                    "id": p.id,
                    "code": p.code,
                    "name": p.name,
                    "id_card": p.id_card or "",
                    "address": addr,
                    "phone": p.phone or "",
                    "already_has_phone": phone in existing_phones,
                })
            results.append({"name": name, "phone": phone, "matches": match_list})

        return jsonify({"results": results})
    except Exception as exc:
        import traceback
        traceback.print_exc()
        return jsonify({"error": f"{type(exc).__name__}: {exc}"}), 500


@app.route("/api/admin/phone-import/search")
@login_required
@super_admin_required
def api_admin_phone_import_search():
    db = get_db()
    q = request.args.get("q", "").strip()
    if len(q) < 2:
        return jsonify({"results": []})
    like = f"%{q}%"
    people = (
        db.query(Person)
        .filter(
            or_(
                Person.name.ilike(like),
                Person.common_name.ilike(like),
                Person.nickname.ilike(like),
                Person.id_card.ilike(like),
                Person.house_name.ilike(like),
                Person.island.ilike(like),
            )
        )
        .limit(15)
        .all()
    )
    out = []
    for p in people:
        addr = (p.address or "").strip()
        if not addr:
            parts = [x.strip() for x in [p.house_name, p.island, p.atoll] if x and x.strip()]
            addr = ", ".join(parts)
        out.append({
            "id": p.id,
            "code": p.code,
            "name": p.name,
            "id_card": p.id_card or "",
            "address": addr,
            "phone": p.phone or "",
        })
    return jsonify({"results": out})


@app.route("/api/admin/phone-import/merge", methods=["POST"])
@login_required
@super_admin_required
def api_admin_phone_import_merge():
    db = get_db()
    payload = request.get_json(silent=True) or {}
    person_id = payload.get("person_id")
    phone = str(payload.get("phone", "")).strip()[:60]
    label = str(payload.get("label", "Mobile")).strip()[:40] or "Mobile"
    if not person_id or not phone:
        return jsonify({"ok": False, "error": "person_id and phone are required"}), 400

    p = db.get(Person, int(person_id))
    if not p:
        return jsonify({"ok": False, "error": "Person not found"}), 404

    existing = (
        db.query(PersonPhone)
        .filter_by(person_id=p.id, phone_number=phone)
        .first()
    )
    if existing:
        return jsonify({"ok": True, "duplicate": True, "person_name": p.name})

    has_any = db.query(PersonPhone).filter_by(person_id=p.id).first() is not None
    pp = PersonPhone(
        person_id=p.id,
        phone_number=phone,
        label=label,
        is_primary=not has_any,
        note="Merged via Phone Sheet Import",
        added_by=session.get("user_name") or "Super Admin",
    )
    db.add(pp)
    if not (p.phone or "").strip():
        p.phone = phone
    db.commit()
    log_audit(db, "edit", f"Merged phone {phone} into {p.name} ({p.code})")
    return jsonify({"ok": True, "duplicate": False, "person_name": p.name})


@app.route("/admin/import-batch", methods=["POST"])
@login_required
@super_admin_required
def admin_import_batch():
    """Insert a small batch of CSV rows using low-memory bulk insert (safe for 512MB RAM)."""
    payload = request.get_json(silent=True) or {}
    rows = payload.get("rows") or []
    if not rows:
        return jsonify({"ok": True, "inserted": 0})

    def cv(val, maxlen=None):
        s = str(val or "").replace("\r", " ").replace("\n", " ").strip()
        return s[:maxlen] if maxlen else s

    tuples = []
    for r in rows:
        raw_id = cv(r.get("id"))
        if not raw_id:
            continue
        code_val = f"CSV-{raw_id}"[:32]
        name = cv(r.get("name"), 180) or cv(r.get("common_name"), 180) or code_val
        atoll = cv(r.get("atoll"), 100)
        island = cv(r.get("island"), 140)
        region = " · ".join(x for x in [atoll, island] if x)[:140]
        notes = cv(r.get("notes"))
        src = cv(r.get("source"), 140)
        tuples.append((
            code_val, name, cv(r.get("nickname"), 140), cv(r.get("common_name"), 180),
            cv(r.get("birthdate"), 60), cv(r.get("id_card"), 80), cv(r.get("phone"), 120),
            cv(r.get("workplace"), 200), cv(r.get("address")), cv(r.get("father"), 180),
            cv(r.get("mother"), 180), notes, cv(r.get("sex"), 40), cv(r.get("house_name"), 180),
            island, src, atoll, cv(r.get("district"), 140), region,
            src[:60] or "Imported", "verified", notes,
        ))

    if not tuples:
        return jsonify({"ok": True, "inserted": 0})

    is_sqlite = raw_db_url.startswith("sqlite")
    raw_conn = engine.raw_connection()
    try:
        cur = raw_conn.cursor()
        if is_sqlite:
            cur.executemany(
                """INSERT OR IGNORE INTO persons
                   (code, name, nickname, common_name, birthdate, id_card, phone, workplace,
                    address, father, mother, notes, sex, house_name, island, source, atoll,
                    district, region, tag, status, summary)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                tuples,
            )
        else:
            from psycopg2.extras import execute_values
            execute_values(
                cur,
                """INSERT INTO persons
                   (code, name, nickname, common_name, birthdate, id_card, phone, workplace,
                    address, father, mother, notes, sex, house_name, island, source, atoll,
                    district, region, tag, status, summary)
                   VALUES %s
                   ON CONFLICT (code) DO NOTHING""",
                tuples,
                page_size=250,
            )
        raw_conn.commit()
        cur.close()
    finally:
        raw_conn.close()

    return jsonify({"ok": True, "inserted": len(tuples)})


@app.route("/admin/import-done", methods=["POST"])
@login_required
@super_admin_required
def admin_import_done():
    payload = request.get_json(silent=True) or {}
    total = int(payload.get("total") or 0)
    log_audit(get_db(), "admin", f"Completed browser CSV import ({total:,} rows processed)")
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8765)), debug=True)
