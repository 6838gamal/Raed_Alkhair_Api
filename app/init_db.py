"""Create all required tables if they don't exist. Safe to run on every startup."""
from app.db import get_conn
import bcrypt as _bcrypt


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS branches (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS categories (
    id SERIAL PRIMARY KEY,
    branch_id INTEGER REFERENCES branches(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    subtitle TEXT,
    image_path TEXT
);

CREATE TABLE IF NOT EXISTS products (
    id SERIAL PRIMARY KEY,
    category_id INTEGER REFERENCES categories(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    price_member NUMERIC(10, 3),
    price_non_member NUMERIC(10, 3),
    pv_value INTEGER DEFAULT 0,
    image_path TEXT,
    is_available BOOLEAN DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS members (
    id SERIAL PRIMARY KEY,
    member_number VARCHAR(50) NOT NULL UNIQUE,
    full_name VARCHAR(255) NOT NULL,
    phone VARCHAR(50) NOT NULL,
    address TEXT,
    preferred_branch_id INTEGER REFERENCES branches(id) ON DELETE SET NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS orders (
    id SERIAL PRIMARY KEY,
    member_id INTEGER REFERENCES members(id) ON DELETE SET NULL,
    branch_name VARCHAR(255),
    total_pv INTEGER DEFAULT 0,
    total_price NUMERIC(10, 3),
    delivery_fee NUMERIC(10, 3) DEFAULT 0,
    payment_method VARCHAR(50),
    order_status VARCHAR(50) DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS order_items (
    id SERIAL PRIMARY KEY,
    order_id INTEGER REFERENCES orders(id) ON DELETE CASCADE,
    product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
    quantity INTEGER NOT NULL,
    price_at_purchase NUMERIC(10, 3),
    pv_at_purchase INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS admins (
    id SERIAL PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""


SEED_BRANCHES = [
    ("اونلاين النجف",),
    ("فرع بغداد",),
    ("فرع البصرة",),
    ("فرع كربلاء",),
]

SEED_CATEGORIES = [
    (1, "العناية بالبشرة", "يتم التوصيل خلال 72 ساعة", None),
    (1, "العناية بالشعر", "منتجات طبيعية", None),
    (1, "المكملات الغذائية", "صحة وعافية", None),
    (1, "العطور", "روائح فاخرة", None),
    (1, "العناية بالجسم", "نعومة وانتعاش", None),
]

SEED_PRODUCTS = [
    (1, "كريم شجرة الشاي", "كريم مرطب طبيعي للبشرة الحساسة", 12.500, 15.000, 5, None, True),
    (1, "غسول الوجه بالألوفيرا", "ينظف بعمق ويرطب البشرة", 8.000, 10.000, 3, None, True),
    (2, "شامبو الأرغان", "يغذي الشعر ويمنحه لمعاناً", 14.000, 17.000, 6, None, True),
    (2, "بلسم زيت جوز الهند", "يقوي الشعر ويمنع التقصف", 11.000, 13.500, 4, None, True),
    (3, "فيتامين سي 1000", "يدعم المناعة الطبيعية", 18.000, 22.000, 8, None, True),
    (3, "أوميغا 3", "لصحة القلب والدماغ", 25.000, 30.000, 12, None, True),
    (4, "عطر العود الملكي", "عطر شرقي فاخر", 45.000, 55.000, 20, None, True),
    (5, "لوشن الجسم بالشيا", "ترطيب عميق ودائم", 9.500, 12.000, 4, None, True),
]


def init_db() -> None:
    """Create tables if missing and seed minimum data on a fresh database."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(SCHEMA_SQL)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM branches")
            if cur.fetchone()["c"] == 0:
                for row in SEED_BRANCHES:
                    cur.execute("INSERT INTO branches (name) VALUES (%s)", row)

            cur.execute("SELECT COUNT(*) AS c FROM categories")
            if cur.fetchone()["c"] == 0:
                for row in SEED_CATEGORIES:
                    cur.execute(
                        "INSERT INTO categories (branch_id, title, subtitle, image_path) VALUES (%s,%s,%s,%s)",
                        row,
                    )

            cur.execute("SELECT COUNT(*) AS c FROM products")
            if cur.fetchone()["c"] == 0:
                for row in SEED_PRODUCTS:
                    cur.execute(
                        "INSERT INTO products (category_id, name, description, price_member, price_non_member, pv_value, image_path, is_available) "
                        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                        row,
                    )

            cur.execute("SELECT COUNT(*) AS c FROM admins")
            if cur.fetchone()["c"] == 0:
                pw_hash = _bcrypt.hashpw(b"admin", _bcrypt.gensalt()).decode("utf-8")
                cur.execute(
                    "INSERT INTO admins (username, password_hash) VALUES (%s, %s)",
                    ("admin", pw_hash),
                )
