import os
import json
from decimal import Decimal
from typing import Optional

from fastapi import FastAPI, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
import bcrypt as _bcrypt


class bcrypt:
    @staticmethod
    def hash(password: str) -> str:
        return _bcrypt.hashpw(password.encode("utf-8")[:72], _bcrypt.gensalt()).decode("utf-8")

    @staticmethod
    def verify(password: str, hashed: str) -> bool:
        try:
            return _bcrypt.checkpw(password.encode("utf-8")[:72], hashed.encode("utf-8"))
        except Exception:
            return False

from app.db import query_all, query_one, get_conn
from app.init_db import init_db

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    init_db()
except Exception as e:
    print(f"[init_db] WARNING: {e}")

app = FastAPI(title="متجر الفروع")

@app.on_event("startup")
def _startup_init_db():
    try:
        init_db()
    except Exception as e:
        print(f"[init_db startup] WARNING: {e}")

app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ.get("SESSION_SECRET", "dev-secret-change-me"),
    same_site="lax",
)
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))


def get_current_member(request: Request):
    member_id = request.session.get("member_id")
    if not member_id:
        return None
    return query_one(
        "SELECT m.*, b.name AS preferred_branch_name FROM members m "
        "LEFT JOIN branches b ON b.id = m.preferred_branch_id WHERE m.id = %s",
        (member_id,),
    )


def require_member(request: Request):
    member = get_current_member(request)
    if not member:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return member


def get_current_admin(request: Request):
    admin_id = request.session.get("admin_id")
    if not admin_id:
        return None
    return query_one("SELECT id, username FROM admins WHERE id = %s", (admin_id,))


def require_admin(request: Request):
    admin = get_current_admin(request)
    if not admin:
        return None
    return admin


# ---------- Auth ----------

@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    if request.session.get("member_id"):
        return RedirectResponse("/branches", status_code=303)
    return RedirectResponse("/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(
        request, "login.html",
        {"error": request.session.pop("login_error", None)},
    )


@app.post("/login")
def login_submit(request: Request, member_number: str = Form(...), password: str = Form(...)):
    member = query_one("SELECT * FROM members WHERE member_number = %s", (member_number.strip(),))
    if not member or not bcrypt.verify(password, member["password_hash"]):
        request.session["login_error"] = "رقم العضوية أو كلمة المرور غير صحيحة"
        return RedirectResponse("/login", status_code=303)
    request.session["member_id"] = member["id"]
    return RedirectResponse("/branches", status_code=303)


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    branches = query_all("SELECT id, name FROM branches WHERE is_active = TRUE ORDER BY id")
    return templates.TemplateResponse(
        request, "register.html",
        {
            "branches": branches,
            "error": request.session.pop("register_error", None),
        },
    )


@app.post("/register")
def register_submit(
    request: Request,
    member_number: str = Form(...),
    full_name: str = Form(...),
    phone: str = Form(...),
    address: str = Form(""),
    preferred_branch_id: int = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
):
    if password != confirm_password:
        request.session["register_error"] = "كلمتا المرور غير متطابقتين"
        return RedirectResponse("/register", status_code=303)
    if len(password) < 4:
        request.session["register_error"] = "كلمة المرور يجب أن تكون 4 أحرف على الأقل"
        return RedirectResponse("/register", status_code=303)

    existing = query_one("SELECT id FROM members WHERE member_number = %s", (member_number.strip(),))
    if existing:
        request.session["register_error"] = "رقم العضوية مسجل مسبقاً"
        return RedirectResponse("/register", status_code=303)

    pw_hash = bcrypt.hash(password)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO members (member_number, full_name, phone, address, preferred_branch_id, password_hash) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                (member_number.strip(), full_name.strip(), phone.strip(), address.strip(), preferred_branch_id, pw_hash),
            )
            new_id = cur.fetchone()["id"]
    request.session["member_id"] = new_id
    return RedirectResponse("/branches", status_code=303)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ---------- Branches / Profile ----------

@app.get("/branches", response_class=HTMLResponse)
def branches_page(request: Request):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    branches = query_all("SELECT * FROM branches WHERE is_active = TRUE ORDER BY id")
    return templates.TemplateResponse(
        request, "branches.html",
        {"member": member, "branches": branches},
    )


@app.get("/profile", response_class=HTMLResponse)
def profile_page(request: Request):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    branches = query_all("SELECT id, name FROM branches WHERE is_active = TRUE ORDER BY id")
    orders = query_all(
        "SELECT id, branch_name, total_price, total_pv, payment_method, order_status, created_at "
        "FROM orders WHERE member_id = %s ORDER BY created_at DESC LIMIT 20",
        (member["id"],),
    )
    return templates.TemplateResponse(
        request, "profile.html",
        {
            "member": member,
            "branches": branches,
            "orders": orders,
            "saved": request.session.pop("profile_saved", False),
        },
    )


@app.post("/profile")
def profile_update(
    request: Request,
    full_name: str = Form(...),
    phone: str = Form(...),
    address: str = Form(""),
    preferred_branch_id: int = Form(...),
):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE members SET full_name=%s, phone=%s, address=%s, preferred_branch_id=%s WHERE id=%s",
                (full_name.strip(), phone.strip(), address.strip(), preferred_branch_id, member["id"]),
            )
    request.session["profile_saved"] = True
    return RedirectResponse("/profile", status_code=303)


# ---------- Categories / Products ----------

@app.get("/branches/{branch_id}/categories", response_class=HTMLResponse)
def categories_page(request: Request, branch_id: int):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    branch = query_one("SELECT * FROM branches WHERE id = %s", (branch_id,))
    if not branch:
        raise HTTPException(404, "الفرع غير موجود")
    categories = query_all(
        "SELECT * FROM categories WHERE branch_id = %s ORDER BY id", (branch_id,)
    )
    return templates.TemplateResponse(
        request, "categories.html",
        {"member": member, "branch": branch, "categories": categories},
    )


@app.get("/categories/{category_id}/products", response_class=HTMLResponse)
def products_page(request: Request, category_id: int):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    category = query_one(
        "SELECT c.*, b.name AS branch_name, b.id AS branch_id "
        "FROM categories c JOIN branches b ON b.id = c.branch_id WHERE c.id = %s",
        (category_id,),
    )
    if not category:
        raise HTTPException(404, "الصنف غير موجود")
    products = query_all(
        "SELECT * FROM products WHERE category_id = %s AND is_available = TRUE ORDER BY id",
        (category_id,),
    )
    return templates.TemplateResponse(
        request, "products.html",
        {"member": member, "category": category, "products": products},
    )


@app.get("/products/{product_id}", response_class=HTMLResponse)
def product_detail(request: Request, product_id: int):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    product = query_one(
        "SELECT p.*, c.title AS category_title, c.id AS category_id, b.name AS branch_name, b.id AS branch_id "
        "FROM products p JOIN categories c ON c.id = p.category_id "
        "JOIN branches b ON b.id = c.branch_id WHERE p.id = %s",
        (product_id,),
    )
    if not product:
        raise HTTPException(404, "المنتج غير موجود")
    return templates.TemplateResponse(
        request, "product_detail.html",
        {"member": member, "product": product},
    )


# ---------- Cart (session-based) ----------

def _get_cart(request: Request) -> dict:
    return request.session.setdefault("cart", {})


@app.post("/cart/add")
def cart_add(request: Request, product_id: int = Form(...), quantity: int = Form(1)):
    if not request.session.get("member_id"):
        return RedirectResponse("/login", status_code=303)
    if quantity < 1:
        quantity = 1
    cart = _get_cart(request)
    key = str(product_id)
    cart[key] = cart.get(key, 0) + quantity
    request.session["cart"] = cart
    product = query_one(
        "SELECT c.id AS category_id FROM products p JOIN categories c ON c.id = p.category_id WHERE p.id = %s",
        (product_id,),
    )
    if product:
        return RedirectResponse(f"/categories/{product['category_id']}/products", status_code=303)
    return RedirectResponse("/cart", status_code=303)


@app.post("/cart/update")
def cart_update(request: Request, product_id: int = Form(...), quantity: int = Form(...)):
    cart = _get_cart(request)
    key = str(product_id)
    if quantity <= 0:
        cart.pop(key, None)
    else:
        cart[key] = quantity
    request.session["cart"] = cart
    return RedirectResponse("/cart", status_code=303)


@app.post("/cart/remove")
def cart_remove(request: Request, product_id: int = Form(...)):
    cart = _get_cart(request)
    cart.pop(str(product_id), None)
    request.session["cart"] = cart
    return RedirectResponse("/cart", status_code=303)


def _cart_details(request: Request, member: dict):
    cart = _get_cart(request)
    if not cart:
        return [], Decimal("0"), 0
    ids = [int(k) for k in cart.keys()]
    placeholders = ",".join(["%s"] * len(ids))
    rows = query_all(
        f"SELECT p.*, c.id AS category_id, b.name AS branch_name "
        f"FROM products p JOIN categories c ON c.id = p.category_id "
        f"JOIN branches b ON b.id = c.branch_id "
        f"WHERE p.id IN ({placeholders})",
        tuple(ids),
    )
    items = []
    total_price = Decimal("0")
    total_pv = 0
    for row in rows:
        qty = cart[str(row["id"])]
        unit_price = row["price_member"] if member else row["price_non_member"]
        line_total = unit_price * qty
        total_price += line_total
        total_pv += (row["pv_value"] or 0) * qty
        items.append({
            "product": row,
            "quantity": qty,
            "unit_price": unit_price,
            "line_total": line_total,
        })
    return items, total_price, total_pv


@app.get("/cart", response_class=HTMLResponse)
def cart_page(request: Request):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    items, total_price, total_pv = _cart_details(request, member)
    return templates.TemplateResponse(
        request, "cart.html",
        {"member": member, "items": items,
         "total_price": total_price, "total_pv": total_pv},
    )


@app.get("/checkout", response_class=HTMLResponse)
def checkout_page(request: Request):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    items, total_price, total_pv = _cart_details(request, member)
    if not items:
        return RedirectResponse("/cart", status_code=303)
    return templates.TemplateResponse(
        request, "checkout.html",
        {"member": member, "items": items,
         "total_price": total_price, "total_pv": total_pv},
    )


@app.post("/checkout")
def checkout_submit(
    request: Request,
    payment_method: str = Form(...),
    delivery_fee: Decimal = Form(Decimal("0")),
):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    items, total_price, total_pv = _cart_details(request, member)
    if not items:
        return RedirectResponse("/cart", status_code=303)

    branch_name = items[0]["product"]["branch_name"]
    grand_total = total_price + (delivery_fee or Decimal("0"))

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO orders (member_id, branch_name, total_pv, total_price, delivery_fee, payment_method, order_status) "
                "VALUES (%s, %s, %s, %s, %s, %s, 'pending') RETURNING id",
                (member["id"], branch_name, total_pv, grand_total, delivery_fee or 0, payment_method),
            )
            order_id = cur.fetchone()["id"]
            for it in items:
                cur.execute(
                    "INSERT INTO order_items (order_id, product_id, quantity, price_at_purchase, pv_at_purchase) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (order_id, it["product"]["id"], it["quantity"], it["unit_price"], it["product"]["pv_value"] or 0),
                )
    request.session["cart"] = {}
    return RedirectResponse(f"/orders/{order_id}/success", status_code=303)


@app.get("/orders/{order_id}/success", response_class=HTMLResponse)
def order_success(request: Request, order_id: int):
    member = get_current_member(request)
    if not member:
        return RedirectResponse("/login", status_code=303)
    order = query_one(
        "SELECT * FROM orders WHERE id = %s AND member_id = %s",
        (order_id, member["id"]),
    )
    if not order:
        raise HTTPException(404, "الطلب غير موجود")
    items = query_all(
        "SELECT oi.*, p.name AS product_name FROM order_items oi "
        "JOIN products p ON p.id = oi.product_id WHERE order_id = %s",
        (order_id,),
    )
    return templates.TemplateResponse(
        request, "order_success.html",
        {"member": member, "order": order, "items": items},
    )


# ---------- JSON API (bonus) ----------

@app.get("/api/branches")
def api_branches():
    return query_all("SELECT * FROM branches WHERE is_active = TRUE ORDER BY id")


@app.get("/api/branches/{branch_id}/categories")
def api_categories(branch_id: int):
    return query_all("SELECT * FROM categories WHERE branch_id = %s ORDER BY id", (branch_id,))


@app.get("/api/categories/{category_id}/products")
def api_products(category_id: int):
    rows = query_all(
        "SELECT * FROM products WHERE category_id = %s AND is_available = TRUE ORDER BY id",
        (category_id,),
    )
    return JSONResponse(json.loads(json.dumps(rows, default=str)))


# ==================== ADMIN PANEL ====================

@app.get("/admin/login", response_class=HTMLResponse)
def admin_login_page(request: Request):
    return templates.TemplateResponse(
        request, "admin/login.html",
        {"error": request.session.pop("admin_login_error", None)},
    )


@app.post("/admin/login")
def admin_login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    admin = query_one("SELECT * FROM admins WHERE username = %s", (username.strip(),))
    if not admin or not bcrypt.verify(password, admin["password_hash"]):
        request.session["admin_login_error"] = "اسم المستخدم أو كلمة المرور غير صحيحة"
        return RedirectResponse("/admin/login", status_code=303)
    request.session["admin_id"] = admin["id"]
    return RedirectResponse("/admin", status_code=303)


@app.get("/admin/logout")
def admin_logout(request: Request):
    request.session.pop("admin_id", None)
    return RedirectResponse("/admin/login", status_code=303)


def _admin_or_redirect(request: Request):
    admin = get_current_admin(request)
    if not admin:
        return None, RedirectResponse("/admin/login", status_code=303)
    return admin, None


@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard(request: Request):
    admin, redir = _admin_or_redirect(request)
    if redir:
        return redir
    counts = {
        "branches": query_one("SELECT COUNT(*) AS c FROM branches")["c"],
        "categories": query_one("SELECT COUNT(*) AS c FROM categories")["c"],
        "products": query_one("SELECT COUNT(*) AS c FROM products")["c"],
        "members": query_one("SELECT COUNT(*) AS c FROM members")["c"],
        "orders": query_one("SELECT COUNT(*) AS c FROM orders")["c"],
    }
    return templates.TemplateResponse(
        request, "admin/dashboard.html",
        {"admin": admin, "counts": counts},
    )


# ---------- Admin: Branches ----------

@app.get("/admin/branches", response_class=HTMLResponse)
def admin_branches(request: Request):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    branches = query_all("SELECT * FROM branches ORDER BY id")
    return templates.TemplateResponse(
        request, "admin/branches.html",
        {"admin": admin, "branches": branches,
         "saved": request.session.pop("flash", None)},
    )


@app.post("/admin/branches/create")
def admin_branches_create(request: Request, name: str = Form(...), is_active: str = Form("on")):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    active = is_active == "on"
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO branches (name, is_active) VALUES (%s, %s)", (name.strip(), active))
    request.session["flash"] = "تمت الإضافة بنجاح"
    return RedirectResponse("/admin/branches", status_code=303)


@app.post("/admin/branches/{branch_id}/update")
def admin_branches_update(request: Request, branch_id: int, name: str = Form(...), is_active: str = Form("")):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    active = is_active == "on"
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE branches SET name=%s, is_active=%s WHERE id=%s",
                        (name.strip(), active, branch_id))
    request.session["flash"] = "تم التحديث بنجاح"
    return RedirectResponse("/admin/branches", status_code=303)


@app.post("/admin/branches/{branch_id}/delete")
def admin_branches_delete(request: Request, branch_id: int):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM branches WHERE id=%s", (branch_id,))
    request.session["flash"] = "تم الحذف بنجاح"
    return RedirectResponse("/admin/branches", status_code=303)


# ---------- Admin: Categories ----------

@app.get("/admin/categories", response_class=HTMLResponse)
def admin_categories(request: Request):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    categories = query_all(
        "SELECT c.*, b.name AS branch_name FROM categories c "
        "LEFT JOIN branches b ON b.id = c.branch_id ORDER BY c.id"
    )
    branches = query_all("SELECT id, name FROM branches ORDER BY id")
    return templates.TemplateResponse(
        request, "admin/categories.html",
        {"admin": admin, "categories": categories, "branches": branches,
         "saved": request.session.pop("flash", None)},
    )


@app.post("/admin/categories/create")
def admin_categories_create(
    request: Request,
    branch_id: int = Form(...),
    title: str = Form(...),
    subtitle: str = Form(""),
    image_path: str = Form(""),
):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO categories (branch_id, title, subtitle, image_path) VALUES (%s,%s,%s,%s)",
                (branch_id, title.strip(), subtitle.strip() or None, image_path.strip() or None),
            )
    request.session["flash"] = "تمت الإضافة بنجاح"
    return RedirectResponse("/admin/categories", status_code=303)


@app.post("/admin/categories/{category_id}/update")
def admin_categories_update(
    request: Request, category_id: int,
    branch_id: int = Form(...),
    title: str = Form(...),
    subtitle: str = Form(""),
    image_path: str = Form(""),
):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE categories SET branch_id=%s, title=%s, subtitle=%s, image_path=%s WHERE id=%s",
                (branch_id, title.strip(), subtitle.strip() or None, image_path.strip() or None, category_id),
            )
    request.session["flash"] = "تم التحديث بنجاح"
    return RedirectResponse("/admin/categories", status_code=303)


@app.post("/admin/categories/{category_id}/delete")
def admin_categories_delete(request: Request, category_id: int):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM categories WHERE id=%s", (category_id,))
    request.session["flash"] = "تم الحذف بنجاح"
    return RedirectResponse("/admin/categories", status_code=303)


# ---------- Admin: Products ----------

@app.get("/admin/products", response_class=HTMLResponse)
def admin_products(request: Request):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    products = query_all(
        "SELECT p.*, c.title AS category_title, b.name AS branch_name "
        "FROM products p LEFT JOIN categories c ON c.id = p.category_id "
        "LEFT JOIN branches b ON b.id = c.branch_id ORDER BY p.id"
    )
    categories = query_all(
        "SELECT c.id, c.title, b.name AS branch_name FROM categories c "
        "LEFT JOIN branches b ON b.id = c.branch_id ORDER BY b.name, c.title"
    )
    return templates.TemplateResponse(
        request, "admin/products.html",
        {"admin": admin, "products": products, "categories": categories,
         "saved": request.session.pop("flash", None)},
    )


@app.post("/admin/products/create")
def admin_products_create(
    request: Request,
    category_id: int = Form(...),
    name: str = Form(...),
    description: str = Form(""),
    price_member: Decimal = Form(...),
    price_non_member: Decimal = Form(...),
    pv_value: int = Form(0),
    image_path: str = Form(""),
    is_available: str = Form("on"),
):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO products (category_id, name, description, price_member, price_non_member, pv_value, image_path, is_available) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (category_id, name.strip(), description.strip() or None,
                 price_member, price_non_member, pv_value,
                 image_path.strip() or None, is_available == "on"),
            )
    request.session["flash"] = "تمت الإضافة بنجاح"
    return RedirectResponse("/admin/products", status_code=303)


@app.post("/admin/products/{product_id}/update")
def admin_products_update(
    request: Request, product_id: int,
    category_id: int = Form(...),
    name: str = Form(...),
    description: str = Form(""),
    price_member: Decimal = Form(...),
    price_non_member: Decimal = Form(...),
    pv_value: int = Form(0),
    image_path: str = Form(""),
    is_available: str = Form(""),
):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE products SET category_id=%s, name=%s, description=%s, "
                "price_member=%s, price_non_member=%s, pv_value=%s, image_path=%s, is_available=%s WHERE id=%s",
                (category_id, name.strip(), description.strip() or None,
                 price_member, price_non_member, pv_value,
                 image_path.strip() or None, is_available == "on", product_id),
            )
    request.session["flash"] = "تم التحديث بنجاح"
    return RedirectResponse("/admin/products", status_code=303)


@app.post("/admin/products/{product_id}/delete")
def admin_products_delete(request: Request, product_id: int):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM products WHERE id=%s", (product_id,))
    request.session["flash"] = "تم الحذف بنجاح"
    return RedirectResponse("/admin/products", status_code=303)


# ---------- Admin: Members ----------

@app.get("/admin/members", response_class=HTMLResponse)
def admin_members(request: Request):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    members = query_all(
        "SELECT m.*, b.name AS branch_name FROM members m "
        "LEFT JOIN branches b ON b.id = m.preferred_branch_id ORDER BY m.id DESC"
    )
    branches = query_all("SELECT id, name FROM branches ORDER BY id")
    return templates.TemplateResponse(
        request, "admin/members.html",
        {"admin": admin, "members": members, "branches": branches,
         "saved": request.session.pop("flash", None)},
    )


@app.post("/admin/members/create")
def admin_members_create(
    request: Request,
    member_number: str = Form(...),
    full_name: str = Form(...),
    phone: str = Form(...),
    address: str = Form(""),
    preferred_branch_id: int = Form(...),
    password: str = Form(...),
):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    pw_hash = bcrypt.hash(password)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO members (member_number, full_name, phone, address, preferred_branch_id, password_hash) "
                "VALUES (%s,%s,%s,%s,%s,%s)",
                (member_number.strip(), full_name.strip(), phone.strip(),
                 address.strip() or None, preferred_branch_id, pw_hash),
            )
    request.session["flash"] = "تمت الإضافة بنجاح"
    return RedirectResponse("/admin/members", status_code=303)


@app.post("/admin/members/{member_id}/update")
def admin_members_update(
    request: Request, member_id: int,
    member_number: str = Form(...),
    full_name: str = Form(...),
    phone: str = Form(...),
    address: str = Form(""),
    preferred_branch_id: int = Form(...),
    password: str = Form(""),
):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            if password.strip():
                pw_hash = bcrypt.hash(password)
                cur.execute(
                    "UPDATE members SET member_number=%s, full_name=%s, phone=%s, address=%s, preferred_branch_id=%s, password_hash=%s WHERE id=%s",
                    (member_number.strip(), full_name.strip(), phone.strip(),
                     address.strip() or None, preferred_branch_id, pw_hash, member_id),
                )
            else:
                cur.execute(
                    "UPDATE members SET member_number=%s, full_name=%s, phone=%s, address=%s, preferred_branch_id=%s WHERE id=%s",
                    (member_number.strip(), full_name.strip(), phone.strip(),
                     address.strip() or None, preferred_branch_id, member_id),
                )
    request.session["flash"] = "تم التحديث بنجاح"
    return RedirectResponse("/admin/members", status_code=303)


@app.post("/admin/members/{member_id}/delete")
def admin_members_delete(request: Request, member_id: int):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM members WHERE id=%s", (member_id,))
    request.session["flash"] = "تم الحذف بنجاح"
    return RedirectResponse("/admin/members", status_code=303)


# ---------- Admin: Orders ----------

@app.get("/admin/orders", response_class=HTMLResponse)
def admin_orders(request: Request):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    orders = query_all(
        "SELECT o.*, m.full_name, m.member_number FROM orders o "
        "LEFT JOIN members m ON m.id = o.member_id ORDER BY o.id DESC"
    )
    return templates.TemplateResponse(
        request, "admin/orders.html",
        {"admin": admin, "orders": orders,
         "saved": request.session.pop("flash", None)},
    )


@app.post("/admin/orders/{order_id}/status")
def admin_orders_status(request: Request, order_id: int, order_status: str = Form(...)):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE orders SET order_status=%s WHERE id=%s", (order_status, order_id))
    request.session["flash"] = "تم تحديث الحالة"
    return RedirectResponse("/admin/orders", status_code=303)


@app.post("/admin/orders/{order_id}/delete")
def admin_orders_delete(request: Request, order_id: int):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM orders WHERE id=%s", (order_id,))
    request.session["flash"] = "تم حذف الطلب"
    return RedirectResponse("/admin/orders", status_code=303)


@app.get("/admin/orders/{order_id}", response_class=HTMLResponse)
def admin_order_detail(request: Request, order_id: int):
    admin, redir = _admin_or_redirect(request)
    if redir: return redir
    order = query_one(
        "SELECT o.*, m.full_name, m.member_number, m.phone FROM orders o "
        "LEFT JOIN members m ON m.id = o.member_id WHERE o.id = %s",
        (order_id,),
    )
    if not order:
        raise HTTPException(404, "الطلب غير موجود")
    items = query_all(
        "SELECT oi.*, p.name AS product_name FROM order_items oi "
        "LEFT JOIN products p ON p.id = oi.product_id WHERE oi.order_id = %s",
        (order_id,),
    )
    return templates.TemplateResponse(
        request, "admin/order_detail.html",
        {"admin": admin, "order": order, "items": items},
    )
