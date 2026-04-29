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

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = FastAPI(title="متجر الفروع")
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
