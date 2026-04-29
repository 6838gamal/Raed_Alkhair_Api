# متجر الفروع - FastAPI + PostgreSQL

تطبيق متجر إلكتروني بواجهة عربية (RTL) يعرض الفروع والأصناف والمنتجات ويسمح بالشراء.

## Tech Stack
- FastAPI (Python 3.11)
- PostgreSQL (Replit managed)
- psycopg v3
- Jinja2 templates (server-rendered HTML)
- Sessions via `starlette.middleware.sessions`
- bcrypt password hashing (passlib)

## Project Structure
```
app/
  __init__.py
  db.py           # connection helpers (psycopg)
  main.py         # FastAPI app + routes
templates/        # Jinja2 templates (Arabic RTL)
static/css/       # Styles
```

## Flow
1. `/login` or `/register` → set session
2. `/branches` (with profile link) → list branches
3. `/branches/{id}/categories` → categories per branch
4. `/categories/{id}/products` → products list
5. `/products/{id}` → details
6. `/cart` → review cart
7. `/checkout` → place order, persists to `orders` + `order_items`
8. `/orders/{id}/success` → order confirmation

## Database Schema
Tables: `branches`, `categories`, `products`, `members`, `orders`, `order_items`.
The `members` table includes a `password_hash` column added on top of the user-provided schema for authentication.

## Run
The app runs via the `Start application` workflow on port 5000.
Command: `uvicorn app.main:app --host 0.0.0.0 --port 5000`

## Env Vars
- `DATABASE_URL` (auto from Replit)
- `SESSION_SECRET` (optional; defaults to dev secret)
