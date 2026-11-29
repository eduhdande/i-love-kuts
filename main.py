import hashlib
import hmac
import json
import math
import os
import secrets
import time
import uuid
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR)))
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "12345")
SESSION_SECRET = os.getenv("SESSION_SECRET") or secrets.token_urlsafe(32)
POCHI_NUMBER = "0717110825"
SESSION_COOKIE = "ilovekutus_admin"
SESSION_MAX_AGE = 8 * 60 * 60

app = FastAPI(title="I Love Kutus")


def load_data(filename: str, default):
    path = DATA_DIR / filename
    try:
        with path.open(encoding="utf-8") as file:
            return json.load(file)
    except FileNotFoundError:
        return default


def save_data(filename: str, data):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / filename
    temp_path = path.with_suffix(path.suffix + ".tmp")
    with temp_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False)
    os.replace(temp_path, path)


def session_signature(timestamp: str) -> str:
    return hmac.new(
        SESSION_SECRET.encode(),
        timestamp.encode(),
        hashlib.sha256,
    ).hexdigest()


def is_admin(request: Request) -> bool:
    token = request.cookies.get(SESSION_COOKIE, "")
    try:
        timestamp, signature = token.split(".", 1)
        issued_at = int(timestamp)
    except (ValueError, TypeError):
        return False
    age = int(time.time()) - issued_at
    return (
        0 <= age < SESSION_MAX_AGE
        and hmac.compare_digest(signature, session_signature(timestamp))
    )


def require_admin(request: Request):
    if not is_admin(request):
        raise HTTPException(status_code=401, detail="Admin login required")


class AdminLogin(BaseModel):
    password: str


class ProductCreate(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    price: float = Field(gt=0)
    desc: str = Field(default="", max_length=2000)
    image: str = Field(min_length=1)


class OrderCreate(BaseModel):
    product_id: str
    name: str = Field(min_length=1, max_length=100)
    phone: str = Field(min_length=8, max_length=20)
    location: str = Field(min_length=1, max_length=200)
    deposit: float = Field(gt=0)
    pay_phone: str = Field(min_length=8, max_length=20)
    mpesa_code: str = Field(min_length=6, max_length=20)


class AdminAction(BaseModel):
    id: str


@app.get("/")
def home():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/products")
def products():
    return load_data("products.json", [])


@app.post("/api/admin/login")
def admin_login(credentials: AdminLogin, request: Request, response: Response):
    if not hmac.compare_digest(credentials.password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="Incorrect admin password")
    timestamp = str(int(time.time()))
    token = f"{timestamp}.{session_signature(timestamp)}"
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    return {"ok": True}


@app.get("/api/admin/session")
def admin_session(request: Request):
    return {"authenticated": is_admin(request)}


@app.post("/api/admin/logout")
def admin_logout(response: Response):
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict")
    return {"ok": True}


@app.post("/api/upload")
def upload(product: ProductCreate, request: Request):
    require_admin(request)
    data = load_data("products.json", [])
    item = {
        "id": uuid.uuid4().hex[:12],
        "title": product.title.strip(),
        "price": product.price,
        "desc": product.desc.strip(),
        "image": product.image,
        "sold": False,
        "created_at": int(time.time() * 1000),
    }
    data.insert(0, item)
    save_data("products.json", data)
    return {"ok": True, "id": item["id"]}


@app.post("/api/order")
def create_order(order: OrderCreate):
    products_list = load_data("products.json", [])
    product = next((p for p in products_list if p["id"] == order.product_id), None)
    if product is None:
        raise HTTPException(status_code=404, detail="Product is no longer available")
    if product.get("sold"):
        raise HTTPException(status_code=409, detail="This product has already been sold")

    minimum_deposit = math.ceil(product["price"] * 0.3)
    if order.deposit < minimum_deposit:
        raise HTTPException(
            status_code=400,
            detail=f"Deposit must be at least KSh {minimum_deposit} (30%)",
        )

    code = order.mpesa_code.strip().upper()
    phone = order.phone.strip()
    pay_phone = order.pay_phone.strip()
    if not code.isalnum():
        raise HTTPException(status_code=400, detail="Enter a valid M-Pesa transaction code")

    orders = load_data("orders.json", [])
    if any(str(item.get("mpesa_code", "")).upper() == code for item in orders):
        raise HTTPException(status_code=409, detail="This M-Pesa code was already submitted")

    item = {
        "id": uuid.uuid4().hex[:12],
        "product_id": product["id"],
        "product": product["title"],
        "price": product["price"],
        "name": order.name.strip(),
        "phone": phone,
        "location": order.location.strip(),
        "deposit": order.deposit,
        "pay_phone": pay_phone,
        "mpesa_code": code,
        "status": "PENDING - Verify Pochi payment",
        "created_at": int(time.time() * 1000),
    }
    orders.insert(0, item)
    save_data("orders.json", orders)
    return {"ok": True, "id": item["id"]}


@app.get("/api/orders")
def get_orders(request: Request):
    require_admin(request)
    return load_data("orders.json", [])


@app.post("/api/order/confirm")
def confirm_order(action: AdminAction, request: Request):
    require_admin(request)
    orders = load_data("orders.json", [])
    confirmed_order = None
    for order in orders:
        if order["id"] == action.id:
            order["status"] = "CONFIRMED - Payment verified"
            confirmed_order = order
            break
    if confirmed_order is None:
        raise HTTPException(status_code=404, detail="Order not found")

    items = load_data("products.json", [])
    for product in items:
        if product["id"] == confirmed_order["product_id"]:
            product["sold"] = True
            save_data("products.json", items)
            break
    save_data("orders.json", orders)
    return {"ok": True}


@app.post("/api/product/sold")
def mark_sold(action: AdminAction, request: Request):
    require_admin(request)
    items = load_data("products.json", [])
    for product in items:
        if product["id"] == action.id:
            product["sold"] = True
            save_data("products.json", items)
            return {"ok": True}
    raise HTTPException(status_code=404, detail="Product not found")


@app.post("/api/product/delete")
def delete_product(action: AdminAction, request: Request):
    require_admin(request)
    items = load_data("products.json", [])
    remaining = [product for product in items if product["id"] != action.id]
    if len(remaining) == len(items):
        raise HTTPException(status_code=404, detail="Product not found")
    save_data("products.json", remaining)
    return {"ok": True}
