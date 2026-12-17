"""VPN-бот: пробный ключ, оплата CrystalPay (карта/СБП), ключи создаются сами в панели 3x-ui.

Настройки задаются через переменные окружения хостинга (ENV):
  BOT_TOKEN, CP_LOGIN, CP_SECRET, PANEL_URL, PANEL_USER, PANEL_PASS,
  INBOUND_ID, ADMIN_ID, SUPPORT

Установка: pip install -U aiogram aiohttp
"""
import asyncio
import json
import logging
import os
import re
import sqlite3
import time
import uuid
from pathlib import Path
from urllib.parse import quote, urlparse

import aiohttp
from aiogram import Bot, Dispatcher, F
from aiogram.filters import Command, CommandObject, CommandStart
from aiogram.types import InlineKeyboardButton as B
from aiogram.types import InlineKeyboardMarkup as KB

# месяцев: (название, цена в рублях, дней доступа)
PLANS = {
    1: ("1 месяц", 100, 30),
    3: ("3 месяца", 250, 90),
    12: ("1 год", 700, 365),
}
TRIAL_DAYS = 3
KEY_NAME = "VPN-Техник"
DIR = Path(__file__).parent

# Поддержка локального .env или env.txt при запуске без переменных хостинга
for env_name in (".env", "env.txt"):
    env_path = DIR / env_name
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                name, value = line.split("=", 1)
                os.environ.setdefault(name.strip(), value.strip())
        break

SUPPORT = os.environ.get("SUPPORT", "Am36036").lstrip("@")

DB_PATH = Path(os.environ.get("DB_PATH") or ("/data/bot.db" if Path("/data").is_dir() else DIR / "bot.db"))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
db = sqlite3.connect(DB_PATH)
db.execute("CREATE TABLE IF NOT EXISTS keys(key TEXT PRIMARY KEY, user INTEGER, kind TEXT, expires REAL)")
db.execute("CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, user INTEGER, created REAL, plan INTEGER)")
db.commit()

dp = Dispatcher()
MENU = KB(inline_keyboard=[
    [B(text="🎁 Попробовать бесплатно", callback_data="trial")],
    *[[B(text=f"💳 {title}: {price} ₽", callback_data=f"buy:{plan}")]
      for plan, (title, price, _days) in PLANS.items()],
    [B(text="🔑 Мои ключи", callback_data="my")],
    [B(text="🆘 Поддержка", url=f"https://t.me/{SUPPORT}")],
])


# ---------- уведомления администратору ----------

async def who(bot, user):
    try:
        chat = await bot.get_chat(user)
        name = f"@{chat.username}" if chat.username else (chat.full_name or "")
    except Exception:
        name = ""
    return f"{user} {name}".strip()


def admin_ids():
    """ADMIN_ID может содержать несколько ID через запятую."""
    raw = os.environ.get("ADMIN_ID", "")
    return [int(x) for x in raw.replace(";", ",").replace(" ", ",").split(",") if x.strip().isdigit()]


async def notify_admin(bot, text):
    for admin in admin_ids():
        try:
            await bot.send_message(admin, text)
        except Exception:
            logging.exception("Не удалось написать администратору %s", admin)


# ---------- панель 3x-ui ----------

def panel_session():
    return aiohttp.ClientSession(
        cookie_jar=aiohttp.CookieJar(unsafe=True),
        timeout=aiohttp.ClientTimeout(total=25),
        connector=aiohttp.TCPConnector(ssl=False),
    )


def get_csrf_headers(session, base):
    parsed = urlparse(base)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    headers = {
        "Origin": origin,
        "Referer": f"{base}/",
        "X-Requested-With": "XMLHttpRequest",
    }
    for cookie in session.cookie_jar:
        if "csrf" in cookie.key.lower():
            headers["X-CSRF-Token"] = cookie.value
            headers["X-XSRF-Token"] = cookie.value
            break
    return headers


async def create_key(days, tag):
    """Создаёт клиента в панели на нужное число дней и возвращает ссылку vless://."""
    raw = os.environ["PANEL_URL"].rstrip("/")
    bases = [raw] if "://" in raw else [f"https://{raw}", f"http://{raw}"]
    inbound_id = int(os.environ.get("INBOUND_ID", "1"))
    creds = {"username": os.environ["PANEL_USER"], "password": os.environ["PANEL_PASS"]}

    async with panel_session() as s:
        base, res = None, None
        for candidate in bases:
            try:
                html = ""
                async with s.get(f"{candidate}/") as r_get:
                    html = await r_get.text()

                headers = get_csrf_headers(s, candidate)
                if "X-CSRF-Token" not in headers:
                    m = re.search(r'name=["\']csrf[_-]?token["\']\s+content=["\']([^"\']+)["\']', html, re.I)
                    if m:
                        headers["X-CSRF-Token"] = m.group(1)

                async with s.post(f"{candidate}/login", data=creds, headers=headers) as r:
                    res = await r.json(content_type=None)
                if isinstance(res, dict):
                    base = candidate
                    break
            except Exception:
                continue

        if not base or not isinstance(res, dict):
            raise RuntimeError("Панель не отвечает или отклонила запрос по адресу из PANEL_URL")
        if not res.get("success"):
            raise RuntimeError(f"Не удалось войти в панель: {res.get('msg')}")

        headers = get_csrf_headers(s, base)
        host = os.environ.get("SERVER_HOST") or urlparse(base).hostname

        async with s.get(f"{base}/panel/api/inbounds/get/{inbound_id}", headers=headers) as r:
            body = await r.json(content_type=None)
            inbound = body.get("obj") if isinstance(body, dict) else None
        if not inbound:
            raise RuntimeError(f"Подключение (inbound) №{inbound_id} не найдено")
        if inbound.get("protocol") != "vless":
            raise RuntimeError("Бот умеет только VLESS")

        stream = json.loads(inbound["streamSettings"])
        if stream.get("security") != "reality":
            raise RuntimeError("Бот умеет только VLESS + Reality")
        reality = stream["realitySettings"]
        pbk = reality.get("settings", {}).get("publicKey") or reality.get("publicKey")
        fp = reality.get("settings", {}).get("fingerprint") or reality.get("fingerprint") or "chrome"
        sni = (reality.get("serverNames") or [""])[0]
        sid = (reality.get("shortIds") or [""])[0]
        network = stream.get("network", "tcp")

        clients = json.loads(inbound["settings"]).get("clients") or [{}]
        flow = clients[0].get("flow", "")

        client_id = str(uuid.uuid4())
        client = {
            "id": client_id,
            "flow": flow,
            "email": f"{tag}-{int(time.time())}",
            "limitIp": 0,
            "totalGB": 0,
            "expiryTime": int((time.time() + days * 86400) * 1000),
            "enable": True,
            "tgId": "",
            "subId": uuid.uuid4().hex[:16],
            "comment": "",
            "reset": 0,
        }
        data = {"id": inbound_id, "settings": json.dumps({"clients": [client]})}
        async with s.post(f"{base}/panel/api/inbounds/addClient", data=data, headers=headers) as r:
            res = await r.json(content_type=None)
        if not isinstance(res, dict) or not res.get("success"):
            raise RuntimeError(f"Панель не создала ключ: {res}")

    params = f"type={network}&security=reality&pbk={pbk}&fp={fp}&sni={sni}&sid={sid}&spx=%2F"
    if flow:
        params += f"&flow={flow}"
    return f"vless://{client_id}@{host}:{inbound['port']}?{params}#{quote(KEY_NAME)}"


async def issue_key(user, kind, days):
    """Создаёт ключ в панели и запоминает его в базе."""
    link = await create_key(days, f"u{user}")
    db.execute("INSERT INTO keys VALUES(?,?,?,?)", (link, user, kind, time.time() + days * 86400))
    db.commit()
    return link


# ---------- оплата CrystalPay ----------

async def crystalpay(method, **data):
    data.update(auth_login=os.environ["CP_LOGIN"], auth_secret=os.environ["CP_SECRET"])
    url = f"https://api.crystalpay.io/v3/invoice/{method}/"
    timeout = aiohttp.ClientTimeout(total=20)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.post(url, json=data) as response:
            result = await response.json(content_type=None)
    if result.get("error"):
        raise RuntimeError(result.get("errors"))
    return result


# ---------- бот ----------

@dp.message(CommandStart())
async def start(message):
    await message.answer("VPN Техник. Выберите действие:", reply_markup=MENU)


@dp.callback_query(F.data == "trial")
async def trial(call):
    user = call.from_user.id
    if db.execute("SELECT 1 FROM keys WHERE user=? AND kind='trial'", (user,)).fetchone():
        await call.answer("Пробный ключ вы уже получали", show_alert=True)
        return
    await call.answer()
    try:
        key = await issue_key(user, "trial", TRIAL_DAYS)
    except Exception:
        logging.exception("Не удалось создать пробный ключ")
        await call.message.answer(f"Не получилось выдать ключ, напишите в поддержку: @{SUPPORT}")
        return
    await call.message.answer(f"Ваш пробный ключ на {TRIAL_DAYS} дня:\n\n{key}")
    await notify_admin(call.bot, f"🎁 Пробный ключ\nПользователь: {await who(call.bot, user)}")


@dp.callback_query(F.data == "my")
async def my_keys(call):
    rows = db.execute("SELECT key, expires FROM keys WHERE user=?", (call.from_user.id,)).fetchall()
    lines = []
    for key, expires in rows:
        until = time.strftime("%d.%m.%Y", time.localtime(expires)) if expires else "?"
        lines.append(f"До {until}:\n{key}")
    await call.message.answer("\n\n".join(lines) or "Ключей пока нет.")
    await call.answer()


@dp.callback_query(F.data.startswith("buy:"))
async def buy(call):
    await call.answer()
    plan = int(call.data.split(":")[1])
    try:
        invoice = await crystalpay("create", amount=PLANS[plan][1], type="purchase", lifetime=30)
    except Exception:
        logging.exception("Не удалось создать счёт")
        await call.message.answer("Оплата сейчас недоступна, попробуйте позже.")
        return
    db.execute("INSERT INTO orders VALUES(?,?,?,?)", (invoice["id"], call.from_user.id, time.time(), plan))
    db.commit()
    await call.message.answer(
        "Оплатите счёт. Ключ придёт сам после оплаты.",
        reply_markup=KB(inline_keyboard=[[B(text="💳 Оплатить", url=invoice["url"])]]),
    )


@dp.message(Command("give"))
async def give(message, command: CommandObject):
    """Бесплатный ключ по ID. Работает только у администратора (ADMIN_ID)."""
    if message.from_user.id not in admin_ids():
        return
    parts = (command.args or "").split()
    if len(parts) != 2 or not all(p.isdigit() for p in parts) or not 1 <= int(parts[1]) <= 3650:
        await message.answer("Формат: /give ID дни\nПример: /give 123456789 30")
        return
    user, days = int(parts[0]), int(parts[1])
    try:
        key = await issue_key(user, "gift", days)
    except Exception:
        logging.exception("Не удалось создать подарочный ключ")
        await message.answer("Не получилось создать ключ, смотрите логи.")
        return
    try:
        await message.bot.send_message(user, f"Вам выдан ключ на {days} дн.:\n\n{key}")
        status = "и отправлен пользователю"
    except Exception:
        status = "но пользователю отправить не удалось (он не запускал бота), перешлите ему сами"
    await message.answer(f"Ключ на {days} дн. создан {status}:\n\n{key}")


async def watch_payments(bot):
    warned = set()
    while True:
        for invoice_id, user, created, plan in db.execute("SELECT * FROM orders").fetchall():
            try:
                info = await crystalpay("info", id=invoice_id)
                if info["state"] == "payed":
                    title, price, days = PLANS[plan]
                    try:
                        key = await issue_key(user, "paid", days)
                    except Exception:
                        logging.exception("Не удалось создать ключ для оплаченного заказа %s", invoice_id)
                        if invoice_id not in warned:
                            warned.add(invoice_id)
                            await bot.send_message(user, f"Оплата получена, ключ пришлём чуть позже. Поддержка: @{SUPPORT}")
                            await notify_admin(
                                bot,
                                f"⚠️ Оплачено, но ключ НЕ создан!\nТариф: {title}, {price} ₽\n"
                                f"Покупатель: {await who(bot, user)}\nСчёт: {invoice_id}",
                            )
                        continue
                    db.execute("DELETE FROM orders WHERE id=?", (invoice_id,))
                    db.commit()
                    await bot.send_message(user, f"Оплачено! Ваш ключ:\n\n{key}")
                    await notify_admin(
                        bot,
                        f"💰 Новая покупка\nТариф: {title} ({days} дн.)\nСумма: {price} ₽\n"
                        f"Покупатель: {await who(bot, user)}",
                    )
                elif time.time() - created > 3600:
                    db.execute("DELETE FROM orders WHERE id=?", (invoice_id,))
                    db.commit()
            except Exception:
                logging.exception("Ошибка проверки счёта %s", invoice_id)
            await asyncio.sleep(1)
        await asyncio.sleep(10)


async def main():
    logging.basicConfig(level=logging.INFO)
    bot = Bot(os.environ["BOT_TOKEN"])
    watcher = asyncio.create_task(watch_payments(bot))
    try:
        await dp.start_polling(bot)
    finally:
        watcher.cancel()


if __name__ == "__main__":
    asyncio.run(main())
