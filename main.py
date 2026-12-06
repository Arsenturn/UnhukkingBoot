import asyncio, base64, difflib, hashlib, os, re
from datetime import datetime, timezone
from urllib.parse import urlparse

import aiohttp
from dotenv import load_dotenv
from aiogram import Bot, Dispatcher, F
from aiogram.filters import CommandStart
from aiogram.types import Message

load_dotenv()
BOT_TOKEN = os.getenv("BOT_TOKEN")
VT_KEY = os.getenv("VT_API_KEY")
GSB_KEY = os.getenv("GSB_KEY")
MAX_SIZE = 20 * 1024 * 1024
TIMEOUT = aiohttp.ClientTimeout(total=8)

TRUSTED_DOMAINS = {
    "mbank.kg", "optimabank.kg", "demirbank.kg", "bakai.kg", "rsk.kg",
    "kicb.net", "halykbank.kg", "kompanion.kg",
    "google.com", "youtube.com", "github.com", "leetcode.com", "stackoverflow.com",
    "microsoft.com", "apple.com", "amazon.com", "wikipedia.org", "python.org",
    "telegram.org", "whatsapp.com", "instagram.com", "facebook.com", "linkedin.com",
    "anthropic.com", "claude.ai", "openai.com",
}
UGC_HOSTS = {"docs.google.com", "drive.google.com", "sites.google.com", "forms.gle"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "goo.gl", "clck.ru", "rebrand.ly"}
BAD_TLDS = (".xyz", ".top", ".click", ".icu", ".site", ".online", ".live", ".buzz", ".shop")
SUSPICIOUS_WORDS = ("login", "verify", "secure", "bonus", "prize", "gift", "confirm", "signin")
SECOND_LEVEL = {"co.uk", "com.au", "com.tr", "co.in", "com.kg", "org.kg", "net.kg", "co.kr"}
SAFE_EXT = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".mp4", ".mov", ".mkv", ".mp3", ".ogg", ".wav", ".txt")
RISKY_EXT = (".apk", ".exe", ".scr", ".bat", ".msi", ".jar", ".zip", ".rar")
URL_RE = re.compile(r"(https?://\S+|\b[\w-]+(?:\.[\w-]+)+\S*)", re.I)

FOOTER = "\n\nЭсиңизде болсун: карта номери, SMS код, PIN жана CVV'ни эч кимге жана эч кайсы сайтка киргизбеңиз."

bot = Bot(BOT_TOKEN)
dp = Dispatcher()


@dp.message(CommandStart())
async def start(m: Message):
    await m.answer(
        "Саламатсызбы! Мага белгисиз ссылка же файл жөнөтүңүз, "
        "мен аны текшерип, кирсе болобу же жокпу айтып берем."
    )



def reg_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_trusted(host: str) -> bool:
    if host in UGC_HOSTS:
        return False
    return any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS)


def lev(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 1:
        return 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_check(host: str):
    score, reasons = 0, []
    reg = reg_domain(host)
    label = reg.split(".")[0]
    norm = label.replace("rn", "m").replace("0", "o").replace("1", "l").replace("vv", "w")
    tokens = [t for t in re.split(r"[-_\d]+", label) if t]
    for d in TRUSTED_DOMAINS:
        t_reg = reg_domain(d)
        t_label = t_reg.split(".")[0]
        if reg == t_reg or len(t_label) < 4:
            continue
        if label == t_label:
            score += 4; reasons.append(f"'{d}' сайтынын аты менен бирдей, бирок домени башка")
        elif t_label in tokens or (norm == t_label and norm != label):
            score += 4; reasons.append(f"'{d}' сайтына окшоштурулган ('{host}')")
        elif len(t_label) >= 5 and lev(label, t_label) <= 1:
            score += 4; reasons.append(f"'{d}' сайтынан бир тамгага гана айырмаланат")
        if score:
            break
    return score, reasons


def heuristics(raw: str, host: str):
    score, reasons = 0, []
    if raw.lower().startswith("http://"):
        score += 2; reasons.append("https эмес (шифрлөө жок)")
    if re.fullmatch(r"[\d.]+", host):
        score += 3; reasons.append("сайттын аты эмес, IP дарек")
    if "xn--" in host:
        score += 3; reasons.append("жасалма тамгалар колдонулган")
    if "@" in raw:
        score += 3; reasons.append("ссылкада '@' белгиси бар (жашыруун багыттоо)")
    if host.endswith(BAD_TLDS):
        score += 1; reasons.append("шектүү доменинин аякталышы")
    if host.count("-") >= 2 or host.count(".") >= 4:
        score += 1; reasons.append("домен өтө татаал")
    if any(w in host for w in SUSPICIOUS_WORDS):
        score += 1; reasons.append("доменде 'login/verify/secure' сыяктуу шектүү сөз бар")
    b_score, b_reasons = brand_check(host)
    return score + b_score, reasons + b_reasons


async def resolve(url: str) -> str:
    try:
        async with aiohttp.ClientSession() as s:
            async with s.get(url, allow_redirects=True, timeout=TIMEOUT) as r:
                return str(r.url)
    except Exception:
        return url


async def domain_age_days(host: str):
    domain = reg_domain(host)
    try:
        async with aiohttp.ClientSession() as s:
            async with s.get(f"https://rdap.org/domain/{domain}", timeout=TIMEOUT) as r:
                if r.status != 200:
                    return None
                data = await r.json()
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - dt).days
    except Exception:
        return None
    return None


async def safe_browsing(url: str):
    if not GSB_KEY:
        return None
    body = {
        "client": {"clientId": "check-bot", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_KEY}",
                json=body, timeout=TIMEOUT) as r:
                data = await r.json()
                return bool(data.get("matches"))
    except Exception:
        return None


async def vt_url(url: str):
    if not VT_KEY:
        return None
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        async with aiohttp.ClientSession(headers={"x-apikey": VT_KEY}) as s:
            async with s.get(f"https://www.virustotal.com/api/v3/urls/{uid}") as r:
                if r.status == 200:
                    return (await r.json())["data"]["attributes"]["last_analysis_stats"]
            async with s.post("https://www.virustotal.com/api/v3/urls", data={"url": url}) as r:
                if r.status != 200:
                    return None
                aid = (await r.json())["data"]["id"]
            for _ in range(5):
                await asyncio.sleep(3)
                async with s.get(f"https://www.virustotal.com/api/v3/analyses/{aid}") as r:
                    attrs = (await r.json())["data"]["attributes"]
                    if attrs["status"] == "completed":
                        return attrs["stats"]
    except Exception:
        return None
    return None



@dp.message(F.text.regexp(URL_RE))
async def check_link(m: Message):
    raw = URL_RE.search(m.text).group(0).rstrip(".,)")
    url = raw if "://" in raw else "https://" + raw
    host = (urlparse(url).hostname or "").lower().replace("www.", "")
    reasons, score = [], 0

    await m.answer("Текшерип жатам, бир аз күтүңүз...")

    if host in SHORTENERS:
        score += 2; reasons.append("кыска ссылка: чыныгы дарек жашырылган")
        url = await resolve(url)
        host = (urlparse(url).hostname or "").lower().replace("www.", "")
        reasons.append(f"чыныгы дарек: {host}")

    if is_trusted(host) and score == 0:
        await m.answer(f"✅ Белгилүү ишенимдүү сайт: {host}. Кирсеңиз болот." + FOOTER)
        return

    h_score, h_reasons = heuristics(raw, host)
    score += h_score
    reasons += h_reasons

    stats = await vt_url(url)
    gsb = await safe_browsing(url)
    age = await domain_age_days(host)

    if stats:
        bad, susp = stats.get("malicious", 0), stats.get("suspicious", 0)
        if bad:
            score += 10; reasons.append(f"{bad} коопсуздук системасы зыяндуу деп тапты")
        elif susp:
            score += 3; reasons.append(f"{susp} система шектүү деп тапты")
    if gsb:
        score += 10; reasons.append("Google Safe Browsing коркунучтуу деп белгилеген")
    if age is not None:
        if age < 30:
            score += 3; reasons.append(f"домен өтө жаңы ({age} күн мурун катталган)")
        elif age < 180:
            score += 2; reasons.append(f"домен жаңы ({age} күн мурун катталган)")

    if score >= 3:
        head = "❌ КИРБЕЙ КОЙГОНУҢУЗ ЖАКШЫ. Бул алдамчы сайт болушу мүмкүн."
    elif score >= 1:
        head = "⚠️ ЭТИЯТ БОЛУҢУЗ. Толук ишенүүгө болбойт, ачпаганыңыз оң."
    else:
        head = "✅ Кирсеңиз болот. Күмөндүү белги табылган жок."
        if age is not None and age >= 365:
            reasons.append(f"домен эски ({age // 365} жылдан ашык)")
        if not VT_KEY and not GSB_KEY:
            reasons.append("жыйынтык сайттын белгилери боюнча гана чыкты")

    text = f"{head}\nСайт: {host}"
    if reasons:
        text += "\n\nМаалымат:\n- " + "\n- ".join(reasons)
    await m.answer(text + FOOTER)



@dp.message(F.photo)
async def check_photo(m: Message):
    await m.answer("✅ Сүрөттүн өзү зыянсыз. Бирок ичиндеги QR код же ссылкага ишенбей, "
                   "адегенде мага жөнөтүп текшериңиз.")


@dp.message(F.video | F.audio | F.voice | F.video_note | F.animation)
async def check_media(m: Message):
    await m.answer("✅ Видео/аудио өзү зыянсыз. Ичиндеги ссылкага же чакырыкка этият болуңуз.")


async def vt_lookup(sha256: str):
    if not VT_KEY:
        return None
    try:
        async with aiohttp.ClientSession(headers={"x-apikey": VT_KEY}) as s:
            async with s.get(f"https://www.virustotal.com/api/v3/files/{sha256}") as r:
                if r.status != 200:
                    return None
                return (await r.json())["data"]["attributes"]["last_analysis_stats"]
    except Exception:
        return None


@dp.message(F.document)
async def check_file(m: Message):
    doc = m.document
    name = (doc.file_name or "").lower()
    ext = os.path.splitext(name)[1]
    reasons, score = [], 0

    if doc.file_size and doc.file_size > MAX_SIZE:
        await m.answer("⚠️ Файл 20 МБдан чоң, текшере албайм. Белгисиз болсо ачпаганыңыз жакшы.")
        return

    file = await bot.get_file(doc.file_id)
    buf = await bot.download_file(file.file_path)
    data = buf.read()
    sha256 = hashlib.sha256(data).hexdigest()
    head = data[:4]
    is_exe = head[:2] == b"MZ" or head == b"\x7fELF"
    is_zip = head == b"PK\x03\x04"

    if ext in SAFE_EXT and (is_exe or is_zip):
        score += 10; reasons.append("аты сүрөт/видео сыяктуу, бирок чындыгында программа (жашырылган)")
    elif is_exe:
        score += 3; reasons.append("бул аткарылуучу программа (.exe)")
    elif ext == ".apk":
        score += 2; reasons.append("APK: расмий дүкөндөн башка жерден келген колдонмо")
    elif ext in RISKY_EXT:
        score += 1; reasons.append("бул файл түрү коркунучтуу болушу мүмкүн")

    stats = await vt_lookup(sha256)
    if stats:
        bad, susp = stats.get("malicious", 0), stats.get("suspicious", 0)
        if bad:
            score += 10; reasons.append(f"{bad} антивирус зыяндуу деп тапты")
        elif susp:
            score += 3; reasons.append(f"{susp} антивирус шектүү деп тапты")
    elif VT_KEY and ext in RISKY_EXT:
        score += 1; reasons.append("файл VirusTotal базасында жок")

    if score >= 3:
        head_text = "❌ АЧПАҢЫЗ жана ОРНОТПОҢУЗ. Файл коркунучтуу."
    elif score >= 1:
        head_text = "⚠️ ЭТИЯТ БОЛУҢУЗ. Толук ишенүүгө болбойт."
    else:
        head_text = "✅ Ачсаңыз болот. Күмөндүү белги табылган жок."
        if not VT_KEY:
            reasons.append("жыйынтык файлдын түрү боюнча гана чыкты (VirusTotal иштебейт)")

    text = head_text
    if reasons:
        text += "\n\nМаалымат:\n- " + "\n- ".join(reasons)
    await m.answer(text + FOOTER)


async def main():
    await dp.start_polling(bot)

if __name__ == "__main__":
    asyncio.run(main())