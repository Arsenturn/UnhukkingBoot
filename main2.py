import asyncio
import base64
import hashlib
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import aiohttp
from aiogram import Bot, Dispatcher, F
from aiogram.filters import CommandStart
from aiogram.types import Message
from dotenv import load_dotenv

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
SAFE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".mp4", ".mov", ".mkv", ".mp3", ".ogg", ".wav", ".txt"}
RISKY_EXT = {".apk", ".exe", ".scr", ".bat", ".msi", ".jar", ".zip", ".rar"}
URL_RE = re.compile(r"(https?://\S+|\b[\w-]+(?:\.[\w-]+)+\S*)", re.I)

DANGER_AT = 3
WARN_AT = 1

FOOTER = (
    "\n\nЭсиңизде болсун: карта номери, SMS код, PIN жана CVV'ни "
    "эч кимге жана эч кайсы сайтка киргизбеңиз."
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("checkbot")

bot = Bot(BOT_TOKEN)
dp = Dispatcher()
http: Optional[aiohttp.ClientSession] = None


@dataclass
class Verdict:
    score: int = 0
    reasons: list = field(default_factory=list)

    def add(self, points: int, reason: str) -> None:
        self.score += points
        self.reasons.append(reason)

    def note(self, reason: str) -> None:
        self.reasons.append(reason)

    def merge(self, other_score: int, other_reasons: list) -> None:
        self.score += other_score
        self.reasons += other_reasons

    @property
    def level(self) -> str:
        if self.score >= DANGER_AT:
            return "danger"
        if self.score >= WARN_AT:
            return "warn"
        return "ok"

    def render(self, heads: dict, extra_top: str = "") -> str:
        text = heads[self.level] + extra_top
        if self.reasons:
            text += "\n\nМаалымат:\n- " + "\n- ".join(self.reasons)
        return text + FOOTER


def get_host(url: str) -> str:
    host = (urlparse(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def reg_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_trusted(host: str) -> bool:
    if host in UGC_HOSTS:
        return False
    return any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS)


def levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 1:
        return 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_check(host: str) -> tuple[int, list]:
    reg = reg_domain(host)
    label = reg.split(".")[0]
    normalized = label.replace("rn", "m").replace("0", "o").replace("1", "l").replace("vv", "w")
    tokens = [t for t in re.split(r"[-_\d]+", label) if t]

    for trusted in TRUSTED_DOMAINS:
        t_reg = reg_domain(trusted)
        t_label = t_reg.split(".")[0]
        if reg == t_reg or len(t_label) < 4:
            continue
        if label == t_label:
            return 4, [f"'{trusted}' сайтынын аты менен бирдей, бирок домени башка"]
        if t_label in tokens or (normalized == t_label and normalized != label):
            return 4, [f"'{trusted}' сайтына окшоштурулган ('{host}')"]
        if len(t_label) >= 5 and levenshtein(label, t_label) <= 1:
            return 4, [f"'{trusted}' сайтынан бир тамгага гана айырмаланат"]
    return 0, []


def heuristics(raw: str, host: str) -> tuple[int, list]:
    v = Verdict()
    if raw.lower().startswith("http://"):
        v.add(2, "https эмес (шифрлөө жок)")
    if re.fullmatch(r"[\d.]+", host):
        v.add(3, "сайттын аты эмес, IP дарек")
    if "xn--" in host:
        v.add(3, "жасалма тамгалар колдонулган")
    if "@" in raw:
        v.add(3, "ссылкада '@' белгиси бар (жашыруун багыттоо)")
    if host.endswith(BAD_TLDS):
        v.add(1, "шектүү доменинин аякталышы")
    if host.count("-") >= 2 or host.count(".") >= 4:
        v.add(1, "домен өтө татаал")
    if any(w in host for w in SUSPICIOUS_WORDS):
        v.add(1, "доменде 'login/verify/secure' сыяктуу шектүү сөз бар")
    b_score, b_reasons = brand_check(host)
    v.merge(b_score, b_reasons)
    return v.score, v.reasons


async def resolve_redirect(url: str) -> str:
    try:
        async with http.get(url, allow_redirects=True, timeout=TIMEOUT) as r:
            return str(r.url)
    except Exception as e:
        log.warning("resolve failed for %s: %s", url, e)
        return url


async def domain_age_days(host: str) -> Optional[int]:
    domain = reg_domain(host)
    try:
        async with http.get(f"https://rdap.org/domain/{domain}", timeout=TIMEOUT) as r:
            if r.status != 200:
                return None
            data = await r.json()
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(timezone.utc) - dt).days
    except Exception as e:
        log.warning("rdap failed for %s: %s", domain, e)
    return None


async def safe_browsing(url: str) -> Optional[bool]:
    if not GSB_KEY:
        return None
    body = {
        "client": {"clientId": "check-bot", "clientVersion": "2.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with http.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_KEY}",
            json=body, timeout=TIMEOUT,
        ) as r:
            data = await r.json()
            return bool(data.get("matches"))
    except Exception as e:
        log.warning("safe browsing failed: %s", e)
        return None


VT_HEADERS = {"x-apikey": VT_KEY or ""}


async def vt_url(url: str) -> Optional[dict]:
    if not VT_KEY:
        return None
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        async with http.get(f"https://www.virustotal.com/api/v3/urls/{uid}",
                            headers=VT_HEADERS, timeout=TIMEOUT) as r:
            if r.status == 200:
                return (await r.json())["data"]["attributes"]["last_analysis_stats"]

        async with http.post("https://www.virustotal.com/api/v3/urls",
                             headers=VT_HEADERS, data={"url": url}, timeout=TIMEOUT) as r:
            if r.status != 200:
                return None
            analysis_id = (await r.json())["data"]["id"]

        for _ in range(5):
            await asyncio.sleep(3)
            async with http.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                                headers=VT_HEADERS, timeout=TIMEOUT) as r:
                attrs = (await r.json())["data"]["attributes"]
                if attrs["status"] == "completed":
                    return attrs["stats"]
    except Exception as e:
        log.warning("virustotal url failed: %s", e)
    return None


async def vt_file(sha256: str) -> Optional[dict]:
    if not VT_KEY:
        return None
    try:
        async with http.get(f"https://www.virustotal.com/api/v3/files/{sha256}",
                            headers=VT_HEADERS, timeout=TIMEOUT) as r:
            if r.status != 200:
                return None
            return (await r.json())["data"]["attributes"]["last_analysis_stats"]
    except Exception as e:
        log.warning("virustotal file failed: %s", e)
        return None


def apply_vt_stats(v: Verdict, stats: Optional[dict], who: str) -> None:
    if not stats:
        return
    bad, susp = stats.get("malicious", 0), stats.get("suspicious", 0)
    if bad:
        v.add(10, f"{bad} {who} зыяндуу деп тапты")
    elif susp:
        v.add(3, f"{susp} {who} шектүү деп тапты")


LINK_HEADS = {
    "danger": "❌ КИРБЕЙ КОЙГОНУҢУЗ ЖАКШЫ. Бул алдамчы сайт болушу мүмкүн.",
    "warn": "⚠️ ЭТИЯТ БОЛУҢУЗ. Толук ишенүүгө болбойт, ачпаганыңыз оң.",
    "ok": "✅ Кирсеңиз болот. Күмөндүү белги табылган жок.",
}


async def analyze_url(raw: str) -> tuple[str, Verdict, bool]:
    url = raw if "://" in raw else "https://" + raw
    host = get_host(url)
    v = Verdict()

    if host in SHORTENERS:
        v.add(2, "кыска ссылка: чыныгы дарек жашырылган")
        url = await resolve_redirect(url)
        host = get_host(url)
        v.note(f"чыныгы дарек: {host}")

    if is_trusted(host) and v.score == 0:
        return host, v, True

    v.merge(*heuristics(raw, host))

    stats, gsb, age = await asyncio.gather(vt_url(url), safe_browsing(url), domain_age_days(host))

    apply_vt_stats(v, stats, "коопсуздук системасы")
    if gsb:
        v.add(10, "Google Safe Browsing коркунучтуу деп белгилеген")
    if age is not None:
        if age < 30:
            v.add(3, f"домен өтө жаңы ({age} күн мурун катталган)")
        elif age < 180:
            v.add(2, f"домен жаңы ({age} күн мурун катталган)")

    if v.level == "ok":
        if age is not None and age >= 365:
            v.note(f"домен эски ({age // 365} жылдан ашык)")
        if not VT_KEY and not GSB_KEY:
            v.note("жыйынтык сайттын белгилери боюнча гана чыкты")

    return host, v, False


@dp.message(CommandStart())
async def cmd_start(m: Message):
    await m.answer(
        "Саламатсызбы! Мага белгисиз ссылка же файл жөнөтүңүз, "
        "мен аны текшерип, кирсе болобу же жокпу айтып берем."
    )


@dp.message(F.text.regexp(URL_RE))
async def on_link(m: Message):
    match = URL_RE.search(m.text or "")
    if not match:
        return
    raw = match.group(0).rstrip(".,)")
    await m.answer("Текшерип жатам, бир аз күтүңүз...")

    host, verdict, trusted = await analyze_url(raw)
    log.info("link %s -> score=%s trusted=%s", host, verdict.score, trusted)

    if trusted:
        await m.answer(f"✅ Белгилүү ишенимдүү сайт: {host}. Кирсеңиз болот." + FOOTER)
        return
    await m.answer(verdict.render(LINK_HEADS, extra_top=f"\nСайт: {host}"))


@dp.message(F.photo)
async def on_photo(m: Message):
    await m.answer(
        "✅ Сүрөттүн өзү зыянсыз. Бирок ичиндеги QR код же ссылкага ишенбей, "
        "адегенде мага жөнөтүп текшериңиз."
    )


@dp.message(F.video | F.audio | F.voice | F.video_note | F.animation)
async def on_media(m: Message):
    await m.answer("✅ Видео/аудио өзү зыянсыз. Ичиндеги ссылкага же чакырыкка этият болуңуз.")


FILE_HEADS = {
    "danger": "❌ АЧПАҢЫЗ жана ОРНОТПОҢУЗ. Файл коркунучтуу.",
    "warn": "⚠️ ЭТИЯТ БОЛУҢУЗ. Толук ишенүүгө болбойт.",
    "ok": "✅ Ачсаңыз болот. Күмөндүү белги табылган жок.",
}


def inspect_file_type(name: str, data: bytes) -> Verdict:
    ext = os.path.splitext(name)[1]
    magic = data[:4]
    is_exe = magic[:2] == b"MZ" or magic == b"\x7fELF"
    is_zip = magic == b"PK\x03\x04"
    v = Verdict()

    if ext in SAFE_EXT and (is_exe or is_zip):
        v.add(10, "аты сүрөт/видео сыяктуу, бирок чындыгында программа (жашырылган)")
    elif is_exe:
        v.add(3, "бул аткарылуучу программа (.exe)")
    elif ext == ".apk":
        v.add(2, "APK: расмий дүкөндөн башка жерден келген колдонмо")
    elif ext in RISKY_EXT:
        v.add(1, "бул файл түрү коркунучтуу болушу мүмкүн")
    return v


@dp.message(F.document)
async def on_file(m: Message):
    doc = m.document
    name = (doc.file_name or "").lower()
    ext = os.path.splitext(name)[1]

    if doc.file_size and doc.file_size > MAX_SIZE:
        await m.answer("⚠️ Файл 20 МБдан чоң, текшере албайм. Белгисиз болсо ачпаганыңыз жакшы.")
        return

    tg_file = await bot.get_file(doc.file_id)
    buf = await bot.download_file(tg_file.file_path)
    data = buf.read()
    sha256 = hashlib.sha256(data).hexdigest()

    v = inspect_file_type(name, data)

    stats = await vt_file(sha256)
    apply_vt_stats(v, stats, "антивирус")
    if not stats and VT_KEY and ext in RISKY_EXT:
        v.add(1, "файл VirusTotal базасында жок")

    if v.level == "ok" and not VT_KEY:
        v.note("жыйынтык файлдын түрү боюнча гана чыкты (VirusTotal иштебейт)")

    log.info("file %s sha256=%s score=%s", name, sha256[:12], v.score)
    await m.answer(v.render(FILE_HEADS))


async def main():
    global http
    http = aiohttp.ClientSession()
    try:
        await dp.start_polling(bot)
    finally:
        await http.close()
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())