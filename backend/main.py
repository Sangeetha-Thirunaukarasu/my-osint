import asyncio
import copy
import hashlib
import io
import json
import logging
import os
import re
import sqlite3
import time

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, unquote, urljoin, urlsplit

import dns.asyncresolver
import httpx
import imagehash
from bs4 import BeautifulSoup
from ddgs import DDGS
from ddgs.exceptions import DDGSException
from dotenv import load_dotenv
from email_validator import EmailNotValidError, validate_email
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from holehe.core import get_functions, import_submodules
from PIL import Image
from pydantic import BaseModel

load_dotenv()

log = logging.getLogger("osint")

app = FastAPI(title="Open-Source Email OSINT API + SQLite")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIST = BASE_DIR.parent / "frontend" / "dist"


def _default_db_path() -> str:
    configured = os.environ.get("OSINT_DB_PATH")
    if configured:
        return configured
    if os.environ.get("RENDER"):
        return "/tmp/osint_cache.db"
    return str(BASE_DIR / "osint_cache.db")


DB_PATH = _default_db_path()

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "ymail.com", "icloud.com", "me.com", "mac.com",
    "proton.me", "protonmail.com", "aol.com", "zoho.com", "gmx.com",
    "mail.com", "yandex.com", "tutanota.com"
}

HTTP_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; OpenOSINTDashboard/1.0)"
}

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")
GH = {"Accept": "application/vnd.github+json", "User-Agent": "osint-app"}
if GITHUB_TOKEN:
    GH["Authorization"] = f"Bearer {GITHUB_TOKEN}"

GOOGLE_PLACES_API_KEY = os.environ.get("GOOGLE_PLACES_API_KEY")
HIBP_API_KEY = os.environ.get("HIBP_API_KEY")
HIBP_BREACH_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{account}"
GOOGLE_PLACES_TEXT_SEARCH_URL = "https://places.googleapis.com/v1/places:searchText"
GOOGLE_PLACE_FIELDS = (
    "id,displayName,formattedAddress,googleMapsUri,rating,userRatingCount,reviews"
)
GOOGLE_PLACES_TEXT_FIELDS = (
    "places.id,places.displayName,places.formattedAddress,places.googleMapsUri,"
    "places.rating,places.userRatingCount,places.reviews"
)

def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS searches (
                email TEXT PRIMARY KEY,
                full_name TEXT,
                domain TEXT,
                account_type TEXT,
                email_provider TEXT,
                platforms_json TEXT,
                raw_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        conn.commit()

init_db()

class SearchRequest(BaseModel):
    email: str
    force_refresh: bool = False
    location_hint: Optional[str] = None
    place_query: Optional[str] = None

def get_cached_search(email: str) -> Optional[Dict[str, Any]]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT raw_json, updated_at FROM searches WHERE email = ?", (email,)
        ).fetchone()
        if row:
            data = json.loads(row["raw_json"])
            data["cached"] = True
            data["cached_at"] = row["updated_at"]
            return data
    return None

def _payload_for_cache(payload: Dict[str, Any]) -> Dict[str, Any]:
    stored = copy.deepcopy(payload)
    maps = (stored.get("profiles") or {}).get("maps")
    if isinstance(maps, dict) and isinstance(maps.get("places"), list):
        maps["places"] = [
            {"id": place["id"]}
            for place in maps["places"]
            if isinstance(place, dict) and place.get("id")
        ]
    return stored

def save_search_to_db(email: str, payload: Dict[str, Any]) -> None:
    now = datetime.now(timezone.utc).isoformat()
    hero = payload.get("hero", {})
    domain_intel = payload.get("domain_intel", {})
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO searches (
                email, full_name, domain, account_type, email_provider,
                platforms_json, raw_json, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(email) DO UPDATE SET
                full_name = excluded.full_name,
                domain = excluded.domain,
                account_type = excluded.account_type,
                email_provider = excluded.email_provider,
                platforms_json = excluded.platforms_json,
                raw_json = excluded.raw_json,
                updated_at = excluded.updated_at
            """,
            (
                email,
                hero.get("full_name", ""),
                domain_intel.get("domain", ""),
                hero.get("account_type", ""),
                hero.get("email_provider", ""),
                json.dumps(payload.get("platforms", [])),
                json.dumps(_payload_for_cache(payload)),
                now,
            ),
        )
        conn.commit()

def detect_mx_provider(mx_records: List[str], domain: str = "") -> str:
    if domain.lower() in {"gmail.com", "googlemail.com"}:
        return "Gmail"
    joined = " ".join(mx_records).lower()
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace"
    if "protection.outlook.com" in joined:
        return "Microsoft 365"
    if "zoho" in joined:
        return "Zoho Mail"
    if "protonmail" in joined:
        return "Proton Mail"
    if "mimecast" in joined:
        return "Mimecast"
    if "proofpoint" in joined:
        return "Proofpoint"
    if "icloud" in joined:
        return "Apple iCloud Mail"
    if "yahoodns" in joined:
        return "Yahoo Mail"
    return "Custom / Self-Hosted" if mx_records else "None Detected"

async def run_collector(name, coro, timeout=15):
    t = time.time()
    try:
        data = await asyncio.wait_for(coro, timeout)
        return name, {"status": "ok" if data else "not_found", "data": data,
                      "ms": int((time.time()-t)*1000)}
    except asyncio.TimeoutError:
        return name, {"status": "timeout", "data": None}
    except Exception as e:
        log.exception("%s failed", name)
        return name, {"status": "error", "error": repr(e), "data": None}

async def collect_domain_intel(email: str, domain: str) -> Dict[str, Any]:
    is_personal = domain.lower() in FREE_EMAIL_PROVIDERS
    mx_records: List[str] = []
    deliverable = False

    try:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 2.5
        answers = await resolver.resolve(domain, "MX")
        mx_records = sorted([str(r.exchange).rstrip(".") for r in answers])
        deliverable = len(mx_records) > 0
    except Exception:
        deliverable = False

    return {
        "email": email,
        "domain": domain,
        "account_type": "Personal" if is_personal else "Corporate",
        "deliverable": deliverable,
        "mx_records": mx_records,
        "email_provider": detect_mx_provider(mx_records, domain),
    }

async def collect_gravatar(client: httpx.AsyncClient, email: str) -> Optional[Dict[str, Any]]:
    h = hashlib.sha256(email.strip().lower().encode()).hexdigest()
    r = await client.get(f"https://api.gravatar.com/v3/profiles/{h}", timeout=8)
    if r.status_code == 404: return None
    r.raise_for_status()
    j = r.json()
    return {"found": True, "display_name": j.get("display_name"),
            "bio": j.get("description"), "location": j.get("location"),
            "profile_url": j.get("profile_url"),
            "avatar_url": f"https://gravatar.com/avatar/{h}?s=256",
            "linked_accounts": [{"site": a.get("service_label"), "url": a.get("url")}
                                for a in j.get("verified_accounts", [])]}

async def collect_github_repositories(client: httpx.AsyncClient, username: str) -> Dict[str, Any]:
    try:
        response = await client.get(
            f"https://api.github.com/users/{username}/repos",
            params={"type": "public", "sort": "updated", "per_page": 5},
            headers=GH,
        )
        response.raise_for_status()
        repositories = response.json()
        if not isinstance(repositories, list):
            return {
                "status": "error",
                "repositories": [],
                "error": "GitHub returned an invalid repositories response.",
            }
    except httpx.HTTPStatusError as exc:
        log.warning("GitHub repository lookup failed with HTTP %s", exc.response.status_code)
        return {
            "status": "error",
            "repositories": [],
            "error": f"GitHub repositories returned HTTP {exc.response.status_code}.",
        }
    except httpx.RequestError as exc:
        log.warning("GitHub repository request failed: %s", type(exc).__name__)
        return {
            "status": "error",
            "repositories": [],
            "error": f"GitHub repository request failed ({type(exc).__name__}).",
        }
    except ValueError as exc:
        log.exception("GitHub returned an invalid repositories response")
        return {
            "status": "error",
            "repositories": [],
            "error": f"GitHub returned an invalid repositories response ({type(exc).__name__}).",
        }

    return {
        "status": "ok",
        "repositories": [
            {
                "name": repository.get("name"),
                "full_name": repository.get("full_name"),
                "description": repository.get("description"),
                "url": repository.get("html_url"),
                "language": repository.get("language"),
                "stars": repository.get("stargazers_count"),
                "forks": repository.get("forks_count"),
                "updated_at": repository.get("updated_at"),
                "topics": repository.get("topics") or [],
                "fork": bool(repository.get("fork")),
                "archived": bool(repository.get("archived")),
            }
            for repository in repositories
            if isinstance(repository, dict) and not repository.get("private")
        ],
    }

async def collect_github(client, email):
    r = await client.get("https://api.github.com/search/users",
                         params={"q": f"{email} in:email"}, headers=GH)
    r.raise_for_status()
    items = r.json().get("items", [])
    login = items[0]["login"] if items else None
    if not login:
        r = await client.get("https://api.github.com/search/commits",
                             params={"q": f"author-email:{email}", "per_page": 5}, headers=GH)
        r.raise_for_status()
        for it in r.json().get("items", []):
            if (it.get("author") or {}).get("login"):
                login = it["author"]["login"]; break
    if not login: return None
    user_response = await client.get(f"https://api.github.com/users/{login}", headers=GH)
    user_response.raise_for_status()
    u = user_response.json()
    repository_data = await collect_github_repositories(client, login)
    return {"found": True, "username": u["login"], "full_name": u.get("name"),
            "avatar_url": u.get("avatar_url"), "company": u.get("company"),
            "bio": u.get("bio"), "location": u.get("location"),
            "blog": u.get("blog"), "profile_url": u["html_url"],
            "public_repos": u.get("public_repos"), "public_gists": u.get("public_gists"),
            "followers": u.get("followers"), "following": u.get("following"),
            "created_at": u.get("created_at"),
            "updated_at": u.get("updated_at"),
            "twitter": u.get("twitter_username"),
            "repositories": repository_data["repositories"],
            "repositories_status": repository_data["status"],
            "repositories_error": repository_data.get("error")}

def _unescape_hkp_field(value: str) -> str:
    return unquote(value.replace("\\x3a", ":").replace("\\x3A", ":"))


def _name_from_pgp_uid(uid: str) -> Optional[str]:
    text = _unescape_hkp_field(uid).strip().strip('"')
    if "<" in text:
        text = text.split("<", 1)[0].strip().strip('"')
    return text or None


def _parse_hkp_index(payload: str) -> List[Dict[str, Any]]:
    keys: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for raw_line in payload.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("info:"):
            continue
        parts = line.split(":")
        kind = parts[0]
        if kind == "pub" and len(parts) >= 2:
            if current:
                keys.append(current)
            current = {
                "key_id": parts[1] or None,
                "fingerprint": None,
                "names": [],
            }
        elif kind == "uid" and current is not None and len(parts) >= 2:
            name = _name_from_pgp_uid(parts[1])
            if name and name not in current["names"]:
                current["names"].append(name)
        elif kind == "fpr" and current is not None and len(parts) >= 2 and parts[1]:
            current["fingerprint"] = parts[1]
    if current:
        keys.append(current)
    return keys


async def collect_public_key(client: httpx.AsyncClient, email: str) -> Optional[Dict[str, Any]]:
    """Public key published by the address owner on keys.openpgp.org."""
    encoded_email = quote(email, safe="")
    response = await client.get(
        f"https://keys.openpgp.org/vks/v1/by-email/{encoded_email}",
        timeout=8,
    )
    if response.status_code == 404:
        return None
    response.raise_for_status()
    armored = response.text or ""
    if "BEGIN PGP PUBLIC KEY BLOCK" not in armored:
        return None

    keys: List[Dict[str, Any]] = []
    try:
        index_response = await client.get(
            "https://keys.openpgp.org/pks/lookup",
            params={"op": "index", "options": "mr", "search": email},
            timeout=8,
        )
        if index_response.status_code == 200:
            keys = _parse_hkp_index(index_response.text)
    except Exception:
        log.warning("OpenPGP index lookup failed")

    if not keys:
        keys = [{"key_id": None, "fingerprint": None, "names": []}]
    return {"found": True, "keys": keys}


def _strip_html(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    text = BeautifulSoup(value, "html.parser").get_text(" ", strip=True)
    return text or None


def _normalize_hibp_breach(breach: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": breach.get("Name"),
        "title": breach.get("Title") or breach.get("Name"),
        "domain": breach.get("Domain"),
        "breach_date": breach.get("BreachDate"),
        "added_date": breach.get("AddedDate"),
        "pwn_count": breach.get("PwnCount"),
        "data_classes": breach.get("DataClasses") or [],
        "description": _strip_html(breach.get("Description")),
        "is_verified": bool(breach.get("IsVerified")),
        "is_sensitive": bool(breach.get("IsSensitive")),
    }


async def collect_hibp_breaches(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    """Return breach metadata for an email. Does not fetch leaked secret values."""
    if not HIBP_API_KEY:
        return {
            "status": "not_configured",
            "breaches": [],
            "error": "HIBP_API_KEY is not configured.",
        }

    try:
        response = await client.get(
            HIBP_BREACH_URL.format(account=quote(email, safe="")),
            params={"truncateResponse": "false"},
            headers={
                "hibp-api-key": HIBP_API_KEY,
                "user-agent": "OpenOSINTDashboard/1.0",
            },
            timeout=12,
        )
        if response.status_code == 404:
            return {"status": "empty", "breaches": []}
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, list):
            raise ValueError("Have I Been Pwned returned an unexpected response.")
        breaches = [
            _normalize_hibp_breach(item)
            for item in payload
            if isinstance(item, dict)
        ]
        return {"status": "ok" if breaches else "empty", "breaches": breaches}
    except httpx.HTTPStatusError as exc:
        log.warning("HIBP lookup failed with HTTP %s", exc.response.status_code)
        return {
            "status": "error",
            "breaches": [],
            "error": f"Have I Been Pwned returned HTTP {exc.response.status_code}.",
        }
    except httpx.RequestError as exc:
        log.warning("HIBP request failed: %s", type(exc).__name__)
        return {
            "status": "error",
            "breaches": [],
            "error": f"Have I Been Pwned request failed ({type(exc).__name__}).",
        }
    except (ValueError, TypeError) as exc:
        log.exception("HIBP returned an invalid response")
        return {
            "status": "error",
            "breaches": [],
            "error": f"Have I Been Pwned returned an invalid response ({type(exc).__name__}).",
        }

async def collect_company_metadata(
    client: httpx.AsyncClient, domain: str, is_personal: bool
) -> Optional[Dict[str, Any]]:
    if is_personal:
        return None

    url = f"https://{domain}"
    try:
        resp = await client.get(url, timeout=3.5, follow_redirects=True)
        if resp.status_code >= 400:
            return None

        soup = BeautifulSoup(resp.text, "html.parser")
        title = soup.title.string.strip() if soup.title and soup.title.string else domain

        desc_tag = soup.find("meta", attrs={"name": "description"}) or soup.find(
            "meta", attrs={"property": "og:description"}
        )
        description = desc_tag.get("content", "").strip() if desc_tag else None

        og_image_tag = soup.find("meta", attrs={"property": "og:image"})
        og_image = og_image_tag.get("content", "").strip() if og_image_tag else None
        if og_image and og_image.startswith("/"):
            og_image = urljoin(str(resp.url), og_image)

        social_patterns = {
            "linkedin": r"https?://(?:www\.)?linkedin\.com/company/[a-zA-Z0-9_-]+",
            "twitter": r"https?://(?:www\.)?(?:twitter\.com|x\.com)/[a-zA-Z0-9_]+",
            "github": r"https?://(?:www\.)?github\.com/[a-zA-Z0-9_-]+",
        }
        socials: Dict[str, str] = {}
        for a in soup.find_all("a", href=True):
            href = a["href"]
            for platform, pattern in social_patterns.items():
                if platform not in socials and re.match(pattern, href):
                    socials[platform] = href

        return {
            "website": str(resp.url),
            "title": title,
            "description": description,
            "og_image": og_image,
            "socials": socials,
        }
    except Exception:
        return None

async def collect_holehe_presence(email):
    fns = get_functions(import_submodules("holehe.modules"))
    out, sem = [], asyncio.Semaphore(15)
    async with httpx.AsyncClient(timeout=10, headers=HTTP_HEADERS) as c:
        async def run(f):
            async with sem:
                try: await asyncio.wait_for(f(email, c, out), 12)
                except Exception: pass
        await asyncio.gather(*(run(f) for f in fns))
    return {
        "found": sorted({o["name"] for o in out if o.get("exists")}),
        "rate_limited": sorted({o["name"] for o in out if o.get("rateLimit")}),
        "checked": len(fns),
    }

MAPS_CONTRIB_URL = re.compile(r"https?://(?:www\.)?google\.[a-z.]+/maps/contrib/\d+", re.I)

def _is_google_maps_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    google_host = bool(re.search(r"(^|\.)google\.[a-z.]+$", host))
    return (google_host and "/maps" in parsed.path.lower()) or host == "maps.app.goo.gl"

def _is_google_public_post_url(url: str) -> bool:
    if not _is_google_maps_url(url):
        return False
    try:
        path = (urlsplit(url).path or "").lower()
    except ValueError:
        return False
    if "/maps/search" in path or path.rstrip("/") in {"", "/maps"}:
        return False
    return True

def _clean_indexed_snippet(snippet: Optional[str]) -> str:
    """Keep the first indexed chunk. Search snippets often glue later hits on."""
    value = re.sub(r"\s+", " ", (snippet or "")).strip()
    if not value:
        return ""
    first = re.split(r"\.\.\.|…", value, maxsplit=1)[0].strip()
    return first or value

def _compact_identity(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (value or "").lower())

SEARCH_BACKENDS = ("yahoo", "google", "duckduckgo", "brave")
LINKEDIN_SEARCH_BACKENDS = ("yahoo", "google")
LINKEDIN_SEARCH_BUDGET_SECONDS = 25

def _usable_search_rows(rows: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    usable: List[Dict[str, Any]] = []
    for row in rows or []:
        blob = " ".join(
            str(row.get(key) or "")
            for key in ("href", "url", "title", "body")
        )
        if "http://" in blob or "https://" in blob:
            usable.append(row)
    return usable

def _ddgs_backend_rows(
    query: str,
    backend: str,
    max_results: int = 8,
    timeout: int = 12,
) -> List[Dict[str, Any]]:
    try:
        rows = DDGS(timeout=timeout).text(query, max_results=max_results, backend=backend)
    except DDGSException as exc:
        if "No results found" not in str(exc):
            log.warning("Public search failed on %s: %s", backend, type(exc).__name__)
        return []
    except Exception as exc:
        log.warning("Public search failed on %s: %s", backend, type(exc).__name__)
        return []
    return _usable_search_rows(rows)

def _ddgs_text(query: str, max_results: int = 8, timeout: int = 12) -> List[Dict[str, Any]]:
    """Search public indexes. Cloud hosts often block one engine, so try backups."""
    for index, backend in enumerate(SEARCH_BACKENDS):
        backend_timeout = timeout if index == 0 else min(timeout, 8)
        usable = _ddgs_backend_rows(query, backend, max_results, backend_timeout)
        if usable:
            return usable
    return []

PROFILE_URLS = {
    "linkedin": re.compile(r"https?://(?:[\w-]+\.)?linkedin\.com/in/[\w%\-]+/?", re.I),
    "reddit": re.compile(r"https?://(?:www\.)?reddit\.com/(?:user|u)/[\w\-]+/?", re.I),
    "instagram": re.compile(r"https?://(?:www\.)?instagram\.com/[\w.\-]+/?", re.I),
}

GENERIC_WEB_HOSTS = (
    "accounts.google.com",
    "myaccount.google.com",
    "mail.google.com",
    "support.google.com",
    "workspace.google.com",
    "accounts.google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "outlook.live.com",
    "login.yahoo.com",
)

def _is_generic_web_host(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return True
    return any(host == blocked or host.endswith("." + blocked) for blocked in GENERIC_WEB_HOSTS)

def _rows_to_mentions(rows: List[Dict[str, Any]], email: str) -> List[Dict[str, Any]]:
    needle = email.lower()
    mentions: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        url = (row.get("href") or row.get("url") or "").strip()
        if not url or url in seen:
            continue
        title = row.get("title") or ""
        snippet = row.get("body") or ""
        if _is_generic_web_host(url):
            continue
        if needle not in f"{title} {url} {snippet}".lower():
            continue
        seen.add(url)
        mentions.append({
            "title": title,
            "url": url,
            "snippet": snippet,
            "matched_on": "email",
            "matched_terms": [email],
            "match_confidence": "high",
        })
    return mentions

def _username_from_public_profile_url(url: str) -> Optional[str]:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    username: Optional[str] = None

    if host == "linkedin.com" and len(parts) == 2 and parts[0].lower() == "in":
        username = parts[1]
    elif host == "reddit.com" and len(parts) == 2 and parts[0].lower() in {"u", "user"}:
        username = parts[1]
    elif host == "instagram.com" and len(parts) == 1:
        username = parts[0]
    elif host in {"x.com", "twitter.com", "github.com", "facebook.com", "pinterest.com"} and len(parts) == 1:
        username = parts[0]
    elif host == "tiktok.com" and len(parts) == 1 and parts[0].startswith("@"):
        username = parts[0][1:]
    elif host == "youtube.com" and len(parts) == 1 and parts[0].startswith("@"):
        username = parts[0][1:]

    if not username or not re.fullmatch(r"[A-Za-z0-9._%-]{3,100}", username):
        return None
    if username.lower() in {
        "about", "accounts", "explore", "help", "home", "login", "p", "privacy",
        "reel", "reels", "search", "share", "stories", "terms", "watch",
    }:
        return None
    return username

def _usernames_from_email_mentions(
    mentions: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    usernames: Dict[str, Dict[str, str]] = {}
    for mention in mentions:
        if mention.get("matched_on") != "email":
            continue
        url = mention.get("url")
        if not isinstance(url, str):
            continue
        username = _username_from_public_profile_url(url)
        if username:
            usernames.setdefault(username.lower(), {"username": username, "source_url": url})
    return list(usernames.values())

def _sync_identity_search(
    username: Optional[str],
    full_name: Optional[str],
    company_name: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Search public indexes for corroborating usernames and candidate name matches."""
    username = username.strip() if username else None
    full_name = re.sub(r"\s+", " ", full_name).strip() if full_name else None
    company_name = re.sub(r"\s+", " ", company_name).strip() if company_name else None
    name_tokens = _name_tokens(full_name or "")
    company_tokens = _name_tokens(company_name or "")
    company_tokens = [
        token for token in company_tokens
        if token not in {"inc", "llc", "ltd", "corp", "company", "co"}
    ]

    searches: List[Dict[str, Any]] = []
    if username and len(username) >= 4:
        if full_name and len(name_tokens) >= 2:
            searches.append({
                "query": f'"{username}" "{full_name}"',
                "matched_on": "username_and_name",
                "matched_terms": [username, full_name],
                "match_confidence": "medium",
            })
        searches.append({
            "query": f'"{username}"',
            "matched_on": "username",
            "matched_terms": [username],
            "match_confidence": "medium",
        })
    if full_name and len(name_tokens) >= 2:
        if company_name and company_tokens:
            searches.append({
                "query": f'"{full_name}" "{company_name}"',
                "matched_on": "name_and_company",
                "matched_terms": [full_name, company_name],
                "match_confidence": "medium",
            })
        searches.append({
            "query": f'"{full_name}"',
            "matched_on": "name_candidate",
            "matched_terms": [full_name],
            "match_confidence": "low",
        })

    mentions: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for search in searches:
        rows = _ddgs_text(search["query"], max_results=6, timeout=12)
        if not rows:
            continue
        for row in rows:
            url = (row.get("href") or row.get("url") or "").strip()
            if not url or url in seen:
                continue
            title = row.get("title") or ""
            snippet = row.get("body") or ""
            if _is_generic_web_host(url):
                continue
            title_and_url = f"{title} {url}".lower()
            haystack = f"{title} {url} {snippet}".lower()
            if search["matched_on"] in {"username", "username_and_name"}:
                if not username or username.lower() not in title_and_url:
                    continue
            if search["matched_on"] in {
                "username_and_name", "name_and_company", "name_candidate"
            }:
                if any(token not in haystack for token in name_tokens):
                    continue
            if search["matched_on"] == "name_and_company":
                if not any(token in haystack for token in company_tokens):
                    continue
            if username and "github.com/" in url.lower() and f"/{username.lower()}" in url.lower():
                continue
            seen.add(url)
            mentions.append({
                "title": title,
                "url": url,
                "snippet": snippet,
                "matched_on": search["matched_on"],
                "matched_terms": search["matched_terms"],
                "match_confidence": search["match_confidence"],
            })
            if len(mentions) >= 8:
                return mentions
    return mentions

async def collect_identity_mentions(
    github_data: Optional[Dict[str, Any]],
    gravatar_data: Optional[Dict[str, Any]],
    company_data: Optional[Dict[str, Any]] = None,
    email_mentions: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    username = (github_data or {}).get("username")
    full_name = (github_data or {}).get("full_name") or (gravatar_data or {}).get("display_name")
    company_name = (github_data or {}).get("company") or (company_data or {}).get("title")
    mentions = await asyncio.to_thread(_sync_identity_search, username, full_name, company_name)
    seen = {mention.get("url") for mention in mentions}
    email_usernames = _usernames_from_email_mentions(email_mentions or [])
    github_username = username.lower() if isinstance(username, str) else None
    searches = [
        item for item in email_usernames
        if item["username"].lower() != github_username
    ][:3]
    username_results = await asyncio.gather(*(
        asyncio.to_thread(_sync_identity_search, item["username"], None, None)
        for item in searches
    ))
    for item, results in zip(searches, username_results):
        for mention in results:
            url = mention.get("url")
            if not url or url in seen or mention.get("matched_on") != "username":
                continue
            seen.add(url)
            mention["matched_on"] = "email_username"
            mention["matched_terms"] = [item["username"]]
            mention["match_confidence"] = "medium"
            mention["username_source_url"] = item["source_url"]
            mentions.append(mention)
            if len(mentions) >= 8:
                return mentions
    return mentions

def _sync_web_search(email: str) -> Dict[str, Any]:
    """Quoted email search. Unquoted queries match the mail provider and return login pages."""
    rows = _ddgs_text(f'"{email}"', max_results=10, timeout=15)
    if not rows:
        return {
            "source": "public-search",
            "status": "empty",
            "results": [],
            "note": "No public page contained this exact email.",
        }

    mentions = _rows_to_mentions(rows, email)
    if not mentions:
        return {
            "source": "yahoo",
            "status": "empty",
            "results": [],
            "note": "Search results did not contain this exact email.",
        }
    return {"source": "yahoo", "status": "ok", "results": mentions}

def _sync_google_maps_mentions(
    email: str, email_mentions: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    searches = [{"term": email, "matched_on": "email", "source_url": None}]
    searches.extend(
        {
            "term": item["username"],
            "matched_on": "email_username",
            "source_url": item["source_url"],
        }
        for item in _usernames_from_email_mentions(email_mentions)[:3]
    )
    mentions: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for search in searches:
        rows = _ddgs_text(
            f'"{search["term"]}" site:google.com/maps',
            max_results=5,
            timeout=12,
        )
        if not rows:
            continue
        for row in rows:
            url = (row.get("href") or row.get("url") or "").strip()
            if not url or url in seen or not _is_google_maps_url(url):
                continue
            title = row.get("title") or ""
            snippet = row.get("body") or ""
            if search["term"].lower() not in f"{title} {url} {snippet}".lower():
                continue
            seen.add(url)
            mention = {
                "title": title,
                "url": url,
                "snippet": snippet,
                "matched_on": search["matched_on"],
                "matched_terms": [search["term"]],
                "match_confidence": "high" if search["matched_on"] == "email" else "medium",
            }
            if search["source_url"]:
                mention["username_source_url"] = search["source_url"]
            mentions.append(mention)
            if len(mentions) >= 8:
                return mentions
    return mentions

async def collect_web_mentions(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    del client
    return await asyncio.to_thread(_sync_web_search, email)

LINKEDIN_POST_URL = re.compile(
    r"https?://(?:[\w-]+\.)?linkedin\.com/(?:posts|feed/update|pulse)/",
    re.I,
)

def _identity_tokens_present(
    haystack: str,
    username: Optional[str],
    full_name: Optional[str],
    require_username: bool,
    usernames: Optional[List[str]] = None,
) -> bool:
    text = haystack.lower()
    compact_text = _compact_identity(haystack)
    handles = [item for item in ([username] if username else []) + (usernames or []) if item]
    for handle in handles:
        if handle.lower() in text:
            return True
        compact_handle = _compact_identity(handle)
        if len(compact_handle) >= 5 and compact_handle in compact_text:
            return True
    if require_username:
        return False
    tokens = _name_tokens(full_name or "")
    return len(tokens) >= 2 and all(token in text for token in tokens)

def _known_usernames(
    github_data: Optional[Dict[str, Any]],
    linkedin_profile: Optional[Dict[str, Any]],
    email_mentions: Optional[List[Dict[str, Any]]] = None,
    email: Optional[str] = None,
) -> List[str]:
    found: List[str] = []
    seen: set[str] = set()

    def add(raw: Optional[str]) -> None:
        value = (raw or "").strip()
        key = value.lower()
        if len(value) < 3 or key in seen:
            return
        seen.add(key)
        found.append(value)

    add((github_data or {}).get("username"))
    add((github_data or {}).get("twitter"))
    if isinstance(linkedin_profile, dict):
        add(_username_from_public_profile_url(linkedin_profile.get("url") or ""))
    for item in _usernames_from_email_mentions(email_mentions or []):
        add(item.get("username"))
    if email and "@" in email:
        add(email.split("@", 1)[0])
    return found

def _username_variants(username: str) -> List[str]:
    variants = [username]
    compact = re.sub(r"[^A-Za-z0-9._]+", "", username)
    if compact and compact.lower() != username.lower():
        variants.append(compact)
    return variants

PUBLIC_PROFILE_SITES = (
    {"platform": "instagram", "label": "Instagram", "url": "https://www.instagram.com/{username}/"},
    {"platform": "twitter", "label": "Twitter / X", "url": "https://x.com/{username}"},
    {"platform": "facebook", "label": "Facebook", "url": "https://www.facebook.com/{username}"},
    {"platform": "pinterest", "label": "Pinterest", "url": "https://www.pinterest.com/{username}/"},
    {"platform": "tiktok", "label": "TikTok", "url": "https://www.tiktok.com/@{username}"},
    {"platform": "youtube", "label": "YouTube", "url": "https://www.youtube.com/@{username}"},
    {"platform": "medium", "label": "Medium", "url": "https://medium.com/@{username}"},
    {"platform": "gitlab", "label": "GitLab", "url": "https://gitlab.com/{username}"},
    {"platform": "huggingface", "label": "Hugging Face", "url": "https://huggingface.co/{username}"},
)

GENERIC_PROFILE_TITLES = {
    "x", "twitter", "instagram", "facebook", "pinterest", "tiktok",
    "youtube", "medium", "gitlab", "huggingface", "reddit", "about.me",
    "tiktok - make your day", "make your day",
}
GENERIC_PROFILE_TITLE_PHRASES = (
    "make your day",
    "tiktok - make your day",
)
GENERIC_PROFILE_BIOS = (
    "share your videos with friends, family and the world",
    "the world's biggest collection of ideas",
    "user profile of",
    "on hugging face",
    "find local businesses",
    "see instagram photos and videos",
    "instagram photos and videos",
    "see facebook photos",
    "join facebook",
    "is on facebook",
    "profile | pinterest",
    "google maps",
    "sign in to",
    "log in to",
)

def _drop_generic_bio(summary: Optional[str]) -> Optional[str]:
    value = (summary or "").strip()
    lowered = value.lower()
    if not value or any(phrase in lowered for phrase in GENERIC_PROFILE_BIOS):
        return None
    return value

def _is_generic_profile_title(title: Optional[str]) -> bool:
    raw = re.sub(r"\s+", " ", (title or "")).strip().lower()
    cleaned = _clean_public_profile_title(title).lower()
    if not cleaned or raw in GENERIC_PROFILE_TITLES or cleaned in GENERIC_PROFILE_TITLES:
        return True
    return any(phrase in raw or phrase in cleaned for phrase in GENERIC_PROFILE_TITLE_PHRASES)

def _profile_text_matches_username(username: str, page: Dict[str, Any]) -> bool:
    details = page.get("details") or {}
    haystack = " ".join(
        str(part or "")
        for part in (
            page.get("title"),
            page.get("summary"),
            details.get("full_name"),
            details.get("username"),
        )
    )
    if username.lower() in haystack.lower():
        return True
    compact_username = _compact_identity(username)
    return len(compact_username) >= 5 and compact_username in _compact_identity(haystack)

def _keep_public_social_profile(profile: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(profile, dict) or not profile.get("url"):
        return False
    title = profile.get("title") or (profile.get("public_page") or {}).get("title")
    if _is_generic_profile_title(title):
        return False
    username = profile.get("username")
    if not username:
        return True
    return _profile_text_matches_username(
        username,
        {
            "title": profile.get("title") or (profile.get("public_page") or {}).get("title"),
            "summary": profile.get("bio") or profile.get("snippet") or (profile.get("public_page") or {}).get("summary"),
            "details": profile.get("details") or {},
        },
    )

def _clean_public_profile_title(title: Optional[str]) -> str:
    value = re.sub(r"\s+", " ", (title or "")).strip()
    value = re.sub(r"\s*[•·]\s*Instagram photos and videos$", "", value, flags=re.I)
    value = re.sub(r"\s*-\s*Profile\s*\|\s*Pinterest$", "", value, flags=re.I)
    value = re.sub(r"\s*\|\s*(LinkedIn|Facebook|Pinterest|YouTube|TikTok|GitLab|Medium)$", "", value, flags=re.I)
    return value.strip(" -|")

def _clean_public_profile_bio(platform: str, summary: Optional[str]) -> Optional[str]:
    value = _clean_indexed_snippet(summary)
    if not value:
        return None
    if platform == "instagram":
        quoted = re.search(r'on Instagram:\s*"(.*)"\s*$', value)
        if quoted and quoted.group(1).strip():
            return quoted.group(1).strip()
        stats = re.match(
            r"(\d[\d,.]*\s+Followers?,\s+\d[\d,.]*\s+Following,\s+\d[\d,.]*\s+Posts?)",
            value,
            flags=re.I,
        )
        if stats:
            return stats.group(1)
        if "see instagram photos" in value.lower():
            return None
    return _drop_generic_bio(value)

async def _probe_public_profile(
    client: httpx.AsyncClient,
    site: Dict[str, str],
    username: str,
) -> Optional[Dict[str, Any]]:
    url = site["url"].format(username=quote(username, safe="._-"))
    page = await read_public_page(client, url, site["platform"])
    if not page.get("fetched"):
        return None
    title = _clean_public_profile_title(page.get("title"))
    if _is_generic_profile_title(page.get("title")) or not title:
        return None
    if not _profile_text_matches_username(username, page):
        return None
    details = page.get("details") or {}
    bio = details.get("about") or _clean_public_profile_bio(site["platform"], page.get("summary"))
    if site["platform"] == "facebook" and bio and bio.lower().count("facebook") >= 2:
        bio = None
    image_url = details.get("avatar_url") or page.get("image_url")
    if image_url and "default_open_graph" in image_url:
        image_url = None
        page = {**page, "image_url": None}
    public_page = {key: value for key, value in page.items() if key != "details"}
    return {
        "platform": site["platform"],
        "label": site["label"],
        "url": page.get("final_url") or url,
        "username": username,
        "title": title,
        "snippet": bio,
        "bio": bio,
        "avatar_url": image_url,
        "details": details,
        "matched_by": "username",
        "public_page": public_page,
    }

async def collect_public_social_profiles(
    github_data: Optional[Dict[str, Any]],
    linkedin_profile: Optional[Dict[str, Any]],
    email_mentions: Optional[List[Dict[str, Any]]] = None,
    email: Optional[str] = None,
    gravatar_data: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    usernames: List[str] = []
    seen_names: set[str] = set()
    for raw in _known_usernames(github_data, linkedin_profile, email_mentions, email):
        for variant in _username_variants(raw):
            key = variant.lower()
            if key not in seen_names:
                seen_names.add(key)
                usernames.append(variant)
    for account in (gravatar_data or {}).get("linked_accounts") or []:
        handle = _username_from_public_profile_url(account.get("url") or "")
        if handle and handle.lower() not in seen_names:
            seen_names.add(handle.lower())
            usernames.append(handle)
    usernames = usernames[:5]
    if not usernames:
        return []

    profiles: List[Dict[str, Any]] = []
    seen_urls: set[str] = set()
    semaphore = asyncio.Semaphore(8)
    async with httpx.AsyncClient(headers=HTTP_HEADERS, timeout=12, follow_redirects=True) as client:
        async def run(site: Dict[str, str], username: str) -> Optional[Dict[str, Any]]:
            async with semaphore:
                try:
                    return await _probe_public_profile(client, site, username)
                except Exception:
                    return None

        results = await asyncio.gather(*(
            run(site, username)
            for username in usernames
            for site in PUBLIC_PROFILE_SITES
        ))
    for profile in results:
        if not profile:
            continue
        key = f"{profile['platform']}:{_compact_identity(profile.get('username') or '')}"
        if key in seen_urls:
            continue
        if not _keep_public_social_profile(profile):
            continue
        seen_urls.add(key)
        profiles.append(profile)
    return profiles

async def enrich_cached_social_profiles(profiles: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    enriched: List[Dict[str, Any]] = []
    async with httpx.AsyncClient(headers=HTTP_HEADERS, timeout=12, follow_redirects=True) as client:
        for profile in profiles:
            if not isinstance(profile, dict) or not profile.get("url"):
                continue
            page = await read_public_page(client, profile["url"], profile.get("platform"))
            if not page.get("fetched"):
                if _keep_public_social_profile(profile):
                    enriched.append(profile)
                continue
            details = page.get("details") or {}
            bio = details.get("about") or _clean_public_profile_bio(
                profile.get("platform") or "",
                page.get("summary") or profile.get("bio"),
            )
            updated = {
                **profile,
                "title": _clean_public_profile_title(page.get("title") or profile.get("title")),
                "bio": bio,
                "snippet": bio,
                "details": details,
                "avatar_url": details.get("avatar_url") or page.get("image_url") or profile.get("avatar_url"),
                "public_page": {key: value for key, value in page.items() if key != "details"},
            }
            if _keep_public_social_profile(updated):
                enriched.append(updated)
    return enriched

async def _huggingface_overview(
    client: httpx.AsyncClient,
    username: str,
) -> Optional[Dict[str, Any]]:
    try:
        response = await client.get(
            f"https://huggingface.co/api/users/{quote(username, safe='._-')}/overview",
            timeout=12,
        )
    except Exception:
        return None
    if response.status_code >= 400:
        return None
    try:
        payload = response.json()
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None

def _huggingface_profile_from_overview(
    overview: Dict[str, Any],
    matched_by: str,
) -> Optional[Dict[str, Any]]:
    username = (overview.get("user") or "").strip()
    full_name = (overview.get("fullname") or "").strip()
    if not username:
        return None
    avatar = overview.get("avatarUrl") or ""
    if avatar.startswith("/"):
        avatar = f"https://huggingface.co{avatar}"
    if avatar.endswith(".svg"):
        avatar = None
    details = {
        "full_name": full_name or None,
        "created_at": overview.get("createdAt"),
        "followers": overview.get("numFollowers"),
        "following": overview.get("numFollowing"),
        "models": overview.get("numModels"),
        "datasets": overview.get("numDatasets"),
        "spaces": overview.get("numSpaces"),
        "avatar_url": avatar,
    }
    details = {key: value for key, value in details.items() if value is not None}
    title = f"{username} ({full_name})" if full_name else username
    return {
        "platform": "huggingface",
        "label": "Hugging Face",
        "url": f"https://huggingface.co/{username}",
        "username": username,
        "title": title,
        "snippet": None,
        "bio": None,
        "avatar_url": avatar,
        "details": details,
        "matched_by": matched_by,
        "matched_name": full_name or None,
    }

async def collect_huggingface_profiles(
    github_data: Optional[Dict[str, Any]],
    linkedin_profile: Optional[Dict[str, Any]],
    gravatar_data: Optional[Dict[str, Any]] = None,
    email: Optional[str] = None,
) -> List[Dict[str, Any]]:
    full_name = (
        (github_data or {}).get("full_name")
        or (gravatar_data or {}).get("display_name")
        or ""
    ).strip()
    if len(_name_tokens(full_name)) < 2:
        return []
    known = {
        _compact_identity(item)
        for item in _known_usernames(github_data, linkedin_profile, None, email)
    }
    company_tokens = _company_tokens_from_profiles(github_data, linkedin_profile, full_name)
    profiles: List[Dict[str, Any]] = []
    async with httpx.AsyncClient(headers=HTTP_HEADERS, timeout=12, follow_redirects=True) as client:
        try:
            response = await client.get(
                "https://huggingface.co/api/quicksearch",
                params={"q": full_name, "type": "user"},
            )
            users = (response.json() or {}).get("users") or [] if response.status_code < 400 else []
        except Exception:
            users = []
        exact = [
            user for user in users
            if isinstance(user, dict)
            and (user.get("fullname") or "").strip().lower() == full_name.lower()
            and (user.get("user") or "").strip()
        ]
        for user in exact:
            username = user["user"].strip()
            compact = _compact_identity(username)
            corroborated = compact in known or any(token in compact for token in company_tokens)
            if not corroborated and len(exact) > 1:
                continue
            overview = await _huggingface_overview(client, username) or {
                "user": username,
                "fullname": user.get("fullname"),
                "avatarUrl": user.get("avatarUrl"),
            }
            profile = _huggingface_profile_from_overview(
                overview,
                "username" if compact in known else "verified_fullname",
            )
            if profile:
                profiles.append(profile)
    return profiles

def _sync_public_posts(
    username: Optional[Any],
    full_name: Optional[str],
) -> Dict[str, List[Dict[str, Any]]]:
    """Collect publicly indexed posts that mention a known username or full name."""
    if isinstance(username, (list, tuple)):
        usernames = [str(item).strip() for item in username if str(item).strip()]
    elif username:
        usernames = [str(username).strip()]
    else:
        usernames = []
    usernames = [item for item in usernames if len(item) >= 3]
    full_name = re.sub(r"\s+", " ", full_name).strip() if full_name else None
    searches: List[Dict[str, Any]] = []
    for handle in usernames:
        searches.extend([
            {"network": "linkedin", "query": f'"{handle}" site:linkedin.com/posts', "require_username": True, "username": handle},
            {"network": "google", "query": f'"{handle}" site:google.com/maps', "require_username": True, "username": handle},
        ])
    if full_name and len(_name_tokens(full_name)) >= 2:
        searches.append({
            "network": "linkedin",
            "query": f'"{full_name}" site:linkedin.com/posts',
            "require_username": False,
            "username": usernames[0] if usernames else None,
        })

    posts: Dict[str, List[Dict[str, Any]]] = {"linkedin": [], "google": []}
    seen: set[str] = set()
    for search in searches:
        if len(posts[search["network"]]) >= 5:
            continue
        rows = _ddgs_text(search["query"], max_results=6, timeout=12)
        if not rows and search["network"] == "linkedin" and full_name:
            rows = _ddgs_text(f'"{full_name}" linkedin post', max_results=6, timeout=12)
        if not rows:
            continue
        for row in rows:
            url = (row.get("href") or row.get("url") or "").strip()
            if not url or url in seen:
                continue
            title = (row.get("title") or "").strip()
            snippet = _clean_indexed_snippet(row.get("body") or "")
            haystack = f"{title} {url} {snippet}"
            if search["network"] == "linkedin" and not LINKEDIN_POST_URL.search(url):
                continue
            if search["network"] == "google" and not _is_google_public_post_url(url):
                continue
            if not _identity_tokens_present(
                haystack,
                search.get("username"),
                full_name,
                search["require_username"],
                usernames,
            ):
                continue
            seen.add(url)
            posts[search["network"]].append({
                "title": title,
                "url": url,
                "snippet": snippet,
                "matched_on": "username" if search["require_username"] else "name",
                "matched_terms": [search["username"]] if search["require_username"] and search.get("username") else [full_name],
            })
            if len(posts[search["network"]]) >= 5:
                break
    return posts

async def collect_public_posts(
    github_data: Optional[Dict[str, Any]],
    linkedin_profile: Optional[Dict[str, Any]],
    email_mentions: Optional[List[Dict[str, Any]]] = None,
    email: Optional[str] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    usernames = _known_usernames(github_data, linkedin_profile, email_mentions, email)
    full_name = (github_data or {}).get("full_name")
    return await asyncio.to_thread(_sync_public_posts, usernames, full_name)

def first_profile_mention(
    mentions: List[Dict[str, Any]], pattern: re.Pattern
) -> Optional[Dict[str, Any]]:
    for mention in mentions:
        if pattern.match(mention.get("url", "")):
            return mention
    return None

def _profile_match_source(mention: Optional[Dict[str, Any]]) -> str:
    if not mention:
        return "public_search"
    if mention.get("matched_on") == "email":
        return "email_mention"
    if mention.get("matched_on") == "email_username":
        return "email_username"
    return "username"

def _name_tokens(value: str) -> List[str]:
    return [token for token in re.split(r"[^a-z0-9]+", value.lower()) if len(token) >= 3]

def _linkedin_slug(url: str) -> str:
    slug = url.split("?")[0].rstrip("/").split("/in/")[-1].lower()
    return re.sub(r"-[0-9a-f]{5,}$", "", slug)

def _clean_linkedin_title(title: Optional[str]) -> str:
    value = (title or "").strip()
    value = re.split(r"\s*\|\s*LinkedIn", value, maxsplit=1, flags=re.I)[0].strip()
    return value

def _linkedin_headline(title: Optional[str], full_name: Optional[str] = None) -> Optional[str]:
    cleaned = _clean_linkedin_title(title)
    if not cleaned:
        return None
    name = (full_name or "").strip()
    if name and cleaned.lower().startswith(name.lower()):
        rest = cleaned[len(name):].strip(" -–|")
        return rest or None
    if " - " in cleaned:
        rest = cleaned.split(" - ", 1)[1].strip()
        return rest or None
    return None

def _company_tokens_from_profiles(
    github_data: Optional[Dict[str, Any]],
    linkedin_profile: Optional[Dict[str, Any]],
    full_name: Optional[str] = None,
) -> List[str]:
    texts = [
        (github_data or {}).get("company") or "",
        (linkedin_profile or {}).get("title") or "" if isinstance(linkedin_profile, dict) else "",
        (linkedin_profile or {}).get("snippet") or "" if isinstance(linkedin_profile, dict) else "",
        _linkedin_headline(
            (linkedin_profile or {}).get("title") if isinstance(linkedin_profile, dict) else None,
            full_name,
        ) or "",
    ]
    skip = set(_name_tokens(full_name or "")) | {
        "linkedin", "profile", "developer", "working", "currently", "skills",
        "background", "foundation", "machine", "learning", "automation",
    }
    tokens: List[str] = []
    seen: set[str] = set()
    for text in texts:
        for token in _name_tokens(text):
            if token in skip or token in seen:
                continue
            seen.add(token)
            tokens.append(token)
    return tokens

def _linkedin_name_candidates(
    email: str,
    github_data: Optional[Dict[str, Any]],
    gravatar_data: Optional[Dict[str, Any]],
) -> List[Dict[str, str]]:
    candidates: List[Dict[str, str]] = []
    seen: set[str] = set()

    def add(raw: Optional[str], matched_by: str) -> None:
        if not raw or "@" in raw:
            return
        name = re.sub(r"\s+", " ", raw).strip()
        key = name.lower()
        if len(_name_tokens(name)) == 0 or key in seen:
            return
        seen.add(key)
        candidates.append({"name": name, "matched_by": matched_by})

    add((github_data or {}).get("full_name"), "github_name")
    add((gravatar_data or {}).get("display_name"), "gravatar_name")
    local = email.split("@")[0]
    add(re.sub(r"[._+\-]+", " ", local), "email_local_part")
    return candidates

def _linkedin_slug_matches(
    slug: str,
    tokens: List[str],
    usernames: Optional[List[str]] = None,
) -> bool:
    compact_slug = _compact_identity(slug)
    if tokens and all(token in slug or token in compact_slug for token in tokens):
        return True
    for username in usernames or []:
        compact_username = _compact_identity(username)
        if len(compact_username) >= 5 and compact_username in compact_slug:
            return True
    return False

def _linkedin_url_from_row(row: Dict[str, Any]) -> Optional[str]:
    for value in (row.get("href"), row.get("url"), row.get("title"), row.get("body")):
        match = PROFILE_URLS["linkedin"].search(str(value or ""))
        if match:
            return match.group(0).split("?")[0].rstrip("/")
    return None

def _linkedin_from_search_rows(
    rows: List[Dict[str, Any]],
    tokens: List[str],
    matched_name: Optional[str],
    matched_by: str,
    usernames: Optional[List[str]] = None,
) -> Optional[Dict[str, str]]:
    best: Optional[Dict[str, str]] = None
    best_rank = -1
    for index, row in enumerate(rows):
        url = _linkedin_url_from_row(row)
        if not url:
            continue
        slug = _linkedin_slug(url)
        if not _linkedin_slug_matches(slug, tokens, usernames):
            continue
        if best is None or index < best_rank:
            title = (row.get("title") or "").split("|")[0].strip()
            best = {
                "url": url,
                "title": title,
                "snippet": _clean_indexed_snippet(row.get("body") or ""),
                "matched_name": matched_name,
                "matched_by": matched_by,
            }
            best_rank = index
    return best

def _sync_linkedin_by_name(
    candidates: List[Dict[str, str]],
    usernames: Optional[List[str]] = None,
) -> Optional[Dict[str, str]]:
    """LinkedIn does not publish the email. Match a public /in/ URL from the known name."""
    handles = [item for item in (usernames or []) if item]
    deadline = time.monotonic() + LINKEDIN_SEARCH_BUDGET_SECONDS

    def search_rows(query: str) -> List[Dict[str, Any]]:
        for backend in LINKEDIN_SEARCH_BACKENDS:
            remaining = deadline - time.monotonic()
            if remaining <= 1:
                return []
            rows = _ddgs_backend_rows(
                query,
                backend,
                max_results=8,
                timeout=max(3, min(8, int(remaining))),
            )
            if rows:
                return rows
        return []

    for candidate in candidates:
        tokens = _name_tokens(candidate["name"])
        queries = [
            (f'site:linkedin.com/in "{candidate["name"]}"', candidate["matched_by"]),
            (f'"{candidate["name"]}" linkedin', candidate["matched_by"]),
        ]
        for handle in handles[:2]:
            compact_handle = _compact_identity(handle)
            queries.append((f'site:linkedin.com/in "{compact_handle or handle}"', "username"))
        for query, matched_by in queries:
            if time.monotonic() >= deadline:
                return None
            rows = search_rows(query)
            found = _linkedin_from_search_rows(
                rows,
                tokens,
                candidate["name"],
                matched_by,
                handles,
            )
            if found:
                return found
            # Keep looking if this engine returned other people's profiles.
            if rows:
                for backend in LINKEDIN_SEARCH_BACKENDS[1:]:
                    remaining = deadline - time.monotonic()
                    if remaining <= 1:
                        return None
                    extra = _ddgs_backend_rows(
                        query,
                        backend,
                        max_results=8,
                        timeout=max(3, min(8, int(remaining))),
                    )
                    found = _linkedin_from_search_rows(
                        extra,
                        tokens,
                        candidate["name"],
                        matched_by,
                        handles,
                    )
                    if found:
                        return found
    for handle in handles[:2]:
        if time.monotonic() >= deadline:
            return None
        query = f'site:linkedin.com/in "{_compact_identity(handle) or handle}"'
        rows = search_rows(query)
        found = _linkedin_from_search_rows(rows, [], handle, "username", [handle])
        if found:
            return found
    return None

async def collect_linkedin_by_name(
    email: str,
    github_data: Optional[Dict[str, Any]],
    gravatar_data: Optional[Dict[str, Any]],
) -> Optional[Dict[str, str]]:
    candidates = _linkedin_name_candidates(email, github_data, gravatar_data)
    usernames = _known_usernames(github_data, None, None, email)
    if not candidates and not usernames:
        return None
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_sync_linkedin_by_name, candidates, usernames),
            timeout=LINKEDIN_SEARCH_BUDGET_SECONDS + 5,
        )
    except asyncio.TimeoutError:
        log.warning("LinkedIn public search timed out")
        return None

def _linkedin_profile_from_mentions(
    mentions: List[Dict[str, Any]],
    candidates: List[Dict[str, str]],
) -> Optional[Dict[str, str]]:
    """Use an indexed LinkedIn /in/ URL already present in public web results."""
    for mention in mentions:
        url = ((mention.get("url") or "").split("?")[0]).rstrip("/")
        if not url or not PROFILE_URLS["linkedin"].match(url):
            continue
        slug = _linkedin_slug(url)
        matched_by = mention.get("matched_on") or "name_candidate"
        matched_name = None
        if matched_by in {"email", "email_username"}:
            matched_name = (candidates[0]["name"] if candidates else None)
        else:
            for candidate in candidates:
                tokens = _name_tokens(candidate["name"])
                if tokens and all(token in slug for token in tokens):
                    matched_name = candidate["name"]
                    matched_by = (
                        "github_name" if candidate["matched_by"] == "github_name"
                        else "gravatar_name" if candidate["matched_by"] == "gravatar_name"
                        else "email_local_part"
                    )
                    break
            if not matched_name:
                continue
        return {
            "url": url,
            "title": _clean_linkedin_title(mention.get("title")),
            "snippet": _clean_indexed_snippet(mention.get("snippet") or ""),
            "matched_name": matched_name,
            "matched_by": matched_by if matched_by != "email" else "email_mention",
        }
    return None

def _linkedin_profile_from_posts(
    posts: Optional[List[Dict[str, Any]]],
    full_name: Optional[str],
) -> Optional[Dict[str, str]]:
    tokens = _name_tokens(full_name or "")
    if len(tokens) < 2:
        return None
    for post in posts or []:
        url = post.get("url") or ""
        match = re.search(r"linkedin\.com/posts/([^_/?#]+)", url, flags=re.I)
        if not match:
            continue
        slug = match.group(1).lower()
        if any(token not in slug for token in tokens):
            continue
        return {
            "url": f"https://www.linkedin.com/in/{slug}",
            "title": full_name,
            "snippet": None,
            "matched_name": full_name,
            "matched_by": "linkedin_post",
        }
    return None

def _meta_content(soup: BeautifulSoup, prop: Optional[str] = None, name: Optional[str] = None) -> Optional[str]:
    tag = soup.find("meta", property=prop) if prop else soup.find("meta", attrs={"name": name})
    content = tag.get("content", "").strip() if tag else ""
    return content or None

def _public_image(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    lowered = url.lower()
    if "static.licdn.com" in lowered or "ghost-person" in lowered or "linkedin-bug" in lowered:
        return None
    return url

def _json_field(html: str, key: str) -> Optional[str]:
    match = re.search(
        rf'"{re.escape(key)}"\s*:\s*("(?:\\.|[^"\\])*"|[0-9]+|true|false|null)',
        html,
    )
    if not match:
        return None
    raw = match.group(1)
    if raw in {"null", "true", "false"}:
        return None if raw == "null" else raw
    if raw.startswith('"'):
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            value = raw.strip('"')
        value = str(value).strip()
        return value or None
    return raw

def _int_field(html: str, key: str) -> Optional[int]:
    value = _json_field(html, key)
    if value is None or not re.fullmatch(r"\d+", value):
        return None
    return int(value)

def _instagram_details_from_summary(summary: Optional[str]) -> Dict[str, Any]:
    text = summary or ""
    details: Dict[str, Any] = {}
    stats = re.search(
        r"([\d,.]+)\s+Followers?,\s+([\d,.]+)\s+Following,\s+([\d,.]+)\s+Posts?",
        text,
        flags=re.I,
    )
    if stats:
        details["followers"] = int(stats.group(1).replace(",", ""))
        details["following"] = int(stats.group(2).replace(",", ""))
        details["posts"] = int(stats.group(3).replace(",", ""))
    quoted = re.search(r'on Instagram:\s*"(.*)"\s*$', text)
    if quoted and quoted.group(1).strip():
        details["about"] = quoted.group(1).strip()
    name = re.search(r"^(.*?)\s+\(@", text)
    if not name:
        name = re.search(r"from\s+(.*?)\s+\(@", text)
    return details

def _public_profile_details_from_html(html: str, platform: Optional[str], summary: Optional[str] = None) -> Dict[str, Any]:
    details: Dict[str, Any] = {}
    if platform == "instagram":
        details.update(_instagram_details_from_summary(summary))
        about = _json_field(html, "biography")
        if about:
            details["about"] = about
        website = _json_field(html, "external_url")
        if website:
            details["website"] = website
        full_name = _json_field(html, "full_name")
        if full_name:
            details["full_name"] = full_name
    if platform == "pinterest":
        for key, dest in (
            ("full_name", "full_name"),
            ("about", "about"),
            ("website_url", "website"),
            ("created_at", "created_at"),
        ):
            value = _json_field(html, key)
            if value:
                details[dest] = value
        for key, dest in (
            ("follower_count", "followers"),
            ("following_count", "following"),
            ("pin_count", "posts"),
            ("board_count", "boards"),
        ):
            value = _int_field(html, key)
            if value is not None:
                details[dest] = value
        avatar = _json_field(html, "image_large_url") or _json_field(html, "image_medium_url")
        if avatar and "default" not in avatar:
            details["avatar_url"] = avatar
    return details

async def read_public_page(
    client: httpx.AsyncClient,
    url: str,
    platform: Optional[str] = None,
) -> Dict[str, Any]:
    """Read title, summary, and image from a page that is already public."""
    try:
        response = await client.get(url, timeout=12, follow_redirects=True)
    except Exception as exc:
        return {"fetched": False, "error": type(exc).__name__}
    final_url = str(response.url)
    if response.status_code >= 400:
        return {"fetched": False, "status_code": response.status_code, "final_url": final_url}
    if any(part in final_url.lower() for part in ("/login", "authwall", "accounts.google.com")):
        return {"fetched": False, "reason": "login_wall", "final_url": final_url}
    soup = BeautifulSoup(response.text, "html.parser")
    title = _meta_content(soup, prop="og:title")
    if not title and soup.title and soup.title.string:
        title = soup.title.string.strip()
    summary = _meta_content(soup, prop="og:description") or _meta_content(soup, name="description")
    if title and "sign in" in title.lower() and "linkedin" in title.lower():
        return {"fetched": False, "reason": "login_wall", "final_url": final_url}
    details = _public_profile_details_from_html(response.text, platform, summary)
    image_url = details.get("avatar_url") or _public_image(_meta_content(soup, prop="og:image"))
    if image_url and "default_open_graph" in image_url:
        image_url = None
    return {
        "fetched": True,
        "final_url": final_url,
        "title": title,
        "summary": summary,
        "image_url": image_url,
        "details": details,
    }

def _first_maps_url(rows: List[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    for row in rows:
        url = (row.get("href") or row.get("url") or "").strip()
        contrib = MAPS_CONTRIB_URL.match(url)
        if contrib:
            return {"url": contrib.group(0), "kind": "contributor", "title": (row.get("title") or "").strip()}
    return None

def _sync_maps_by_name(candidates: List[Dict[str, str]]) -> Optional[Dict[str, str]]:
    """Find a public Maps contributor page when a search engine has indexed it."""
    for candidate in candidates:
        if candidate["matched_by"] == "email_local_part":
            continue
        query = f'site:google.com/maps/contrib "{candidate["name"]}"'
        rows = _ddgs_text(query, max_results=6, timeout=15)
        if not rows:
            continue
        found = _first_maps_url(rows)
        if found:
            found["matched_name"] = candidate["name"]
            found["matched_by"] = candidate["matched_by"]
            return found
    return None

def _normalize_google_place(place: Dict[str, Any]) -> Dict[str, Any]:
    reviews = []
    for review in place.get("reviews") or []:
        author = review.get("authorAttribution") or {}
        review_text = review.get("text") or {}
        reviews.append({
            "rating": review.get("rating"),
            "text": review_text.get("text"),
            "published_at": review.get("publishTime"),
            "relative_published_at": review.get("relativePublishTimeDescription"),
            "author_name": author.get("displayName"),
            "author_url": author.get("uri"),
            "author_photo_url": author.get("photoUri"),
            "url": review.get("googleMapsUri"),
        })
    display_name = place.get("displayName") or {}
    return {
        "id": place.get("id"),
        "name": display_name.get("text"),
        "address": place.get("formattedAddress"),
        "url": place.get("googleMapsUri"),
        "rating": place.get("rating"),
        "review_count": place.get("userRatingCount"),
        "reviews": reviews,
    }

def _google_places_error(response: httpx.Response) -> str:
    try:
        message = response.json().get("error", {}).get("message")
    except (ValueError, AttributeError):
        message = None
    return message or f"Google Places API returned HTTP {response.status_code}."

async def collect_google_places_by_name(
    client: httpx.AsyncClient, candidates: List[Dict[str, str]]
) -> Dict[str, Any]:
    candidate = next(
        (item for item in candidates if item.get("name", "").strip()),
        None,
    )
    if not candidate:
        return {"status": "no_query", "places": []}
    if not GOOGLE_PLACES_API_KEY:
        return {
            "status": "not_configured",
            "error": "GOOGLE_PLACES_API_KEY is not configured.",
            "places": [],
        }

    query = candidate["name"].strip()
    try:
        response = await client.post(
            GOOGLE_PLACES_TEXT_SEARCH_URL,
            headers={
                "X-Goog-Api-Key": GOOGLE_PLACES_API_KEY,
                "X-Goog-FieldMask": GOOGLE_PLACES_TEXT_FIELDS,
            },
            json={"textQuery": query},
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("Google Places returned an unexpected response.")
        places = [
            _normalize_google_place(place)
            for place in payload.get("places", [])
            if isinstance(place, dict)
        ][:3]
    except httpx.HTTPStatusError as exc:
        log.warning("Google Places search failed with HTTP %s", exc.response.status_code)
        return {"status": "error", "error": _google_places_error(exc.response), "places": []}
    except httpx.RequestError as exc:
        log.warning("Google Places search request failed: %s", type(exc).__name__)
        return {
            "status": "error",
            "error": f"Google Places request failed ({type(exc).__name__}).",
            "places": [],
        }
    except (ValueError, AttributeError) as exc:
        log.exception("Google Places returned an invalid search response")
        return {
            "status": "error",
            "error": f"Google Places returned an invalid response ({type(exc).__name__}).",
            "places": [],
        }

    return {
        "status": "ok" if places else "empty",
        "query": query,
        "matched_name": candidate["name"],
        "matched_by": candidate.get("matched_by"),
        "places": places,
        "match_notice": (
            "These are name-based place candidates, not evidence that the person owns, "
            "visited, or reviewed a place."
        ),
    }

def _sync_contrib_reviews(contrib_url: str) -> List[Dict[str, str]]:
    """Query search indexes for publicly cached reviews under a specific Maps contributor URL."""
    clean_url = contrib_url.split("?")[0].rstrip("/")
    domain_and_path = re.sub(r"^https?://(?:www\.)?", "", clean_url)
    reviews: List[Dict[str, str]] = []
    seen: set[str] = set()

    for query in (f'site:{domain_and_path}', f'"{domain_and_path}"'):
        rows = _ddgs_text(query, max_results=10, timeout=12)
        if not rows:
            continue
        for row in rows:
            url = (row.get("href") or row.get("url") or "").strip()
            if not url or url in seen:
                continue
            seen.add(url)
            reviews.append({
                "title": (row.get("title") or "").strip(),
                "url": url,
                "snippet": (row.get("body") or "").strip(),
            })
    return reviews

async def collect_google_place_details(
    client: httpx.AsyncClient, place_id: str
) -> Dict[str, Any]:
    if not GOOGLE_PLACES_API_KEY:
        return {"status": "not_configured", "error": "GOOGLE_PLACES_API_KEY is not configured."}
    try:
        response = await client.get(
            f"https://places.googleapis.com/v1/places/{place_id}",
            headers={
                "X-Goog-Api-Key": GOOGLE_PLACES_API_KEY,
                "X-Goog-FieldMask": GOOGLE_PLACE_FIELDS,
            },
        )
        response.raise_for_status()
        return {"status": "ok", "place": _normalize_google_place(response.json())}
    except httpx.HTTPStatusError as exc:
        log.warning("Google Place details failed with HTTP %s", exc.response.status_code)
        return {"status": "error", "error": _google_places_error(exc.response)}
    except httpx.RequestError as exc:
        log.warning("Google Place details request failed: %s", type(exc).__name__)
        return {
            "status": "error",
            "error": f"Google Places request failed ({type(exc).__name__}).",
        }
    except (ValueError, AttributeError) as exc:
        log.exception("Google Places returned an invalid place response")
        return {
            "status": "error",
            "error": f"Google Places returned an invalid response ({type(exc).__name__}).",
        }

async def refresh_cached_google_places(
    maps: Optional[Dict[str, Any]], candidates: List[Dict[str, str]]
) -> Optional[Dict[str, Any]]:
    if not isinstance(maps, dict):
        return maps
    place_ids = [
        place["id"]
        for place in maps.get("places", [])
        if isinstance(place, dict) and place.get("id")
    ]
    if not place_ids:
        if maps.get("status") not in {"not_configured", "no_query"}:
            return maps
        async with httpx.AsyncClient(timeout=10) as client:
            places_data = await collect_google_places_by_name(client, candidates)
        return {**maps, **places_data}
    if not GOOGLE_PLACES_API_KEY:
        return {
            **maps,
            "status": "not_configured",
            "places": [],
            "error": "Set GOOGLE_PLACES_API_KEY to refresh Google Places results.",
        }

    async with httpx.AsyncClient(timeout=10) as client:
        results = await asyncio.gather(
            *(collect_google_place_details(client, place_id) for place_id in place_ids)
        )
    places = [result["place"] for result in results if result.get("place")]
    errors = [result["error"] for result in results if result.get("error")]
    return {
        **maps,
        "status": "ok" if places else "error" if errors else "empty",
        "places": places,
        **({"error": "; ".join(errors)} if errors else {}),
    }

INSTAGRAM_PROFILE = re.compile(r"https?://(?:www\.)?instagram\.com/([A-Za-z0-9._]+)/?", re.I)
FACEBOOK_PROFILE = re.compile(r"https?://(?:www\.)?facebook\.com/([A-Za-z0-9.]+)/?", re.I)
INSTAGRAM_SKIP = {"explore", "popular", "p", "reel", "reels", "stories", "accounts", "about", "directory"}
FACEBOOK_SKIP = {"login", "public", "groups", "sharer", "help", "watch", "stories", "privacy", "policies", "profile.php", "pages"}

def _slug_has_tokens(slug: str, tokens: List[str]) -> bool:
    compact = re.sub(r"[^a-z0-9]", "", slug.lower())
    return all(token in compact for token in tokens)

def _sync_social_by_name(
    candidates: List[Dict[str, str]],
    site: str,
    known_handles: Optional[List[str]] = None,
) -> Optional[Dict[str, Any]]:
    pattern = INSTAGRAM_PROFILE if site == "instagram" else FACEBOOK_PROFILE
    skipped = INSTAGRAM_SKIP if site == "instagram" else FACEBOOK_SKIP
    known_handles_lower = {h.lower() for h in (known_handles or []) if h}

    best_match: Optional[Dict[str, Any]] = None
    best_score = 0

    for candidate in candidates:
        tokens = _name_tokens(candidate["name"])
        query = (
            f'site:{site}.com/{candidate["name"]}'
            if candidate["matched_by"] == "email_local_part"
            else f'site:{site}.com "{candidate["name"]}"'
        )
        rows = _ddgs_text(query, max_results=6, timeout=15)
        if not rows:
            continue

        for row in rows:
            url = (row.get("href") or row.get("url") or "").split("?")[0].rstrip("/")
            match = pattern.match(url + "/")
            if not match:
                continue
            slug = match.group(1)
            if slug.lower() in skipped:
                continue

            title = (row.get("title") or "").split("|")[0].strip()
            snippet = (row.get("body") or "").strip()
            haystack = f"{title} {snippet}".lower()

            # Score accuracy across multiple signals
            score = 0
            reasons = []
            if slug.lower() in known_handles_lower:
                score += 50
                reasons.append("exact_handle_reuse")
            if _slug_has_tokens(slug, tokens):
                score += 35
                reasons.append("slug_matches_name")
            if tokens and all(t in haystack for t in tokens):
                score += 30
                reasons.append("full_name_in_title_or_bio")

            if score >= 30 and score > best_score:
                best_score = score
                best_match = {
                    "url": url,
                    "username": slug,
                    "title": title,
                    "snippet": snippet,
                    "matched_name": candidate["name"],
                    "matched_by": candidate["matched_by"],
                    "confidence_score": min(score, 100),
                    "match_confidence": "high" if score >= 65 else "medium" if score >= 35 else "low",
                    "signals": reasons,
                }
    return best_match

async def _collect_named_profile(email: str, github_data, gravatar_data, finder):
    candidates = _linkedin_name_candidates(email, github_data, gravatar_data)
    if not candidates:
        return None
    return await asyncio.to_thread(finder, candidates)

async def collect_maps_by_name(email, github_data, gravatar_data):
    return await _collect_named_profile(email, github_data, gravatar_data, _sync_maps_by_name)

def _location_from_profile_snippet(snippet: Optional[str], full_name: Optional[str]) -> Optional[str]:
    text = re.sub(r"\s+", " ", (snippet or "")).strip()
    if not text or "location:" not in text.lower():
        return None
    first = _clean_indexed_snippet(text)
    source = first if "location:" in first.lower() else ""
    if not source:
        return None
    match = re.search(r"Location:\s*([^·.]+?)(?:\s*·|\.|$)", source, flags=re.I)
    if not match:
        return None
    location = match.group(1).strip(" .")
    if not location or location.lower() in {"linkedin", "profile"}:
        return None
    after = source[match.end(): match.end() + 90]
    viewed = re.search(r"View\s+(.+?)(?:'s|’s)\s+profile", after, flags=re.I)
    name = (full_name or "").strip()
    if viewed and name:
        other = viewed.group(1).strip()
        if other.lower() not in name.lower() and name.lower() not in other.lower():
            return None
    return location

def extract_places_from_profiles(
    github_data: Optional[Dict[str, Any]],
    gravatar_data: Optional[Dict[str, Any]],
    linkedin_profile: Optional[Dict[str, Any]],
    company_data: Optional[Dict[str, Any]] = None,
    maps_profile: Optional[Dict[str, Any]] = None,
    social_profiles: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Pull location and place details already present on collected profiles."""
    full_name = (
        (github_data or {}).get("full_name")
        or (gravatar_data or {}).get("display_name")
        or ((linkedin_profile or {}).get("matched_name") if isinstance(linkedin_profile, dict) else None)
        or ""
    )
    items: List[Dict[str, Any]] = []
    seen: set[str] = set()

    def add_item(name: Optional[str], address: Optional[str], kind: str, url: Optional[str] = None) -> None:
        label = (address or name or "").strip()
        if not label:
            return
        key = label.lower()
        if key in seen:
            return
        seen.add(key)
        items.append({
            "name": (name or label).strip(),
            "address": (address or label).strip(),
            "kind": kind,
            "url": url,
        })

    location = (github_data or {}).get("location") or (gravatar_data or {}).get("location")
    location_source = "github" if (github_data or {}).get("location") else (
        "gravatar" if (gravatar_data or {}).get("location") else None
    )
    if location:
        add_item(location, location, "location")

    if isinstance(linkedin_profile, dict):
        linkedin_location = None
        for part in (
            linkedin_profile.get("snippet"),
            linkedin_profile.get("title"),
            (linkedin_profile.get("public_page") or {}).get("summary"),
            (linkedin_profile.get("public_page") or {}).get("title"),
        ):
            linkedin_location = _location_from_profile_snippet(part, full_name)
            if linkedin_location:
                break
        if linkedin_location:
            if not location:
                location = linkedin_location
                location_source = "linkedin"
            add_item(linkedin_location, linkedin_location, "location", linkedin_profile.get("url"))

    for profile in social_profiles or []:
        if not isinstance(profile, dict):
            continue
        details = profile.get("details") or {}
        place = details.get("location") or profile.get("location")
        if place:
            add_item(place, place, "location", profile.get("url"))
            if not location:
                location = place
                location_source = profile.get("platform") or "social"

    if isinstance(company_data, dict):
        company_text = " ".join(
            part for part in (company_data.get("description"), company_data.get("title")) if part
        )
        company_location = _location_from_profile_snippet(company_text, None)
        if company_location:
            add_item(company_data.get("title") or "Company", company_location, "workplace", company_data.get("website"))

    for place in (maps_profile or {}).get("places") or []:
        if not isinstance(place, dict):
            continue
        add_item(place.get("name"), place.get("address") or place.get("name"), "place", place.get("url"))

    return {
        "location": location,
        "location_source": location_source,
        "items": items,
    }

async def collect_instagram_by_name(email, github_data, gravatar_data,known_handles: Optional[List[str]] = None):
    return await _collect_named_profile(
        email, github_data, gravatar_data, lambda candidates: _sync_social_by_name(candidates, "instagram",known_handles),
    )

async def collect_facebook_by_name(email, github_data, gravatar_data,known_handles: Optional[List[str]] = None,):
    return await _collect_named_profile(
        email, github_data, gravatar_data, lambda candidates: _sync_social_by_name(candidates, "facebook",known_handles),
    )
    
async def get_phash(
    client: httpx.AsyncClient, url: Optional[str]
) -> Optional[imagehash.ImageHash]:
    if not url:
        return None
    try:
        r = await client.get(url, timeout=8, follow_redirects=True)
        r.raise_for_status()
        img = Image.open(io.BytesIO(r.content)).convert("RGB")
        return imagehash.phash(img)
    except Exception:
        return None


def is_same_avatar(
    h1: Optional[imagehash.ImageHash],
    h2: Optional[imagehash.ImageHash],
    max_diff: int = 8,
) -> bool:
    return h1 is not None and h2 is not None and (h1 - h2) <= max_diff


async def enrich_reddit_profile(
    client: httpx.AsyncClient,
    reddit_url: Optional[str],
    base_phash: Optional[imagehash.ImageHash],
) -> Optional[Dict[str, Any]]:
    if not reddit_url:
        return None
    username = _username_from_public_profile_url(reddit_url)
    if not username:
        return {"url": reddit_url}
    try:
        r = await client.get(
            f"https://www.reddit.com/user/{username}/about.json",
            headers={"User-Agent": "OpenOSINTDashboard/1.0 (public profile lookup)"},
            timeout=8,
        )
        if r.status_code != 200:
            return {"url": reddit_url, "username": username}
        data = r.json().get("data") or {}
        icon_url = (data.get("icon_img") or "").split("?")[0] or None
        icon_hash = await get_phash(client, icon_url)
        return {
            "url": reddit_url,
            "username": username,
            "created_utc": data.get("created_utc"),
            "karma": data.get("link_karma", 0) + data.get("comment_karma", 0),
            "bio": (data.get("subreddit") or {}).get("public_description"),
            "avatar_url": icon_url,
            "avatar_matched": is_same_avatar(base_phash, icon_hash),
        }
    except Exception:
        return {"url": reddit_url, "username": username}

def score_entity_correlations(
    hero: Dict[str, Any],
    github_data: Optional[Dict[str, Any]],
    gravatar_data: Optional[Dict[str, Any]],
    maps_profile: Dict[str, Any],
    reddit_profile: Optional[Dict[str, Any]],
    linkedin_profile: Optional[Dict[str, Any]],
    instagram_profile: Optional[Dict[str, Any]],
    facebook_profile: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compute an overall identity-resolution confidence summary across all discovered profiles."""
    verified_signals: List[str] = []
    if github_data:
        verified_signals.append("github_email_or_commit_match")
    if gravatar_data:
        verified_signals.append("gravatar_sha256_email_match")
    if maps_profile.get("avatar_matched"):
        verified_signals.append("google_maps_avatar_phash_match")
    if isinstance(reddit_profile, dict) and reddit_profile.get("avatar_matched"):
        verified_signals.append("reddit_avatar_phash_match")

    return {
        "anchor_strength": "high" if verified_signals else "low",
        "verified_signals": verified_signals,
        "maps_avatar_verified": bool(maps_profile.get("avatar_matched")),
        "reddit_avatar_verified": bool(
            isinstance(reddit_profile, dict) and reddit_profile.get("avatar_matched")
        ),
    }

@app.post("/api/search")
async def search_email(payload: SearchRequest) -> Dict[str, Any]:
    try:
        valid = validate_email(payload.email, check_deliverability=False)
        normalized_email = valid.normalized.lower()
        domain = valid.domain
    except EmailNotValidError as e:
        raise HTTPException(status_code=400, detail=str(e))

    # 1. Check SQLite Cache first unless force_refresh is requested
    if not payload.force_refresh:
        cached = get_cached_search(normalized_email)
        if cached:
            profiles = cached.get("profiles") or {}
            github_data = profiles.get("github")
            gravatar_data = profiles.get("gravatar")
            candidates = _linkedin_name_candidates(
                normalized_email, github_data, gravatar_data
            )
            maps_profile = await refresh_cached_google_places(
                profiles.get("maps") or {}, candidates
            )
            if not isinstance(maps_profile, dict):
                maps_profile = {}
            maps_mentions = [
                mention for mention in profiles.get("web_mentions") or []
                if _is_google_maps_url(mention.get("url", ""))
            ]
            maps_profile["review_matches"] = maps_mentions
            maps_profile["review_search_status"] = "ok" if maps_mentions else "empty"
            maps_profile["review_search_notice"] = (
                "Matches may come from exact-email results, handles found on exact-email pages, or separate name-based candidates. "
                "They are not verified review authors, and no match does not prove that no reviews exist."
            )
            profiles["maps"] = maps_profile
            cache_enriched = False
            linkedin_cached = profiles.get("linkedin")
            if not isinstance(linkedin_cached, dict) or not linkedin_cached.get("url"):
                linkedin_cached = await collect_linkedin_by_name(
                    normalized_email, github_data, gravatar_data
                )
                if not linkedin_cached:
                    linkedin_cached = _linkedin_profile_from_posts(
                        (profiles.get("posts") or {}).get("linkedin") or [],
                        (github_data or {}).get("full_name") or (gravatar_data or {}).get("display_name"),
                    )
                if linkedin_cached:
                    profiles["linkedin"] = linkedin_cached
                    cache_enriched = True
            if isinstance(linkedin_cached, dict) and linkedin_cached.get("snippet"):
                linkedin_cached["snippet"] = _clean_indexed_snippet(linkedin_cached.get("snippet"))
            for social in profiles.get("social") or []:
                if not isinstance(social, dict):
                    continue
                social["title"] = _clean_public_profile_title(social.get("title"))
                social["bio"] = _clean_public_profile_bio(
                    social.get("platform") or "",
                    social.get("bio") or social.get("snippet"),
                )
                social["snippet"] = social.get("bio")
            kept_social = [
                item for item in profiles.get("social") or []
                if _keep_public_social_profile(item)
            ]
            if kept_social != (profiles.get("social") or []):
                profiles["social"] = kept_social
                cache_enriched = True
            for key in ("instagram", "facebook"):
                social = profiles.get(key)
                if isinstance(social, dict):
                    social["title"] = _clean_public_profile_title(social.get("title"))
                    social["bio"] = _clean_public_profile_bio(
                        key,
                        social.get("bio") or social.get("snippet") or (social.get("public_page") or {}).get("summary"),
                    )
                    social["snippet"] = social.get("bio")
            if "posts" not in profiles:
                profiles["posts"] = await collect_public_posts(
                    github_data,
                    linkedin_cached if isinstance(linkedin_cached, dict) else None,
                    profiles.get("web_mentions") or [],
                    normalized_email,
                )
                cache_enriched = True
            if "social" not in profiles and (
                github_data or linkedin_cached or gravatar_data or profiles.get("web_mentions")
            ):
                profiles["social"] = await collect_public_social_profiles(
                    github_data,
                    linkedin_cached if isinstance(linkedin_cached, dict) else None,
                    profiles.get("web_mentions") or [],
                    normalized_email,
                    gravatar_data,
                )
                cache_enriched = True
            social_profiles = profiles.get("social") or []
            if social_profiles and any(
                isinstance(item, dict) and not item.get("details")
                for item in social_profiles
            ):
                profiles["social"] = await enrich_cached_social_profiles(social_profiles)
                if isinstance(profiles.get("instagram"), dict):
                    match = next((item for item in profiles["social"] if item.get("platform") == "instagram"), None)
                    if match:
                        profiles["instagram"] = match
                cache_enriched = True
            social_profiles = profiles.get("social") or []
            if not any(
                isinstance(item, dict) and item.get("platform") == "huggingface"
                for item in social_profiles
            ):
                huggingface_profiles = await collect_huggingface_profiles(
                    github_data,
                    linkedin_cached if isinstance(linkedin_cached, dict) else None,
                    gravatar_data,
                    normalized_email,
                )
                if huggingface_profiles:
                    profiles["social"] = [
                        item for item in [*social_profiles, *huggingface_profiles]
                        if _keep_public_social_profile(item)
                    ]
                    cache_enriched = True
            if isinstance(github_data, dict) and github_data.get("username") and not github_data.get("updated_at"):
                try:
                    async with httpx.AsyncClient(timeout=10) as github_client:
                        user_response = await github_client.get(
                            f"https://api.github.com/users/{github_data['username']}",
                            headers=GH,
                        )
                    if user_response.status_code < 400:
                        github_data["updated_at"] = user_response.json().get("updated_at")
                        profiles["github"] = github_data
                        cache_enriched = True
                except Exception:
                    pass
            headline = _linkedin_headline(
                (linkedin_cached or {}).get("title") if isinstance(linkedin_cached, dict) else None,
                (cached.get("hero") or {}).get("full_name"),
            )
            hero = cached.get("hero") or {}
            domain = (cached.get("domain_intel") or {}).get("domain")
            if headline and hero.get("company_or_domain") in {None, "", domain}:
                hero["company_or_domain"] = headline
                cached["hero"] = hero
                cache_enriched = True
            places = extract_places_from_profiles(
                github_data,
                gravatar_data,
                linkedin_cached if isinstance(linkedin_cached, dict) else None,
                cached.get("company"),
                profiles.get("maps") if isinstance(profiles.get("maps"), dict) else None,
                profiles.get("social") or [],
            )
            if profiles.get("places") != places:
                profiles["places"] = places
                cache_enriched = True
            if places.get("location") and not hero.get("location"):
                hero["location"] = places["location"]
                cached["hero"] = hero
                cache_enriched = True
            cached_breaches = cached.get("breaches")
            if (
                not isinstance(cached_breaches, dict)
                or cached_breaches.get("status") == "not_configured"
            ):
                async with httpx.AsyncClient(timeout=12) as hibp_client:
                    cached["breaches"] = await collect_hibp_breaches(
                        hibp_client, normalized_email
                    )
            cached["profiles"] = profiles
            if cache_enriched:
                save_search_to_db(normalized_email, cached)
            return cached

    is_personal = domain.lower() in FREE_EMAIL_PROVIDERS

    async with httpx.AsyncClient(headers=HTTP_HEADERS, timeout=10) as client:
        results = dict(await asyncio.gather(
            run_collector("domain",   collect_domain_intel(normalized_email, domain)),
            run_collector("gravatar", collect_gravatar(client, normalized_email)),
            run_collector("github",   collect_github(client, normalized_email)),
            run_collector("company",  collect_company_metadata(client, domain, is_personal)),
            run_collector("holehe",   collect_holehe_presence(normalized_email), 60),
            run_collector("pgp",      collect_public_key(client, normalized_email), 12),
            run_collector("hibp",     collect_hibp_breaches(client, normalized_email), 15),
            run_collector("web",      collect_web_mentions(client, normalized_email), 25),
        ))

    domain_data   = results["domain"]["data"] or {}
    gravatar_data = results["gravatar"]["data"]
    github_data   = results["github"]["data"]
    company_data  = results["company"]["data"]
    holehe_data   = results["holehe"]["data"] or {}
    pgp_data      = results["pgp"]["data"]
    hibp_data     = results["hibp"]["data"] or {
        "status": results["hibp"]["status"],
        "breaches": [],
        "error": results["hibp"].get("error"),
    }
    web_data = results["web"]["data"] or {}
    email_mentions = web_data.get("results") or []
    identity_mentions = await collect_identity_mentions(
        github_data, gravatar_data, company_data, email_mentions
    )
    maps_mentions = await asyncio.to_thread(
        _sync_google_maps_mentions, normalized_email, email_mentions
    )
    identity_mentions.extend(maps_mentions)
    seen_urls = {item.get("url") for item in email_mentions}
    web_mentions = list(email_mentions)
    for item in identity_mentions:
        if item.get("url") not in seen_urls:
            web_mentions.append(item)
            seen_urls.add(item.get("url"))
    web_search = {
        "source": web_data.get("source", "yahoo"),
        "status": "ok" if web_mentions else web_data.get("status") or results["web"]["status"],
        "result_count": len(web_mentions),
    }
    match_notices = []
    if any(item.get("matched_on") == "email_username" for item in web_mentions):
        match_notices.append(
            "Username matches were found from public pages containing the exact email. "
            "Handles can be reused; verify each result."
        )
    if any(
        item.get("matched_on") in {"name_and_company", "name_candidate"}
        for item in web_mentions
    ):
        match_notices.append(
            "Name-based web results are candidates only. Verify each source before "
            "associating it with the email owner."
        )
    if match_notices:
        web_search["match_notice"] = " ".join(match_notices)
    if web_data.get("note"):
        web_search["note"] = web_data["note"]
    if web_data.get("error"):
        web_search["error"] = web_data["error"]
    elif results["web"].get("error") and not web_mentions:
        web_search["status"] = "error"
        web_search["error"] = results["web"]["error"]
    platforms     = holehe_data.get("found", [])

    all_platforms = set(platforms)
    if gravatar_data:
        all_platforms.add("Gravatar")
    if github_data:
        all_platforms.add("GitHub")

    profile_evidence_mentions = [
        item for item in web_mentions
        if item.get("matched_on") in {"email", "email_username", "username", "username_and_name"}
    ]
    found_profile_mentions = {
        name: first_profile_mention(profile_evidence_mentions, pattern)
        for name, pattern in PROFILE_URLS.items()
    }
    found_profiles = {
        name: mention["url"] if mention else None
        for name, mention in found_profile_mentions.items()
    }

    linkedin_candidates = _linkedin_name_candidates(
        normalized_email, github_data, gravatar_data
    )
    linkedin_profile: Optional[Dict[str, str]] = None
    if found_profiles["linkedin"]:
        mention = found_profile_mentions["linkedin"] or {}
        linkedin_profile = {
            "url": found_profiles["linkedin"],
            "title": _clean_linkedin_title(mention.get("title")),
            "snippet": _clean_indexed_snippet(mention.get("snippet") or ""),
            "matched_by": _profile_match_source(mention),
        }
    else:
        linkedin_profile = await collect_linkedin_by_name(
            normalized_email, github_data, gravatar_data
        )
        if not linkedin_profile:
            linkedin_profile = _linkedin_profile_from_mentions(
                web_mentions, linkedin_candidates
            )
    if linkedin_profile:
        linkedin_profile["title"] = _clean_linkedin_title(linkedin_profile.get("title"))
        if not linkedin_profile.get("snippet"):
            matched_mention = next(
                (
                    item for item in web_mentions
                    if ((item.get("url") or "").split("?")[0].rstrip("/") == linkedin_profile.get("url"))
                ),
                None,
            )
            if matched_mention:
                linkedin_profile["snippet"] = _clean_indexed_snippet(matched_mention.get("snippet") or "")
                if not linkedin_profile.get("title"):
                    linkedin_profile["title"] = _clean_linkedin_title(matched_mention.get("title"))
        elif linkedin_profile.get("snippet"):
            linkedin_profile["snippet"] = _clean_indexed_snippet(linkedin_profile.get("snippet"))
    maps_contributor_mention = next(
        (
            mention for mention in web_mentions
            if MAPS_CONTRIB_URL.match(mention.get("url", ""))
            and mention.get("matched_on") in {"email", "email_username"}
        ),
        None,
    )
    if maps_contributor_mention:
        maps_profile = {
            "url": maps_contributor_mention["url"],
            "kind": "contributor",
            "title": maps_contributor_mention.get("title"),
            "matched_by": maps_contributor_mention["matched_on"],
        }
    else:
        maps_profile = await collect_maps_by_name(
            normalized_email, github_data, gravatar_data
        )
    maps_profile = maps_profile or {}
    async with httpx.AsyncClient(timeout=10) as places_client:
        maps_profile.update(
            await collect_google_places_by_name(
                places_client,
                _linkedin_name_candidates(normalized_email, github_data, gravatar_data),
            )
        )
    if maps_profile.get("url") and MAPS_CONTRIB_URL.match(maps_profile["url"]):
        indexed_reviews = await asyncio.to_thread(
            _sync_contrib_reviews, maps_profile["url"]
        )
        maps_profile["contributor_reviews"] = indexed_reviews
        if indexed_reviews:
            maps_profile["review_search_status"] = "ok"
            all_platforms.add("Google Maps")

    maps_profile["review_matches"] = [
        mention for mention in web_mentions
        if _is_google_maps_url(mention.get("url", ""))
    ]
    maps_profile["review_search_status"] = (
        "ok" if maps_profile["review_matches"] else "empty"
    )
    maps_profile["review_search_notice"] = (
        "Matches may come from exact-email results, handles found on exact-email pages, or separate name-based candidates. "
        "They are not verified review authors, and no match does not prove that no reviews exist."
    )
    instagram_profile = (
        {
            "url": found_profiles["instagram"],
            "matched_by": _profile_match_source(found_profile_mentions["instagram"]),
        }
        if found_profiles.get("instagram") else
        await collect_instagram_by_name(normalized_email, github_data, gravatar_data)
    )
    facebook_profile = await collect_facebook_by_name(normalized_email, github_data, gravatar_data)
    social_profiles = await collect_public_social_profiles(
        github_data, linkedin_profile, email_mentions, normalized_email, gravatar_data
    )
    huggingface_profiles = await collect_huggingface_profiles(
        github_data, linkedin_profile, gravatar_data, normalized_email
    )
    seen_social = {
        f"{item.get('platform')}:{_compact_identity(item.get('username') or '')}"
        for item in social_profiles
    }
    for profile in huggingface_profiles:
        key = f"{profile.get('platform')}:{_compact_identity(profile.get('username') or '')}"
        if key not in seen_social:
            social_profiles.append(profile)
            seen_social.add(key)
    social_by_platform = {item["platform"]: item for item in social_profiles}
    if social_by_platform.get("instagram"):
        instagram_profile = social_by_platform["instagram"]
    if social_by_platform.get("facebook"):
        facebook_profile = social_by_platform["facebook"]
    async with httpx.AsyncClient(headers=HTTP_HEADERS, timeout=12, follow_redirects=True) as page_client:
        for profile in (linkedin_profile, instagram_profile, facebook_profile):
            if profile and profile.get("url") and not profile.get("public_page"):
                profile["public_page"] = await read_public_page(page_client, profile["url"])
    if linkedin_profile:
        found_profiles["linkedin"] = linkedin_profile["url"]
    public_posts = await collect_public_posts(
        github_data, linkedin_profile, email_mentions, normalized_email
    )
    if not linkedin_profile:
        linkedin_profile = _linkedin_profile_from_posts(
            public_posts.get("linkedin") or [],
            (github_data or {}).get("full_name") or (gravatar_data or {}).get("display_name"),
        )
        if linkedin_profile:
            found_profiles["linkedin"] = linkedin_profile["url"]
    if instagram_profile:
        found_profiles["instagram"] = instagram_profile["url"]
    if facebook_profile:
        all_platforms.add("Facebook")
    if maps_profile and (maps_profile.get("url") or maps_profile.get("places")):
        all_platforms.add("Google Maps")
    for name, url in found_profiles.items():
        if url:
            all_platforms.add(name.capitalize())

    if github_data and github_data.get("avatar_url"):
        avatar_url = github_data.get("avatar_url")
        avatar_source = "GitHub"
    elif gravatar_data and gravatar_data.get("avatar_url"):
        avatar_url = gravatar_data.get("avatar_url")
        avatar_source = "Gravatar"
    else:
        avatar_url = None
        avatar_source = None

    reddit_profile = None
    if found_profiles.get("reddit"):
        async with httpx.AsyncClient(headers=HTTP_HEADERS, timeout=10) as client:
            base_phash = await get_phash(client, avatar_url)
            reddit_profile = await enrich_reddit_profile(
                client, found_profiles["reddit"], base_phash
            )

    google_profile = None
    if domain.lower() in {"gmail.com", "googlemail.com"} or "google" in domain_data.get("email_provider", "").lower():
        google_profile = {
            "provider": domain_data.get("email_provider"),
            "profile_available": False,
            "note": "Google does not publish a public profile for an email address. This is not the GitHub photo.",
        }

    hero = {
        "full_name": (
            (github_data or {}).get("full_name")
            or (gravatar_data or {}).get("display_name")
            or normalized_email.split("@")[0]
        ),
        "avatar_url": avatar_url,
        "avatar_source": avatar_source,
        "company_or_domain": (
            (github_data or {}).get("company")
            or _linkedin_headline(
                (linkedin_profile or {}).get("title") if isinstance(linkedin_profile, dict) else None,
                (github_data or {}).get("full_name") or (gravatar_data or {}).get("display_name"),
            )
            or (company_data or {}).get("title")
            or domain
        ),
        "location": (
            (github_data or {}).get("location")
            or (gravatar_data or {}).get("location")
        ),
        "account_type": domain_data["account_type"],
        "email_provider": domain_data["email_provider"],
    }
    places = extract_places_from_profiles(
        github_data,
        gravatar_data,
        linkedin_profile if isinstance(linkedin_profile, dict) else None,
        company_data,
        maps_profile,
        social_profiles,
    )
    if places.get("location") and not hero.get("location"):
        hero["location"] = places["location"]

    result = {
        "hero": hero,
        "correlation_summary": score_entity_correlations(
            hero=hero,
            github_data=github_data,
            gravatar_data=gravatar_data,
            maps_profile=maps_profile,
            reddit_profile=reddit_profile,
            linkedin_profile=linkedin_profile,
            instagram_profile=instagram_profile,
            facebook_profile=facebook_profile,
        ),
        "domain_intel": domain_data,
        "company": company_data,
        "web_search": web_search,
        "breaches": hibp_data,
        "profiles": {
            "github": github_data,
            "gravatar": gravatar_data,
            "google": google_profile,
            "maps": maps_profile,
            "pgp": pgp_data,
            "linkedin": linkedin_profile,
            "reddit": reddit_profile,
            "instagram": instagram_profile,
            "facebook": facebook_profile,
            "social": social_profiles,
            "web_mentions": web_mentions,
            "posts": public_posts,
            "places": places,
        },
        "accounts": {
            "registered": sorted(set(platforms)),
            "rate_limited": holehe_data.get("rate_limited") or [],
        },
        "platforms": sorted(list(all_platforms)),
        "cached": False,
        "cached_at": datetime.now(timezone.utc).isoformat(),
    }

    # 2. Save fresh result to SQLite
    save_search_to_db(normalized_email, result)
    return result


@app.get("/api/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}


if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    def serve_frontend(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        requested = FRONTEND_DIST / full_path
        if full_path and requested.is_file():
            return FileResponse(requested)
        return FileResponse(FRONTEND_DIST / "index.html")

