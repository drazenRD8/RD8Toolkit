#!/usr/bin/env python3
"""Objedinjeni alat: lozinke + IP geolokacija + skreper citata.

Primjeri:
    python toolkit_v2.py                      # interaktivni meni
    python toolkit_v2.py gen 16               # generiši lozinku
    python toolkit_v2.py check [--no-hibp]    # provjeri jačinu lozinke
    python toolkit_v2.py ip 8.8.8.8           # geolokacija IP adrese
    python toolkit_v2.py scrape --pages 5 --format csv
"""

import argparse
import csv
import getpass
import hashlib
import ipaddress
import json
import random
import re
import secrets
import string
import sys
import threading
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

try:
    import pyperclip

    CLIPBOARD_AVAILABLE = True
except ImportError:
    CLIPBOARD_AVAILABLE = False

try:
    import requests
    from bs4 import BeautifulSoup

    WEB_AVAILABLE = True
except ImportError:
    WEB_AVAILABLE = False


def require_web():
    """Provjerava da su requests i beautifulsoup4 instalirani."""
    if not WEB_AVAILABLE:
        print("[-] Nedostaju biblioteke. Instaliraj: pip install requests beautifulsoup4")
        return False
    return True


# ======================================================================
# 1. LOZINKE
# ======================================================================

COMMON_PASSWORDS = {
    "password123!", "administrator", "lozinka123", "password", "123456",
    "12345678", "qwerty", "abc123", "password1", "admin", "letmein",
    "welcome", "monkey", "dragon", "111111", "iloveyou", "sunshine",
}

# Signal za rano buđenje tajmera (Ctrl+C / izlaz iz menija). Nit je
# ne-demonska, pa program na normalnom kraju sačeka brisanje clipboarda.
_clipboard_stop = threading.Event()


def clear_clipboard_delayed(password, delay=30):
    """Briše clipboard nakon `delay` sekundi, ali samo ako još sadrži lozinku."""
    if not CLIPBOARD_AVAILABLE:
        return

    def worker():
        _clipboard_stop.wait(delay)  # vraća se ranije samo na signal za izlaz
        try:
            if pyperclip.paste() == password:
                pyperclip.copy("")
                print("\n[i] Lozinka je obrisana iz Clipboard-a radi bezbjednosti.")
        except Exception:
            pass

    threading.Thread(target=worker).start()


def generate_password(length=12):
    """Generiše lozinku koja sadrži sve 4 grupe znakova."""
    if length < 8:
        raise ValueError("Dužina mora biti najmanje 8.")
    if length > 128:
        raise ValueError("Maksimalna dužina je 128 karaktera.")

    groups = [
        string.ascii_uppercase,
        string.ascii_lowercase,
        string.digits,
        "!@#$%^&*()-_=+",
    ]
    alphabet = "".join(groups)

    pwd = [secrets.choice(g) for g in groups]
    pwd.extend(secrets.choice(alphabet) for _ in range(length - len(groups)))
    secrets.SystemRandom().shuffle(pwd)
    return "".join(pwd)


def check_pwned_password(password):
    """HaveIBeenPwned k-anonimnost provjera.

    Vraća broj pojavljivanja u curenjima ili None ako provjera nije uspjela.
    """
    if not WEB_AVAILABLE:
        return None

    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "MyToolkit/1.0"},
            timeout=5,
        )
        r.raise_for_status()
    except requests.RequestException:
        return None

    for line in r.text.splitlines():
        h, _, count = line.partition(":")
        if h == suffix:
            return int(count)
    return 0


def check_strength(password, check_hibp=True):
    """Procjena jačine lozinke. Vraća tekstualni opis."""
    if password.lower() in COMMON_PASSWORDS:
        return "Kritično slaba lozinka! Nalazi se na listi najčešćih lozinki."

    note = ""
    if check_hibp:
        pwned = check_pwned_password(password)
        if pwned is None:
            note = (
                "\n[!] HIBP provjera nije uspjela (mreža ili biblioteka nedostupna) "
                "- rezultat je samo lokalna procjena."
            )
        elif pwned > 0:
            return (
                f"Kritično slaba lozinka! Pojavljuje se {pwned} puta u curenjima "
                f"podataka. Odmah je promijenite!"
            )

    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Lozinka je prekratka.")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Fale velika slova.")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Fale mala slova.")

    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Fale brojevi.")

    if re.search(r"[!@#$%^&*()\-_=+]", password):
        score += 1
    else:
        feedback.append("Fale specijalni znakovi.")

    if score >= 6:
        result = "Odlična / Vrlo jaka lozinka!"
    elif score >= 4:
        result = f"Srednja jačina. Preporuke: {', '.join(feedback)}"
    else:
        result = f"Slaba lozinka! Savjeti: {', '.join(feedback)}"
    return result + note


def handle_generation(length):
    try:
        pwd = generate_password(length)
    except ValueError as e:
        print(f"[-] Greška: {e}")
        return

    print(f"[+] Nova lozinka: {pwd}")
    if CLIPBOARD_AVAILABLE:
        try:
            pyperclip.copy(pwd)
        except Exception as e:  # npr. nema clipboard mehanizma na sistemu
            print(f"[!] Kopiranje nije uspjelo: {e}")
            return
        print("[i] Kopirano u Clipboard! Biće obrisano za 30 sekundi.")
        clear_clipboard_delayed(pwd, 30)


def handle_check(check_hibp=True):
    pwd = getpass.getpass("Unesi lozinku za provjeru: ")
    print(f"[REZULTAT]: {check_strength(pwd, check_hibp=check_hibp)}")


# ======================================================================
# 2. IP GEOLOKACIJA
# ======================================================================


class RateLimitError(Exception):
    pass


class ApiError(Exception):
    pass


# Izuzeci se ne keširaju u lru_cache, pa se greške nikad ne pamte;
# kešira se samo uspješan odgovor (posljednjih 100 jedinstvenih IP adresa).
@lru_cache(maxsize=100)
def fetch_from_api(ip_address):
    headers = {"User-Agent": "MySecureGeoApp/1.0 (Contact: admin@example.com)"}
    url = f"https://ipapi.co/{ip_address}/json/"

    response = requests.get(url, headers=headers, timeout=10)

    if response.status_code == 429:
        raise RateLimitError(
            "Dostignut limit upita na API servisu (Rate Limit). Pokušajte kasnije."
        )

    response.raise_for_status()
    data = response.json()

    if isinstance(data, dict) and data.get("error"):
        raise ApiError(data.get("reason", "Nepoznat razlog"))
    return data


def get_location(ip_address):
    if not require_web():
        return "Nedostaju biblioteke."

    try:
        ip_obj = ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return "Nevalidna IP adresa."

    if not ip_obj.is_global:
        return "Greška: Unijeli ste privatnu/lokalnu/rezervisanu IP adresu."

    try:
        data = fetch_from_api(str(ip_obj))
    except (RateLimitError, ApiError) as e:
        return f"API greška: {e}"
    except (requests.RequestException, ValueError) as e:
        return f"Greška u mreži: {e}"

    city = data.get("city", "Nepoznato")
    country = data.get("country_name", "Nepoznato")
    org = data.get("org", "Nepoznato")
    return f"Lokacija: {city}, {country} (Provajder: {org})"


# ======================================================================
# 3. SKREPER CITATA
# ======================================================================

# Isti User-Agent za robots.txt i za zahtjeve, da pravila važe za nas.
SCRAPER_UA = "ToolkitScraper/1.0 (+quotes demo)"
DEFAULT_URL = "http://quotes.toscrape.com/"
MAX_PAGES = 50

_robots_cache = {}


def can_fetch(url):
    """Provjerava robots.txt (jednom po sajtu, sa timeoutom)."""
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"

    rp = _robots_cache.get(origin)
    if rp is None:
        rp = RobotFileParser()
        try:
            r = requests.get(
                f"{origin}/robots.txt",
                headers={"User-Agent": SCRAPER_UA},
                timeout=10,
            )
            if r.status_code == 200:
                rp.parse(r.text.splitlines())
                rp.modified()
            else:
                # 4xx = nema robots.txt; ostalo = nepouzdano, ali ne blokiramo
                if r.status_code >= 500:
                    print(f"[!] robots.txt vratio {r.status_code}, nastavljam oprezno.")
                rp.allow_all = True
        except requests.RequestException:
            print("[!] robots.txt nije dostupan, nastavljam oprezno.")
            rp.allow_all = True
        _robots_cache[origin] = rp

    return rp.can_fetch(SCRAPER_UA, url)


def unique_path(path):
    """Vraća putanju koja ne postoji (quotes.json -> quotes_1.json -> ...)."""
    base = Path(path)
    candidate = base
    counter = 1
    while candidate.exists():
        candidate = base.with_name(f"{base.stem}_{counter}{base.suffix}")
        counter += 1
    return candidate


def sanitize_csv(value):
    """Sprječava CSV/formula injection."""
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def scrape_quotes(base_url, pages, output_file, format_type):
    if not require_web():
        return

    pages = max(1, min(pages, MAX_PAGES))
    current_url = base_url
    all_data = []
    page_count = 0

    print(f"[*] Započinjem skrejpovanje (maksimalno {pages} stranica)...")

    with requests.Session() as session:
        session.headers["User-Agent"] = SCRAPER_UA

        while current_url and page_count < pages:
            if not can_fetch(current_url):
                print(f"[-] robots.txt zabranjuje skrejpovanje: {current_url}")
                break

            try:
                print(f"[*] Skrejpujem stranicu: {current_url}")
                response = session.get(current_url, timeout=10)
                response.raise_for_status()
            except requests.RequestException as e:
                print(f"[-] Greška u mreži: {e}")
                break

            soup = BeautifulSoup(response.text, "html.parser")

            for q in soup.find_all("div", class_="quote"):
                text_el = q.find("span", class_="text")
                author_el = q.find("small", class_="author")
                all_data.append(
                    {
                        "text": text_el.get_text(strip=True) if text_el else "Nema teksta",
                        "author": author_el.get_text(strip=True)
                        if author_el
                        else "Nepoznat autor",
                    }
                )

            page_count += 1

            next_btn = soup.find("li", class_="next")
            next_link = next_btn.find("a") if next_btn else None
            if next_link and next_link.get("href"):
                current_url = urljoin(current_url, next_link["href"])
                if page_count < pages:
                    sleep_time = random.uniform(1.5, 3.0)
                    print(f"[i] Pauza od {sleep_time:.2f}s...")
                    time.sleep(sleep_time)
            else:
                current_url = None

    if not all_data:
        print("[-] Nema pronađenih podataka.")
        return

    path = unique_path(output_file)

    if format_type == "json":
        path.write_text(
            json.dumps(all_data, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    else:
        with open(path, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["text", "author"])
            writer.writeheader()
            for row in all_data:
                writer.writerow({k: sanitize_csv(v) for k, v in row.items()})

    print(f"[+] Uspješno sačuvano {len(all_data)} citata u '{path}'.")


# ======================================================================
# INTERAKTIVNI MENI
# ======================================================================


def ask_int(prompt, default=None):
    raw = input(prompt).strip()
    if not raw and default is not None:
        return default
    return int(raw)


def interactive_menu():
    print("</> TOOLKIT (PRO)")
    while True:
        print(
            "\n1. Generiši lozinku\n2. Provjeri lozinku\n"
            "3. IP geolokacija\n4. Skreper citata\n0. Izlaz"
        )
        try:
            choice = input("Izbor: ").strip()

            if choice == "1":
                handle_generation(ask_int("Unesi dužinu lozinke: "))
            elif choice == "2":
                handle_check()
            elif choice == "3":
                print(get_location(input("Unesi IP adresu: ")))
            elif choice == "4":
                url = input(f"URL [{DEFAULT_URL}]: ").strip() or DEFAULT_URL
                pages = ask_int("Broj stranica [3]: ", 3)
                fmt = input("Format (json/csv) [json]: ").strip().lower() or "json"
                if fmt not in ("json", "csv"):
                    print("[-] Nepoznat format.")
                    continue
                name = input("Naziv fajla [quotes]: ").strip() or "quotes"
                scrape_quotes(url, pages, f"{name}.{fmt}", fmt)
            elif choice == "0":
                break
            else:
                print("[-] Nepoznata opcija.")
        except ValueError:
            print("[-] Greška: Unos mora biti broj.")
        except (KeyboardInterrupt, EOFError):
            print()
            break

    # Izlaz iz menija: odmah obriši clipboard umjesto čekanja do 30s
    _clipboard_stop.set()


# ======================================================================
# CLI
# ======================================================================


def build_parser():
    parser = argparse.ArgumentParser(description="Objedinjeni alat (lozinke, IP, skreper)")
    sub = parser.add_subparsers(dest="command")

    p_gen = sub.add_parser("gen", help="Generiši lozinku")
    p_gen.add_argument("length", type=int, nargs="?", default=12, help="Dužina (8-128)")

    p_check = sub.add_parser("check", help="Bezbjedna interaktivna provjera lozinke")
    p_check.add_argument(
        "--no-hibp", action="store_true", help="Preskoči HaveIBeenPwned provjeru (offline)"
    )

    p_ip = sub.add_parser("ip", help="Geolokacija IP adrese")
    p_ip.add_argument("address", help="IP adresa")

    p_sc = sub.add_parser("scrape", help="Skrejpuj citate sa paginacijom")
    p_sc.add_argument("--url", default=DEFAULT_URL, help="Početni URL")
    p_sc.add_argument("--pages", type=int, default=3, help="Broj stranica")
    p_sc.add_argument("--output", default="quotes", help="Naziv fajla (bez ekstenzije)")
    p_sc.add_argument("--format", choices=["json", "csv"], default="json", help="Format")

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.command is None:
        interactive_menu()
    elif args.command == "gen":
        handle_generation(args.length)
    elif args.command == "check":
        handle_check(check_hibp=not args.no_hibp)
    elif args.command in ("ip", "scrape"):
        if not require_web():
            return 1
        if args.command == "ip":
            print(get_location(args.address))
        else:
            scrape_quotes(
                args.url, args.pages, f"{args.output}.{args.format}", args.format
            )
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except KeyboardInterrupt:
        print("\n[i] Prekinuto od strane korisnika.")
        _clipboard_stop.set()  # probudi tajmer da odmah obriše clipboard
        code = 130
    sys.exit(code)
