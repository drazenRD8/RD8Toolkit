# RD8Toolkit

Objedinjeni CLI alat: generator lozinki, IP geolokacija, skreper citata.

## Instalacija

```bash
pip install -r requirements.txt
```

## Upotreba

```bash
python RDToolkit.py                      # interaktivni meni
python RDToolkit.py gen 16               # generiši lozinku
python RDToolkit.py check                # provjeri jačinu
python RDToolkit.py check --no-hibp      # provjera bez mreže
python RDToolkit.py ip 8.8.8.8           # geolokacija
python RDToolkit.py scrape --pages 5     # skrejpuj citate
```

## Funkcionalnosti

- **Lozinke** — generisanje sa garancijom svih grupa znakova, provjera jačine,
  HaveIBeenPwned provjera (k-anonimnost), auto-brisanje clipboarda
- **IP geolokacija** — validacija (privatne/rezervisane odbijene), keširanje
- **Skreper citata** — robots.txt provjera, random pauze, CSV/JSON export

## Zahtjevi

- Python 3.8+
- Opciono: `pyperclip` (clipboard), `requests` + `beautifulsoup4` (IP + scrape)

## Licenca

MIT
