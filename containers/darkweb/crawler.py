#!/usr/bin/env python3
"""
LOT 2 — Mini-crawler `.onion` v3 (aiohttp via SOCKS5h Tor).
- Timeout 15 s par requête, taille max 1 Mo par page
- Extraction automatique : titres HTML, liens .onion voisins, e-mails,
  blocs PGP, adresses crypto BTC/XMR
- Déduplication par URL normalisée + SHA-256 du contenu
"""

import asyncio
import urllib.parse

import engines
import extractor
import schemas


async def crawl_onion(start_url: str, depth: int = 2, max_pages: int = 20, query: str = "") -> list:
    """
    Explore un service caché cible (BFS borné) et retourne des ConnectorResult
    (un par page visitée + un par entité extraite de haute valeur).
    """
    start = str(start_url or "").strip()
    if not extractor.is_valid_onion_v3(start):
        return []
    depth = max(0, min(3, int(depth or 0)))
    dedupe = extractor.DedupeStore()
    results = []
    visited = 0
    queue = [(extractor.normalize_url(start), 0)]

    async with engines.make_session(via_tor=True) as session:
        while queue and visited < max_pages:
            url, d = queue.pop(0)
            if dedupe.seen_url(url):
                continue
            visited += 1
            try:
                async with session.get(url) as resp:
                    if not (200 <= resp.status < 400):
                        continue
                    ctype = resp.headers.get("Content-Type", "")
                    if not any(t in ctype.lower() for t in ("text/", "html", "json", "xml")):
                        continue
                    raw = await resp.content.read(extractor.MAX_PAGE_BYTES)
                    if dedupe.seen_content(raw):
                        continue
                    text = raw.decode("utf-8", errors="replace")
            except asyncio.TimeoutError:
                continue
            except Exception:
                continue

            title, plain = extractor.strip_html_to_text(text)
            entities = extractor.extract_entities_from_text(plain)
            results.append(schemas.make_connector_result(
                connector="darkweb_crawler",
                observable_type="onion",
                value=url,
                query=query,
                title=title or url,
                snippet=plain[:500],
                confidence=0.8,
                source_name="Crawler .onion v3",
                source_url=url,
                via_tor=True,
                extracted_entities=entities,
            ))
            # Entités de haute valeur -> résultats dédiés
            for em in entities["emails"][:5]:
                results.append(schemas.make_connector_result(
                    connector="darkweb_crawler", observable_type="email", value=em,
                    query=query, title=f"E-mail extrait de {urllib.parse.urlparse(url).hostname}",
                    snippet=plain[:300], confidence=0.75, source_name="Crawler .onion v3",
                    source_url=url, via_tor=True,
                ))
            for fp in entities["pgp_fingerprints"][:5]:
                results.append(schemas.make_connector_result(
                    connector="darkweb_crawler", observable_type="pgp_key", value=fp,
                    query=query, title=f"Clé PGP extraite de {urllib.parse.urlparse(url).hostname}",
                    snippet=plain[:300], confidence=0.85, source_name="Crawler .onion v3",
                    source_url=url, via_tor=True,
                ))
            for ca in entities["crypto_addresses"][:5]:
                results.append(schemas.make_connector_result(
                    connector="darkweb_crawler", observable_type="hash", value=ca,
                    query=query, title=f"Adresse crypto extraite de {urllib.parse.urlparse(url).hostname}",
                    snippet=plain[:300], confidence=0.8, source_name="Crawler .onion v3",
                    source_url=url, via_tor=True,
                ))

            # liens .onion voisins pour le niveau suivant
            if d < depth:
                for host in entities["onions"]:
                    if not dedupe.seen_url(f"http://{host}/"):
                        queue.append((f"http://{host}/", d + 1))

    return schemas.normalize_results(results)
