#!/usr/bin/env python3
"""
LOT 2 — Adaptateurs de moteurs Dark Web 100 % sans clé API (aiohttp + aiohttp-socks).
Moteurs : Ahmia (Clearnet + miroir .onion), Torch, Haystak, Tor66/Excava.
Tous les endpoints .onion sont interrogés via `socks5h://` (résolution DNS
distante Tor, aucune fuite DNS locale). Les endpoints sont surchargeables
par variables d'environnement (DARKWEB_ENGINE_<NOM>_URL).
"""

import asyncio
import os
import urllib.parse

import aiohttp
from aiohttp_socks import ProxyConnector

import extractor
import schemas

TOR_SOCKS_URL = os.environ.get("TOR_SOCKS_URL", "socks5h://127.0.0.1:9050")
DEFAULT_TIMEOUT = extractor.PAGE_TIMEOUT_SEC
DEFAULT_MAX_BYTES = extractor.MAX_PAGE_BYTES

DEFAULT_ENGINES = {
    "ahmia": {
        "clearnet_url": "https://ahmia.fi/search/?q={q}",
        "onion_url": "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={q}",
        "via_tor": True,
        "requires_api_key": False,
    },
    "torch": {
        "onion_url": os.environ.get(
            "DARKWEB_ENGINE_TORCH_URL",
            "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk2noad.onion/search?q={q}",
        ),
        "via_tor": True,
        "requires_api_key": False,
    },
    "haystak": {
        "onion_url": os.environ.get(
            "DARKWEB_ENGINE_HAYSTAK_URL",
            "http://haystak5njsmn5sgcjp2c5l5w4hkb3d5ztb6lvwg4h3n7k2x3ad.onion/search/?q={q}",
        ),
        "via_tor": True,
        "requires_api_key": False,
    },
    "tor66": {
        "onion_url": os.environ.get(
            "DARKWEB_ENGINE_TOR66_URL",
            "http://tor66sewebgibcqjfbr2nh5ztfsaahoc4p2q4n5bc3sibdqwv4w5yd.onion/search?q={q}",
        ),
        "via_tor": True,
        "requires_api_key": False,
    },
}


def engine_names(requested=None):
    if not requested:
        return list(DEFAULT_ENGINES.keys())
    return [e for e in requested if e in DEFAULT_ENGINES]


def make_session(via_tor: bool, timeout: float = DEFAULT_TIMEOUT):
    """Session aiohttp : directe (VPN) ou via proxy SOCKS5 Tor (`rdns=True` = résolution DNS distante sans fuite)."""
    if via_tor:
        # aiohttp-socks rejette le schéma `socks5h://` : la résolution distante se passe via `socks5://` + `rdns=True`.
        socks_url = str(TOR_SOCKS_URL or "socks5://127.0.0.1:9050").replace("socks5h://", "socks5://", 1)
        connector = ProxyConnector.from_url(socks_url, rdns=True)
    else:
        connector = aiohttp.TCPConnector(ssl=False)
    return aiohttp.ClientSession(
        connector=connector,
        timeout=aiohttp.ClientTimeout(total=timeout),
        headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"},
    )


async def _fetch_text(session, url: str, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    async with session.get(url) as resp:
        raw = await resp.content.read(max_bytes)
        return resp.status, raw.decode("utf-8", errors="replace")


async def search_engine(name: str, query: str, max_results: int = 50) -> list:
    """
    Interroge un moteur Dark Web et retourne une liste de ConnectorResult.
    Ne lève jamais d'exception « clé API » : aucun moteur ne requiert de clé.
    """
    cfg = DEFAULT_ENGINES[name]
    q = urllib.parse.quote(str(query or "").strip())
    results = []

    onion_err = None
    clearnet_ok = False
    onion_ok = False

    # 1. Endpoint .onion via Tor (source principale)
    onion_tpl = cfg.get("onion_url") or os.environ.get(f"DARKWEB_ENGINE_{name.upper()}_URL", "")
    if onion_tpl:
        url = onion_tpl.replace("{q}", q)
        try:
            async with make_session(via_tor=True, timeout=12.0) as session:
                status, text = await _fetch_text(session, url)
                if 200 <= status < 400:
                    onion_ok = True
                    for item in extractor.parse_search_page(text, source_url=url, query=query, limit=max_results):
                        entities = extractor.extract_entities_from_text(text)
                        results.append(schemas.make_connector_result(
                            connector=f"darkweb_{name}",
                            observable_type="onion",
                            value=item["url"],
                            query=query,
                            title=item["title"],
                            snippet=item.get("snippet") or "",
                            confidence=0.85,
                            source_name=name.capitalize(),
                            source_url=url,
                            via_tor=True,
                            extracted_entities=entities,
                        ))
                else:
                    onion_err = RuntimeError(f"HTTP {status}")
        except Exception as exc:
            onion_err = exc

    # 2. Ahmia Clearnet (miroir public) si rien trouvé côté .onion
    clearnet_err = None
    if not results and cfg.get("clearnet_url"):
        url = cfg["clearnet_url"].replace("{q}", q)
        try:
            async with make_session(via_tor=False, timeout=12.0) as session:
                status, text = await _fetch_text(session, url)
                if 200 <= status < 400:
                    clearnet_ok = True
                    for item in extractor.parse_search_page(text, source_url=url, query=query, limit=max_results):
                        results.append(schemas.make_connector_result(
                            connector=f"darkweb_{name}",
                            observable_type="onion",
                            value=item["url"],
                            query=query,
                            title=item["title"],
                            snippet=item.get("snippet") or "",
                            confidence=0.78,
                            source_name=f"{name.capitalize()} (clearnet)",
                            source_url=url,
                            via_tor=False,
                        ))
                else:
                    clearnet_err = RuntimeError(f"HTTP {status}")
        except Exception as exc:
            clearnet_err = exc

    if not onion_ok and not clearnet_ok and (onion_err or clearnet_err):
        raise (clearnet_err or onion_err)

    return schemas.normalize_results(results)[:max_results]


async def check_tor_socks(timeout: float = 2.0) -> dict:
    """Vérifie la connectivité au proxy SOCKS5h Tor via un handshake minimal (health)."""
    try:
        p = urllib.parse.urlparse(TOR_SOCKS_URL)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(p.hostname or "127.0.0.1", p.port or 9050),
            timeout=timeout,
        )
        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            resp = await asyncio.wait_for(reader.read(2), timeout=timeout)
        finally:
            writer.close()
        return {"up": resp == b"\x05\x00", "proxy": TOR_SOCKS_URL}
    except Exception as exc:
        return {"up": False, "proxy": TOR_SOCKS_URL, "error": str(exc)}
