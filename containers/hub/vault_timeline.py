#!/usr/bin/env python3
"""Plan d'amélioration §2.2.2 — sous-module du Coffre (extrait de vault.py, façade de ré-exportation). 100 % stdlib."""
import base64
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import sqlite3
import threading
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
import taxonomy
import tree_engine
import vault_correlator
import vault_crypto
import vault_schema
import vault_storage
import webcheck
import vault as A

def archive_url(
    url,
    title="",
    inv_id="",
    target="",
    vpn_ip="Inconnue",
    send_archivebox=True,
    visual_capture=False,
    run_webcheck_audit=True,
    webcheck_on_complete=None,
):
    """Capture une page web hors-ligne via le tunnel VPN, scelle en HMAC-SHA256 et indexe dans FTS5."""
    A.init_db()
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "error": "URL invalide (doit commencer par http:// ou https://)."}

    raw_bytes = b""
    content_type = "text/html"
    fetch_err = None

    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            },
        )
        with A._DIRECT_OPENER.open(req, timeout=18) as resp:
            raw_bytes = resp.read(5 * 1024 * 1024)
            content_type = resp.headers.get("Content-Type", "text/html")
    except Exception as exc:
        fetch_err = str(exc)

    decoded = raw_bytes.decode("utf-8", errors="replace") if raw_bytes else ""
    clean_text = ""
    extracted_title = ""

    if raw_bytes and ("html" in content_type.lower() or "<html" in decoded[:500].lower()):
        extractor = A._TextExtractor()
        try:
            extractor.feed(decoded)
        except Exception:
            pass
        clean_text = extractor.get_text()
        extracted_title = extractor.title
    elif raw_bytes:
        clean_text = decoded[:200000]

    # Bascule automatique vers headless-renderer (:8092) si capture visuelle demandée, échec urllib ou SPA JS
    needs_spa = visual_capture or (not raw_bytes) or (
        "html" in content_type.lower()
        and (len(clean_text) < 1500 or any(m in decoded.lower() for m in A.SPA_MARKERS))
    )
    screenshot_bytes = None
    rendered_by_headless = False

    if needs_spa:
        rendered = _render_via_headless(url, screenshot=True)
        if rendered:
            rendered_by_headless = True
            if rendered.get("html"):
                raw_bytes = rendered["html"].encode("utf-8", errors="replace")
                decoded = rendered["html"]
                extractor = A._TextExtractor()
                try:
                    extractor.feed(decoded)
                except Exception:
                    pass
                clean_text = extractor.get_text()
                extracted_title = extractor.title or extracted_title
            if rendered.get("screenshot_png_b64"):
                try:
                    screenshot_bytes = base64.b64decode(rendered["screenshot_png_b64"])
                except Exception:
                    screenshot_bytes = None

    if not raw_bytes:
        return {"ok": False, "error": f"Capture impossible ({fetch_err or 'contenu vide'})"}

    final_title = title.strip() or extracted_title or url
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    captured_at = A._utc_now_iso()
    arch_id = uuid.uuid4().hex[:12]
    target_val = target or urllib.parse.urlparse(url).hostname or "general"
    target_slug = A.slugify(target_val)
    archive_root = vault_storage.resolve_storage_root(A.DATA_DIR, A.ARCHIVES_DIR)
    folder = vault_storage.resolve_under_root(archive_root, target_slug)
    vault_storage.ensure_private_dir(folder)

    html_rel = f"{target_slug}/{arch_id}.html"
    txt_rel = f"{target_slug}/{arch_id}.txt"
    png_rel = ""
    html_file = vault_storage.resolve_under_root(archive_root, html_rel)
    txt_file = vault_storage.resolve_under_root(archive_root, txt_rel)
    screenshot_sha256 = ""
    if screenshot_bytes:
        png_rel = f"{target_slug}/{arch_id}.png"
        screenshot_sha256 = hashlib.sha256(screenshot_bytes).hexdigest()
    text_body = (
        f"# {final_title}\nURL: {url}\nDate UTC: {captured_at}\n"
        f"IP VPN: {vpn_ip}\nInvestigation: {inv_id}\nArchive: {arch_id}\nSHA-256: {sha256_hex}\n\n"
        f"{'=' * 72}\n\n{clean_text}\n"
    )
    text_sha256 = hashlib.sha256(text_body.encode("utf-8")).hexdigest()
    hmac_seal = vault_crypto.compute_archive_hmac_seal(
        sha256_content=sha256_hex, text_sha256=text_sha256, screenshot_sha256=screenshot_sha256,
        utc_timestamp=captured_at, vpn_ip=vpn_ip, target=target_val, url=url,
        title=final_title, inv_id=inv_id, archive_id=arch_id,
        html_path=html_rel, text_path=txt_rel, screenshot_path=png_rel,
        key=A.get_or_create_secret_key(),
    )
    integrity_block = vault_crypto.format_integrity_block(sha256_hex, captured_at, vpn_ip, hmac_seal, seal_version=2)
    txt_content = text_body + "\n" + integrity_block + "\n"

    written_paths = []
    try:
        vault_storage.atomic_write_private(html_file, raw_bytes, root=archive_root)
        written_paths.append(html_rel)
        if screenshot_bytes:
            screenshot_file = vault_storage.resolve_under_root(archive_root, png_rel)
            vault_storage.atomic_write_private(screenshot_file, screenshot_bytes, root=archive_root)
            written_paths.append(png_rel)
        vault_storage.atomic_write_private(txt_file, txt_content, root=archive_root)
        written_paths.append(txt_rel)
    except Exception:
        for relative in written_paths:
            try:
                safe_path = vault_storage.resolve_under_root(archive_root, relative)
                vault_storage._delete_owned_entries(
                    [safe_path], A.ARCHIVES_DIR, A.DATA_DIR, archive_root
                )
            except (OSError, ValueError):
                pass
        raise

    ab_sent = 1 if (send_archivebox and _send_to_archivebox(url, tags=target_slug)) else 0
    excerpt = clean_text[:320].replace("\n", " ")

    try:
        with A._DB_LOCK:
            conn = A._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO archives
                    (id, inv_id, target, url, title, sha256, vpn_ip, captured_at, html_path, text_path, text_excerpt, size_bytes, archivebox_sent, hmac_seal, screenshot_path, seal_version, text_sha256, screenshot_sha256)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 2, ?, ?)
                    """,
                    (
                        arch_id, inv_id, target_val, url, final_title, sha256_hex, vpn_ip,
                        captured_at, html_rel, txt_rel, excerpt, len(raw_bytes), ab_sent, hmac_seal, png_rel,
                        text_sha256, screenshot_sha256,
                    ),
                )
                conn.execute("UPDATE findings SET archive_id = ? WHERE url = ? AND inv_id = ?", (arch_id, url, inv_id))
                # Ajouter qual:archived_offline aux findings liés à cette URL
                linked_rows = conn.execute("SELECT id, tags FROM findings WHERE url = ? AND inv_id = ?", (url, inv_id)).fetchall()
                for lr in linked_rows:
                    tlist = taxonomy.parse_tags_field(lr["tags"])
                    if "qual:archived_offline" not in tlist:
                        tlist.append("qual:archived_offline")
                        conn.execute("UPDATE findings SET tags = ? WHERE id = ?", (taxonomy.serialize_tags(tlist), lr["id"]))
                conn.execute(
                    "INSERT INTO vault_fts (ref_type, ref_id, target, category, title, content) VALUES (?, ?, ?, ?, ?, ?)",
                    ("archive", arch_id, target_val, "archive", final_title, f"{url} {clean_text[:50000]}"),
                )
                conn.commit()
            finally:
                conn.close()
    except Exception:
        for relative in written_paths:
            try:
                safe_path = vault_storage.resolve_under_root(archive_root, relative)
                vault_storage._delete_owned_entries(
                    [safe_path], A.ARCHIVES_DIR, A.DATA_DIR, archive_root
                )
            except (OSError, ValueError):
                pass
        raise
    tree_engine.invalidate_tree_cache()

    if run_webcheck_audit:
        _run_webcheck_async(url, inv_id, target_val, on_complete=webcheck_on_complete)

    return {
        "ok": True,
        "archive": {
            "id": arch_id,
            "url": url,
            "title": final_title,
            "sha256": sha256_hex,
            "hmac_seal": hmac_seal,
            "vpn_ip": vpn_ip,
            "captured_at": captured_at,
            "size_bytes": len(raw_bytes),
            "archivebox_sent": bool(ab_sent),
            "has_screenshot": bool(png_rel),
            "rendered_headless": rendered_by_headless,
        },
    }


def archive_batch_async(urls_items, inv_id="", target="", vpn_ip="Inconnue", on_complete=None):
    """
    Archive en arrière-plan une liste d'URLs (ex: Top 5 d'une recherche ou branche d'arbre).
    Ne déclenche Web-Check automatique que si la cible est un domaine correspondant à l'hôte archivé
    (évite de polluer une enquête personne avec les SAN TLS de sites tiers génériques).
    """
    t_spec = taxonomy.parse_target_spec(target) if target else None
    t_reg = t_spec.get("registrable_domain", "") if (t_spec and t_spec.get("kind") == "domain") else ""

    def _worker():
        failed = False
        try:
            for item in urls_items[:10]:
                u = item.get("url", "")
                t = item.get("title", "")
                if u:
                    host_reg = taxonomy.extract_registrable_domain(u)
                    should_wc = bool(t_reg and host_reg and host_reg == t_reg)
                    webcheck_done = threading.Event() if callable(on_complete) and should_wc else None
                    webcheck_failed = False

                    def _webcheck_complete(*, failed=False):
                        nonlocal webcheck_failed
                        webcheck_failed = bool(failed)
                        if webcheck_done is not None:
                            webcheck_done.set()

                    result = archive_url(
                        u, title=t, inv_id=inv_id, target=target, vpn_ip=vpn_ip,
                        send_archivebox=True,
                        run_webcheck_audit=should_wc,
                        webcheck_on_complete=_webcheck_complete if webcheck_done is not None else None,
                    )
                    if not isinstance(result, dict) or result.get("ok") is not True:
                        failed = True
                    elif webcheck_done is not None:
                        # The archive task stays active until its actual child audit ends.
                        webcheck_done.wait()
                        if webcheck_failed:
                            failed = True
        except Exception:
            failed = True
        finally:
            if callable(on_complete):
                try:
                    on_complete(failed=failed)
                except Exception:
                    pass

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    return True


def _send_to_archivebox(url, tags="osint"):
    """Envoie optionnellement l'URL vers ArchiveBox local (:8000) s'il est disponible."""
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(),
        )
        req_get = urllib.request.Request(f"{A.ARCHIVEBOX_URL}/add/", headers={"User-Agent": "OSINT-Hub/1.0"})
        with opener.open(req_get, timeout=5) as r:
            page = r.read().decode("utf-8", errors="replace")
        m = re.search(r'name=["\']csrfmiddlewaretoken["\']\s+value=["\']([^"\']+)["\']', page)
        if not m:
            return False
        payload = urllib.parse.urlencode({
            "csrfmiddlewaretoken": m.group(1),
            "url": url,
            "tag": tags,
            "depth": "0",
        }).encode("utf-8")
        req_post = urllib.request.Request(
            f"{A.ARCHIVEBOX_URL}/add/",
            data=payload,
            headers={
                "User-Agent": "OSINT-Hub/1.0",
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": f"{A.ARCHIVEBOX_URL}/add/",
            },
            method="POST",
        )
        with opener.open(req_post, timeout=8) as resp:
            return resp.status in (200, 201, 302)
    except Exception:
        return False


def _render_via_headless(url, screenshot=True):
    """Appelle le micro-conteneur headless-renderer (:8092) si disponible (fallback silencieux sinon)."""
    try:
        payload = json.dumps({"url": url, "screenshot": screenshot}).encode("utf-8")
        req = urllib.request.Request(
            f"{A.RENDERER_URL}/render",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "OSINT-Hub/1.0"},
            method="POST",
        )
        with A._DIRECT_OPENER.open(req, timeout=35) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("ok"):
                return data
    except Exception:
        pass
    return None


def _run_webcheck_async(url, inv_id, target, on_complete=None):
    def _worker():
        failed = False
        try:
            wc = webcheck.run_webcheck(url, timeout=6.0)
            if isinstance(wc, dict) and wc.get("ok"):
                wc_findings = webcheck.webcheck_to_findings(wc, target=target)
                if wc_findings:
                    A.store_findings(inv_id or "webcheck", target or wc.get("host", ""), wc_findings)
            else:
                failed = True
        except Exception:
            failed = True
        finally:
            if callable(on_complete):
                try:
                    on_complete(failed=failed)
                except Exception:
                    pass

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    return True


def _invalid_archive_verification(
    arch_id, seal_version=None, message="Archive impossible à vérifier.", error="", hmac_sealed=False
):
    return {
        "ok": False,
        "valid": False,
        "tampered": False,
        "archive_id": arch_id,
        "seal_version": seal_version,
        "verification_status": "invalid",
        "verification_scope": "unknown",
        "sha256_match": None,
        "text_sha256_match": None,
        "screenshot_sha256_match": None,
        "hmac_sealed": bool(hmac_sealed),
        "metadata_sealed": seal_version == 2,
        "hmac_match": None,
        "text_seal_present": False,
        "message": message,
        "error": error,
    }


def verify_archive(arch_id):
    """Vérifie l'archive selon sa version de sceau, sans valider le legacy unsigned."""
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            row = conn.execute("SELECT * FROM archives WHERE id = ?", (arch_id,)).fetchone()
            if not row:
                return _invalid_archive_verification(
                    arch_id, message="Archive impossible à vérifier : archive introuvable.",
                    error="Archive introuvable.",
                )
            info = dict(row)
        finally:
            conn.close()

    raw_seal_version = info.get("seal_version")
    if raw_seal_version in (None, ""):
        raw_seal_version = 1
    if type(raw_seal_version) is int:
        seal_version = raw_seal_version
    elif isinstance(raw_seal_version, str) and raw_seal_version in ("1", "2"):
        seal_version = int(raw_seal_version)
    else:
        seal_version = None
    if seal_version not in (1, 2):
        return {
            "ok": True,
            "valid": False,
            "tampered": False,
            "archive_id": arch_id,
            "seal_version": raw_seal_version,
            "verification_status": "unsupported_version",
            "verification_scope": "unknown",
            "sha256_match": None,
            "text_sha256_match": None,
            "screenshot_sha256_match": None,
            "hmac_sealed": bool(str(info.get("hmac_seal") or "")),
            "metadata_sealed": False,
            "hmac_match": None,
            "text_seal_present": False,
            "message": "Version du sceau non prise en charge; archive non vérifiée.",
        }

    try:
        archive_root = vault_storage.resolve_storage_root(A.DATA_DIR, A.ARCHIVES_DIR)
        html_file = vault_storage.resolve_under_root(archive_root, info.get("html_path") or "")
        text_file = vault_storage.resolve_under_root(archive_root, info.get("text_path") or "")
        screenshot_path = str(info.get("screenshot_path") or "")
        screenshot_file = vault_storage.resolve_under_root(archive_root, screenshot_path) if screenshot_path else None
    except (OSError, ValueError):
        return _invalid_archive_verification(
            arch_id, seal_version,
            message="Archive impossible à vérifier : chemin manquant ou refusé.",
            error="Chemin d’archive manquant ou refusé.",
            hmac_sealed=bool(str(info.get("hmac_seal") or "")),
        )
    if not html_file.is_file():
        return _invalid_archive_verification(
            arch_id, seal_version,
            message="Archive impossible à vérifier : fichier HTML manquant.",
            error="Fichier HTML manquant sur disque.",
            hmac_sealed=bool(str(info.get("hmac_seal") or "")),
        )

    try:
        html_bytes = html_file.read_bytes()
    except OSError:
        return _invalid_archive_verification(
            arch_id, seal_version,
            message="Archive impossible à vérifier : fichier HTML illisible.",
            error="Fichier HTML illisible sur disque.",
            hmac_sealed=bool(str(info.get("hmac_seal") or "")),
        )
    actual_sha256 = hashlib.sha256(html_bytes).hexdigest()
    sha256_match = hmac.compare_digest(actual_sha256, str(info.get("sha256") or ""))
    stored_seal = str(info.get("hmac_seal") or "")
    text_seal_present = False
    text_sha256_match = None
    screenshot_sha256_match = None
    screenshot_sha256 = ""
    text_sha256 = ""
    verification_scope = ""
    tampered = False

    # Missing referenced files are not proof of tampering by themselves: the
    # archive cannot be evaluated until every recorded file can be read.
    if (seal_version == 2 or str(info.get("text_path") or "")) and not text_file.is_file():
        return _invalid_archive_verification(
            arch_id, seal_version,
            message="Archive impossible à vérifier : fichier texte manquant.",
            error="Fichier texte manquant sur disque.",
            hmac_sealed=bool(stored_seal),
        )
    if screenshot_path and (screenshot_file is None or not screenshot_file.is_file()):
        return _invalid_archive_verification(
            arch_id, seal_version,
            message="Archive impossible à vérifier : capture d’écran manquante.",
            error="Capture d’écran manquante sur disque.",
            hmac_sealed=bool(stored_seal),
        )

    if seal_version == 1:
        verification_scope = "v1_content_and_legacy_fields" if stored_seal else "sha256_digest_only"
        expected_seal = A.compute_hmac_seal(
            actual_sha256,
            info.get("captured_at", ""),
            info.get("vpn_ip", "Inconnue"),
            info.get("target", ""),
        )
        hmac_match = bool(stored_seal and hmac.compare_digest(expected_seal, stored_seal))
        if text_file.is_file():
            try:
                txt_content = text_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return _invalid_archive_verification(
                    arch_id, seal_version,
                    message="Archive impossible à vérifier : fichier texte illisible.",
                    error="Fichier texte illisible sur disque.",
                    hmac_sealed=bool(stored_seal),
                )
            text_seal_present = bool(stored_seal and f"HMAC-SEAL      : {stored_seal}" in txt_content)
        # A legacy v1 HMAC authenticates only content hash, capture time, VPN IP
        # and target. It cannot certify the complete archive as v2 does.
        if not sha256_match or (stored_seal and not hmac_match):
            verification_status = "tampered"
            tampered = True
        elif stored_seal and hmac_match:
            verification_status = "legacy_content_only"
        else:
            verification_status = "unsigned_legacy"
    elif seal_version == 2:
        verification_scope = "sha256_hmac_v2_content_sidecars_paths_metadata"
        if text_file.is_file():
            try:
                txt_bytes = text_file.read_bytes()
            except OSError:
                return _invalid_archive_verification(
                    arch_id, seal_version,
                    message="Archive impossible à vérifier : fichier texte illisible.",
                    error="Fichier texte illisible sur disque.",
                    hmac_sealed=bool(stored_seal),
                )
            marker = b"\n=== PREUVE D'INT\xc3\x89GRIT\xc3\x89 OSINT HUB ===\n"
            marker_index = txt_bytes.find(marker)
            if marker_index >= 0 and txt_bytes.count(marker) == 1:
                text_payload = txt_bytes[:marker_index]
                text_sha256 = hashlib.sha256(text_payload).hexdigest()
                text_sha256_match = hmac.compare_digest(text_sha256, str(info.get("text_sha256") or ""))
                block_text = txt_bytes[marker_index + 1:].decode("utf-8", errors="replace")
                expected_block = vault_crypto.format_integrity_block(
                    actual_sha256,
                    info.get("captured_at", ""),
                    info.get("vpn_ip", ""),
                    stored_seal,
                    seal_version=2,
                ) + "\n"
                text_seal_present = bool(
                    stored_seal
                    and block_text == expected_block
                )
        if screenshot_path:
            if screenshot_file and screenshot_file.is_file():
                try:
                    screenshot_bytes = screenshot_file.read_bytes()
                except OSError:
                    return _invalid_archive_verification(
                        arch_id, seal_version,
                        message="Archive impossible à vérifier : capture d’écran illisible.",
                        error="Capture d’écran illisible sur disque.",
                        hmac_sealed=bool(stored_seal),
                    )
                screenshot_sha256 = hashlib.sha256(screenshot_bytes).hexdigest()
                screenshot_sha256_match = hmac.compare_digest(
                    screenshot_sha256, str(info.get("screenshot_sha256") or "")
                )
            else:
                screenshot_sha256_match = False
        else:
            screenshot_sha256_match = not bool(info.get("screenshot_sha256"))
        expected_seal = vault_crypto.compute_archive_hmac_seal(
            sha256_content=actual_sha256,
            text_sha256=text_sha256,
            screenshot_sha256=screenshot_sha256,
            utc_timestamp=info.get("captured_at", ""),
            vpn_ip=info.get("vpn_ip", ""),
            target=info.get("target", ""),
            url=info.get("url", ""),
            title=info.get("title", ""),
            inv_id=info.get("inv_id", ""),
            archive_id=info.get("id", ""),
            html_path=info.get("html_path", ""),
            text_path=info.get("text_path", ""),
            screenshot_path=screenshot_path,
            key=A.get_or_create_secret_key(),
            source_snapshot_path=info.get("source_snapshot_path", ""),
        )
        hmac_match = bool(stored_seal and hmac.compare_digest(expected_seal, stored_seal))
        v2_valid = bool(
            sha256_match and text_sha256_match and screenshot_sha256_match
            and text_seal_present and hmac_match
        )
        if v2_valid:
            verification_status = "verified"
        elif (
            not sha256_match
            or text_sha256_match is False
            or screenshot_sha256_match is False
            or (stored_seal and (not hmac_match or not text_seal_present))
        ):
            verification_status = "tampered"
            tampered = True
        else:
            # A v2 record without its HMAC cannot be authenticated. Missing
            # proof is distinct from a mismatch in proof that is present.
            verification_status = "invalid"
    valid = verification_status == "verified"
    if verification_status == "verified":
        message = "Archive vérifiée par SHA-256 + HMAC-SHA256 v2 (contenu, chemins, métadonnées et sidecars)."
    elif verification_status == "legacy_content_only":
        message = (
            "Archive legacy : HMAC v1 vérifié dans sa portée historique "
            "(SHA-256, date, IP VPN, cible). URL, titre, dossier, chemins et sidecars "
            "ne sont pas scellés comme en v2."
        )
    elif verification_status == "unsigned_legacy":
        message = (
            "Archive legacy non scellée : SHA-256 correspond, mais aucune preuve HMAC "
            "n’est présente; l’intégrité cryptographique n’est pas vérifiée."
        )
    elif verification_status == "invalid":
        message = "Archive non vérifiable : preuve HMAC v2 absente ou preuve requise indisponible."
    else:
        message = "Altération détectée : les sommes de contrôle ou le HMAC ne concordent pas."
    return {
        "ok": True,
        "valid": valid,
        "tampered": tampered,
        "archive_id": arch_id,
        "seal_version": seal_version,
        "verification_status": verification_status,
        "verification_scope": verification_scope,
        "sha256_match": sha256_match,
        "text_sha256_match": text_sha256_match,
        "screenshot_sha256_match": screenshot_sha256_match,
        "hmac_sealed": bool(stored_seal),
        "metadata_sealed": seal_version == 2,
        "hmac_match": hmac_match,
        "text_seal_present": text_seal_present,
        "sha256": actual_sha256,
        "captured_at": info.get("captured_at", ""),
        "vpn_ip": info.get("vpn_ip", ""),
        "message": message,
    }


def verify_all_archives(inv_id=""):
    """Revérifie en lot l'intégrité cryptographique (SHA-256 + HMAC-SHA256) de toutes les archives."""
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            if inv_id:
                rows = conn.execute("SELECT id, title, url FROM archives WHERE inv_id = ? ORDER BY captured_at DESC", (inv_id,)).fetchall()
            else:
                rows = conn.execute("SELECT id, title, url FROM archives ORDER BY captured_at DESC LIMIT 200").fetchall()
            ids = [dict(r) for r in rows]
        finally:
            conn.close()

    results = []
    counts = {
        "verified": 0,
        "legacy_content_only": 0,
        "unsigned_legacy": 0,
        "tampered": 0,
        "unsupported_version": 0,
        "invalid": 0,
    }
    for item in ids:
        res = verify_archive(item["id"])
        res["title"] = item["title"]
        res["url"] = item["url"]
        results.append(res)
        status = res.get("verification_status")
        if status in counts:
            counts[status] += 1
        else:
            counts["invalid"] += 1
    return {
        "ok": True,
        "total": len(results),
        "valid": counts["verified"],
        "verified": counts["verified"],
        "legacy_content_only": counts["legacy_content_only"],
        "unsigned_legacy": counts["unsigned_legacy"],
        "tampered": counts["tampered"],
        "unsupported_version": counts["unsupported_version"],
        "invalid": counts["invalid"],
        "results": results,
    }


def get_archive_content(arch_id, mode="text"):
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            row = conn.execute("SELECT * FROM archives WHERE id = ?", (arch_id,)).fetchone()
            if not row:
                return None
            info = dict(row)
        finally:
            conn.close()

    try:
        root = vault_storage.resolve_storage_root(A.DATA_DIR, A.ARCHIVES_DIR)
        if mode == "png":
            rel = info.get("screenshot_path") or ""
            if not rel:
                return None
            fp = vault_storage.resolve_under_root(root, rel)
            content_type = "image/png"
        else:
            rel = info.get("html_path") if mode == "html" else info.get("text_path")
            fp = vault_storage.resolve_under_root(root, rel or "")
            content_type = "text/html; charset=utf-8" if mode == "html" else "text/plain; charset=utf-8"
    except (OSError, ValueError):
        return None
    if not fp.is_file():
        return None
    return {
        "meta": info,
        "content": fp.read_bytes(),
        "content_type": content_type,
    }


def store_snapshot_archive(inv_id, target, url, sha256, html_gz_path, title="", vpn_ip="", size_bytes=0):
    """
    Enregistre une preuve SingleFile (HTML autonome gzip) dans la table `archives`.
    La source doit se trouver sous DATA_DIR/snapshots et son SHA-256 décompressé
    doit correspondre à celui du renderer. Le fichier est copié dans un chemin
    privé appartenant à l'archive; la source reste indexée pour purge sûre.
    """
    A.init_db()
    now = A._utc_now_iso()
    content_sha = str(sha256 or "")
    try:
        data_root = Path(A.DATA_DIR)
        snapshot_root = vault_storage.resolve_storage_root(data_root, data_root / "snapshots")
        gz_path = vault_storage.resolve_under_root(snapshot_root, html_gz_path, allow_absolute=True)
        if not gz_path.is_file():
            raise ValueError("snapshot file is missing")
        raw = gz_path.read_bytes()
        if not re.fullmatch(r"[0-9a-fA-F]{64}", content_sha):
            raise ValueError("invalid renderer content hash")
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as stream:
            html_raw = stream.read(5 * 1024 * 1024 + 1)
        if len(html_raw) > 5 * 1024 * 1024:
            raise ValueError("snapshot exceeds decompressed size limit")
        if not hmac.compare_digest(hashlib.sha256(html_raw).hexdigest(), content_sha.lower()):
            raise ValueError("renderer content hash does not match gzip payload")
        root = vault_storage.resolve_storage_root(data_root, A.ARCHIVES_DIR)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"Snapshot refusé: {exc}"}
    file_sha = hashlib.sha256(raw).hexdigest()
    arch_id = f"snap-{file_sha[:8]}-{uuid.uuid4().hex[:8]}"
    target_value = target or url
    title_value = str(title or url)[:200]
    target_slug = A.slugify(target_value)
    archive_dir = vault_storage.resolve_under_root(root, target_slug)
    vault_storage.ensure_private_dir(archive_dir)
    html_rel = f"{target_slug}/{arch_id}.html.gz"
    text_rel = f"{target_slug}/{arch_id}.txt"
    archive_path = vault_storage.resolve_under_root(root, html_rel)
    txt_path = vault_storage.resolve_under_root(root, text_rel)
    source_path = gz_path.relative_to(data_root.resolve()).as_posix()
    text_body = (
        f"# {title_value}\nURL: {url}\nDate UTC: {now}\nIP VPN: {vpn_ip or 'snapshot'}\n"
        f"Investigation: {inv_id}\nArchive: {arch_id}\nSHA-256 fichier: {file_sha}\n"
        f"SHA-256 HTML: {content_sha}\n"
    )
    text_sha = hashlib.sha256(text_body.encode("utf-8")).hexdigest()
    seal = vault_crypto.compute_archive_hmac_seal(
        sha256_content=file_sha, text_sha256=text_sha, screenshot_sha256="",
        utc_timestamp=now, vpn_ip=vpn_ip or "snapshot", target=target_value,
        url=url, title=title_value, inv_id=inv_id, archive_id=arch_id,
        html_path=html_rel, text_path=text_rel, screenshot_path="",
        key=A.get_or_create_secret_key(), source_snapshot_path=source_path,
    )
    txt_content = text_body + "\n" + vault_crypto.format_integrity_block(
        file_sha, now, vpn_ip or "snapshot", seal, seal_version=2
    ) + "\n"
    written = []
    try:
        vault_storage.atomic_write_private(archive_path, raw, root=root)
        written.append(html_rel)
        vault_storage.atomic_write_private(txt_path, txt_content, root=root)
        written.append(text_rel)
    except (OSError, ValueError) as exc:
        for relative in written:
            try:
                safe = vault_storage.resolve_under_root(root, relative)
                vault_storage._delete_owned_entries([safe], A.ARCHIVES_DIR, A.DATA_DIR, root)
            except (OSError, ValueError):
                pass
        return {"ok": False, "error": f"Sidecar refusé: {exc}"}

    try:
        with A._DB_LOCK:
            conn = A._connect()
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO archives
                    (id, inv_id, target, url, title, sha256, vpn_ip, captured_at, html_path, text_path,
                     text_excerpt, size_bytes, archivebox_sent, hmac_seal, screenshot_path, seal_version,
                     text_sha256, screenshot_sha256, source_snapshot_path)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, '', 2, ?, '', ?)
                    """,
                    (
                        arch_id, inv_id, target_value, url, title_value, file_sha,
                        vpn_ip or "snapshot", now, html_rel, text_rel,
                        f"Snapshot SingleFile — sha256 HTML={content_sha[:16]}… fichier={file_sha[:16]}…",
                        int(size_bytes or len(raw)), seal,
                        text_sha, source_path,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
    except Exception:
        for relative in written:
            try:
                safe = vault_storage.resolve_under_root(root, relative)
                vault_storage._delete_owned_entries([safe], A.ARCHIVES_DIR, A.DATA_DIR, root)
            except (OSError, ValueError):
                pass
        return {"ok": False, "error": "Échec d'enregistrement de l'archive; snapshot source conservé."}

    source_retained = True
    source_retention_reason = "renderer_snapshot_shared_retained"
    try:
        source_ref = vault_storage.resolve_under_root(snapshot_root, source_path.removeprefix("snapshots/"))
        with A._DB_LOCK:
            conn = A._connect()
            try:
                refs = conn.execute(
                    "SELECT inv_id, source_snapshot_path FROM archives WHERE source_snapshot_path != '' AND id != ?",
                    (arch_id,),
                ).fetchall()
                shared = any(
                    str(item["source_snapshot_path"] or "") == source_path
                    and str(item["inv_id"] or "") != str(inv_id or "")
                    for item in refs
                )
            finally:
                conn.close()
        own_refs, other_refs, unknown_refs, unknown_own_refs = vault_storage._custody_snapshot_refs(
            data_root / "dossiers", snapshot_root, inv_id
        )
        shared = shared or source_ref in own_refs or source_ref in other_refs or unknown_refs or unknown_own_refs
        if not shared:
            current = vault_storage.resolve_under_root(snapshot_root, source_ref, allow_absolute=True)
            current_bytes = current.read_bytes()
            if hmac.compare_digest(hashlib.sha256(current_bytes).hexdigest(), file_sha):
                vault_storage._delete_owned_entries([current], snapshot_root, data_root, snapshot_root)
                source_retained = False
                source_retention_reason = ""
            else:
                source_retention_reason = "renderer_snapshot_changed_retained"
    except (OSError, ValueError):
        # The private copy is committed; uncertain source state remains intact.
        source_retained = True
    items = [{
        "source": "renderer-singlefile",
        "title": f"[Snapshot SingleFile] {title or url}"[:220],
        "value": url,
        "url": url,
        "snippet": f"sha256 HTML={content_sha[:16]}… sha256 fichier={file_sha[:16]}… hmac={seal[:16]}… archive={html_rel}",
        "engine": "singlefile-gzip",
        "category": "web",
        "tags": ["snapshot", "singlefile", "type:web_page", "domain:web_presence", "src:renderer", "qual:sealed_hmac"],
        "confidence": 0.95,
        "archive_id": arch_id,
        "relation_type": "CORROBORATES",
    }]
    added = A.store_findings(inv_id, target or url, items) if inv_id else 0
    return {
        "ok": True,
        "archive_id": arch_id,
        "sha256": file_sha,
        "content_sha256": content_sha,
        "hmac_seal": seal,
        "archive_path": html_rel,
        "source_snapshot_path": source_path,
        "source_snapshot_retained": source_retained,
        "source_snapshot_retention_reason": source_retention_reason,
        "findings_added": added,
    }


def get_vault_stats():
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            total_f = conn.execute("SELECT COUNT(*) FROM findings WHERE source != 'target_root'").fetchone()[0]
            total_a = conn.execute("SELECT COUNT(*) FROM archives").fetchone()[0]
            total_r = conn.execute("SELECT COUNT(*) FROM relations").fetchone()[0]
            rows = conn.execute(
                "SELECT category, COUNT(*) AS c FROM findings WHERE source != 'target_root' GROUP BY category"
            ).fetchall()
            by_cat = {r["category"]: r["c"] for r in rows}
            cache_row = conn.execute(
                "SELECT COUNT(*) AS c, COALESCE(SUM(hit_count), 0) AS h FROM external_call_cache"
            ).fetchone()
            terms_row = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(evidence), 0) AS e FROM term_index").fetchone()
            return {
                "findings": total_f,
                "archives": total_a,
                "relations": total_r,
                "by_category": by_cat,
                "cached_calls": cache_row["c"] if cache_row else 0,
                "cache_hits": cache_row["h"] if cache_row else 0,
                "terms": terms_row["c"] if terms_row else 0,
                "term_evidence": terms_row["e"] if terms_row else 0,
            }
        finally:
            conn.close()


def get_investigation_vault_summary(inv_id):
    """Récupère l'ensemble des découvertes classées, l'arbre récursif, corrélations et archives scellées d'un dossier."""
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            findings = [
                dict(r) for r in conn.execute(
                    "SELECT * FROM findings WHERE inv_id = ? AND source != 'target_root' ORDER BY category, created_at DESC LIMIT 400",
                    (inv_id,),
                ).fetchall()
            ]
            archives = [
                dict(r) for r in conn.execute(
                    "SELECT * FROM archives WHERE inv_id = ? ORDER BY captured_at DESC LIMIT 100",
                    (inv_id,),
                ).fetchall()
            ]
            rel_count = conn.execute("SELECT COUNT(*) FROM relations WHERE inv_id = ?", (inv_id,)).fetchone()[0]
        finally:
            conn.close()

    by_category = {}
    for f in findings:
        f["tags_list"] = taxonomy.parse_tags_field(f.get("tags"))
        by_category.setdefault(f.get("category", "web"), []).append(f)

    tree_data = A.get_vault_tree(inv_id=inv_id) if inv_id else {"tree": [], "stats": {}}

    return {
        "findings_count": len(findings),
        "relations_count": rel_count,
        "by_category": by_category,
        "hierarchical_tree": tree_data.get("tree", []),
        "tree_stats": tree_data.get("stats", {}),
        "archives": archives,
        "correlations": A.get_critical_correlations(inv_id=inv_id),
    }


