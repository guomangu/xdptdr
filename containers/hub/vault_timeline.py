#!/usr/bin/env python3
"""Plan d'amélioration §2.2.2 — sous-module du Coffre (extrait de vault.py, façade de ré-exportation). 100 % stdlib."""
import base64
import hashlib
import hmac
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
    folder = A.ARCHIVES_DIR / target_slug
    folder.mkdir(parents=True, exist_ok=True)

    hmac_seal = A.compute_hmac_seal(sha256_hex, captured_at, vpn_ip, target_val)
    integrity_block = A.format_integrity_block(sha256_hex, captured_at, vpn_ip, hmac_seal)

    html_rel = f"{target_slug}/{arch_id}.html"
    txt_rel = f"{target_slug}/{arch_id}.txt"
    png_rel = ""
    html_file = A.ARCHIVES_DIR / html_rel
    txt_file = A.ARCHIVES_DIR / txt_rel

    html_file.write_bytes(raw_bytes)
    if screenshot_bytes:
        png_rel = f"{target_slug}/{arch_id}.png"
        (A.ARCHIVES_DIR / png_rel).write_bytes(screenshot_bytes)

    txt_file.write_text(
        f"# {final_title}\nURL: {url}\nDate UTC: {captured_at}\n"
        f"IP VPN: {vpn_ip}\nSHA-256: {sha256_hex}\n\n{integrity_block}\n\n{'=' * 72}\n\n{clean_text}\n",
        encoding="utf-8",
    )

    ab_sent = 1 if (send_archivebox and _send_to_archivebox(url, tags=target_slug)) else 0
    excerpt = clean_text[:320].replace("\n", " ")

    with A._DB_LOCK:
        conn = A._connect()
        try:
            conn.execute(
                """
                INSERT INTO archives
                (id, inv_id, target, url, title, sha256, vpn_ip, captured_at, html_path, text_path, text_excerpt, size_bytes, archivebox_sent, hmac_seal, screenshot_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    arch_id, inv_id, target_val, url, final_title, sha256_hex, vpn_ip,
                    captured_at, html_rel, txt_rel, excerpt, len(raw_bytes), ab_sent, hmac_seal, png_rel,
                ),
            )
            conn.execute("UPDATE findings SET archive_id = ? WHERE url = ?", (arch_id, url))
            # Ajouter qual:archived_offline aux findings liés à cette URL
            linked_rows = conn.execute("SELECT id, tags FROM findings WHERE url = ?", (url,)).fetchall()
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
    tree_engine.invalidate_tree_cache()

    if run_webcheck_audit:
        _run_webcheck_async(url, inv_id, target_val)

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


def archive_batch_async(urls_items, inv_id="", target="", vpn_ip="Inconnue"):
    """
    Archive en arrière-plan une liste d'URLs (ex: Top 5 d'une recherche ou branche d'arbre).
    Ne déclenche Web-Check automatique que si la cible est un domaine correspondant à l'hôte archivé
    (évite de polluer une enquête personne avec les SAN TLS de sites tiers génériques).
    """
    t_spec = taxonomy.parse_target_spec(target) if target else None
    t_reg = t_spec.get("registrable_domain", "") if (t_spec and t_spec.get("kind") == "domain") else ""

    def _worker():
        for item in urls_items[:10]:
            u = item.get("url", "")
            t = item.get("title", "")
            if u:
                host_reg = taxonomy.extract_registrable_domain(u)
                should_wc = bool(t_reg and host_reg and host_reg == t_reg)
                archive_url(
                    u, title=t, inv_id=inv_id, target=target, vpn_ip=vpn_ip,
                    send_archivebox=True, run_webcheck_audit=should_wc,
                )

    threading.Thread(target=_worker, daemon=True).start()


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


def _run_webcheck_async(url, inv_id, target):
    def _worker():
        try:
            wc = webcheck.run_webcheck(url, timeout=6.0)
            if wc.get("ok"):
                wc_findings = webcheck.webcheck_to_findings(wc, target=target)
                if wc_findings:
                    A.store_findings(inv_id or "webcheck", target or wc.get("host", ""), wc_findings)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def verify_archive(arch_id):
    """Revérifie l'authenticité et la non-altération d'une archive sur disque (SHA-256 + HMAC-SHA256)."""
    A.init_db()
    with A._DB_LOCK:
        conn = A._connect()
        try:
            row = conn.execute("SELECT * FROM archives WHERE id = ?", (arch_id,)).fetchone()
            if not row:
                return {"ok": False, "valid": False, "error": "Archive introuvable."}
            info = dict(row)
        finally:
            conn.close()

    html_file = A.ARCHIVES_DIR / info["html_path"]
    txt_file = A.ARCHIVES_DIR / info["text_path"]
    if not html_file.exists():
        return {"ok": False, "valid": False, "error": "Fichier HTML manquant sur disque."}

    actual_sha256 = hashlib.sha256(html_file.read_bytes()).hexdigest()
    sha256_match = hmac.compare_digest(actual_sha256, info.get("sha256", ""))

    stored_seal = info.get("hmac_seal") or ""
    expected_seal = A.compute_hmac_seal(
        actual_sha256,
        info.get("captured_at", ""),
        info.get("vpn_ip", "Inconnue"),
        info.get("target", ""),
    )
    if stored_seal:
        hmac_match = hmac.compare_digest(expected_seal, stored_seal)
    else:
        # Archives créées avant la mise à niveau HMAC
        hmac_match = False

    text_seal_present = False
    if txt_file.exists():
        txt_content = txt_file.read_text(encoding="utf-8", errors="replace")
        text_seal_present = bool(stored_seal and f"HMAC-SEAL      : {stored_seal}" in txt_content)

    valid = sha256_match and (hmac_match if stored_seal else True)
    return {
        "ok": True,
        "valid": valid,
        "archive_id": arch_id,
        "sha256_match": sha256_match,
        "hmac_sealed": bool(stored_seal),
        "hmac_match": hmac_match,
        "text_seal_present": text_seal_present,
        "sha256": actual_sha256,
        "captured_at": info.get("captured_at", ""),
        "vpn_ip": info.get("vpn_ip", ""),
        "message": (
            "Intégrité cryptographique VALIDÉE (SHA-256 + HMAC-SHA256 intacts)."
            if (valid and stored_seal)
            else ("SHA-256 intact (archive antérieure au scellement HMAC)." if valid else "ALERTE : altération détectée sur cette archive !")
        ),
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
    valid_count = 0
    tampered_count = 0
    for item in ids:
        res = verify_archive(item["id"])
        res["title"] = item["title"]
        res["url"] = item["url"]
        results.append(res)
        if res.get("valid"):
            valid_count += 1
        else:
            tampered_count += 1
    return {
        "ok": True,
        "total": len(results),
        "valid": valid_count,
        "tampered": tampered_count,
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

    if mode == "png":
        rel = info.get("screenshot_path") or ""
        if not rel:
            return None
        fp = A.ARCHIVES_DIR / rel
        if not fp.exists():
            return None
        return {"meta": info, "content": fp.read_bytes(), "content_type": "image/png"}

    rel = info["html_path"] if mode == "html" else info["text_path"]
    fp = A.ARCHIVES_DIR / rel
    if not fp.exists():
        return None
    return {
        "meta": info,
        "content": fp.read_bytes(),
        "content_type": "text/html; charset=utf-8" if mode == "html" else "text/plain; charset=utf-8",
    }


def store_snapshot_archive(inv_id, target, url, sha256, html_gz_path, title="", vpn_ip="", size_bytes=0):
    """
    Enregistre une preuve SingleFile (HTML autonome gzip) dans la table `archives`
    (SHA-256 du fichier .gz + scellement HMAC-SHA256 + sidecar .txt scellé, chemins
    relatifs à archives/) et crée le finding correspondant.
    `sha256` = empreinte SHA-256 du HTML généré (fournie par le renderer) ; elle est
    conservée dans l'extrait du finding comme preuve de contenu.
    """
    A.init_db()
    now = A._utc_now_iso()
    content_sha = str(sha256 or "")
    gz_path = Path(html_gz_path) if html_gz_path else None
    try:
        raw = gz_path.read_bytes() if (gz_path and gz_path.is_file()) else b""
    except OSError:
        raw = b""
    file_sha = hashlib.sha256(raw).hexdigest() if raw else content_sha
    arch_id = f"snap-{file_sha[:16]}"
    seal = A.seal_export_content(raw, vpn_ip=vpn_ip or "snapshot", target=target or url)

    # Chemins relatifs à ARCHIVES_DIR (compatibles verify_archive) + sidecar .txt scellé
    html_rel = ""
    text_rel = ""
    if gz_path and gz_path.is_file():
        try:
            html_rel = os.path.relpath(str(gz_path), str(A.ARCHIVES_DIR))
            txt_path = gz_path.with_suffix(".txt")
            txt_path.write_text(
                A.format_integrity_block(file_sha, now, vpn_ip or "snapshot", seal["hmac_seal"]),
                encoding="utf-8",
            )
            text_rel = os.path.relpath(str(txt_path), str(A.ARCHIVES_DIR))
        except OSError:
            html_rel = ""
            text_rel = ""

    with A._DB_LOCK:
        conn = A._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO archives
                (id, inv_id, target, url, title, sha256, vpn_ip, captured_at, html_path, text_path,
                 text_excerpt, size_bytes, archivebox_sent, hmac_seal, screenshot_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, '')
                """,
                (
                    arch_id, inv_id, target or url, url, str(title or url)[:200], file_sha,
                    vpn_ip or "snapshot", now, html_rel, text_rel,
                    f"Snapshot SingleFile — sha256 HTML={content_sha[:16]}… fichier={file_sha[:16]}…",
                    int(size_bytes or len(raw)), seal["hmac_seal"],
                ),
            )
            conn.commit()
        finally:
            conn.close()
    items = [{
        "source": "renderer-singlefile",
        "title": f"[Snapshot SingleFile] {title or url}"[:220],
        "value": url,
        "url": url,
        "snippet": f"sha256 HTML={content_sha[:16]}… sha256 fichier={file_sha[:16]}… hmac={seal['hmac_seal'][:16]}… fichier={html_gz_path}",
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
        "hmac_seal": seal["hmac_seal"],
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


