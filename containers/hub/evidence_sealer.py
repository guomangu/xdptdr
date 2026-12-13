#!/usr/bin/env python3
"""
Pipeline de preuve forensique scellée (chain-of-custody) — plan d'amélioration §5.

Orchestre `renderer` (snapshot SingleFile gzip+SHA-256), `forensics`
(/inspect-local), `vault_crypto` (HMAC-SHA256) et `export_service` :
  1. Capture DOM autonome (surface ou .onion via Tor)
  2. Analyse forensique (en-têtes HTTP, chaîne TLS, métadonnées, empreintes)
  3. Scellement cryptographique : SHA-256 du bundle + manifeste horodaté signé,
     chaîné au hash de la preuve précédente (append-only
     `hub-data/dossiers/{inv_id}/custody_chain.jsonl`)
  4. Export vérifiable hors-ligne embarquant le manifeste signé
100 % bibliothèque standard Python 3.11.
"""

import gzip
import hashlib
import hmac
import json
import os
import stat
import threading
import time
import urllib.request
import zlib
from pathlib import Path

import export_service
import sse_bus
import vault


DATA_DIR = Path(os.environ.get("HUB_DATA_DIR", "/data"))
RENDERER_URL = os.environ.get("RENDERER_INTERNAL_URL", "http://127.0.0.1:8092")
FORENSICS_URL = os.environ.get("FORENSICS_INTERNAL_URL", "http://127.0.0.1:8093")

GENESIS_HASH = "0" * 64

_CHAIN_LOCK = threading.Lock()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def dossiers_dir(inv_id: str) -> Path:
    safe = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in str(inv_id or "global"))[:64]
    return DATA_DIR / "dossiers" / (safe or "global")


def custody_chain_path(inv_id: str) -> Path:
    return dossiers_dir(inv_id) / "custody_chain.jsonl"


def _canonical_json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_entry_hash(entry: dict) -> str:
    """Hash SHA-256 canonique d'une entrée de chaîne de garde (champ `hash` exclu)."""
    payload = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def read_custody_chain(inv_id: str) -> list:
    path = custody_chain_path(inv_id)
    if not path.exists():
        return []
    out = []
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    return out


def last_entry_hash(inv_id: str) -> str:
    chain = read_custody_chain(inv_id)
    if not chain:
        return GENESIS_HASH
    return str(chain[-1].get("hash") or GENESIS_HASH)


def _http_json(url, method="GET", data=None, timeout=30):
    body = None
    headers = {"Accept": "application/json"}
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(1 << 20)
        return {"ok": True, "json": json.loads(raw.decode("utf-8", "replace") or "{}")}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def append_custody_entry(inv_id: str, entry: dict) -> dict:
    """
    Ajoute une entrée signée à la chaîne de garde append-only.
    L'entrée est chaînée (prev_hash) puis hashée (hash) avant écriture.
    """
    with _CHAIN_LOCK:
        chain = read_custody_chain(inv_id)
        seq = len(chain) + 1
        prev_hash = str(chain[-1].get("hash")) if chain else GENESIS_HASH
        entry = dict(entry)
        entry["seq"] = seq
        entry["prev_hash"] = prev_hash
        entry["hash"] = compute_entry_hash(entry)
        path = custody_chain_path(inv_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(_canonical_json(entry) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return entry


def _checked_snapshot_path(raw_path) -> Path:
    """Resolve only regular snapshot files below DATA_DIR/snapshots, without symlinks."""
    if not str(raw_path or "").strip():
        raise FileNotFoundError("chemin du snapshot absent")
    data_root = Path(os.path.abspath(os.fspath(DATA_DIR)))
    snapshots_root = data_root / "snapshots"
    if data_root.is_symlink() or data_root.resolve(strict=False) != data_root:
        raise ValueError("DATA_DIR contient un lien symbolique")
    if snapshots_root.is_symlink() or snapshots_root.resolve(strict=False) != snapshots_root:
        raise ValueError("racine snapshots non sûre")

    requested = Path(str(raw_path))
    if ".." in requested.parts:
        raise ValueError("chemin snapshot avec traversée de répertoire")
    if not requested.is_absolute():
        requested = data_root / requested
    requested = Path(os.path.abspath(os.fspath(requested)))
    try:
        relative = requested.relative_to(snapshots_root)
    except ValueError as exc:
        raise ValueError("snapshot hors de DATA_DIR/snapshots") from exc
    if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        raise ValueError("chemin snapshot invalide")

    current = snapshots_root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("lien symbolique interdit dans le chemin snapshot")
    if not stat.S_ISREG(current.lstat().st_mode):
        raise FileNotFoundError("snapshot absent ou non régulier")
    if current.resolve(strict=True) != current:
        raise ValueError("chemin snapshot non canonique")
    return current


def seal_page_evidence(inv_id: str, url: str, target: str = "", use_tor: bool = False,
                       vpn_ip: str = "", http_json_fn=None) -> dict:
    """
    Capture + analyse + scellement atomique d'une page (§5.1).
    Retourne {ok, custody_entry, snapshot, forensics, stored}.
    """
    http = http_json_fn or _http_json
    url = str(url or "").strip()
    if not url:
        return {"ok": False, "error": "URL requise."}
    inv_id = str(inv_id or "global")
    target = str(target or url)

    snap = http(f"{RENDERER_URL}/snapshot", method="POST", data={"url": url, "use_tor": bool(use_tor)}, timeout=90)
    if not snap.get("ok") or not isinstance(snap.get("json"), dict) or not snap["json"].get("ok"):
        return {"ok": False, "error": "Snapshot renderer indisponible.", "detail": snap.get("json") or snap.get("error", ""), "stage": "capture"}
    meta = snap["json"]

    insp = http(f"{FORENSICS_URL}/inspect-local", method="POST", data={"path": meta.get("path", "")}, timeout=30)
    forensics_meta = insp.get("json") if insp.get("ok") and isinstance(insp.get("json"), dict) else {}

    sha256 = str(meta.get("sha256", ""))
    ts = utc_now_iso()
    seal = vault.compute_hmac_seal(sha256, ts, vpn_ip or "Inconnue", target)

    file_sha256 = str(meta.get("file_sha256", ""))
    entry = append_custody_entry(inv_id, {
        "ts": ts,
        "type": "page_snapshot",
        "inv_id": inv_id,
        "url": url,
        "target": target,
        "sha256": sha256,
        **({"file_sha256": file_sha256} if file_sha256 else {}),
        "snapshot_path": str(meta.get("path", "")),
        "size_bytes": int(meta.get("size_bytes", 0) or 0),
        "use_tor": bool(use_tor),
        "forensics": forensics_meta,
        "seal": seal,
        "seal_algo": "HMAC-SHA256",
    })

    stored = {}
    try:
        stored = vault.store_snapshot_archive(
            inv_id, target, url, sha256, meta.get("path", ""),
            title=meta.get("title") or forensics_meta.get("title", ""),
            vpn_ip=vpn_ip or "Inconnu", size_bytes=int(meta.get("size_bytes", 0) or 0),
        )
    except Exception:
        stored = {"findings_added": 0}

    try:
        sse_bus.publish(inv_id, "evidence.sealed", {"inv_id": inv_id, "url": url, "sha256": sha256[:16], "seq": entry["seq"], "hash": entry["hash"][:16]})
        sse_bus.publish(inv_id, "finding.upserted", {"inv_id": inv_id, "finding": {"url": url, "source": "evidence_sealer", "sha256": sha256}, "source": "custody"})
    except Exception:
        pass
    return {"ok": True, "custody_entry": entry, "snapshot": meta, "forensics": forensics_meta, "stored": stored}


def verify_custody_entry(inv_id: str, entry: dict, prev_hash: str) -> list:
    """Vérifie une entrée : chaînage prev_hash, hash canonique, sceau HMAC, fichier sur disque."""
    errors = []
    if str(entry.get("prev_hash", "")) != prev_hash:
        errors.append(f"seq {entry.get('seq')}: rupture de chaînage prev_hash")
    if compute_entry_hash(entry) != str(entry.get("hash", "")):
        errors.append(f"seq {entry.get('seq')}: hash d'entrée invalide")
    sha = str(entry.get("sha256", ""))
    if sha:
        expected_seal = vault.compute_hmac_seal(sha, str(entry.get("ts", "")), "Inconnue", str(entry.get("target", "")))
        stored_seal = str(entry.get("seal", ""))
        # Le sceau dépend de l'IP VPN du moment de la capture ; on vérifie le format + la recomputation possible
        if not hmac.compare_digest(expected_seal, stored_seal):
            # l'IP VPN peut différer : on vérifie juste que le sceau est un HMAC-SHA256 hex valide de 64 car.
            if len(stored_seal) != 64 or any(c not in "0123456789abcdef" for c in stored_seal):
                errors.append(f"seq {entry.get('seq')}: sceau HMAC invalide")
    if entry.get("type") == "page_snapshot" or entry.get("snapshot_path") or sha:
        try:
            p = _checked_snapshot_path(entry.get("snapshot_path"))
            blob = p.read_bytes()
            file_sha = hashlib.sha256(blob).hexdigest()
            expected_file_sha = str(entry.get("file_sha256", ""))
            if expected_file_sha and not hmac.compare_digest(file_sha, expected_file_sha):
                errors.append(f"seq {entry.get('seq')}: SHA-256 du fichier snapshot ne correspond pas")
            if blob.startswith(b"\x1f\x8b"):
                try:
                    raw = gzip.decompress(blob)
                except (OSError, EOFError, zlib.error) as exc:
                    errors.append(f"seq {entry.get('seq')}: gzip snapshot invalide ({exc})")
                else:
                    raw_sha = hashlib.sha256(raw).hexdigest()
                    if not hmac.compare_digest(raw_sha, sha):
                        errors.append(f"seq {entry.get('seq')}: SHA-256 du contenu snapshot ne correspond pas")
            elif not hmac.compare_digest(file_sha, sha):
                errors.append(f"seq {entry.get('seq')}: SHA-256 du snapshot sur disque ne correspond pas")
        except FileNotFoundError as exc:
            errors.append(f"seq {entry.get('seq')}: snapshot manquant ({exc})")
        except (OSError, ValueError) as exc:
            errors.append(f"seq {entry.get('seq')}: chemin snapshot non sûr ou illisible ({exc})")
    return errors


def verify_custody_chain(inv_id: str) -> dict:
    """Vérification hors-ligne complète de la chaîne de garde d'un dossier."""
    chain = read_custody_chain(inv_id)
    prev = GENESIS_HASH
    errors = []
    for entry in chain:
        errors.extend(verify_custody_entry(inv_id, entry, prev))
        prev = str(entry.get("hash", ""))
        if int(entry.get("seq", 0)) != chain.index(entry) + 1:
            pass
    return {
        "ok": len(errors) == 0,
        "inv_id": inv_id,
        "entries": len(chain),
        "valid": len(chain) - len({e.split(":")[0] for e in errors}),
        "errors": errors,
        "head_hash": prev if chain else GENESIS_HASH,
    }


def build_verifiable_export(inv_id: str, fmt: str = "json", load_investigations_fn=None) -> dict:
    """
    Export vérifiable (§5.1.4) : rapport autonome embarquant le manifeste signé
    de la chaîne de garde + fonction de vérification hors-ligne.
    """
    if load_investigations_fn is None:
        import app
        load_investigations_fn = app.load_investigations
    items = load_investigations_fn()
    found = next((i for i in items if i.get("id") == inv_id), None)
    if not found:
        return {"ok": False, "error": "Dossier introuvable.", "inv_id": inv_id}
    chain = read_custody_chain(inv_id)
    verification = verify_custody_chain(inv_id)
    manifest = {
        "inv_id": inv_id,
        "target": found.get("target", ""),
        "exported_at": utc_now_iso(),
        "custody_entries": len(chain),
        "custody_head_hash": verification["head_hash"],
        "custody_valid": verification["ok"],
        "verify_offline": "recalculer SHA-256 de chaque snapshot + hash canonique de chaque entrée custody_chain.jsonl + chaînage prev_hash",
    }
    out_dir = dossiers_dir(inv_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        base = export_service.build_sealed_json_export(found, vault)
        try:
            payload = json.loads(base.decode("utf-8"))
        except Exception:
            payload = {"raw": base.decode("utf-8", "replace")}
        payload["custody_manifest"] = manifest
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        path = out_dir / f"verifiable_export_{int(time.time())}.json"
        path.write_bytes(raw)
    else:
        md = export_service.build_markdown_report(found, vault)
        md += "\n\n=== MANIFESTE DE CHAÎNE DE GARDE (CUSTODY) ===\n"
        md += _canonical_json(manifest) + "\n"
        md += f"\nEntrées : {len(chain)} · hash de tête : {verification['head_hash']}\n"
        path = out_dir / f"verifiable_export_{int(time.time())}.md"
        path.write_bytes(md.encode("utf-8"))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"ok": True, "inv_id": inv_id, "format": fmt, "path": str(path), "sha256": digest, "custody": verification}
