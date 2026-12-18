"""Local advisory inbox (NVD + CSAF); run `python -m fleetcves --help`."""
import argparse
import csv
import fcntl
import http.client
import io
import json
import logging
import os
import sqlite3
import sys
import threading
import time
import zlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPError, Request, urlopen

import csaf
from rules import (
    _branch_contains,
    _csaf_affected_products,
    _version,
    _vulnerable_matches,
    evaluate,
    evaluate_csaf,
    evaluate_csaf_documents,
    nvd_unmonitored_only,
    parse_deployed_versions,
    pattern_matches,
    product_matches_rule,
    product_patterns,
    uncovered_csaf_documents,
    uncovered_products,
)

DB_PATH = Path(os.environ.get('FLEETCVES_DB', 'fleetcves.sqlite3'))
NVD_BASE = os.environ.get('NVD_API_BASE', 'https://services.nvd.nist.gov/rest/json').rstrip('/')
log = logging.getLogger(__name__)
_request_lock = threading.Lock()
_sync_lock = threading.Lock()


def now() -> str:
    return datetime.now(UTC).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def _restrict_file(path: Path) -> None:
    """Restrict local DB/log/throttle files to owner-only permissions (0600)."""
    try:
        if path.exists():
            os.chmod(path, 0o600)
    except OSError:
        pass


def _pack_raw(raw_json: str) -> bytes:
    """Compress canonical JSON text for compact SQLite storage."""
    return zlib.compress(raw_json.encode('utf-8'), level=6)


def _unpack_raw(value: bytes | bytearray | memoryview | str | None) -> str | None:
    """Transparently read either zlib-compressed BLOB or legacy uncompressed TEXT JSON."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return zlib.decompress(bytes(value)).decode('utf-8')
    return value


def _load_raw(value: bytes | bytearray | memoryview | str | None) -> Any:
    text = _unpack_raw(value)
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, zlib.error):
        return None


@contextmanager
def database() -> Iterator[sqlite3.Connection]:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys = ON')
    db.execute('PRAGMA busy_timeout = 30000')
    try:
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def _severity(cve: dict[str, Any]) -> str | None:
    metrics = cve.get('metrics')
    if not isinstance(metrics, dict):
        return None
    for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cvss_data = entry.get('cvssData')
            value = (cvss_data.get('baseSeverity') if isinstance(cvss_data, dict) else None) or entry.get('baseSeverity')
            if isinstance(value, str) and value:
                return value
    return None


def _migrate_csaf_documents_table(db: sqlite3.Connection) -> None:
    """Ensure csaf_documents uses a surrogate id + unique doc_key and csaf_document_cves links by doc_id."""
    exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='csaf_documents'").fetchone()
    cols = {row['name'] for row in db.execute('PRAGMA table_info(csaf_documents)')} if exists else set()
    if exists and 'doc_key' not in cols:
        old_docs = [dict(row) for row in db.execute('SELECT * FROM csaf_documents')]
        old_links: list[tuple[str, str]] = []
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='csaf_document_cves'").fetchone():
            link_cols = {row['name'] for row in db.execute('PRAGMA table_info(csaf_document_cves)')}
            if 'tracking_id' in link_cols:
                old_links = [(r['tracking_id'], r['cve_id']) for r in db.execute('SELECT tracking_id, cve_id FROM csaf_document_cves')]
        db.execute('DROP TABLE IF EXISTS csaf_document_cves')
        db.execute('DROP TABLE IF EXISTS csaf_documents')
        db.execute('''CREATE TABLE csaf_documents (
            id INTEGER PRIMARY KEY, doc_key TEXT NOT NULL UNIQUE, tracking_id TEXT NOT NULL,
            provider_id INTEGER REFERENCES csaf_providers(id), cve_id TEXT REFERENCES cves(id),
            cve_ids TEXT NOT NULL DEFAULT '[]', raw BLOB, status TEXT, title TEXT, publisher TEXT,
            initial_release TEXT, current_release TEXT, severity TEXT, url TEXT, synced_at TEXT)''')
        db.execute('''CREATE TABLE csaf_document_cves (
            doc_id INTEGER NOT NULL REFERENCES csaf_documents(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
            PRIMARY KEY(doc_id, cve_id))''')
        tid_to_id: dict[str, int] = {}
        for doc in old_docs:
            url = doc.get('url') or ''
            pid = doc.get('provider_id')
            doc_key = f'{pid}:{url}' if url else f"{pid}:{doc['tracking_id']}"
            cur = db.execute('''INSERT INTO csaf_documents(doc_key,tracking_id,provider_id,cve_id,cve_ids,raw,status,
                    title,publisher,initial_release,current_release,severity,url,synced_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (doc_key, doc['tracking_id'], pid, doc.get('cve_id'), doc.get('cve_ids', '[]'), doc.get('raw'),
                 doc.get('status'), doc.get('title'), doc.get('publisher'), doc.get('initial_release'),
                 doc.get('current_release'), doc.get('severity'), doc.get('url'), doc.get('synced_at')))
            if cur.lastrowid is not None:
                tid_to_id[doc['tracking_id']] = cur.lastrowid
        for tid, cve_id in old_links:
            if tid in tid_to_id:
                db.execute('INSERT OR IGNORE INTO csaf_document_cves(doc_id, cve_id) VALUES (?, ?)', (tid_to_id[tid], cve_id))
        db.execute('''INSERT OR IGNORE INTO csaf_document_cves(doc_id, cve_id)
            SELECT id, cve_id FROM csaf_documents
            WHERE cve_id IS NOT NULL AND EXISTS (SELECT 1 FROM cves WHERE id = csaf_documents.cve_id)''')
    else:
        db.execute('''CREATE TABLE IF NOT EXISTS csaf_documents (
            id INTEGER PRIMARY KEY, doc_key TEXT NOT NULL UNIQUE, tracking_id TEXT NOT NULL,
            provider_id INTEGER REFERENCES csaf_providers(id), cve_id TEXT REFERENCES cves(id),
            cve_ids TEXT NOT NULL DEFAULT '[]', raw BLOB, status TEXT, title TEXT, publisher TEXT,
            initial_release TEXT, current_release TEXT, severity TEXT, url TEXT, synced_at TEXT)''')
        db.execute('''CREATE TABLE IF NOT EXISTS csaf_document_cves (
            doc_id INTEGER NOT NULL REFERENCES csaf_documents(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
            PRIMARY KEY(doc_id, cve_id))''')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_cve ON csaf_documents(cve_id)')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_provider ON csaf_documents(provider_id)')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_tracking ON csaf_documents(tracking_id)')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_document_cves_cve ON csaf_document_cves(cve_id)')


def _migrate_rules_table(db: sqlite3.Connection) -> None:
    """Ensure rules table supports optional name and kind='deployed'."""
    row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='rules'").fetchone()
    if row is None:
        db.execute('''CREATE TABLE rules (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL CHECK(kind IN ('exclude','baseline','deployed')),
            vendor TEXT NOT NULL, product TEXT NOT NULL, branch TEXT,
            minimum_version TEXT, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)''')
        return
    cols = {col['name'] for col in db.execute('PRAGMA table_info(rules)')}
    if 'name' in cols and "'deployed'" in (row['sql'] or ''):
        return
    existing = [dict(r) for r in db.execute('SELECT * FROM rules ORDER BY id')]
    db.execute('DROP TABLE rules')
    db.execute('''CREATE TABLE rules (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL CHECK(kind IN ('exclude','baseline','deployed')),
        vendor TEXT NOT NULL, product TEXT NOT NULL, branch TEXT,
        minimum_version TEXT, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)''')
    for r in existing:
        db.execute(
            'INSERT INTO rules(id,name,kind,vendor,product,branch,minimum_version,reason,enabled) VALUES (?,?,?,?,?,?,?,?,?)',
            (r['id'], r.get('name', ''), r['kind'], r['vendor'], r['product'], r['branch'],
             r['minimum_version'], r['reason'], r['enabled']),
        )


def initialize() -> None:
    with database() as db:
        db.execute('PRAGMA journal_mode = WAL')
        db.execute('PRAGMA synchronous = NORMAL')
        db.execute('CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        db.execute('''CREATE TABLE IF NOT EXISTS cves (
            id TEXT PRIMARY KEY, description TEXT NOT NULL, severity TEXT,
            published TEXT, modified TEXT, raw BLOB, products TEXT NOT NULL DEFAULT '')''')
        columns = {row['name'] for row in db.execute('PRAGMA table_info(cves)')}
        if 'raw' not in columns:
            db.execute('ALTER TABLE cves ADD COLUMN raw BLOB')
        if 'products' not in columns:
            db.execute("ALTER TABLE cves ADD COLUMN products TEXT NOT NULL DEFAULT ''")
        if 'sources' not in columns:
            db.execute("ALTER TABLE cves ADD COLUMN sources TEXT NOT NULL DEFAULT 'nvd'")
        db.execute('CREATE TABLE IF NOT EXISTS coverage (vendor TEXT PRIMARY KEY COLLATE NOCASE)')
        _migrate_rules_table(db)
        db.execute('''CREATE TABLE IF NOT EXISTS advisory_products (
            cve_id TEXT NOT NULL REFERENCES cves(id), vendor TEXT NOT NULL COLLATE NOCASE,
            product TEXT NOT NULL COLLATE NOCASE, PRIMARY KEY(cve_id,vendor,product)) WITHOUT ROWID''')
        db.execute('CREATE INDEX IF NOT EXISTS advisory_products_vendor ON advisory_products(vendor,product,cve_id)')
        db.execute('CREATE INDEX IF NOT EXISTS cves_published ON cves(published DESC,id DESC)')
        db.execute('CREATE INDEX IF NOT EXISTS cves_sources_published ON cves(sources,published DESC,id DESC)')
        if not db.execute("SELECT 1 FROM metadata WHERE key='cvss_v2_severity_v1'").fetchone():
            for record in db.execute('SELECT id,raw FROM cves WHERE severity IS NULL AND raw IS NOT NULL'):
                parsed = _load_raw(record['raw'])
                severity = _severity(parsed) if isinstance(parsed, dict) else None
                if severity:
                    db.execute('UPDATE cves SET severity=? WHERE id=?', (severity, record['id']))
            db.execute("INSERT INTO metadata VALUES ('cvss_v2_severity_v1','1')")
        if not db.execute("SELECT 1 FROM metadata WHERE key='advisory_products_v1'").fetchone():
            for record in db.execute('SELECT id,raw FROM cves WHERE raw IS NOT NULL'):
                parsed = _load_raw(record['raw'])
                if not isinstance(parsed, dict):
                    continue
                matches = _matches(parsed)
                db.executemany('INSERT OR IGNORE INTO advisory_products VALUES (?,?,?)',
                               ((record['id'], v, p) for v, p in matches))
                db.execute('UPDATE cves SET products=? WHERE id=?',
                           (', '.join(f'{v}/{p}' for v, p in matches), record['id']))
            db.execute("INSERT INTO metadata VALUES ('advisory_products_v1','1')")
        if not db.execute("SELECT 1 FROM metadata WHERE key='products_text_v1'").fetchone():
            # Databases migrated before the products text column existed hold the pairs
            # only in advisory_products; rebuild the display column from them once.
            for (ident,) in db.execute("SELECT id FROM cves WHERE products='' AND EXISTS (SELECT 1 FROM advisory_products ap WHERE ap.cve_id=cves.id)"):
                pairs = db.execute('SELECT vendor,product FROM advisory_products WHERE cve_id=? ORDER BY vendor,product', (ident,)).fetchall()
                db.execute('UPDATE cves SET products=? WHERE id=?',
                           (', '.join(f'{row[0]}/{row[1]}' for row in pairs), ident))
            db.execute("INSERT INTO metadata VALUES ('products_text_v1','1')")
        db.execute('''CREATE TABLE IF NOT EXISTS triage (
            cve_id TEXT PRIMARY KEY REFERENCES cves(id), notes TEXT NOT NULL DEFAULT '',
            completed_at TEXT, reviewed_modified TEXT, disposition TEXT, rule_ids TEXT,
            reason TEXT, evaluated_at TEXT)''')
        if 'disposition' not in {row['name'] for row in db.execute('PRAGMA table_info(triage)')}:
            db.execute('ALTER TABLE triage ADD COLUMN disposition TEXT')
        db.execute('CREATE INDEX IF NOT EXISTS triage_auto_archived ON triage(cve_id) WHERE completed_at IS NULL AND rule_ids IS NOT NULL')
        db.execute('CREATE INDEX IF NOT EXISTS triage_reviewed ON triage(cve_id) WHERE completed_at IS NOT NULL')
        db.execute("CREATE INDEX IF NOT EXISTS triage_verified ON triage(cve_id) WHERE disposition = 'verified'")
        if not db.execute("SELECT 1 FROM metadata WHERE key='prune_empty_triage_v1'").fetchone():
            db.execute("DELETE FROM triage WHERE notes='' AND completed_at IS NULL AND disposition IS NULL AND rule_ids IS NULL")
            db.execute("INSERT INTO metadata VALUES ('prune_empty_triage_v1','1')")
        db.execute('''CREATE TABLE IF NOT EXISTS csaf_providers (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL UNIQUE,
            enabled INTEGER NOT NULL DEFAULT 1, poll_interval INTEGER NOT NULL DEFAULT 21600,
            last_sync_at TEXT, last_error TEXT, checkpoint TEXT)''')
        _migrate_csaf_documents_table(db)
        # Older databases placed user statuses on CPE/CVE edges. Copy them once onto
        # the durable advisory, without deleting the original tables or asserting a patch.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='findings'").fetchone():
            db.execute('''INSERT OR IGNORE INTO triage(cve_id,notes)
                SELECT cve_id, group_concat(cpe_name || ': ' || status, '; ')
                FROM findings WHERE status IS NOT NULL GROUP BY cve_id''')
        if not db.execute("SELECT 1 FROM metadata WHERE key='coverage_scoped_rules_v1'").fetchone():
            monitored = _monitored(db)
            active = _enabled(db)
            if monitored and active:
                _reevaluate_ruled_advisories(db, active, monitored)
            db.execute("INSERT INTO metadata VALUES ('coverage_scoped_rules_v1','1')")
    _restrict_file(DB_PATH)
    _restrict_file(Path(f'{DB_PATH}-wal'))
    _restrict_file(Path(f'{DB_PATH}-shm'))


def rows(sql, params=()):
    with database() as db:
        return [dict(row) for row in db.execute(sql, params)]


def _pace(interval: float) -> None:
    """Pace NVD calls across processes; a wall-clock timestamp beside the DB outlives any single run."""
    path = DB_PATH.parent / f'{DB_PATH.name}.throttle'
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'a+') as handle:
        _restrict_file(path)
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            handle.seek(0)
            try:
                delay = interval - (time.time() - float(handle.read()))
            except ValueError:
                delay = 0.0
            if delay > 0:
                time.sleep(delay)
            handle.seek(0)
            handle.truncate()
            handle.write(f'{time.time():.6f}')
            handle.flush()
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def request(endpoint, params):
    """Fetch one NVD page; paced across threads and processes, bounded in size, retried on transient failures."""
    if urlsplit(NVD_BASE).scheme not in ('http', 'https'):
        raise ValueError(f'Unsupported NVD_API_BASE scheme: {NVD_BASE}')
    keyed = bool(os.environ.get('NVD_API_KEY'))
    headers = {'User-Agent': 'FleetCVEs/0.2'}
    if keyed:
        headers['apiKey'] = os.environ['NVD_API_KEY']
    # 5 / 30s public, 50 / 30s keyed.
    interval = 0.65 if keyed else 6.1
    for attempt in range(5):
        try:
            with _request_lock:
                _pace(interval)
                with urlopen(Request(f'{NVD_BASE}/{endpoint}?{urlencode(params)}', headers=headers), timeout=45) as response:  # noqa: S310 (scheme validated above)
                    payload = response.read(csaf.MAX_RESPONSE_BYTES + 1)
                    if len(payload) > csaf.MAX_RESPONSE_BYTES:
                        raise ValueError(f'NVD response exceeded {csaf.MAX_RESPONSE_BYTES} bytes')
                    return json.loads(payload)
        except HTTPError as exc:
            # Anonymous 403 can be rate limiting; a keyed 403 and other 4xx are real failures.
            if not (exc.code == 429 or exc.code >= 500 or (exc.code == 403 and not keyed)) or attempt == 4:
                raise
            wait = 5 * 2 ** attempt
            try:
                wait = max(wait, min(120, int(exc.headers['Retry-After'])))
            except (KeyError, TypeError, ValueError):
                pass
            exc.close()
        except (OSError, http.client.HTTPException):
            if attempt == 4:
                raise
            wait = 5 * 2 ** attempt
        time.sleep(wait)


def _matches(cve):
    """Index vulnerable CPE vendor/product pairs with the same matcher the rule engine uses."""
    matches = _vulnerable_matches(cve)
    if matches is None:
        return []
    return sorted({(parts[3], parts[4]) for _, parts in matches
                   if parts[3] not in ('*', '-') and parts[4] not in ('*', '-')})


def _enabled(db: sqlite3.Connection) -> list[dict[str, Any]]:
    return [dict(row) for row in db.execute('SELECT * FROM rules WHERE enabled=1 ORDER BY id')]


def _monitored(db: sqlite3.Connection) -> set[str]:
    return {row['vendor'].casefold() for row in db.execute('SELECT vendor FROM coverage')}


def _linked_csaf_documents(db: sqlite3.Connection, ident: str) -> list[dict[str, Any]]:
    """Return parsed non-superseded CSAF documents linked to an advisory."""
    documents: list[dict[str, Any]] = []
    for (doc_raw,) in db.execute(
            '''SELECT d.raw FROM csaf_documents d
               JOIN csaf_document_cves l ON l.doc_id = d.id
               WHERE l.cve_id=? AND d.raw IS NOT NULL AND (d.status IS NULL OR d.status != 'superseded')''',
            (ident,)):
        parsed = _load_raw(doc_raw)
        if isinstance(parsed, dict):
            documents.append(parsed)
    return documents


def _evaluate(
    db: sqlite3.Connection,
    ident: str,
    raw: bytes | str | None,
    rules: list[dict[str, Any]],
    monitored: set[str] | None = None,
) -> tuple[list[int], str] | None:
    """Dispatch automatic filing on the stored record's shape.

    CSAF records use the CSAF engine. NVD configurations remain authoritative when NVD
    mentions any monitored vendor (or has malformed/negated configs). When NVD has no
    configurations — or only mentions unmonitored vendors — fall back to non-superseded
    linked CSAF documents so monitored CSAF products can still auto-file.
    """
    monitored_set = _monitored(db) if monitored is None else monitored
    document = _load_raw(raw)
    if isinstance(document, dict) and 'document' in document:
        return evaluate_csaf(document, rules, monitored_set)
    if not isinstance(document, dict):
        return None
    result = evaluate(document, rules, monitored_set)
    if result is None:
        unmonitored_nvd = nvd_unmonitored_only(document, monitored_set)
        if not document.get('configurations') or unmonitored_nvd is not None:
            documents = _linked_csaf_documents(db, ident)
            return evaluate_csaf_documents(documents, rules, monitored_set, extra_unmonitored=unmonitored_nvd)
    return result


def _decision(
    db: sqlite3.Connection,
    ident: str,
    raw: bytes | str | None,
    rules: list[dict[str, Any]],
    monitored: set[str] | None = None,
) -> None:
    """Update automatic filing for an advisory while keeping triage sparse (no empty inbox rows)."""
    record = db.execute('SELECT notes,completed_at,disposition,rule_ids FROM triage WHERE cve_id=?', (ident,)).fetchone()
    if record and (record['completed_at'] or record['disposition'] == 'verified'):
        return
    result = _evaluate(db, ident, raw, rules, monitored)
    ids, reason = result if result else (None, None)
    if ids:
        db.execute('''INSERT INTO triage(cve_id,rule_ids,reason,evaluated_at) VALUES (?,?,?,?)
            ON CONFLICT(cve_id) DO UPDATE SET rule_ids=excluded.rule_ids,
            reason=excluded.reason,evaluated_at=excluded.evaluated_at''',
            (ident, json.dumps(ids), reason, now()))
    elif record is not None:
        if record['notes']:
            db.execute('UPDATE triage SET rule_ids=NULL,reason=NULL,evaluated_at=NULL WHERE cve_id=?', (ident,))
        else:
            db.execute('DELETE FROM triage WHERE cve_id=?', (ident,))


def sync_advisories(on_progress=None):
    """Import all CVEs, resuming the initial crawl and checkpointing completed update windows."""
    with _sync_lock:
        initialize()
        cursor = rows("SELECT value FROM metadata WHERE key='advisory_cursor'")
        crawl = rows("SELECT value FROM metadata WHERE key='advisory_crawl_started'")
        end = datetime.now(UTC)
        crawl_started = crawl[0]['value'] if crawl else end.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        start = datetime.fromisoformat(cursor[0]['value'].replace('Z', '+00:00')) - timedelta(seconds=1) if cursor else None
        if start and start > end:
            start = end
        total = 0
        while True:
            window_end = min(start + timedelta(days=119), end) if start else None
            params: dict[str, Any] = {'resultsPerPage': 2000}
            if start is not None and window_end is not None:
                params.update(lastModStartDate=start.isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
                              lastModEndDate=window_end.isoformat(timespec='milliseconds').replace('+00:00', 'Z'))
            index = int(rows("SELECT value FROM metadata WHERE key='advisory_page_index'")[0]['value']) if not start and crawl else 0
            window_label = f'{start.isoformat()} through {window_end.isoformat()}' if start is not None and window_end is not None else 'initial crawl'
            log.info('NVD %s: starting at offset %s', window_label, index)
            while True:
                data = request('cves/2.0', {**params, 'startIndex': index})
                items = data.get('vulnerabilities') or []
                count = data.get('totalResults', 0)
                if not items and index < count:
                    raise ValueError('NVD returned an incomplete advisory page')
                with database() as db:
                    active = _enabled(db)
                    monitored = _monitored(db)
                    for item in items:
                        cve = item.get('cve') if isinstance(item, dict) else None
                        if not isinstance(cve, dict):
                            continue
                        ident = cve.get('id')
                        if not isinstance(ident, str) or not ident:
                            continue
                        raw = json.dumps(cve, separators=(',', ':'), sort_keys=True)
                        severity = _severity(cve)
                        raw_descs = cve.get('descriptions')
                        descriptions = raw_descs if isinstance(raw_descs, list) else []
                        description = next(
                            (d['value'] for d in descriptions
                             if isinstance(d, dict) and d.get('lang') == 'en' and isinstance(d.get('value'), str)),
                            '',
                        )
                        old = db.execute('SELECT raw FROM cves WHERE id=?', (ident,)).fetchone()
                        if old and _unpack_raw(old['raw']) == raw:
                            continue
                        matches = _matches(cve)
                        db.execute('''INSERT INTO cves(id,description,severity,published,modified,raw,products)
                            VALUES (?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                            description=excluded.description,severity=excluded.severity,
                            published=excluded.published,modified=excluded.modified,
                            raw=excluded.raw,products=excluded.products,
                            sources=CASE WHEN cves.sources='csaf' THEN 'nvd,csaf' ELSE cves.sources END''',
                            (ident, description, severity, cve.get('published'), cve.get('lastModified'), _pack_raw(raw),
                             ', '.join(f'{v}/{p}' for v, p in matches)))
                        db.execute('DELETE FROM advisory_products WHERE cve_id=?', (ident,))
                        db.executemany('INSERT OR IGNORE INTO advisory_products VALUES (?,?,?)', ((ident, v, p) for v, p in matches))
                        _reindex_csaf_products(db, ident)
                        _decision(db, ident, raw, active, monitored)
                    if not start:
                        db.execute("INSERT INTO metadata VALUES ('advisory_crawl_started', ?) ON CONFLICT(key) DO NOTHING", (crawl_started,))
                        db.execute("INSERT INTO metadata VALUES ('advisory_page_index', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(index + len(items)),))
                total += len(items)
                index += len(items)
                log.info('NVD page %s/%s (%s processed this run)', index, count, total)
                if on_progress:
                    on_progress(total, index, count)
                if index >= count:
                    break
            with database() as db:
                checkpoint = crawl_started if window_end is None else window_end.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
                db.execute("INSERT INTO metadata VALUES ('advisory_cursor', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (checkpoint,))
                if not start:
                    db.execute("DELETE FROM metadata WHERE key IN ('advisory_page_index', 'advisory_crawl_started')")
            log.info('NVD checkpoint %s (%s processed this run)', checkpoint, total)
            if window_end is None:
                start = datetime.fromisoformat(crawl_started.replace('Z', '+00:00')) - timedelta(seconds=1)
                if crawl_started == end.isoformat(timespec='milliseconds').replace('+00:00', 'Z'):
                    break
            elif window_end >= end:
                break
            else:
                start = window_end - timedelta(seconds=1)
        log.info('NVD sync complete (%s records processed this run)', total)
        return total


def _csaf_pairs(document):
    """Rule-matchable vendor/product pairs a CSAF document marks as known-affected."""
    return sorted({(entry['vendor'], entry['product']) for entry in _csaf_affected_products(document)
                   if entry['vendor'] and entry['product']})


def _refresh_products_text(db, ident):
    pairs = [f"{row['vendor']}/{row['product']}" for row in db.execute(
        'SELECT vendor,product FROM advisory_products WHERE cve_id=? ORDER BY vendor,product', (ident,))]
    db.execute('UPDATE cves SET products=? WHERE id=?', (', '.join(pairs), ident))


def _reindex_csaf_products(db: sqlite3.Connection, ident: str) -> None:
    """Keep vendor/product pairs contributed by linked CSAF documents after an NVD reindex."""
    if not db.execute('SELECT 1 FROM csaf_document_cves WHERE cve_id=? LIMIT 1', (ident,)).fetchone():
        return
    for (raw,) in db.execute(
            '''SELECT d.raw FROM csaf_documents d
               JOIN csaf_document_cves l ON l.doc_id = d.id
               WHERE l.cve_id=? AND d.raw IS NOT NULL''', (ident,)):
        document = _load_raw(raw)
        if not isinstance(document, dict):
            continue
        pairs = _csaf_pairs(document)
        if pairs:
            db.executemany('INSERT OR IGNORE INTO advisory_products VALUES (?,?,?)', ((ident, v, p) for v, p in pairs))
    _refresh_products_text(db, ident)


def _reindex_advisory_products(db: sqlite3.Connection, ident: str) -> None:
    """Rebuild advisory_products from canonical NVD raw (if present) plus all linked CSAF docs."""
    row = db.execute('SELECT raw, sources FROM cves WHERE id=?', (ident,)).fetchone()
    if not row:
        return
    db.execute('DELETE FROM advisory_products WHERE cve_id=?', (ident,))
    if 'nvd' in (row['sources'] or '') and row['raw']:
        parsed = _load_raw(row['raw'])
        nvd_pairs = _matches(parsed) if isinstance(parsed, dict) else []
        if nvd_pairs:
            db.executemany('INSERT OR IGNORE INTO advisory_products VALUES (?,?,?)',
                           ((ident, v, p) for v, p in nvd_pairs))
    _reindex_csaf_products(db, ident)
    _refresh_products_text(db, ident)


def csaf_providers():
    return rows('''SELECT p.*, (SELECT COUNT(*) FROM csaf_documents d WHERE d.provider_id=p.id) AS document_count
        FROM csaf_providers p ORDER BY p.id''')


def add_csaf_provider(base_url, name='', poll_interval=21600):
    base_url = (base_url or '').strip()
    if not base_url.startswith(('http://', 'https://')):
        raise ValueError('Provider base URL must be http(s)')
    configured_host = urlsplit(base_url).hostname
    csaf.validate_url(base_url, allow_private_host=configured_host)
    base_url = base_url.rstrip('/') + '/'
    name = (name or '').strip() or base_url
    try:
        poll_interval = int(poll_interval)
    except (TypeError, ValueError) as exc:
        raise ValueError('Poll interval must be a number of seconds') from exc
    if poll_interval < 60:
        raise ValueError('Poll interval must be at least 60 seconds')
    with database() as db:
        if db.execute('SELECT 1 FROM csaf_providers WHERE base_url=?', (base_url,)).fetchone():
            raise ValueError('Provider already configured')
        db.execute('INSERT INTO csaf_providers(name,base_url,poll_interval) VALUES (?,?,?)', (name, base_url, poll_interval))


def remove_csaf_provider(ident):
    with database() as db:
        if not db.execute('SELECT 1 FROM csaf_providers WHERE id=?', (ident,)).fetchone():
            raise ValueError('Provider not found')
        # Imported advisories and decisions outlive their provider; only the feed stops syncing.
        db.execute('UPDATE csaf_documents SET provider_id=NULL WHERE provider_id=?', (ident,))
        db.execute('DELETE FROM csaf_providers WHERE id=?', (ident,))


def set_csaf_provider_enabled(ident, enabled):
    with database() as db:
        if not db.execute('SELECT 1 FROM csaf_providers WHERE id=?', (ident,)).fetchone():
            raise ValueError('Provider not found')
        db.execute('UPDATE csaf_providers SET enabled=? WHERE id=?', (int(enabled), ident))


def _provider_due(provider):
    last = csaf.parse_timestamp(provider['last_sync_at'])
    return last is None or datetime.now(UTC) - last >= timedelta(seconds=provider['poll_interval'])


def ingest_csaf_document(document: dict[str, Any], provider: dict[str, Any], url: str) -> bool:
    """Store one CSAF document under the issue #5 merge rule; True when something changed.

    Documents are keyed by (provider_id, url) so different providers or channels reusing
    a tracking ID never overwrite one another. A document whose CVE(s) already exist in NVD
    attaches to each matching NVD record as enrichment (NVD stays canonical). A vendor-only
    document gets its own record keyed by tracking ID until a referenced CVE appears in NVD.
    """
    metadata = csaf.document_metadata(document)
    ident = metadata['tracking_id']
    if not ident:
        return False
    doc_key = f"{provider['id']}:{url}" if url else f"{provider['id']}:{ident}"
    raw = json.dumps(document, separators=(',', ':'), sort_keys=True)
    packed = _pack_raw(raw)
    with database() as db:
        active = _enabled(db)
        monitored = _monitored(db)
        stored = db.execute('SELECT id, raw FROM csaf_documents WHERE doc_key=?', (doc_key,)).fetchone()
        if stored and _unpack_raw(stored['raw']) == raw:
            return False
        cve_matches = [
            candidate for candidate in metadata['cve_ids']
            if db.execute("SELECT 1 FROM cves WHERE id=? AND sources LIKE '%nvd%'", (candidate,)).fetchone()
        ]
        # Guard against a CSAF tracking_id colliding with an existing NVD CVE ID when cve_ids is empty.
        if not cve_matches and db.execute("SELECT 1 FROM cves WHERE id=? AND sources LIKE '%nvd%'", (ident,)).fetchone():
            cve_matches = [ident]
        primary_owner = cve_matches[0] if cve_matches else ident
        if not cve_matches:
            db.execute('''INSERT INTO cves(id,description,severity,published,modified,raw,products,sources)
                VALUES (?,?,?,?,?,?,?,'csaf') ON CONFLICT(id) DO UPDATE SET
                description=excluded.description,severity=excluded.severity,published=excluded.published,
                modified=excluded.modified,raw=excluded.raw
                WHERE cves.sources='csaf' ''',
                (ident, metadata['summary'] or metadata['title'] or '', metadata['severity'],
                 metadata['initial_release'], metadata['current_release'], packed, ''))
        db.execute('''INSERT INTO csaf_documents(doc_key,tracking_id,provider_id,cve_id,cve_ids,raw,status,title,publisher,
                initial_release,current_release,severity,url,synced_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(doc_key) DO UPDATE SET tracking_id=excluded.tracking_id,provider_id=excluded.provider_id,
            cve_id=excluded.cve_id,cve_ids=excluded.cve_ids,raw=excluded.raw,status=excluded.status,title=excluded.title,
            publisher=excluded.publisher,initial_release=excluded.initial_release,current_release=excluded.current_release,
            severity=excluded.severity,url=excluded.url,synced_at=excluded.synced_at''',
            (doc_key, ident, provider['id'], primary_owner, json.dumps(metadata['cve_ids']), packed, metadata['status'],
             metadata['title'], metadata['publisher'] or provider['name'], metadata['initial_release'],
             metadata['current_release'], metadata['severity'], url, now()))
        doc_id = db.execute('SELECT id FROM csaf_documents WHERE doc_key=?', (doc_key,)).fetchone()['id']
        previous_links = [row['cve_id'] for row in db.execute(
            'SELECT cve_id FROM csaf_document_cves WHERE doc_id=?', (doc_id,))]
        db.execute('DELETE FROM csaf_document_cves WHERE doc_id=?', (doc_id,))
        if cve_matches:
            for cve_id in cve_matches:
                db.execute("UPDATE cves SET sources='nvd,csaf' WHERE id=? AND sources='nvd'", (cve_id,))
                db.execute('INSERT OR IGNORE INTO csaf_document_cves(doc_id, cve_id) VALUES (?, ?)',
                           (doc_id, cve_id))
            # If this document previously had a CSAF-only tracking-ID row and no other CSAF doc owns it, retire it.
            if (ident not in cve_matches
                    and db.execute("SELECT 1 FROM cves WHERE id=? AND sources='csaf'", (ident,)).fetchone()
                    and not db.execute('SELECT 1 FROM csaf_documents WHERE cve_id=?', (ident,)).fetchone()):
                _retire_csaf_only_record(db, ident, cve_matches, active)
            dropped = {cid for cid in previous_links if cid not in cve_matches and cid != ident}
            for cve_id in dropped:
                if not db.execute('SELECT 1 FROM csaf_document_cves WHERE cve_id=? LIMIT 1', (cve_id,)).fetchone():
                    db.execute("UPDATE cves SET sources='nvd' WHERE id=? AND sources='nvd,csaf'", (cve_id,))
            affected = sorted(set(cve_matches) | dropped)
            for cve_id in affected:
                row = db.execute('SELECT raw FROM cves WHERE id=?', (cve_id,)).fetchone()
                if not row:
                    continue
                _reindex_advisory_products(db, cve_id)
                _decision(db, cve_id, row['raw'], active, monitored)
        else:
            db.execute('INSERT OR IGNORE INTO csaf_document_cves(doc_id, cve_id) VALUES (?, ?)', (doc_id, ident))
            _reindex_advisory_products(db, ident)
            _decision(db, ident, db.execute('SELECT raw FROM cves WHERE id=?', (ident,)).fetchone()['raw'], active, monitored)
        return True


def sync_csaf_provider(provider, on_progress=None):
    """Sync one CSAF provider: discover indexes, fetch changed documents, ingest.

    Returns (fetched, ingested, failed); provider bookkeeping is always written.
    Raises ValueError when no usable index exists at the configured base URL.
    """
    with _sync_lock:
        base_url = provider['base_url']
        provider_name = provider.get('name') or base_url
        configured_host = urlsplit(base_url).hostname
        csaf.validate_url(base_url, allow_private_host=configured_host)
        with database() as db:
            row = db.execute('SELECT checkpoint FROM csaf_providers WHERE id=?', (provider['id'],)).fetchone()
        existing_checkpoint = row['checkpoint'] if row else None
        checkpoint = csaf.parse_timestamp(existing_checkpoint)
        cutoff = checkpoint - timedelta(days=1) if checkpoint else None
        max_seen = None
        fetched = ingested = failed = transient_failed = 0
        indexed = False
        log.info('CSAF %s: discovering index at %s', provider_name, base_url)
        if on_progress:
            on_progress('csaf', provider_name, 0, None, 0, 0)
        due_urls: list[str] = []
        total_entries = 0
        for feed_root in csaf.provider_channels(base_url):
            entries = csaf.discover_entries(feed_root, allow_private_host=configured_host)
            if not entries:
                continue
            indexed = True
            total_entries += len(entries)
            for timestamp, path in entries:
                parsed = csaf.parse_timestamp(timestamp)
                if parsed and (max_seen is None or parsed > max_seen):
                    max_seen = parsed
                if cutoff is None or parsed is None or parsed > cutoff:
                    due_urls.append(urljoin(feed_root, path))
        if not indexed:
            message = f'No usable CSAF index (changes.csv, index.txt, or index.xml) at {base_url}'
            with database() as db:
                db.execute('UPDATE csaf_providers SET last_sync_at=?, last_error=? WHERE id=?',
                           (now(), message, provider['id']))
            raise ValueError(message)
        total_due = len(due_urls)
        log.info('CSAF %s: %s/%s document(s) due', provider_name, total_due, total_entries)
        if on_progress:
            on_progress('csaf', provider_name, 0, total_due, 0, 0)
        last_log = time.monotonic()
        for url in due_urls:
            fetched += 1
            try:
                csaf.validate_url(url, allow_private_host=configured_host)
                document = csaf.parse_document(csaf.fetch(url, allow_private_host=configured_host))
                if document is None:
                    failed += 1
                elif ingest_csaf_document(document, provider, url):
                    ingested += 1
            except HTTPError as exc:
                failed += 1
                if exc.code == 429 or exc.code >= 500:
                    transient_failed += 1
                log.warning('CSAF document %s failed: %s', url, exc)
                exc.close()
            except (OSError, http.client.HTTPException) as exc:
                failed += 1
                transient_failed += 1
                log.warning('CSAF document %s failed: %s', url, exc)
            except Exception as exc:
                failed += 1
                log.warning('CSAF document %s failed: %s', url, exc)
            if on_progress:
                on_progress('csaf', provider_name, fetched, total_due, ingested, failed)
            elapsed = time.monotonic() - last_log
            if fetched % 25 == 0 or fetched == total_due or elapsed >= 30.0:
                log.info('CSAF %s: %s/%s fetched (%s new or updated, %s failed)',
                         provider_name, fetched, total_due, ingested, failed)
                last_log = time.monotonic()
        new_checkpoint = (max_seen.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
                          if max_seen else existing_checkpoint)
        with database() as db:
            if transient_failed:
                # Keep the checkpoint so transient fetch failures are retried on the next due run,
                # while still updating last_sync_at so poll_interval is respected.
                db.execute('UPDATE csaf_providers SET last_sync_at=?, last_error=? WHERE id=?',
                           (now(), f'{failed} CSAF document(s) failed to fetch or parse', provider['id']))
            elif failed:
                # Only permanent document errors (malformed JSON, 4xx, disallowed URLs): advance
                # checkpoint so one broken file does not force endless full-feed re-fetches.
                db.execute('UPDATE csaf_providers SET last_sync_at=?, last_error=?, checkpoint=? WHERE id=?',
                           (now(), f'{failed} CSAF document(s) failed to fetch or parse', new_checkpoint, provider['id']))
            else:
                db.execute('UPDATE csaf_providers SET last_sync_at=?, last_error=NULL, checkpoint=? WHERE id=?',
                           (now(), new_checkpoint, provider['id']))
        log.info('CSAF %s sync complete (%s fetched, %s new or updated, %s failed)',
                 provider_name, fetched, ingested, failed)
        return fetched, ingested, failed


def _copy_manual_triage(db, source, cve):
    """Copy manual notes and disposition from a retired CSAF-only record onto an NVD record."""
    if not source:
        return
    src_notes = (source['notes'] or '').strip()
    has_manual_disp = bool(source['disposition'] or source['completed_at'])
    if not src_notes and not has_manual_disp:
        return
    target = db.execute('SELECT notes,disposition,completed_at FROM triage WHERE cve_id=?', (cve,)).fetchone()
    tgt_notes = (target['notes'] or '').strip() if target else ''
    tgt_has_disp = bool(target and (target['disposition'] or target['completed_at']))
    combined_notes = tgt_notes
    if src_notes and src_notes not in tgt_notes:
        combined_notes = f'{tgt_notes}\n{src_notes}'.strip() if tgt_notes else src_notes
    if has_manual_disp and not tgt_has_disp:
        db.execute('''INSERT INTO triage(cve_id,notes,disposition,completed_at,reviewed_modified,rule_ids,reason,evaluated_at)
            VALUES (?,?,?,?,?,NULL,NULL,NULL) ON CONFLICT(cve_id) DO UPDATE SET
            notes=excluded.notes,disposition=excluded.disposition,completed_at=excluded.completed_at,
            reviewed_modified=excluded.reviewed_modified,rule_ids=NULL,reason=NULL,evaluated_at=NULL''',
            (cve, combined_notes, source['disposition'], source['completed_at'], source['reviewed_modified']))
    elif combined_notes != tgt_notes:
        db.execute('''INSERT INTO triage(cve_id,notes) VALUES (?,?)
            ON CONFLICT(cve_id) DO UPDATE SET notes=excluded.notes''', (cve, combined_notes))


def _retire_csaf_only_record(db, owner, target_cves, active):
    """Move manual work from a CSAF-only tracking-ID row into matching NVD CVEs, then delete only the CSAF-only row."""
    row = db.execute("SELECT sources FROM cves WHERE id=?", (owner,)).fetchone()
    if not row or row['sources'] != 'csaf':
        return
    source = db.execute('SELECT notes,disposition,completed_at,reviewed_modified FROM triage WHERE cve_id=?', (owner,)).fetchone()
    for cve in target_cves:
        if cve != owner:
            _copy_manual_triage(db, source, cve)
    db.execute('DELETE FROM csaf_document_cves WHERE cve_id=?', (owner,))
    db.execute('DELETE FROM triage WHERE cve_id=?', (owner,))
    db.execute('DELETE FROM advisory_products WHERE cve_id=?', (owner,))
    if target_cves:
        db.execute('UPDATE csaf_documents SET cve_id=? WHERE cve_id=?', (target_cves[0], owner))
    db.execute("DELETE FROM cves WHERE id=? AND sources='csaf'", (owner,))


def reconcile_csaf() -> int:
    """Link CSAF documents to matching NVD CVEs and retire superseded CSAF-only tracking records."""
    merged = 0
    with database() as db:
        active = _enabled(db)
        monitored = _monitored(db)
        pending = db.execute('''SELECT d.id AS doc_id, d.cve_id AS owner, j.value AS cve
            FROM csaf_documents d, json_each(d.cve_ids) j
            JOIN cves target ON target.id = j.value AND target.sources LIKE '%nvd%'
            WHERE NOT EXISTS (
                SELECT 1 FROM csaf_document_cves l
                WHERE l.doc_id = d.id AND l.cve_id = j.value
            )''').fetchall()
        by_owner: dict[str, list[str]] = {}
        touched_cves: set[str] = set()
        for row in pending:
            doc_id, owner, cve = row['doc_id'], row['owner'], row['cve']
            db.execute('INSERT OR IGNORE INTO csaf_document_cves(doc_id, cve_id) VALUES (?, ?)',
                       (doc_id, cve))
            db.execute("UPDATE cves SET sources='nvd,csaf' WHERE id=? AND sources='nvd'", (cve,))
            if owner and owner != cve:
                by_owner.setdefault(owner, []).append(cve)
                owner_row = db.execute('SELECT sources FROM cves WHERE id=?', (owner,)).fetchone()
                if owner_row and owner_row['sources'] == 'csaf':
                    db.execute('UPDATE csaf_documents SET cve_id=? WHERE id=?', (cve, doc_id))
            touched_cves.add(cve)
            merged += 1
        for owner, targets in by_owner.items():
            owner_row = db.execute('SELECT sources FROM cves WHERE id=?', (owner,)).fetchone()
            if owner_row and owner_row['sources'] == 'csaf':
                # Only retire once no CSAF document still relies exclusively on this tracking-ID row.
                if not db.execute('SELECT 1 FROM csaf_documents WHERE cve_id=?', (owner,)).fetchone():
                    _retire_csaf_only_record(db, owner, list(dict.fromkeys(targets)), active)
        for cve in touched_cves:
            row = db.execute('SELECT raw FROM cves WHERE id=?', (cve,)).fetchone()
            if row:
                _reindex_advisory_products(db, cve)
                _decision(db, cve, row['raw'], active, monitored)
    if merged:
        log.info('CSAF reconciliation linked %s document/CVE pair(s) into NVD advisories', merged)
    return merged


def sync_all(force: bool = False, on_progress: Callable[..., Any] | None = None) -> list[dict[str, Any]]:
    """Sync NVD and due CSAF providers, isolating each source's failures (issue #5)."""
    results = []
    try:
        count = sync_advisories(on_progress)
        results.append({'source': 'nvd', 'count': count, 'failed': 0, 'error': None})
    except Exception as exc:
        log.exception('NVD sync failed')
        results.append({'source': 'nvd', 'count': 0, 'failed': 0, 'error': str(exc)})
    finally:
        # Always reconcile even after a partial NVD sync so committed pages link to CSAF docs.
        try:
            reconcile_csaf()
        except Exception:
            log.exception('CSAF reconciliation failed')
    for provider in [row for row in csaf_providers() if row['enabled']]:
        if not force and not _provider_due(provider):
            continue
        try:
            fetched, ingested, failed = sync_csaf_provider(provider, on_progress)
            results.append({'source': 'csaf', 'name': provider['name'], 'count': ingested, 'failed': failed,
                            'error': f'{failed} document(s) failed' if failed else None})
        except Exception as exc:
            log.exception('CSAF provider %s sync failed', provider['base_url'])
            try:
                with database() as db:
                    db.execute('UPDATE csaf_providers SET last_error=? WHERE id=?', (str(exc), provider['id']))
            except Exception:
                log.exception('Could not record CSAF provider error')
            results.append({'source': 'csaf', 'name': provider['name'], 'count': 0, 'failed': 0, 'error': str(exc)})
    return results


def _matching_db_products(db: sqlite3.Connection, vendor: str, patterns: list[str]) -> list[str]:
    """Return distinct advisory_products names for vendor matching any pattern in patterns."""
    if not vendor or not patterns:
        return []
    distinct = [row['product'] for row in db.execute('SELECT DISTINCT product FROM advisory_products WHERE vendor=?', (vendor,))]
    return [prod for prod in distinct if any(pattern_matches(prod, pat) for pat in patterns)]


def _reevaluate_vendor_products(
    db: sqlite3.Connection,
    vendor: str,
    products: list[str],
    active: list[dict[str, Any]],
    monitored: set[str],
) -> None:
    """Re-evaluate non-reviewed advisories matching any (vendor, product) in products."""
    if not products:
        return
    seen: set[str] = set()
    for i in range(0, len(products), 500):
        chunk = products[i:i + 500]
        placeholders = ','.join('?' for _ in chunk)
        rows_to_check = db.execute(
            f'''SELECT DISTINCT c.id, c.raw FROM advisory_products ap
                JOIN cves c ON c.id=ap.cve_id
                LEFT JOIN triage t ON t.cve_id=c.id
                WHERE ap.vendor=? AND ap.product IN ({placeholders})
                AND t.completed_at IS NULL AND t.disposition IS NULL''',  # noqa: S608
            (vendor, *chunk),
        ).fetchall()
        for row in rows_to_check:
            if row['id'] not in seen:
                seen.add(row['id'])
                _decision(db, row['id'], row['raw'], active, monitored)


def _reevaluate_ruled_advisories(
    db: sqlite3.Connection,
    active: list[dict[str, Any]],
    monitored: set[str],
) -> None:
    """Re-evaluate non-reviewed advisories mentioning any enabled rule's products or globs."""
    by_vendor: dict[str, list[str]] = {}
    for rule in active:
        by_vendor.setdefault(rule['vendor'], []).extend(product_patterns(rule['product']))
    for vendor, patterns in by_vendor.items():
        matched = _matching_db_products(db, vendor, patterns)
        _reevaluate_vendor_products(db, vendor, matched, active, monitored)


def _reevaluate_coverage_change(
    db: sqlite3.Connection,
    vendor: str,
    before: set[str],
    after: set[str],
) -> None:
    """Re-evaluate only the advisories whose automatic filing can change after a coverage update."""
    active = _enabled(db)
    if not before:
        # Transitioned from unrestricted (0 monitored vendors) to scoped coverage.
        if active:
            _reevaluate_ruled_advisories(db, active, after)
    elif not after:
        # Transitioned back to unrestricted: re-check currently auto-archived advisories.
        for row in db.execute('''SELECT c.id, c.raw FROM triage t
                JOIN cves c ON c.id=t.cve_id
                WHERE t.completed_at IS NULL AND t.rule_ids IS NOT NULL''').fetchall():
            _decision(db, row['id'], row['raw'], active, after)
    elif vendor.casefold() in after:
        # Added a monitored vendor: reopen any auto-archived advisory that references it.
        for row in db.execute('''SELECT DISTINCT c.id, c.raw FROM advisory_products ap
                JOIN triage t ON t.cve_id=ap.cve_id
                JOIN cves c ON c.id=ap.cve_id
                WHERE ap.vendor=? AND t.completed_at IS NULL AND t.rule_ids IS NOT NULL''', (vendor,)).fetchall():
            _decision(db, row['id'], row['raw'], active, after)
    else:
        # Removed a monitored vendor while others remain: advisories referencing it + an active rule may now auto-file.
        if active:
            ruled_cves: set[str] = set()
            by_vendor: dict[str, list[str]] = {}
            for rule in active:
                by_vendor.setdefault(rule['vendor'], []).extend(product_patterns(rule['product']))
            for rule_vendor, patterns in by_vendor.items():
                matched = _matching_db_products(db, rule_vendor, patterns)
                for i in range(0, len(matched), 500):
                    chunk = matched[i:i + 500]
                    placeholders = ','.join('?' for _ in chunk)
                    for r in db.execute(
                        f'SELECT DISTINCT cve_id FROM advisory_products WHERE vendor=? AND product IN ({placeholders})',  # noqa: S608
                        (rule_vendor, *chunk),
                    ):
                        ruled_cves.add(r['cve_id'])
            for row in db.execute('''SELECT DISTINCT c.id, c.raw FROM advisory_products ap
                    JOIN cves c ON c.id=ap.cve_id
                    LEFT JOIN triage t ON t.cve_id=c.id
                    WHERE ap.vendor=? AND t.completed_at IS NULL AND t.disposition IS NULL''', (vendor,)).fetchall():
                if row['id'] in ruled_cves:
                    _decision(db, row['id'], row['raw'], active, after)


def coverage():
    return rows('SELECT vendor FROM coverage ORDER BY vendor COLLATE NOCASE')


def add_coverage(vendor):
    vendor = vendor.strip()
    if not vendor:
        raise ValueError('Vendor is required')
    with database() as db:
        before = _monitored(db)
        db.execute('INSERT OR IGNORE INTO coverage VALUES (?)', (vendor,))
        after = _monitored(db)
        if before != after:
            _reevaluate_coverage_change(db, vendor, before, after)


def remove_coverage(vendor):
    with database() as db:
        before = _monitored(db)
        db.execute('DELETE FROM coverage WHERE vendor=?', (vendor,))
        after = _monitored(db)
        if before != after:
            _reevaluate_coverage_change(db, vendor, before, after)


def rules_list() -> list[dict[str, Any]]:
    with database() as db:
        base = [dict(row) for row in db.execute('''SELECT r.*, (SELECT COUNT(*) FROM triage t WHERE t.rule_ids IS NOT NULL
            AND EXISTS (SELECT 1 FROM json_each(t.rule_ids) WHERE value=r.id)) AS archived_count
            FROM rules r ORDER BY r.id''')]
        vendor_cache: dict[str, list[str]] = {}
        for rule in base:
            patterns = product_patterns(rule['product'])
            rule['patterns'] = patterns
            vendor_key = rule['vendor'].casefold()
            if vendor_key not in vendor_cache:
                vendor_cache[vendor_key] = [
                    row['product'] for row in db.execute('SELECT DISTINCT product FROM advisory_products WHERE vendor=?', (rule['vendor'],))
                ]
            matched = [p for p in vendor_cache[vendor_key] if any(pattern_matches(p, pat) for pat in patterns)]
            rule['matched_product_count'] = len(matched)
            if not matched:
                rule['product_count'] = 0
            elif len(matched) == 1:
                rule['product_count'] = db.execute(
                    'SELECT COUNT(*) FROM advisory_products WHERE vendor=? AND product=?', (rule['vendor'], matched[0])
                ).fetchone()[0]
            else:
                cve_ids: set[str] = set()
                for i in range(0, len(matched), 500):
                    chunk = matched[i:i + 500]
                    placeholders = ','.join('?' for _ in chunk)
                    for row in db.execute(
                        f'SELECT DISTINCT cve_id FROM advisory_products WHERE vendor=? AND product IN ({placeholders})',  # noqa: S608
                        (rule['vendor'], *chunk),
                    ):
                        cve_ids.add(row['cve_id'])
                rule['product_count'] = len(cve_ids)
        return base


def reevaluate(db: sqlite3.Connection, vendor: str, product: str) -> None:
    active = _enabled(db)
    monitored = _monitored(db)
    matched = _matching_db_products(db, vendor, product_patterns(product))
    _reevaluate_vendor_products(db, vendor, matched, active, monitored)


def _normalize_rule_products(product: str | list[str]) -> str:
    """Normalize one or more product names/globs into newline-separated storage format."""
    if isinstance(product, list):
        raw_items = [str(item) for item in product]
    elif isinstance(product, str):
        raw_items = product.splitlines() if '\n' in product else product.split(',')
    else:
        raise ValueError('Product is required')
    patterns: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        cleaned = item.strip()
        if not cleaned:
            continue
        if ('*' in cleaned or '?' in cleaned) and not any(ch.isalnum() for ch in cleaned):
            raise ValueError(f'Wildcard pattern must include a product prefix or stem: {cleaned!r}')
        key = cleaned.casefold()
        if key not in seen:
            seen.add(key)
            patterns.append(cleaned)
    if not patterns:
        raise ValueError('Specify at least one product or glob pattern')
    return '\n'.join(patterns)


def _validate_rule_fields(
    kind: str,
    vendor: str,
    product: str | list[str],
    branch: str = '',
    minimum_version: str = '',
    reason: str = '',
    name: str = '',
) -> tuple[str, str, str, str | None, str | None, str, str]:
    vendor = (vendor or '').strip()
    branch = (branch or '').strip()
    minimum_version = (minimum_version or '').strip()
    reason = (reason or '').strip()
    name = (name or '').strip()
    if kind not in ('exclude', 'baseline', 'older', 'deployed') or not vendor:
        raise ValueError('Specify a valid rule kind, vendor, and product')
    normalized_product = _normalize_rule_products(product)
    if kind == 'exclude':
        if branch or minimum_version:
            raise ValueError('Product exclusion does not take branch or version fields')
        if not reason:
            raise ValueError('Exclusion requires a reason')
        return 'exclude', vendor, normalized_product, None, None, reason, name
    if kind == 'baseline':
        parsed_min = _version(minimum_version) if minimum_version else None
        if _version(branch) is None or parsed_min is None or not _branch_contains(parsed_min, branch):
            raise ValueError('Specify a numeric branch and a minimum version on that branch')
        return 'baseline', vendor, normalized_product, branch, minimum_version, reason, name
    if kind == 'older':
        if branch or _version(minimum_version) is None:
            raise ValueError('Specify a numeric version cutoff without a branch')
        if not reason:
            raise ValueError('Exclusion requires a reason')
        return 'exclude', vendor, normalized_product, None, minimum_version, reason, name
    # kind == 'deployed'
    if branch or parse_deployed_versions(minimum_version) is None:
        raise ValueError('Specify one or more comma-separated numeric deployed versions (e.g. 17.1.3.1)')
    normalized_versions = ', '.join(token.strip() for token in minimum_version.split(',') if token.strip())
    return 'deployed', vendor, normalized_product, None, normalized_versions, reason, name


def add_rule(
    kind: str,
    vendor: str,
    product: str | list[str],
    branch: str = '',
    minimum_version: str = '',
    reason: str = '',
    name: str = '',
) -> int:
    stored_kind, vendor, norm_product, norm_branch, norm_min, reason, name = _validate_rule_fields(
        kind, vendor, product, branch, minimum_version, reason, name
    )
    with database() as db:
        cur = db.execute(
            'INSERT INTO rules(name,kind,vendor,product,branch,minimum_version,reason) VALUES (?,?,?,?,?,?,?)',
            (name, stored_kind, vendor, norm_product, norm_branch, norm_min, reason),
        )
        ident = int(cur.lastrowid or 0)
        reevaluate(db, vendor, norm_product)
        return ident


def update_rule(
    ident: int,
    kind: str,
    vendor: str,
    product: str | list[str],
    branch: str = '',
    minimum_version: str = '',
    reason: str = '',
    name: str = '',
) -> None:
    """Update an existing rule in place and re-evaluate all affected advisories."""
    stored_kind, vendor, norm_product, norm_branch, norm_min, reason, name = _validate_rule_fields(
        kind, vendor, product, branch, minimum_version, reason, name
    )
    with database() as db:
        old = db.execute('SELECT vendor,product FROM rules WHERE id=?', (ident,)).fetchone()
        if not old:
            raise ValueError('Rule not found')
        archived_by_rule = db.execute('''SELECT c.id, c.raw FROM triage t
            JOIN cves c ON c.id=t.cve_id
            WHERE t.completed_at IS NULL AND t.rule_ids IS NOT NULL
            AND EXISTS (SELECT 1 FROM json_each(t.rule_ids) WHERE value=?)''', (ident,)).fetchall()
        db.execute(
            'UPDATE rules SET name=?,kind=?,vendor=?,product=?,branch=?,minimum_version=?,reason=? WHERE id=?',
            (name, stored_kind, vendor, norm_product, norm_branch, norm_min, reason, ident),
        )
        active = _enabled(db)
        monitored = _monitored(db)
        for row in archived_by_rule:
            _decision(db, row['id'], row['raw'], active, monitored)
        reevaluate(db, old['vendor'], old['product'])
        if old['vendor'].casefold() != vendor.casefold() or old['product'] != norm_product:
            reevaluate(db, vendor, norm_product)


def add_products_to_rule(ident: int, products: list[str]) -> list[str]:
    """Append one or more exact product names/patterns to an existing rule and re-evaluate."""
    if not products:
        raise ValueError('Specify at least one product')
    with database() as db:
        rule = db.execute('SELECT vendor,product FROM rules WHERE id=?', (ident,)).fetchone()
        if not rule:
            raise ValueError('Rule not found')
        combined = _normalize_rule_products(product_patterns(rule['product']) + [str(p) for p in products])
        db.execute('UPDATE rules SET product=? WHERE id=?', (combined, ident))
        reevaluate(db, rule['vendor'], combined)
        return product_patterns(combined)


def preview_rule_products(vendor: str, product_spec: str | list[str]) -> list[str]:
    """Return sorted known DB products for vendor matching product_spec (for live UI preview)."""
    vendor = (vendor or '').strip()
    if not vendor:
        return []
    try:
        normalized = _normalize_rule_products(product_spec)
    except ValueError:
        return []
    with database() as db:
        return sorted(_matching_db_products(db, vendor, product_patterns(normalized)))


def vendor_products(vendor: str) -> list[dict[str, Any]]:
    """All known products for a vendor sorted by CVE count, annotated with matching rules."""
    vendor = (vendor or '').strip()
    if not vendor:
        return []
    with database() as db:
        vendor_rules = [dict(r) for r in db.execute('SELECT * FROM rules WHERE lower(vendor)=lower(?) ORDER BY id', (vendor,))]
        stats = db.execute('''SELECT ap.product,
                COUNT(*) AS cve_count,
                SUM(CASE WHEN t.completed_at IS NULL AND t.rule_ids IS NULL THEN 1 ELSE 0 END) AS inbox_count
            FROM advisory_products ap
            LEFT JOIN triage t ON t.cve_id=ap.cve_id
            WHERE ap.vendor=?
            GROUP BY ap.product
            ORDER BY cve_count DESC, ap.product ASC''', (vendor,)).fetchall()
        items: list[dict[str, Any]] = []
        for row in stats:
            prod = row['product']
            matching = [
                {
                    'id': r['id'], 'name': r['name'], 'kind': r['kind'],
                    'minimum_version': r['minimum_version'], 'branch': r['branch'],
                    'enabled': bool(r['enabled']),
                }
                for r in vendor_rules
                if product_matches_rule(vendor, prod, r)
            ]
            items.append({
                'vendor': vendor,
                'product': prod,
                'cve_count': row['cve_count'],
                'inbox_count': row['inbox_count'] or 0,
                'matching_rules': matching,
            })
        return items


def set_rule_enabled(ident, enabled):
    with database() as db:
        rule = db.execute('SELECT vendor,product FROM rules WHERE id=?', (ident,)).fetchone()
        if not rule:
            raise ValueError('Rule not found')
        db.execute('UPDATE rules SET enabled=? WHERE id=?', (int(enabled), ident))
        reevaluate(db, rule['vendor'], rule['product'])


def delete_rule(ident):
    with database() as db:
        rule = db.execute('SELECT vendor,product FROM rules WHERE id=?', (ident,)).fetchone()
        if not rule:
            raise ValueError('Rule not found')
        db.execute('DELETE FROM rules WHERE id=?', (ident,))
        reevaluate(db, rule['vendor'], rule['product'])


def set_notes(cve_id: str, notes: str) -> None:
    with database() as db:
        if not db.execute('SELECT 1 FROM cves WHERE id=?', (cve_id,)).fetchone():
            raise ValueError('Advisory not found')
        if not notes:
            row = db.execute('SELECT completed_at,disposition,rule_ids FROM triage WHERE cve_id=?', (cve_id,)).fetchone()
            if row and row['completed_at'] is None and row['disposition'] is None and row['rule_ids'] is None:
                db.execute('DELETE FROM triage WHERE cve_id=?', (cve_id,))
                return
        db.execute('INSERT INTO triage(cve_id,notes) VALUES (?,?) ON CONFLICT(cve_id) DO UPDATE SET notes=excluded.notes', (cve_id, notes))


def set_disposition(cve_id, disposition):
    if disposition not in (None, 'verified', 'not_applicable', 'resolved'):
        raise ValueError('Unknown disposition')
    with database() as db:
        cve = db.execute('SELECT modified,raw FROM cves WHERE id=?', (cve_id,)).fetchone()
        if not cve:
            raise ValueError('Advisory not found')
        if disposition is None:
            db.execute('UPDATE triage SET disposition=NULL,completed_at=NULL,reviewed_modified=NULL WHERE cve_id=?', (cve_id,))
            _decision(db, cve_id, cve['raw'], _enabled(db))
        else:
            db.execute('''INSERT INTO triage(cve_id,disposition,completed_at,reviewed_modified,rule_ids,reason,evaluated_at)
                VALUES (?,?,?,?,NULL,NULL,NULL) ON CONFLICT(cve_id) DO UPDATE SET
                disposition=excluded.disposition,completed_at=excluded.completed_at,
                reviewed_modified=excluded.reviewed_modified,rule_ids=NULL,reason=NULL,evaluated_at=NULL''',
                (cve_id, disposition, now() if disposition != 'verified' else None, cve['modified']))


def _where(search='', vendor='', product='', severity='', state='inbox', scope='all', source=''):
    clause = ['1=1']
    params: list[Any] = []
    if search:
        escaped = search.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        clause.append("(c.id LIKE ? ESCAPE '\\' OR c.description LIKE ? ESCAPE '\\')")
        params.extend((f'%{escaped}%', f'%{escaped}%'))
    if vendor or product:
        terms = ['ap.cve_id=c.id']
        if vendor:
            terms.append('ap.vendor=?')
            params.append(vendor)
        if product:
            terms.append('instr(lower(ap.product),lower(?))>0')
            params.append(product)
        clause.append('EXISTS (SELECT 1 FROM advisory_products ap WHERE ' + ' AND '.join(terms) + ')')  # noqa: S608
    if severity:
        clause.append('c.severity=?')
        params.append(severity)
    if source:
        if source == 'nvd':
            clause.append("c.sources IN ('nvd', 'nvd,csaf')")
        elif source == 'csaf':
            clause.append("c.sources IN ('csaf', 'nvd,csaf')")
        else:
            raise ValueError('Unknown source')
    states = {'inbox': 't.completed_at IS NULL AND t.rule_ids IS NULL',
              'verified': "t.disposition='verified'",
              'reviewed': 't.completed_at IS NOT NULL',
              'auto_archived': 't.completed_at IS NULL AND t.rule_ids IS NOT NULL',
              'all': '1=1'}
    if state not in states:
        raise ValueError('Unknown state')
    clause.append(states[state])
    scopes = {'all': None,
              'covered': 'EXISTS (SELECT 1 FROM advisory_products ap JOIN coverage v ON v.vendor=ap.vendor WHERE ap.cve_id=c.id)',
              'unmapped': 'NOT EXISTS (SELECT 1 FROM advisory_products ap WHERE ap.cve_id=c.id)'}
    if scope not in scopes:
        raise ValueError('Unknown scope')
    scope_clause = scopes[scope]
    if scope_clause:
        clause.append(scope_clause)
    return ' AND '.join(clause), params


def advisory_count(search='', vendor='', product='', severity='', state='inbox', scope='all', source=''):
    where, params = _where(search, vendor, product, severity, state, scope, source)
    return rows(f'SELECT COUNT(*) AS total FROM cves c LEFT JOIN triage t ON t.cve_id=c.id WHERE {where}', params)[0]['total']  # noqa: S608


def advisories(search='', vendor='', product='', severity='', state='inbox', limit=50, offset=0, scope='all', source=''):
    where, params = _where(search, vendor, product, severity, state, scope, source)
    return rows(f'''SELECT c.id,c.description,c.severity,c.published,c.modified,c.products,c.sources,
        COALESCE((SELECT d.url FROM csaf_documents d
                  JOIN csaf_document_cves l ON l.doc_id = d.id
                  WHERE l.cve_id=c.id ORDER BY d.current_release DESC LIMIT 1),'') AS csaf_url,
        CASE WHEN t.completed_at IS NOT NULL THEN 'reviewed'
             WHEN t.rule_ids IS NOT NULL THEN 'auto_archived' ELSE 'inbox' END AS state,
        CASE WHEN t.completed_at IS NOT NULL AND t.disposition IS NULL THEN 'completed'
             ELSE t.disposition END AS disposition,
        COALESCE(t.notes,'') AS notes,t.completed_at,t.reviewed_modified,t.rule_ids,
        t.reason,t.evaluated_at,
        CASE WHEN t.reviewed_modified IS NOT NULL AND c.modified != t.reviewed_modified THEN 1 ELSE 0 END AS changed_since_review
        FROM cves c LEFT JOIN triage t ON t.cve_id=c.id WHERE {where}
        ORDER BY c.published DESC,c.id DESC LIMIT ? OFFSET ?''',  # noqa: S608
        (*params, min(max(int(limit), 1), 5000), max(int(offset), 0)))

def advisory_detail(cve_id: str) -> dict[str, Any]:
    data = rows('SELECT raw FROM cves WHERE id=?', (cve_id,))
    if not data:
        raise ValueError('Advisory not found')
    parsed = _load_raw(data[0]['raw'])
    return parsed if isinstance(parsed, dict) else {}


def advisory_products(cve_id: str) -> list[dict[str, Any]]:
    return rows('SELECT vendor,product FROM advisory_products WHERE cve_id=? ORDER BY vendor,product', (cve_id,))


def uncovered_by_cve(
    cve_ids: list[str],
    active_rules: list[dict[str, Any]] | None = None,
    monitored: set[str] | None = None,
) -> dict[str, list[str] | None]:
    """Return uncovered vendor/product strings per advisory ID using one batched SQLite query."""
    if not cve_ids:
        return {}
    result: dict[str, list[str] | None] = {}
    placeholders = ','.join('?' for _ in cve_ids)
    with database() as db:
        rules_list_active = _enabled(db) if active_rules is None else active_rules
        monitored_set = _monitored(db) if monitored is None else monitored
        for row in db.execute(f'SELECT id, raw FROM cves WHERE id IN ({placeholders})', cve_ids):  # noqa: S608
            ident = row['id']
            doc = _load_raw(row['raw'])
            if not isinstance(doc, dict):
                result[ident] = None
                continue
            uncovered = uncovered_products(doc, rules_list_active, monitored_set)
            if 'document' not in doc:
                unmonitored_nvd = nvd_unmonitored_only(doc, monitored_set)
                if (uncovered is None and not doc.get('configurations')) or (uncovered != [] and unmonitored_nvd is not None):
                    documents = _linked_csaf_documents(db, ident)
                    if documents:
                        uncovered = uncovered_csaf_documents(documents, rules_list_active, monitored_set)
            result[ident] = uncovered
    return result


def csaf_details(cve_id: str) -> list[dict[str, Any]]:
    """Stored CSAF documents linked to an advisory, with display mappings for the detail view."""
    documents = []
    for row in rows('''SELECT d.tracking_id,d.cve_ids,d.raw,d.status,d.title,d.publisher,d.initial_release,
            d.current_release,d.severity,d.url,d.synced_at
            FROM csaf_documents d
            JOIN csaf_document_cves l ON l.doc_id = d.id
            WHERE l.cve_id=? ORDER BY d.current_release DESC''', (cve_id,)):
        parsed = _load_raw(row['raw'])
        document = parsed if isinstance(parsed, dict) else {}
        try:
            linked_cves = json.loads(row['cve_ids'] or '[]')
        except ValueError:
            linked_cves = []
        documents.append({
            'tracking_id': row['tracking_id'], 'status': row['status'], 'title': row['title'],
            'publisher': row['publisher'], 'initial_release': row['initial_release'],
            'current_release': row['current_release'], 'severity': row['severity'], 'url': row['url'],
            'synced_at': row['synced_at'], 'cve_ids': linked_cves,
            'impact': csaf.document_impact(document, cve_id=cve_id),
            'notes': csaf.document_notes(document, cve_id=cve_id),
            'threats': csaf.document_threats(document, cve_id=cve_id),
            'references': csaf.document_references(document),
            'product_status': csaf.document_product_status(document, cve_id=cve_id),
            'remediations': csaf.document_remediations(document, cve_id=cve_id),
        })
    return documents


def csaf_impacts_by_cve(cve_ids: list[str]) -> dict[str, list[dict[str, str]]]:
    """Return deduplicated vendor impact summaries per advisory ID in one batched SQLite query."""
    if not cve_ids:
        return {}
    result: dict[str, list[dict[str, str]]] = {}
    placeholders = ','.join('?' for _ in cve_ids)
    with database() as db:
        for row in db.execute(
                f'''SELECT l.cve_id, d.tracking_id, d.publisher, d.raw
                    FROM csaf_document_cves l
                    JOIN csaf_documents d ON d.id = l.doc_id
                    WHERE l.cve_id IN ({placeholders})
                      AND d.raw IS NOT NULL
                      AND (d.status IS NULL OR d.status != 'superseded')
                    ORDER BY d.current_release DESC''',  # noqa: S608
                cve_ids):
            parsed = _load_raw(row['raw'])
            if not isinstance(parsed, dict):
                continue
            impact = csaf.document_impact(parsed, cve_id=row['cve_id'])
            if not impact:
                continue
            entries = result.setdefault(row['cve_id'], [])
            norm = ' '.join(impact.split()).casefold()
            if any(' '.join(item['impact'].split()).casefold() == norm for item in entries):
                continue
            entries.append({
                'publisher': row['publisher'] or '',
                'tracking_id': row['tracking_id'] or '',
                'impact': impact,
            })
    return result


def compact_database(drop_legacy: bool = False) -> tuple[int, int]:
    """Prune empty triage rows, zlib-compress uncompressed JSON blobs, optionally drop legacy tables, and VACUUM."""
    initialize()
    size_before = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    with database() as db:
        db.execute("DELETE FROM triage WHERE notes='' AND completed_at IS NULL AND disposition IS NULL AND rule_ids IS NULL")
    for table, pk, start_pk in (('cves', 'id', ''), ('csaf_documents', 'id', 0)):
        last_pk: Any = start_pk
        while True:
            with database() as db:
                batch = db.execute(
                    f'SELECT {pk}, raw FROM {table} WHERE {pk} > ? ORDER BY {pk} LIMIT 2000',  # noqa: S608
                    (last_pk,),
                ).fetchall()
                if not batch:
                    break
                last_pk = batch[-1][pk]
                updates = [(_pack_raw(row['raw']), row[pk]) for row in batch if isinstance(row['raw'], str)]
                if updates:
                    db.executemany(f'UPDATE {table} SET raw=? WHERE {pk}=?', updates)  # noqa: S608
    if drop_legacy:
        with database() as db:
            for legacy in ('cpes', 'findings', 'statuses'):
                db.execute(f'DROP TABLE IF EXISTS {legacy}')
    # VACUUM cannot run inside an active transaction.
    conn = sqlite3.connect(DB_PATH, timeout=60, isolation_level=None)
    try:
        conn.execute('PRAGMA busy_timeout = 60000')
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        conn.execute('VACUUM')
        conn.execute('PRAGMA optimize')
    finally:
        conn.close()
    _restrict_file(DB_PATH)
    size_after = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    return size_before, size_after


def iter_export_csv(search='', vendor='', product='', severity='', state='all', scope='all', source=''):
    """Yield CSV chunks in batches so large exports can be streamed without buffering all rows."""
    # Validate filter arguments eagerly before emitting the header row.
    _where(search, vendor, product, severity, state, scope, source)
    header_stream = io.StringIO()
    csv.writer(header_stream).writerow((
        'CVE', 'Source', 'Severity', 'Published', 'Modified', 'Vendor/Product', 'State', 'Disposition',
        'Automatic rule IDs', 'Automatic reason', 'Notes', 'Completed'))
    yield header_stream.getvalue()
    offset = 0
    while True:
        batch = advisories(search, vendor, product, severity, state, 5000, offset, scope, source)
        if not batch:
            break
        chunk = io.StringIO()
        writer = csv.writer(chunk)
        for item in batch:
            fields = (item['id'], item['sources'], item['severity'], item['published'], item['modified'],
                      item['products'], item['state'], item['disposition'], item['rule_ids'], item['reason'],
                      item['notes'], item['completed_at'])
            writer.writerow([_csv_safe(field) for field in fields])
        yield chunk.getvalue()
        offset += len(batch)
        if len(batch) < 5000:
            break


def export_csv(search='', vendor='', product='', severity='', state='all', scope='all', source=''):
    return ''.join(iter_export_csv(search, vendor, product, severity, state, scope, source))


def _csv_safe(value):
    value = str(value or '')
    return "'" + value if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')) else value


def main():
    parser = argparse.ArgumentParser(description='Local advisory inbox (NVD + CSAF)')
    parser.add_argument('--db', help='SQLite path')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('serve')
    sub.add_parser('sync')
    listing = sub.add_parser('inbox')
    listing.add_argument('--state', choices=['inbox', 'verified', 'reviewed', 'auto_archived', 'all'], default='inbox')
    listing.add_argument('--search', default='')
    listing.add_argument('--source', choices=['nvd', 'csaf'], default=None)
    sub.add_parser('coverage')
    add = sub.add_parser('add-coverage')
    add.add_argument('vendor')
    remove_cov = sub.add_parser('remove-coverage')
    remove_cov.add_argument('vendor')
    sub.add_parser('rules')
    rule = sub.add_parser('add-rule')
    rule.add_argument('kind', choices=['exclude', 'baseline', 'older', 'deployed'])
    rule.add_argument('vendor')
    rule.add_argument('product')
    rule.add_argument('--name', default='')
    rule.add_argument('--branch', default='')
    rule.add_argument('--minimum-version', default='')
    rule.add_argument('--reason', default='')
    edit_rule = sub.add_parser('edit-rule')
    edit_rule.add_argument('id', type=int)
    edit_rule.add_argument('--name', default=None)
    edit_rule.add_argument('--kind', choices=['exclude', 'baseline', 'older', 'deployed'], default=None)
    edit_rule.add_argument('--vendor', default=None)
    edit_rule.add_argument('--product', default=None)
    edit_rule.add_argument('--branch', default=None)
    edit_rule.add_argument('--minimum-version', default=None)
    edit_rule.add_argument('--reason', default=None)
    add_rp = sub.add_parser('add-rule-product')
    add_rp.add_argument('id', type=int)
    add_rp.add_argument('products', nargs='+')
    enable = sub.add_parser('enable-rule')
    enable.add_argument('id', type=int)
    disable = sub.add_parser('disable-rule')
    disable.add_argument('id', type=int)
    remove = sub.add_parser('delete-rule')
    remove.add_argument('id', type=int)
    disp = sub.add_parser('set-disposition')
    disp.add_argument('cve_id')
    disp.add_argument('disposition', choices=['verified', 'not_applicable', 'resolved', 'reopen'])
    note = sub.add_parser('set-notes')
    note.add_argument('cve_id')
    note.add_argument('notes')
    compact = sub.add_parser('compact')
    compact.add_argument('--drop-legacy', action='store_true', help='Drop unused legacy cpes/findings/statuses tables')
    sub.add_parser('csaf-providers')
    provider = sub.add_parser('add-csaf-provider')
    provider.add_argument('base_url')
    provider.add_argument('--name', default='')
    provider.add_argument('--interval', type=int, default=21600)
    remove_provider = sub.add_parser('remove-csaf-provider')
    remove_provider.add_argument('id', type=int)
    disable_provider = sub.add_parser('disable-csaf-provider')
    disable_provider.add_argument('id', type=int)
    enable_provider = sub.add_parser('enable-csaf-provider')
    enable_provider.add_argument('id', type=int)
    export = sub.add_parser('export')
    export.add_argument('--state', choices=['inbox', 'verified', 'reviewed', 'auto_archived', 'all'], default='all')
    export.add_argument('--search', default='')
    export.add_argument('--vendor', default='')
    export.add_argument('--product', default='')
    export.add_argument('--severity', default='')
    export.add_argument('--source', choices=['nvd', 'csaf'], default=None)
    args = parser.parse_args()
    global DB_PATH
    if args.db:
        DB_PATH = Path(args.db)
    initialize()
    if args.command in ('serve', 'sync'):
        log_path = Path(str(DB_PATH) + '.log')
        handler = RotatingFileHandler(log_path, maxBytes=10 * 1024 * 1024, backupCount=5)
        _restrict_file(log_path)
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s %(levelname)s %(name)s: %(message)s',
            handlers=[logging.StreamHandler(), handler],
        )
    if args.command == 'serve':
        import web
        web.store.DB_PATH = DB_PATH
        web.run()
    elif args.command == 'sync':
        try:
            failed_any = False
            for result in sync_all(force=True):
                if result['error']:
                    failed_any = True
                    log.error('Sync %s failed: %s', result['source'], result['error'])
                else:
                    log.info('Sync %s complete: %s record(s) checked', result['source'], result['count'])
            if failed_any:
                sys.exit(1)
        except Exception:
            log.exception('Advisory sync failed')
            raise
    elif args.command == 'inbox':
        print(json.dumps(advisories(search=args.search, state=args.state, source=args.source or ''), indent=2))
    elif args.command == 'coverage':
        print(json.dumps(coverage(), indent=2))
    elif args.command == 'add-coverage':
        add_coverage(args.vendor)
    elif args.command == 'remove-coverage':
        remove_coverage(args.vendor)
    elif args.command == 'rules':
        print(json.dumps(rules_list(), indent=2))
    elif args.command == 'add-rule':
        print(add_rule(args.kind, args.vendor, args.product, args.branch, args.minimum_version, args.reason, args.name))
    elif args.command == 'edit-rule':
        existing = next((r for r in rules_list() if r['id'] == args.id), None)
        if not existing:
            raise ValueError('Rule not found')
        default_kind = 'older' if existing['kind'] == 'exclude' and existing['minimum_version'] else existing['kind']
        update_rule(
            args.id,
            args.kind if args.kind is not None else default_kind,
            args.vendor if args.vendor is not None else existing['vendor'],
            args.product if args.product is not None else existing['product'],
            args.branch if args.branch is not None else (existing['branch'] or ''),
            args.minimum_version if args.minimum_version is not None else (existing['minimum_version'] or ''),
            args.reason if args.reason is not None else (existing['reason'] or ''),
            args.name if args.name is not None else (existing['name'] or ''),
        )
    elif args.command == 'add-rule-product':
        print(json.dumps(add_products_to_rule(args.id, args.products)))
    elif args.command == 'enable-rule':
        set_rule_enabled(args.id, True)
    elif args.command == 'disable-rule':
        set_rule_enabled(args.id, False)
    elif args.command == 'delete-rule':
        delete_rule(args.id)
    elif args.command == 'set-disposition':
        set_disposition(args.cve_id, None if args.disposition == 'reopen' else args.disposition)
    elif args.command == 'set-notes':
        set_notes(args.cve_id, args.notes)
    elif args.command == 'compact':
        before, after = compact_database(drop_legacy=args.drop_legacy)
        print(f'Compacted {DB_PATH}: {before / 1e6:.1f} MB -> {after / 1e6:.1f} MB')
    elif args.command == 'csaf-providers':
        print(json.dumps(csaf_providers(), indent=2))
    elif args.command == 'add-csaf-provider':
        add_csaf_provider(args.base_url, args.name, args.interval)
    elif args.command == 'remove-csaf-provider':
        remove_csaf_provider(args.id)
    elif args.command == 'disable-csaf-provider':
        set_csaf_provider_enabled(args.id, False)
    elif args.command == 'enable-csaf-provider':
        set_csaf_provider_enabled(args.id, True)
    elif args.command == 'export':
        print(export_csv(args.search, args.vendor, args.product, args.severity, args.state, source=args.source or ''), end='')


if __name__ == '__main__':
    main()
