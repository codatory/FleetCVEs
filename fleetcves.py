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
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPError, Request, urlopen

import csaf
import enrichment
import rules as rules_engine
from rules import (
    _branch_contains,
    _csaf_affected_products,
    _version,
    _vulnerable_matches,
    evaluate,
    evaluate_csaf,
    evaluate_csaf_documents,
    evaluate_nvd_affected,
    nvd_affected_products,
    nvd_affected_raw_vendors,
    nvd_unmonitored_only,
    parse_deployed_versions,
    pattern_matches,
    product_matches_rule,
    product_patterns,
    uncovered_csaf_documents,
    uncovered_nvd_affected,
    uncovered_products,
)

DB_PATH = Path(os.environ.get('FLEETCVES_DB', 'fleetcves.sqlite3'))
NVD_BASE = os.environ.get('NVD_API_BASE', 'https://services.nvd.nist.gov/rest/json').rstrip('/')
SCHEMA_VERSION = 3
REMEDIATION_AVAILABLE = ('patch', 'workaround', 'none')
REMEDIATION_APPROACH = ('patch', 'workaround', 'compensating_control', 'not_used', 'mitigated', 'waiting_vendor')
REMEDIATION_STATUS = ('investigating', 'testing', 'deploying', 'deployed', 'in_place')
_UNSET = object()
log = logging.getLogger(__name__)
_request_lock = threading.Lock()
_sync_lock = threading.Lock()
_enrich_lock = threading.Lock()
_shutdown_event = threading.Event()


class SyncCancelled(Exception):
    """Raised internally when a cooperative shutdown interrupts a background sync."""


def request_shutdown() -> None:
    """Signal running background sync/enrichment loops to stop cleanly at the next safe boundary."""
    _shutdown_event.set()


def reset_shutdown() -> None:
    """Clear any previous shutdown signal (e.g. on server startup)."""
    _shutdown_event.clear()


def _check_cancelled() -> None:
    if _shutdown_event.is_set():
        raise SyncCancelled('Background sync interrupted by shutdown')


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
    try:
        text = _unpack_raw(value)
        if not text:
            return None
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


def _table_exists(db: sqlite3.Connection, name: str) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _table_columns(db: sqlite3.Connection, name: str) -> set[str]:
    return {row['name'] for row in db.execute(f'PRAGMA table_info({name})')} if _table_exists(db, name) else set()


def _create_v1_schema(db: sqlite3.Connection) -> None:
    """Create the current (v1) schema from scratch on a fresh database."""
    db.execute('CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
    db.execute('''CREATE TABLE IF NOT EXISTS cves (
        id TEXT PRIMARY KEY, description TEXT NOT NULL, severity TEXT,
        published TEXT, modified TEXT, products TEXT NOT NULL DEFAULT '',
        sources TEXT NOT NULL DEFAULT 'nvd' CHECK(sources IN ('nvd', 'csaf', 'nvd,csaf')))''')
    db.execute('''CREATE TABLE IF NOT EXISTS advisory_raw (
        cve_id TEXT PRIMARY KEY REFERENCES cves(id) ON DELETE CASCADE,
        raw BLOB NOT NULL)''')
    db.execute('CREATE INDEX IF NOT EXISTS cves_published ON cves(published DESC, id DESC)')
    db.execute("CREATE INDEX IF NOT EXISTS cves_csaf_published ON cves(published DESC, id DESC) WHERE sources IN ('csaf', 'nvd,csaf')")
    db.execute('CREATE TABLE IF NOT EXISTS coverage (vendor TEXT PRIMARY KEY COLLATE NOCASE)')
    db.execute('''CREATE TABLE IF NOT EXISTS rules (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL CHECK(kind IN ('exclude', 'baseline', 'older', 'deployed')),
        vendor TEXT NOT NULL COLLATE NOCASE, product TEXT NOT NULL, branch TEXT,
        minimum_version TEXT, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)''')
    db.execute('''CREATE TABLE IF NOT EXISTS advisory_products (
        cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
        vendor TEXT NOT NULL COLLATE NOCASE,
        product TEXT NOT NULL COLLATE NOCASE,
        PRIMARY KEY(cve_id, vendor, product)) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS advisory_products_vendor ON advisory_products(vendor, product, cve_id)')
    db.execute('''CREATE TABLE IF NOT EXISTS triage (
        cve_id TEXT PRIMARY KEY REFERENCES cves(id) ON DELETE CASCADE,
        notes TEXT NOT NULL DEFAULT '',
        completed_at TEXT, reviewed_modified TEXT,
        disposition TEXT CHECK(disposition IS NULL OR disposition IN ('verified', 'not_applicable', 'resolved')),
        rule_ids TEXT, reason TEXT, evaluated_at TEXT,
        CHECK(disposition IS NOT 'verified' OR (completed_at IS NULL AND rule_ids IS NULL)),
        CHECK(disposition IS NULL OR disposition = 'verified' OR (completed_at IS NOT NULL AND rule_ids IS NULL)),
        CHECK(completed_at IS NULL OR rule_ids IS NULL))''')
    db.execute('CREATE INDEX IF NOT EXISTS triage_auto_archived ON triage(cve_id) WHERE completed_at IS NULL AND rule_ids IS NOT NULL')
    db.execute('CREATE INDEX IF NOT EXISTS triage_reviewed ON triage(cve_id) WHERE completed_at IS NOT NULL')
    db.execute("CREATE INDEX IF NOT EXISTS triage_verified ON triage(cve_id) WHERE disposition = 'verified'")
    db.execute('''CREATE TABLE IF NOT EXISTS triage_rules (
        rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
        cve_id TEXT NOT NULL REFERENCES triage(cve_id) ON DELETE CASCADE,
        PRIMARY KEY(rule_id, cve_id)) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS triage_rules_cve ON triage_rules(cve_id)')
    db.execute('''CREATE TABLE IF NOT EXISTS csaf_providers (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL UNIQUE,
        enabled INTEGER NOT NULL DEFAULT 1, poll_interval INTEGER NOT NULL DEFAULT 21600,
        last_sync_at TEXT, last_error TEXT, checkpoint TEXT)''')
    db.execute('''CREATE TABLE IF NOT EXISTS csaf_documents (
        id INTEGER PRIMARY KEY, doc_key TEXT NOT NULL UNIQUE, tracking_id TEXT NOT NULL,
        provider_id INTEGER REFERENCES csaf_providers(id) ON DELETE SET NULL,
        cve_id TEXT REFERENCES cves(id) ON DELETE SET NULL,
        cve_ids TEXT NOT NULL DEFAULT '[]', status TEXT, title TEXT, publisher TEXT,
        initial_release TEXT, current_release TEXT, severity TEXT, url TEXT, synced_at TEXT)''')
    db.execute('''CREATE TABLE IF NOT EXISTS csaf_document_raw (
        doc_id INTEGER PRIMARY KEY REFERENCES csaf_documents(id) ON DELETE CASCADE,
        raw BLOB NOT NULL)''')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_cve ON csaf_documents(cve_id)')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_provider ON csaf_documents(provider_id)')
    db.execute('''CREATE TABLE IF NOT EXISTS csaf_document_cves (
        doc_id INTEGER NOT NULL REFERENCES csaf_documents(id) ON DELETE CASCADE,
        cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
        PRIMARY KEY(doc_id, cve_id)) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_document_cves_cve ON csaf_document_cves(cve_id)')


def _migrate_v0_to_v1(db: sqlite3.Connection) -> None:
    """Upgrade an existing v0 database in-place to the v1 schema (runs inside an explicit transaction with FK checks off)."""
    log.info('Migrating database schema from v0 to v1')
    db.execute('CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS coverage (vendor TEXT PRIMARY KEY COLLATE NOCASE)')
    db.execute('''CREATE TABLE IF NOT EXISTS csaf_providers (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL UNIQUE,
        enabled INTEGER NOT NULL DEFAULT 1, poll_interval INTEGER NOT NULL DEFAULT 21600,
        last_sync_at TEXT, last_error TEXT, checkpoint TEXT)''')

    # 1. Split cves.raw into advisory_raw and rebuild cves without raw + CHECK on sources.
    cve_cols = _table_columns(db, 'cves')
    db.execute('''CREATE TABLE IF NOT EXISTS advisory_raw (
        cve_id TEXT PRIMARY KEY REFERENCES cves(id) ON DELETE CASCADE,
        raw BLOB NOT NULL)''')
    if 'raw' in cve_cols:
        db.execute('INSERT OR REPLACE INTO advisory_raw(cve_id, raw) SELECT id, raw FROM cves WHERE raw IS NOT NULL')
    products_expr = 'products' if 'products' in cve_cols else "''"
    sources_expr = (
        "CASE WHEN sources IN ('nvd', 'csaf', 'nvd,csaf') THEN sources ELSE 'nvd' END"
        if 'sources' in cve_cols else "'nvd'"
    )
    db.execute('DROP TABLE IF EXISTS cves_v1')
    db.execute('''CREATE TABLE cves_v1 (
        id TEXT PRIMARY KEY, description TEXT NOT NULL, severity TEXT,
        published TEXT, modified TEXT, products TEXT NOT NULL DEFAULT '',
        sources TEXT NOT NULL DEFAULT 'nvd' CHECK(sources IN ('nvd', 'csaf', 'nvd,csaf')))''')
    db.execute(
        f'''INSERT INTO cves_v1(id, description, severity, published, modified, products, sources)
            SELECT id, description, severity, published, modified, COALESCE({products_expr}, ''), {sources_expr} FROM cves'''  # noqa: S608
    )
    db.execute('DROP TABLE cves')
    db.execute('ALTER TABLE cves_v1 RENAME TO cves')
    db.execute('DELETE FROM advisory_raw WHERE cve_id NOT IN (SELECT id FROM cves)')
    db.execute('CREATE INDEX IF NOT EXISTS cves_published ON cves(published DESC, id DESC)')
    db.execute('DROP INDEX IF EXISTS cves_sources_published')
    db.execute("CREATE INDEX IF NOT EXISTS cves_csaf_published ON cves(published DESC, id DESC) WHERE sources IN ('csaf', 'nvd,csaf')")

    # 2. Rebuild advisory_products as WITHOUT ROWID with ON DELETE CASCADE.
    db.execute('DROP TABLE IF EXISTS advisory_products_v1')
    db.execute('''CREATE TABLE advisory_products_v1 (
        cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
        vendor TEXT NOT NULL COLLATE NOCASE,
        product TEXT NOT NULL COLLATE NOCASE,
        PRIMARY KEY(cve_id, vendor, product)) WITHOUT ROWID''')
    if _table_exists(db, 'advisory_products'):
        db.execute('''INSERT OR IGNORE INTO advisory_products_v1(cve_id, vendor, product)
            SELECT ap.cve_id, ap.vendor, ap.product FROM advisory_products ap
            WHERE EXISTS (SELECT 1 FROM cves c WHERE c.id = ap.cve_id)''')
        db.execute('DROP TABLE advisory_products')
    db.execute('ALTER TABLE advisory_products_v1 RENAME TO advisory_products')
    db.execute('CREATE INDEX IF NOT EXISTS advisory_products_vendor ON advisory_products(vendor, product, cve_id)')

    # 3. Rebuild rules with kind='older', vendor COLLATE NOCASE, and optional name.
    rule_cols = _table_columns(db, 'rules')
    db.execute('DROP TABLE IF EXISTS rules_v1')
    db.execute('''CREATE TABLE rules_v1 (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL CHECK(kind IN ('exclude', 'baseline', 'older', 'deployed')),
        vendor TEXT NOT NULL COLLATE NOCASE, product TEXT NOT NULL, branch TEXT,
        minimum_version TEXT, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)''')
    if _table_exists(db, 'rules'):
        name_expr = "COALESCE(name, '')" if 'name' in rule_cols else "''"
        db.execute(
            f'''INSERT INTO rules_v1(id, name, kind, vendor, product, branch, minimum_version, reason, enabled)
                SELECT id, {name_expr},
                    CASE WHEN kind = 'exclude' AND minimum_version IS NOT NULL AND minimum_version != '' THEN 'older' ELSE kind END,
                    vendor, product, branch, minimum_version, reason, enabled
                FROM rules ORDER BY id'''  # noqa: S608
        )
        db.execute('DROP TABLE rules')
    db.execute('ALTER TABLE rules_v1 RENAME TO rules')

    # 4. Rebuild triage with CHECK constraints + ON DELETE CASCADE, and build triage_rules.
    triage_cols = _table_columns(db, 'triage')
    db.execute('DROP TABLE IF EXISTS triage_rules')
    db.execute('DROP TABLE IF EXISTS triage_v1')
    db.execute('''CREATE TABLE triage_v1 (
        cve_id TEXT PRIMARY KEY REFERENCES cves(id) ON DELETE CASCADE,
        notes TEXT NOT NULL DEFAULT '',
        completed_at TEXT, reviewed_modified TEXT,
        disposition TEXT CHECK(disposition IS NULL OR disposition IN ('verified', 'not_applicable', 'resolved')),
        rule_ids TEXT, reason TEXT, evaluated_at TEXT,
        CHECK(disposition IS NOT 'verified' OR (completed_at IS NULL AND rule_ids IS NULL)),
        CHECK(disposition IS NULL OR disposition = 'verified' OR (completed_at IS NOT NULL AND rule_ids IS NULL)),
        CHECK(completed_at IS NULL OR rule_ids IS NULL))''')
    if _table_exists(db, 'triage'):
        disp_expr = 'disposition' if 'disposition' in triage_cols else 'NULL'
        db.execute(
            f'''INSERT INTO triage_v1(cve_id, notes, completed_at, reviewed_modified, disposition, rule_ids, reason, evaluated_at)
                SELECT t.cve_id, COALESCE(t.notes, ''),
                    CASE WHEN {disp_expr} = 'verified' THEN NULL ELSE t.completed_at END,
                    t.reviewed_modified,
                    CASE WHEN {disp_expr} IN ('verified', 'not_applicable', 'resolved') THEN {disp_expr} ELSE NULL END,
                    CASE WHEN t.completed_at IS NOT NULL OR {disp_expr} = 'verified' THEN NULL ELSE t.rule_ids END,
                    CASE WHEN t.completed_at IS NOT NULL OR {disp_expr} = 'verified' THEN NULL ELSE t.reason END,
                    CASE WHEN t.completed_at IS NOT NULL OR {disp_expr} = 'verified' THEN NULL ELSE t.evaluated_at END
                FROM triage t
                WHERE EXISTS (SELECT 1 FROM cves c WHERE c.id = t.cve_id)'''  # noqa: S608
        )
        db.execute('DROP TABLE triage')
    db.execute('ALTER TABLE triage_v1 RENAME TO triage')
    db.execute('CREATE INDEX IF NOT EXISTS triage_auto_archived ON triage(cve_id) WHERE completed_at IS NULL AND rule_ids IS NOT NULL')
    db.execute('CREATE INDEX IF NOT EXISTS triage_reviewed ON triage(cve_id) WHERE completed_at IS NOT NULL')
    db.execute("CREATE INDEX IF NOT EXISTS triage_verified ON triage(cve_id) WHERE disposition = 'verified'")
    db.execute('''CREATE TABLE triage_rules (
        rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
        cve_id TEXT NOT NULL REFERENCES triage(cve_id) ON DELETE CASCADE,
        PRIMARY KEY(rule_id, cve_id)) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS triage_rules_cve ON triage_rules(cve_id)')
    db.execute('''INSERT OR IGNORE INTO triage_rules(rule_id, cve_id)
        SELECT CAST(j.value AS INTEGER), t.cve_id
        FROM triage t, json_each(t.rule_ids) j
        WHERE t.completed_at IS NULL AND t.rule_ids IS NOT NULL
          AND EXISTS (SELECT 1 FROM rules r WHERE r.id = CAST(j.value AS INTEGER))''')

    # 5. Split csaf_documents.raw into csaf_document_raw and rebuild csaf_documents & csaf_document_cves.
    csaf_exists = _table_exists(db, 'csaf_documents')
    csaf_cols = _table_columns(db, 'csaf_documents')
    links_exists = _table_exists(db, 'csaf_document_cves')
    link_cols = _table_columns(db, 'csaf_document_cves')
    db.execute('''CREATE TABLE IF NOT EXISTS csaf_document_raw (
        doc_id INTEGER PRIMARY KEY REFERENCES csaf_documents(id) ON DELETE CASCADE,
        raw BLOB NOT NULL)''')
    if csaf_exists and 'doc_key' not in csaf_cols:
        old_docs = [dict(row) for row in db.execute('SELECT * FROM csaf_documents')]
        old_links: list[tuple[str, str]] = []
        if links_exists and 'tracking_id' in link_cols:
            old_links = [(r['tracking_id'], r['cve_id']) for r in db.execute('SELECT tracking_id, cve_id FROM csaf_document_cves')]
        db.execute('DROP TABLE IF EXISTS csaf_document_cves')
        db.execute('DROP TABLE IF EXISTS csaf_document_raw')
        db.execute('DROP TABLE IF EXISTS csaf_documents')
        db.execute('''CREATE TABLE csaf_documents (
            id INTEGER PRIMARY KEY, doc_key TEXT NOT NULL UNIQUE, tracking_id TEXT NOT NULL,
            provider_id INTEGER REFERENCES csaf_providers(id) ON DELETE SET NULL,
            cve_id TEXT REFERENCES cves(id) ON DELETE SET NULL,
            cve_ids TEXT NOT NULL DEFAULT '[]', status TEXT, title TEXT, publisher TEXT,
            initial_release TEXT, current_release TEXT, severity TEXT, url TEXT, synced_at TEXT)''')
        db.execute('''CREATE TABLE csaf_document_raw (
            doc_id INTEGER PRIMARY KEY REFERENCES csaf_documents(id) ON DELETE CASCADE,
            raw BLOB NOT NULL)''')
        db.execute('''CREATE TABLE csaf_document_cves (
            doc_id INTEGER NOT NULL REFERENCES csaf_documents(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
            PRIMARY KEY(doc_id, cve_id)) WITHOUT ROWID''')
        tid_to_id: dict[str, int] = {}
        for doc in old_docs:
            url = doc.get('url') or ''
            pid = doc.get('provider_id')
            doc_key = f'{pid}:{url}' if url else f"{pid}:{doc['tracking_id']}"
            owner_cve = doc.get('cve_id')
            if owner_cve and not db.execute('SELECT 1 FROM cves WHERE id=?', (owner_cve,)).fetchone():
                owner_cve = None
            cur = db.execute('''INSERT INTO csaf_documents(doc_key,tracking_id,provider_id,cve_id,cve_ids,status,
                    title,publisher,initial_release,current_release,severity,url,synced_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (doc_key, doc['tracking_id'], pid, owner_cve, doc.get('cve_ids', '[]'),
                 doc.get('status'), doc.get('title'), doc.get('publisher'), doc.get('initial_release'),
                 doc.get('current_release'), doc.get('severity'), doc.get('url'), doc.get('synced_at')))
            if cur.lastrowid is not None:
                tid_to_id[doc['tracking_id']] = cur.lastrowid
                if doc.get('raw') is not None:
                    db.execute('INSERT INTO csaf_document_raw(doc_id, raw) VALUES (?, ?)', (cur.lastrowid, doc['raw']))
        for tid, cve_id in old_links:
            if tid in tid_to_id and db.execute('SELECT 1 FROM cves WHERE id=?', (cve_id,)).fetchone():
                db.execute('INSERT OR IGNORE INTO csaf_document_cves(doc_id, cve_id) VALUES (?, ?)', (tid_to_id[tid], cve_id))
        db.execute('''INSERT OR IGNORE INTO csaf_document_cves(doc_id, cve_id)
            SELECT id, cve_id FROM csaf_documents
            WHERE cve_id IS NOT NULL AND EXISTS (SELECT 1 FROM cves WHERE id = csaf_documents.cve_id)''')
    else:
        if csaf_exists and 'raw' in csaf_cols:
            db.execute('INSERT OR REPLACE INTO csaf_document_raw(doc_id, raw) SELECT id, raw FROM csaf_documents WHERE raw IS NOT NULL')
        db.execute('DROP TABLE IF EXISTS csaf_documents_v1')
        db.execute('''CREATE TABLE csaf_documents_v1 (
            id INTEGER PRIMARY KEY, doc_key TEXT NOT NULL UNIQUE, tracking_id TEXT NOT NULL,
            provider_id INTEGER REFERENCES csaf_providers(id) ON DELETE SET NULL,
            cve_id TEXT REFERENCES cves(id) ON DELETE SET NULL,
            cve_ids TEXT NOT NULL DEFAULT '[]', status TEXT, title TEXT, publisher TEXT,
            initial_release TEXT, current_release TEXT, severity TEXT, url TEXT, synced_at TEXT)''')
        if csaf_exists:
            db.execute('''INSERT INTO csaf_documents_v1(id, doc_key, tracking_id, provider_id, cve_id, cve_ids,
                    status, title, publisher, initial_release, current_release, severity, url, synced_at)
                SELECT d.id, d.doc_key, d.tracking_id,
                    CASE WHEN EXISTS (SELECT 1 FROM csaf_providers p WHERE p.id = d.provider_id) THEN d.provider_id ELSE NULL END,
                    CASE WHEN EXISTS (SELECT 1 FROM cves c WHERE c.id = d.cve_id) THEN d.cve_id ELSE NULL END,
                    COALESCE(d.cve_ids, '[]'), d.status, d.title, d.publisher,
                    d.initial_release, d.current_release, d.severity, d.url, d.synced_at
                FROM csaf_documents d''')
            db.execute('DROP TABLE csaf_documents')
        db.execute('ALTER TABLE csaf_documents_v1 RENAME TO csaf_documents')
        db.execute('DELETE FROM csaf_document_raw WHERE doc_id NOT IN (SELECT id FROM csaf_documents)')
        db.execute('DROP TABLE IF EXISTS csaf_document_cves_v1')
        db.execute('''CREATE TABLE csaf_document_cves_v1 (
            doc_id INTEGER NOT NULL REFERENCES csaf_documents(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
            PRIMARY KEY(doc_id, cve_id)) WITHOUT ROWID''')
        if links_exists and 'doc_id' in link_cols:
            db.execute('''INSERT OR IGNORE INTO csaf_document_cves_v1(doc_id, cve_id)
                SELECT l.doc_id, l.cve_id FROM csaf_document_cves l
                WHERE EXISTS (SELECT 1 FROM csaf_documents d WHERE d.id = l.doc_id)
                  AND EXISTS (SELECT 1 FROM cves c WHERE c.id = l.cve_id)''')
            db.execute('DROP TABLE csaf_document_cves')
        elif links_exists:
            db.execute('DROP TABLE csaf_document_cves')
        db.execute('ALTER TABLE csaf_document_cves_v1 RENAME TO csaf_document_cves')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_cve ON csaf_documents(cve_id)')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_provider ON csaf_documents(provider_id)')
    db.execute('DROP INDEX IF EXISTS csaf_documents_tracking')
    db.execute('CREATE INDEX IF NOT EXISTS csaf_document_cves_cve ON csaf_document_cves(cve_id)')

    # 6. Run any pending legacy data backfills (no-ops when already recorded in metadata).
    if not db.execute("SELECT 1 FROM metadata WHERE key='cvss_v2_severity_v1'").fetchone():
        for record in db.execute('SELECT c.id, r.raw FROM cves c JOIN advisory_raw r ON r.cve_id = c.id WHERE c.severity IS NULL'):
            parsed = _load_raw(record['raw'])
            severity = _severity(parsed) if isinstance(parsed, dict) else None
            if severity:
                db.execute('UPDATE cves SET severity=? WHERE id=?', (severity, record['id']))
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('cvss_v2_severity_v1','1')")
    if not db.execute("SELECT 1 FROM metadata WHERE key='advisory_products_v1'").fetchone():
        for record in db.execute('SELECT c.id, r.raw FROM cves c JOIN advisory_raw r ON r.cve_id = c.id'):
            parsed = _load_raw(record['raw'])
            if not isinstance(parsed, dict):
                continue
            matches = _cpe_matches(parsed)
            db.executemany('INSERT OR IGNORE INTO advisory_products(cve_id,vendor,product) VALUES (?,?,?)',
                           ((record['id'], v, p) for v, p in matches))
            db.execute('UPDATE cves SET products=? WHERE id=?',
                       (', '.join(f'{v}/{p}' for v, p in matches), record['id']))
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('advisory_products_v1','1')")
    if not db.execute("SELECT 1 FROM metadata WHERE key='products_text_v1'").fetchone():
        for (ident,) in db.execute("SELECT id FROM cves WHERE products='' AND EXISTS (SELECT 1 FROM advisory_products ap WHERE ap.cve_id=cves.id)"):
            pairs = db.execute('SELECT vendor,product FROM advisory_products WHERE cve_id=? ORDER BY vendor,product', (ident,)).fetchall()
            db.execute('UPDATE cves SET products=? WHERE id=?',
                       (', '.join(f'{row[0]}/{row[1]}' for row in pairs), ident))
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('products_text_v1','1')")
    if not db.execute("SELECT 1 FROM metadata WHERE key='prune_empty_triage_v1'").fetchone():
        db.execute("DELETE FROM triage WHERE notes='' AND completed_at IS NULL AND disposition IS NULL AND rule_ids IS NULL")
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('prune_empty_triage_v1','1')")
    if _table_exists(db, 'findings'):
        db.execute('''INSERT OR IGNORE INTO triage(cve_id,notes)
            SELECT f.cve_id, group_concat(f.cpe_name || ': ' || f.status, '; ')
            FROM findings f
            WHERE f.status IS NOT NULL AND EXISTS (SELECT 1 FROM cves c WHERE c.id = f.cve_id)
            GROUP BY f.cve_id''')
    if not db.execute("SELECT 1 FROM metadata WHERE key='coverage_scoped_rules_v1'").fetchone():
        monitored = _monitored(db)
        active = _enabled(db)
        if monitored and active:
            _reevaluate_ruled_advisories(db, active, monitored, {}, {})
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('coverage_scoped_rules_v1','1')")

    # 7. Compact verbose legacy triage.reason strings without changing auto-archived membership.
    verbose = db.execute('''SELECT t.cve_id, t.rule_ids, r.raw FROM triage t
        JOIN advisory_raw r ON r.cve_id = t.cve_id
        WHERE t.completed_at IS NULL AND t.rule_ids IS NOT NULL AND length(t.reason) > 500''').fetchall()
    if verbose:
        active = _enabled(db)
        monitored = _monitored(db)
        for row in verbose:
            result = _evaluate(db, row['cve_id'], row['raw'], active, monitored, {}, {})
            if result and json.dumps(result[0]) == row['rule_ids']:
                db.execute('UPDATE triage SET reason=? WHERE cve_id=?', (result[1], row['cve_id']))


def _seed_bundled_aliases(db: sqlite3.Connection) -> None:
    """Insert curated starter vendor aliases without overwriting user or rejected rows."""
    stamp = now()
    db.executemany(
        '''INSERT OR IGNORE INTO vendor_aliases
           (alias, canonical_vendor, origin, status, confidence, evidence_count, reason, updated_at)
           VALUES (?, ?, 'bundled', 'approved', 1.0, 0, 'Bundled CNA vendor alias', ?)''',
        ((alias, canonical, stamp) for alias, canonical in enrichment.BUNDLED_VENDOR_ALIASES.items()),
    )


def _migrate_v1_to_v2(db: sqlite3.Connection) -> None:
    """Upgrade a v1 database to v2: product provenance, vendor/product aliases, and CNA vendor index."""
    log.info('Migrating database schema from v1 to v2')
    if 'source' not in _table_columns(db, 'advisory_products'):
        db.execute("ALTER TABLE advisory_products ADD COLUMN source TEXT NOT NULL DEFAULT 'nvd_cpe'")
    db.execute('''CREATE TABLE IF NOT EXISTS vendor_aliases (
        alias TEXT PRIMARY KEY COLLATE NOCASE,
        canonical_vendor TEXT NOT NULL COLLATE NOCASE,
        origin TEXT NOT NULL CHECK(origin IN ('user', 'bundled', 'learned', 'fuzzy')),
        status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved', 'suggested', 'rejected')),
        confidence REAL NOT NULL DEFAULT 1.0,
        evidence_count INTEGER NOT NULL DEFAULT 0,
        reason TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL)''')
    db.execute('CREATE INDEX IF NOT EXISTS vendor_aliases_canonical ON vendor_aliases(canonical_vendor, status)')
    db.execute('''CREATE TABLE IF NOT EXISTS product_aliases (
        vendor TEXT NOT NULL COLLATE NOCASE,
        alias_product TEXT NOT NULL COLLATE NOCASE,
        canonical_product TEXT NOT NULL COLLATE NOCASE,
        origin TEXT NOT NULL CHECK(origin IN ('user', 'bundled', 'learned', 'fuzzy')),
        status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('approved', 'suggested', 'rejected')),
        confidence REAL NOT NULL DEFAULT 1.0,
        evidence_count INTEGER NOT NULL DEFAULT 0,
        reason TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        PRIMARY KEY(vendor, alias_product)) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS product_aliases_canonical ON product_aliases(vendor, canonical_product, status)')
    db.execute('''CREATE TABLE IF NOT EXISTS advisory_cna_vendors (
        raw_vendor TEXT NOT NULL COLLATE NOCASE,
        cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
        source_domain TEXT NOT NULL DEFAULT '',
        PRIMARY KEY(raw_vendor, cve_id)) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS advisory_cna_vendors_cve ON advisory_cna_vendors(cve_id)')
    _seed_bundled_aliases(db)


def _migrate_v2_to_v3(db: sqlite3.Connection) -> None:
    """Add remediation availability, approach, and progress tracking columns to triage."""
    log.info('Migrating database schema from v2 to v3')
    cols = _table_columns(db, 'triage')
    if 'remediation_available' not in cols:
        db.execute('ALTER TABLE triage ADD COLUMN remediation_available TEXT')
    if 'remediation_approach' not in cols:
        db.execute('ALTER TABLE triage ADD COLUMN remediation_approach TEXT')
    if 'remediation_status' not in cols:
        db.execute('ALTER TABLE triage ADD COLUMN remediation_status TEXT')


def initialize() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute('PRAGMA busy_timeout = 30000')
        conn.execute('PRAGMA journal_mode = WAL')
        conn.execute('PRAGMA synchronous = NORMAL')
        version = conn.execute('PRAGMA user_version').fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f'Database schema version {version} is newer than supported version {SCHEMA_VERSION}')
        if version < SCHEMA_VERSION:
            conn.execute('PRAGMA foreign_keys = OFF')
            conn.execute('BEGIN IMMEDIATE')
            try:
                version = conn.execute('PRAGMA user_version').fetchone()[0]
                fresh_db = False
                if version == 0:
                    if not _table_exists(conn, 'cves'):
                        fresh_db = True
                        _create_v1_schema(conn)
                        conn.executemany(
                            'INSERT OR IGNORE INTO metadata(key, value) VALUES (?, ?)',
                            [(k, '1') for k in (
                                'cvss_v2_severity_v1', 'advisory_products_v1', 'products_text_v1',
                                'prune_empty_triage_v1', 'coverage_scoped_rules_v1',
                            )],
                        )
                    else:
                        _migrate_v0_to_v1(conn)
                    version = 1
                if version == 1:
                    _migrate_v1_to_v2(conn)
                    if fresh_db:
                        conn.execute("INSERT OR IGNORE INTO metadata(key, value) VALUES ('enrich_backfill_v2_done', '1')")
                        conn.execute("INSERT OR IGNORE INTO metadata(key, value) VALUES ('enrich_csaf_v2_done', '1')")
                        conn.execute("INSERT OR IGNORE INTO metadata(key, value) VALUES ('csaf_version_envelopes_v2', '1')")
                    version = 2
                if version == 2:
                    _migrate_v2_to_v3(conn)
                    version = 3
                violations = conn.execute('PRAGMA foreign_key_check').fetchall()
                if violations:
                    raise RuntimeError(f'Foreign key check failed during schema migration: {dict(violations[0])}')
                conn.execute(f'PRAGMA user_version = {SCHEMA_VERSION}')
                conn.execute('COMMIT')
            except BaseException:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
                raise
            conn.execute('PRAGMA foreign_keys = ON')
            conn.execute('PRAGMA optimize=0x10002')
        if not conn.execute("SELECT 1 FROM metadata WHERE key='csaf_version_envelopes_v2'").fetchone():
            conn.execute('BEGIN IMMEDIATE')
            try:
                if not conn.execute("SELECT 1 FROM metadata WHERE key='csaf_version_envelopes_v2'").fetchone():
                    active = _enabled(conn)
                    rule_vendors = sorted({r['vendor'] for r in active})
                    if rule_vendors:
                        monitored = _monitored(conn)
                        v_aliases = _approved_vendor_aliases(conn)
                        p_aliases = _approved_product_aliases(conn)
                        placeholders = ','.join('?' for _ in rule_vendors)
                        for row in conn.execute(
                            f'''SELECT DISTINCT c.id, r.raw FROM advisory_products ap
                                JOIN cves c ON c.id=ap.cve_id
                                LEFT JOIN advisory_raw r ON r.cve_id=c.id
                                LEFT JOIN triage t ON t.cve_id=c.id
                                WHERE ap.vendor IN ({placeholders})
                                  AND c.sources IN ('csaf', 'nvd,csaf')
                                  AND t.completed_at IS NULL AND t.disposition IS NULL AND t.rule_ids IS NULL''',  # noqa: S608
                            rule_vendors,
                        ).fetchall():
                            _decision(conn, row['id'], row['raw'], active, monitored, v_aliases, p_aliases)
                    conn.execute("INSERT OR REPLACE INTO metadata(key, value) VALUES ('csaf_version_envelopes_v2', '1')")
                conn.execute('COMMIT')
            except BaseException:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
                raise
    finally:
        conn.close()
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
                _check_cancelled()
                time.sleep(delay)
            _check_cancelled()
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


_SOURCE_PRIORITY = {'nvd_cpe': 4, 'csaf': 3, 'nvd_affected_cpe': 2, 'nvd_affected': 1}


def _cpe_matches(cve: dict[str, Any]) -> list[tuple[str, str]]:
    """Index vulnerable CPE vendor/product pairs from NVD configurations."""
    matches = _vulnerable_matches(cve)
    if matches is None:
        return []
    return sorted({(parts[3], parts[4]) for _, parts in matches
                   if parts[3] not in ('*', '-') and parts[4] not in ('*', '-')})


def _matches_with_source(
    cve: dict[str, Any],
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
) -> list[tuple[str, str, str]]:
    """Index vulnerable (vendor, product, source) triples from NVD configurations or CNA affectedData."""
    cpe_pairs = _cpe_matches(cve)
    if cpe_pairs:
        return [(v, p, 'nvd_cpe') for v, p in cpe_pairs]
    return nvd_affected_products(cve, vendor_aliases, product_aliases)


def _matches(
    cve: dict[str, Any],
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
) -> list[tuple[str, str]]:
    """Index vulnerable (vendor, product) pairs from NVD configurations or CNA affectedData."""
    return [(v, p) for v, p, _ in _matches_with_source(cve, vendor_aliases, product_aliases)]


def _approved_vendor_aliases(db: sqlite3.Connection) -> dict[str, str]:
    return {
        row['alias'].casefold(): row['canonical_vendor'].casefold()
        for row in db.execute("SELECT alias, canonical_vendor FROM vendor_aliases WHERE status='approved'")
    }


def _approved_product_aliases(db: sqlite3.Connection) -> dict[tuple[str, str], str]:
    return {
        (row['vendor'].casefold(), row['alias_product'].casefold()): row['canonical_product'].casefold()
        for row in db.execute("SELECT vendor, alias_product, canonical_product FROM product_aliases WHERE status='approved'")
    }


def _insert_advisory_products(
    db: sqlite3.Connection,
    ident: str,
    entries: list[tuple[str, str, str]],
) -> None:
    """Insert (vendor, product, source) rows keeping the highest-priority source on conflict."""
    if not entries:
        return
    db.executemany(
        '''INSERT INTO advisory_products(cve_id, vendor, product, source) VALUES (?, ?, ?, ?)
           ON CONFLICT(cve_id, vendor, product) DO UPDATE SET
               source = CASE
                   WHEN excluded.source = 'nvd_cpe' THEN 'nvd_cpe'
                   WHEN advisory_products.source = 'nvd_cpe' THEN 'nvd_cpe'
                   WHEN excluded.source = 'csaf' THEN 'csaf'
                   WHEN advisory_products.source = 'csaf' THEN 'csaf'
                   WHEN excluded.source = 'nvd_affected_cpe' THEN 'nvd_affected_cpe'
                   ELSE advisory_products.source
               END''',
        ((ident, v, p, src) for v, p, src in entries),
    )


def _update_cna_vendors(db: sqlite3.Connection, ident: str, cve: dict[str, Any], has_nvd_cpe: bool) -> None:
    """Maintain the inverted raw CNA vendor index for NVD records lacking NVD CPE configurations."""
    db.execute('DELETE FROM advisory_cna_vendors WHERE cve_id=?', (ident,))
    if has_nvd_cpe:
        return
    raw_vendors = nvd_affected_raw_vendors(cve)
    if not raw_vendors:
        return
    src_dom = enrichment.source_domain(cve)
    db.executemany(
        'INSERT OR IGNORE INTO advisory_cna_vendors(raw_vendor, cve_id, source_domain) VALUES (?, ?, ?)',
        ((rv, ident, src_dom) for rv in raw_vendors),
    )


def _enabled(db: sqlite3.Connection) -> list[dict[str, Any]]:
    return [dict(row) for row in db.execute('SELECT * FROM rules WHERE enabled=1 ORDER BY id')]


def _monitored(db: sqlite3.Connection) -> set[str]:
    return {row['vendor'].casefold() for row in db.execute('SELECT vendor FROM coverage')}


def _linked_csaf_documents(db: sqlite3.Connection, ident: str) -> list[dict[str, Any]]:
    """Return parsed non-superseded CSAF documents linked to an advisory."""
    documents: list[dict[str, Any]] = []
    for (doc_raw,) in db.execute(
            '''SELECT r.raw FROM csaf_documents d
               JOIN csaf_document_cves l ON l.doc_id = d.id
               JOIN csaf_document_raw r ON r.doc_id = d.id
               WHERE l.cve_id=? AND (d.status IS NULL OR d.status != 'superseded')''',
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
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
) -> tuple[list[int], str] | None:
    """Dispatch automatic filing on the stored record's shape.

    Precedence:
      1. CSAF-only records use the CSAF engine.
      2. NVD configurations remain authoritative whenever NVD mentions any monitored vendor
         (or has malformed/negated configs).
      3. Linked non-superseded CSAF documents evaluate when NVD has no configurations or
         mentions only unmonitored vendors.
      4. NVD CVE 5.0 CNA `affected` data evaluates conservatively when NVD has no
         configurations and no linked CSAF document claims affected products.
    """
    monitored_set = _monitored(db) if monitored is None else monitored
    document = _load_raw(raw)
    if isinstance(document, dict) and 'document' in document:
        v_aliases = _approved_vendor_aliases(db) if vendor_aliases is None else vendor_aliases
        p_aliases = _approved_product_aliases(db) if product_aliases is None else product_aliases
        return evaluate_csaf(document, rules, monitored_set, v_aliases, p_aliases)
    if not isinstance(document, dict):
        return None
    result = evaluate(document, rules, monitored_set)
    if result is not None:
        return result
    unmonitored_nvd = nvd_unmonitored_only(document, monitored_set)
    has_configs = bool(document.get('configurations'))
    if not has_configs or unmonitored_nvd is not None:
        documents = _linked_csaf_documents(db, ident)
        if documents:
            v_aliases = _approved_vendor_aliases(db) if vendor_aliases is None else vendor_aliases
            p_aliases = _approved_product_aliases(db) if product_aliases is None else product_aliases
            csaf_result = evaluate_csaf_documents(
                documents, rules, monitored_set, extra_unmonitored=unmonitored_nvd,
                vendor_aliases=v_aliases, product_aliases=p_aliases,
            )
            if csaf_result is not None:
                return csaf_result
            if has_configs or not document.get('affected'):
                return None
            if any(_csaf_affected_products(doc, v_aliases, p_aliases) for doc in documents):
                # Linked CSAF declared affected products and left at least one uncovered; stay in Inbox.
                return None
    if not has_configs and document.get('affected'):
        v_aliases = _approved_vendor_aliases(db) if vendor_aliases is None else vendor_aliases
        p_aliases = _approved_product_aliases(db) if product_aliases is None else product_aliases
        return evaluate_nvd_affected(document, rules, monitored_set, v_aliases, p_aliases)
    return None


def _decision(
    db: sqlite3.Connection,
    ident: str,
    raw: bytes | str | None,
    rules: list[dict[str, Any]],
    monitored: set[str] | None = None,
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
) -> None:
    """Update automatic filing for an advisory while keeping triage sparse (no empty inbox rows)."""
    record = db.execute(
        '''SELECT notes,completed_at,disposition,rule_ids,
                  remediation_available,remediation_approach,remediation_status
           FROM triage WHERE cve_id=?''',
        (ident,),
    ).fetchone()
    if record and (record['completed_at'] or record['disposition'] == 'verified'):
        return
    result = _evaluate(db, ident, raw, rules, monitored, vendor_aliases, product_aliases)
    ids, reason = result if result else (None, None)
    if ids:
        db.execute('''INSERT INTO triage(cve_id,rule_ids,reason,evaluated_at) VALUES (?,?,?,?)
            ON CONFLICT(cve_id) DO UPDATE SET rule_ids=excluded.rule_ids,
            reason=excluded.reason,evaluated_at=excluded.evaluated_at''',
            (ident, json.dumps(ids), reason, now()))
        db.execute('DELETE FROM triage_rules WHERE cve_id=?', (ident,))
        db.executemany(
            'INSERT OR IGNORE INTO triage_rules(rule_id, cve_id) VALUES (?, ?)',
            ((rule_id, ident) for rule_id in ids),
        )
    elif record is not None:
        has_manual = bool(
            record['notes'] or record['remediation_available']
            or record['remediation_approach'] or record['remediation_status']
        )
        if has_manual:
            db.execute('UPDATE triage SET rule_ids=NULL,reason=NULL,evaluated_at=NULL WHERE cve_id=?', (ident,))
            db.execute('DELETE FROM triage_rules WHERE cve_id=?', (ident,))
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
            _check_cancelled()
            window_end = min(start + timedelta(days=119), end) if start else None
            params: dict[str, Any] = {'resultsPerPage': 2000}
            if start is not None and window_end is not None:
                params.update(lastModStartDate=start.isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
                              lastModEndDate=window_end.isoformat(timespec='milliseconds').replace('+00:00', 'Z'))
            index_row = rows("SELECT value FROM metadata WHERE key='advisory_page_index'") if not start and crawl else []
            index = int(index_row[0]['value']) if index_row else 0
            window_label = f'{start.isoformat()} through {window_end.isoformat()}' if start is not None and window_end is not None else 'initial crawl'
            log.info('NVD %s: starting at offset %s', window_label, index)
            while True:
                _check_cancelled()
                data = request('cves/2.0', {**params, 'startIndex': index})
                items = data.get('vulnerabilities') or []
                count = data.get('totalResults', 0)
                if not items and index < count:
                    raise ValueError('NVD returned an incomplete advisory page')
                with database() as db:
                    active = _enabled(db)
                    monitored = _monitored(db)
                    v_aliases = _approved_vendor_aliases(db)
                    p_aliases = _approved_product_aliases(db)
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
                        old = db.execute('SELECT raw FROM advisory_raw WHERE cve_id=?', (ident,)).fetchone()
                        try:
                            unchanged = bool(old) and _unpack_raw(old['raw']) == raw
                        except (zlib.error, UnicodeDecodeError):
                            unchanged = False
                        if unchanged:
                            continue
                        matches = _matches_with_source(cve, v_aliases, p_aliases)
                        has_nvd_cpe = any(src == 'nvd_cpe' for _, _, src in matches)
                        db.execute('''INSERT INTO cves(id,description,severity,published,modified,products)
                            VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                            description=excluded.description,severity=excluded.severity,
                            published=excluded.published,modified=excluded.modified,
                            products=excluded.products,
                            sources=CASE WHEN cves.sources='csaf' THEN 'nvd,csaf' ELSE cves.sources END''',
                            (ident, description, severity, cve.get('published'), cve.get('lastModified'),
                             ', '.join(f'{v}/{p}' for v, p, _ in matches)))
                        db.execute('''INSERT INTO advisory_raw(cve_id,raw) VALUES (?,?)
                            ON CONFLICT(cve_id) DO UPDATE SET raw=excluded.raw''', (ident, _pack_raw(raw)))
                        db.execute('DELETE FROM advisory_products WHERE cve_id=?', (ident,))
                        _insert_advisory_products(db, ident, matches)
                        _update_cna_vendors(db, ident, cve, has_nvd_cpe)
                        _reindex_csaf_products(db, ident)
                        _decision(db, ident, raw, active, monitored, v_aliases, p_aliases)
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


def _csaf_pairs(
    document: dict[str, Any],
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
) -> list[tuple[str, str]]:
    """Rule-matchable vendor/product pairs a CSAF document marks as known-affected."""
    return sorted({(entry['vendor'], entry['product'])
                   for entry in _csaf_affected_products(document, vendor_aliases, product_aliases)
                   if entry['vendor'] and entry['product']})


def _refresh_products_text(db, ident):
    pairs = [f"{row['vendor']}/{row['product']}" for row in db.execute(
        'SELECT vendor,product FROM advisory_products WHERE cve_id=? ORDER BY vendor,product', (ident,))]
    db.execute('UPDATE cves SET products=? WHERE id=?', (', '.join(pairs), ident))


def _reindex_csaf_products(
    db: sqlite3.Connection,
    ident: str,
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
) -> None:
    """Keep vendor/product pairs contributed by linked CSAF documents after an NVD reindex."""
    if not db.execute('SELECT 1 FROM csaf_document_cves WHERE cve_id=? LIMIT 1', (ident,)).fetchone():
        return
    v_aliases = _approved_vendor_aliases(db) if vendor_aliases is None else vendor_aliases
    p_aliases = _approved_product_aliases(db) if product_aliases is None else product_aliases
    for (raw,) in db.execute(
            '''SELECT r.raw FROM csaf_document_cves l
               JOIN csaf_document_raw r ON r.doc_id = l.doc_id
               WHERE l.cve_id=?''', (ident,)):
        document = _load_raw(raw)
        if not isinstance(document, dict):
            continue
        pairs = _csaf_pairs(document, v_aliases, p_aliases)
        if pairs:
            _insert_advisory_products(db, ident, [(v, p, 'csaf') for v, p in pairs])
    _refresh_products_text(db, ident)


def _reindex_advisory_products(
    db: sqlite3.Connection,
    ident: str,
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
) -> None:
    """Rebuild advisory_products from canonical NVD raw (if present) plus all linked CSAF docs."""
    row = db.execute('''SELECT c.sources, r.raw FROM cves c
        LEFT JOIN advisory_raw r ON r.cve_id = c.id
        WHERE c.id=?''', (ident,)).fetchone()
    if not row:
        return
    v_aliases = _approved_vendor_aliases(db) if vendor_aliases is None else vendor_aliases
    p_aliases = _approved_product_aliases(db) if product_aliases is None else product_aliases
    db.execute('DELETE FROM advisory_products WHERE cve_id=?', (ident,))
    if 'nvd' in (row['sources'] or '') and row['raw']:
        parsed = _load_raw(row['raw'])
        if isinstance(parsed, dict):
            nvd_pairs = _matches_with_source(parsed, v_aliases, p_aliases)
            has_nvd_cpe = any(src == 'nvd_cpe' for _, _, src in nvd_pairs)
            _insert_advisory_products(db, ident, nvd_pairs)
            _update_cna_vendors(db, ident, parsed, has_nvd_cpe)
    _reindex_csaf_products(db, ident, v_aliases, p_aliases)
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
        stored = db.execute('''SELECT d.id, r.raw FROM csaf_documents d
            LEFT JOIN csaf_document_raw r ON r.doc_id = d.id
            WHERE d.doc_key=?''', (doc_key,)).fetchone()
        if stored:
            try:
                if _unpack_raw(stored['raw']) == raw:
                    return False
            except (zlib.error, UnicodeDecodeError):
                pass
        cve_matches = [
            candidate for candidate in metadata['cve_ids']
            if db.execute("SELECT 1 FROM cves WHERE id=? AND sources IN ('nvd', 'nvd,csaf')", (candidate,)).fetchone()
        ]
        # Guard against a CSAF tracking_id colliding with an existing NVD CVE ID when cve_ids is empty.
        if not cve_matches and db.execute("SELECT 1 FROM cves WHERE id=? AND sources IN ('nvd', 'nvd,csaf')", (ident,)).fetchone():
            cve_matches = [ident]
        primary_owner = cve_matches[0] if cve_matches else ident
        if not cve_matches:
            db.execute('''INSERT INTO cves(id,description,severity,published,modified,products,sources)
                VALUES (?,?,?,?,?,?,'csaf') ON CONFLICT(id) DO UPDATE SET
                description=excluded.description,severity=excluded.severity,published=excluded.published,
                modified=excluded.modified
                WHERE cves.sources='csaf' ''',
                (ident, metadata['summary'] or metadata['title'] or '', metadata['severity'],
                 metadata['initial_release'], metadata['current_release'], ''))
            if db.execute("SELECT 1 FROM cves WHERE id=? AND sources='csaf'", (ident,)).fetchone():
                db.execute('''INSERT INTO advisory_raw(cve_id,raw) VALUES (?,?)
                    ON CONFLICT(cve_id) DO UPDATE SET raw=excluded.raw''', (ident, packed))
        db.execute('''INSERT INTO csaf_documents(doc_key,tracking_id,provider_id,cve_id,cve_ids,status,title,publisher,
                initial_release,current_release,severity,url,synced_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(doc_key) DO UPDATE SET tracking_id=excluded.tracking_id,provider_id=excluded.provider_id,
            cve_id=excluded.cve_id,cve_ids=excluded.cve_ids,status=excluded.status,title=excluded.title,
            publisher=excluded.publisher,initial_release=excluded.initial_release,current_release=excluded.current_release,
            severity=excluded.severity,url=excluded.url,synced_at=excluded.synced_at''',
            (doc_key, ident, provider['id'], primary_owner, json.dumps(metadata['cve_ids']), metadata['status'],
             metadata['title'], metadata['publisher'] or provider['name'], metadata['initial_release'],
             metadata['current_release'], metadata['severity'], url, now()))
        doc_id = db.execute('SELECT id FROM csaf_documents WHERE doc_key=?', (doc_key,)).fetchone()['id']
        db.execute('''INSERT INTO csaf_document_raw(doc_id,raw) VALUES (?,?)
            ON CONFLICT(doc_id) DO UPDATE SET raw=excluded.raw''', (doc_id, packed))
        previous_links = [row['cve_id'] for row in db.execute(
            'SELECT cve_id FROM csaf_document_cves WHERE doc_id=?', (doc_id,))]
        db.execute('DELETE FROM csaf_document_cves WHERE doc_id=?', (doc_id,))
        v_aliases = _approved_vendor_aliases(db)
        p_aliases = _approved_product_aliases(db)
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
                row = db.execute('''SELECT c.id, r.raw FROM cves c
                    LEFT JOIN advisory_raw r ON r.cve_id = c.id
                    WHERE c.id=?''', (cve_id,)).fetchone()
                if not row:
                    continue
                _reindex_advisory_products(db, cve_id, v_aliases, p_aliases)
                _decision(db, cve_id, row['raw'], active, monitored, v_aliases, p_aliases)
        else:
            db.execute('INSERT OR IGNORE INTO csaf_document_cves(doc_id, cve_id) VALUES (?, ?)', (doc_id, ident))
            _reindex_advisory_products(db, ident, v_aliases, p_aliases)
            raw_row = db.execute('SELECT raw FROM advisory_raw WHERE cve_id=?', (ident,)).fetchone()
            _decision(db, ident, raw_row['raw'] if raw_row else None, active, monitored, v_aliases, p_aliases)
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
            _check_cancelled()
            fetched += 1
            try:
                csaf.validate_url(url, allow_private_host=configured_host)
                document = csaf.parse_document(csaf.fetch(url, allow_private_host=configured_host))
                if document is None:
                    failed += 1
                elif ingest_csaf_document(document, provider, url):
                    ingested += 1
            except SyncCancelled:
                raise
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
    """Copy manual notes, disposition, and remediation tracking from a retired CSAF-only record onto an NVD record."""
    if not source:
        return
    src_notes = (source['notes'] or '').strip()
    has_manual_disp = bool(source['disposition'] or source['completed_at'])
    has_remediation = bool(source['remediation_available'] or source['remediation_approach'] or source['remediation_status'])
    if not src_notes and not has_manual_disp and not has_remediation:
        return
    target = db.execute(
        'SELECT notes,disposition,completed_at,remediation_available,remediation_approach,remediation_status FROM triage WHERE cve_id=?',
        (cve,),
    ).fetchone()
    tgt_notes = (target['notes'] or '').strip() if target else ''
    tgt_has_disp = bool(target and (target['disposition'] or target['completed_at']))
    combined_notes = tgt_notes
    if src_notes and src_notes not in tgt_notes:
        combined_notes = f'{tgt_notes}\n{src_notes}'.strip() if tgt_notes else src_notes
    rem_avail = (target['remediation_available'] if target and target['remediation_available'] else source['remediation_available'])
    rem_app = (target['remediation_approach'] if target and target['remediation_approach'] else source['remediation_approach'])
    rem_stat = (target['remediation_status'] if target and target['remediation_status'] else source['remediation_status'])
    if has_manual_disp and not tgt_has_disp:
        db.execute('''INSERT INTO triage(
                cve_id,notes,disposition,completed_at,reviewed_modified,rule_ids,reason,evaluated_at,
                remediation_available,remediation_approach,remediation_status)
            VALUES (?,?,?,?,?,NULL,NULL,NULL,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
            notes=excluded.notes,disposition=excluded.disposition,completed_at=excluded.completed_at,
            reviewed_modified=excluded.reviewed_modified,rule_ids=NULL,reason=NULL,evaluated_at=NULL,
            remediation_available=excluded.remediation_available,
            remediation_approach=excluded.remediation_approach,
            remediation_status=excluded.remediation_status''',
            (cve, combined_notes, source['disposition'], source['completed_at'], source['reviewed_modified'],
             rem_avail, rem_app, rem_stat))
        db.execute('DELETE FROM triage_rules WHERE cve_id=?', (cve,))
    elif combined_notes != tgt_notes or has_remediation:
        db.execute('''INSERT INTO triage(cve_id,notes,remediation_available,remediation_approach,remediation_status)
            VALUES (?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
            notes=excluded.notes,
            remediation_available=COALESCE(triage.remediation_available, excluded.remediation_available),
            remediation_approach=COALESCE(triage.remediation_approach, excluded.remediation_approach),
            remediation_status=COALESCE(triage.remediation_status, excluded.remediation_status)''',
            (cve, combined_notes, rem_avail, rem_app, rem_stat))


def _retire_csaf_only_record(db, owner, target_cves, active):
    """Move manual work from a CSAF-only tracking-ID row into matching NVD CVEs, then delete only the CSAF-only row."""
    row = db.execute("SELECT sources FROM cves WHERE id=?", (owner,)).fetchone()
    if not row or row['sources'] != 'csaf':
        return
    source = db.execute(
        'SELECT notes,disposition,completed_at,reviewed_modified,remediation_available,remediation_approach,remediation_status FROM triage WHERE cve_id=?',
        (owner,),
    ).fetchone()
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
            JOIN cves target ON target.id = j.value AND target.sources IN ('nvd', 'nvd,csaf')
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
        if touched_cves:
            v_aliases = _approved_vendor_aliases(db)
            p_aliases = _approved_product_aliases(db)
            for cve in touched_cves:
                row = db.execute('''SELECT c.id, r.raw FROM cves c
                    LEFT JOIN advisory_raw r ON r.cve_id = c.id
                    WHERE c.id=?''', (cve,)).fetchone()
                if row:
                    _reindex_advisory_products(db, cve, v_aliases, p_aliases)
                    _decision(db, cve, row['raw'], active, monitored, v_aliases, p_aliases)
    if merged:
        log.info('CSAF reconciliation linked %s document/CVE pair(s) into NVD advisories', merged)
    return merged


def sync_all(force: bool = False, on_progress: Callable[..., Any] | None = None) -> list[dict[str, Any]]:
    """Sync NVD and due CSAF providers, isolating each source's failures (issue #5)."""
    results = []
    try:
        count = sync_advisories(on_progress)
        results.append({'source': 'nvd', 'count': count, 'failed': 0, 'error': None})
    except SyncCancelled:
        log.info('NVD sync cancelled by shutdown')
        return results
    except Exception as exc:
        log.exception('NVD sync failed')
        results.append({'source': 'nvd', 'count': 0, 'failed': 0, 'error': str(exc)})
    finally:
        # Always reconcile even after a partial NVD sync so committed pages link to CSAF docs.
        if not _shutdown_event.is_set():
            try:
                reconcile_csaf()
            except Exception:
                log.exception('CSAF reconciliation failed')
    for provider in [row for row in csaf_providers() if row['enabled']]:
        if _shutdown_event.is_set():
            return results
        if not force and not _provider_due(provider):
            continue
        try:
            fetched, ingested, failed = sync_csaf_provider(provider, on_progress)
            results.append({'source': 'csaf', 'name': provider['name'], 'count': ingested, 'failed': failed,
                            'error': f'{failed} document(s) failed' if failed else None})
        except SyncCancelled:
            log.info('CSAF sync cancelled by shutdown')
            return results
        except Exception as exc:
            log.exception('CSAF provider %s sync failed', provider['base_url'])
            try:
                with database() as db:
                    db.execute('UPDATE csaf_providers SET last_error=? WHERE id=?', (str(exc), provider['id']))
            except Exception:
                log.exception('Could not record CSAF provider error')
            results.append({'source': 'csaf', 'name': provider['name'], 'count': 0, 'failed': 0, 'error': str(exc)})
    try:
        with database() as db:
            db.execute('PRAGMA optimize=0x10002')
    except Exception:
        log.exception('SQLite PRAGMA optimize failed')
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
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
    skip_ids: set[str] | None = None,
) -> None:
    """Re-evaluate non-reviewed advisories matching any (vendor, product) in products."""
    if not products:
        return
    v_aliases = _approved_vendor_aliases(db) if vendor_aliases is None else vendor_aliases
    p_aliases = _approved_product_aliases(db) if product_aliases is None else product_aliases
    seen: set[str] = set(skip_ids) if skip_ids else set()
    for i in range(0, len(products), 500):
        chunk = products[i:i + 500]
        placeholders = ','.join('?' for _ in chunk)
        rows_to_check = db.execute(
            f'''SELECT DISTINCT c.id, r.raw FROM advisory_products ap
                JOIN cves c ON c.id=ap.cve_id
                LEFT JOIN advisory_raw r ON r.cve_id=c.id
                LEFT JOIN triage t ON t.cve_id=c.id
                WHERE ap.vendor=? AND ap.product IN ({placeholders})
                AND t.completed_at IS NULL AND t.disposition IS NULL''',  # noqa: S608
            (vendor, *chunk),
        ).fetchall()
        for row in rows_to_check:
            if row['id'] not in seen:
                seen.add(row['id'])
                _decision(db, row['id'], row['raw'], active, monitored, v_aliases, p_aliases)


def _reevaluate_ruled_advisories(
    db: sqlite3.Connection,
    active: list[dict[str, Any]],
    monitored: set[str],
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
) -> None:
    """Re-evaluate non-reviewed advisories mentioning any enabled rule's products or globs."""
    by_vendor: dict[str, list[str]] = {}
    for rule in active:
        by_vendor.setdefault(rule['vendor'], []).extend(product_patterns(rule['product']))
    if not by_vendor:
        return
    v_aliases = _approved_vendor_aliases(db) if vendor_aliases is None else vendor_aliases
    p_aliases = _approved_product_aliases(db) if product_aliases is None else product_aliases
    for vendor, patterns in by_vendor.items():
        matched = _matching_db_products(db, vendor, patterns)
        _reevaluate_vendor_products(db, vendor, matched, active, monitored, v_aliases, p_aliases)


def _reevaluate_coverage_change(
    db: sqlite3.Connection,
    vendor: str,
    before: set[str],
    after: set[str],
) -> None:
    """Re-evaluate only the advisories whose automatic filing can change after a coverage update."""
    active = _enabled(db)
    v_aliases = _approved_vendor_aliases(db)
    p_aliases = _approved_product_aliases(db)
    if not before:
        # Transitioned from unrestricted (0 monitored vendors) to scoped coverage.
        if active:
            _reevaluate_ruled_advisories(db, active, after, v_aliases, p_aliases)
    elif not after:
        # Transitioned back to unrestricted: re-check currently auto-archived advisories.
        for row in db.execute('''SELECT c.id, r.raw FROM triage t
                JOIN cves c ON c.id=t.cve_id
                LEFT JOIN advisory_raw r ON r.cve_id=c.id
                WHERE t.completed_at IS NULL AND t.rule_ids IS NOT NULL''').fetchall():
            _decision(db, row['id'], row['raw'], active, after, v_aliases, p_aliases)
    elif vendor.casefold() in after:
        # Added a monitored vendor: reopen any auto-archived advisory that references it.
        for row in db.execute('''SELECT DISTINCT c.id, r.raw FROM advisory_products ap
                JOIN triage t ON t.cve_id=ap.cve_id
                JOIN cves c ON c.id=ap.cve_id
                LEFT JOIN advisory_raw r ON r.cve_id=c.id
                WHERE ap.vendor=? AND t.completed_at IS NULL AND t.rule_ids IS NOT NULL''', (vendor,)).fetchall():
            _decision(db, row['id'], row['raw'], active, after, v_aliases, p_aliases)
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
            for row in db.execute('''SELECT DISTINCT c.id, r.raw FROM advisory_products ap
                    JOIN cves c ON c.id=ap.cve_id
                    LEFT JOIN advisory_raw r ON r.cve_id=c.id
                    LEFT JOIN triage t ON t.cve_id=c.id
                    WHERE ap.vendor=? AND t.completed_at IS NULL AND t.disposition IS NULL''', (vendor,)).fetchall():
                if row['id'] in ruled_cves:
                    _decision(db, row['id'], row['raw'], active, after, v_aliases, p_aliases)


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
            _refresh_alias_suggestions_in_db(db, [vendor])


def remove_coverage(vendor):
    with database() as db:
        before = _monitored(db)
        db.execute('DELETE FROM coverage WHERE vendor=?', (vendor,))
        after = _monitored(db)
        if before != after:
            _reevaluate_coverage_change(db, vendor, before, after)


def approved_alias_maps() -> tuple[dict[str, str], dict[tuple[str, str], str]]:
    """Return (vendor_aliases, product_aliases) maps of currently approved aliases."""
    with database() as db:
        return _approved_vendor_aliases(db), _approved_product_aliases(db)


def vendor_aliases(canonical_vendor: str = '', status: str = '') -> list[dict[str, Any]]:
    """List vendor aliases (optionally filtered by canonical_vendor and/or status) with unmapped CVE counts."""
    clauses: list[str] = []
    params: list[Any] = []
    if canonical_vendor.strip():
        clauses.append('va.canonical_vendor = ?')
        params.append(canonical_vendor.strip())
    if status.strip():
        if status not in ('approved', 'suggested', 'rejected'):
            raise ValueError('Unknown alias status')
        clauses.append('va.status = ?')
        params.append(status)
    where = ' AND '.join(clauses) if clauses else '1=1'
    return rows(
        f'''SELECT va.*,
               (SELECT COUNT(*) FROM advisory_cna_vendors acv WHERE acv.raw_vendor = va.alias) AS cve_count
            FROM vendor_aliases va
            WHERE {where}
            ORDER BY CASE va.status WHEN 'suggested' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,
                     cve_count DESC, va.confidence DESC, va.alias COLLATE NOCASE''',  # noqa: S608
        params,
    )


def product_aliases(vendor: str = '', status: str = '') -> list[dict[str, Any]]:
    """List product aliases (optionally filtered by canonical vendor and/or status)."""
    clauses: list[str] = []
    params: list[Any] = []
    if vendor.strip():
        clauses.append('vendor = ?')
        params.append(vendor.strip())
    if status.strip():
        if status not in ('approved', 'suggested', 'rejected'):
            raise ValueError('Unknown alias status')
        clauses.append('status = ?')
        params.append(status)
    where = ' AND '.join(clauses) if clauses else '1=1'
    return rows(
        f'''SELECT * FROM product_aliases
            WHERE {where}
            ORDER BY CASE status WHEN 'suggested' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,
                     evidence_count DESC, confidence DESC, vendor COLLATE NOCASE, alias_product COLLATE NOCASE''',  # noqa: S608
        params,
    )


def _reindex_cves_by_ids(db: sqlite3.Connection, cve_ids: list[str]) -> int:
    """Re-index advisory_products and re-evaluate rules for a targeted list of CVE IDs."""
    if not cve_ids:
        return 0
    active = _enabled(db)
    monitored = _monitored(db)
    v_aliases = _approved_vendor_aliases(db)
    p_aliases = _approved_product_aliases(db)
    count = 0
    for ident in cve_ids:
        _reindex_advisory_products(db, ident, v_aliases, p_aliases)
        raw_row = db.execute('SELECT raw FROM advisory_raw WHERE cve_id=?', (ident,)).fetchone()
        _decision(db, ident, raw_row['raw'] if raw_row else None, active, monitored, v_aliases, p_aliases)
        count += 1
    return count


def _reindex_for_raw_vendor(db: sqlite3.Connection, alias: str) -> int:
    """Re-index every NVD CNA-mapped advisory whose raw vendor matches alias."""
    slug = enrichment.slugify_identifier(alias)
    keys = [alias] + ([slug] if slug and slug.casefold() != alias.casefold() else [])
    placeholders = ','.join('?' for _ in keys)
    cve_ids = [
        row['cve_id']
        for row in db.execute(
            f'SELECT DISTINCT cve_id FROM advisory_cna_vendors WHERE raw_vendor IN ({placeholders})',  # noqa: S608
            keys,
        ).fetchall()
    ]
    return _reindex_cves_by_ids(db, cve_ids)


def _reindex_for_product_alias(db: sqlite3.Connection, vendor: str, alias_product: str, canonical_product: str) -> int:
    """Re-index CNA and CSAF advisories for vendor matching either alias_product or canonical_product."""
    slug = enrichment.slugify_identifier(alias_product)
    products = list({p for p in (alias_product, slug, canonical_product) if p})
    placeholders = ','.join('?' for _ in products)
    cve_ids = [
        row['cve_id']
        for row in db.execute(
            f'''SELECT DISTINCT cve_id FROM advisory_products
                WHERE vendor=? AND product IN ({placeholders})
                  AND source IN ('nvd_affected', 'nvd_affected_cpe', 'csaf')''',  # noqa: S608
            (vendor, *products),
        ).fetchall()
    ]
    return _reindex_cves_by_ids(db, cve_ids)


def add_vendor_alias(alias: str, canonical_vendor: str, reason: str = '') -> int:
    """Create or update a user-approved vendor alias and re-index matching advisories."""
    alias = (alias or '').strip()
    canonical = (canonical_vendor or '').strip()
    reason = (reason or '').strip() or 'Added by user'
    if not alias or not canonical:
        raise ValueError('Both alias and canonical vendor are required')
    if alias.casefold() == canonical.casefold():
        raise ValueError('Alias and canonical vendor must differ')
    with database() as db:
        db.execute(
            '''INSERT INTO vendor_aliases
               (alias, canonical_vendor, origin, status, confidence, evidence_count, reason, updated_at)
               VALUES (?, ?, 'user', 'approved', 1.0, 0, ?, ?)
               ON CONFLICT(alias) DO UPDATE SET
                   canonical_vendor=excluded.canonical_vendor,
                   origin='user',
                   status='approved',
                   confidence=1.0,
                   reason=excluded.reason,
                   updated_at=excluded.updated_at''',
            (alias, canonical, reason, now()),
        )
        return _reindex_for_raw_vendor(db, alias)


def set_vendor_alias_status(alias: str, status: str) -> int:
    """Approve or reject an existing vendor alias and re-index matching advisories."""
    alias = (alias or '').strip()
    if status not in ('approved', 'rejected'):
        raise ValueError("Alias status must be 'approved' or 'rejected'")
    with database() as db:
        row = db.execute('SELECT alias FROM vendor_aliases WHERE alias=?', (alias,)).fetchone()
        if not row:
            raise ValueError('Vendor alias not found')
        db.execute(
            'UPDATE vendor_aliases SET status=?, updated_at=? WHERE alias=?',
            (status, now(), alias),
        )
        return _reindex_for_raw_vendor(db, alias)


def delete_vendor_alias(alias: str) -> int:
    """Delete a vendor alias and re-index matching advisories."""
    alias = (alias or '').strip()
    with database() as db:
        row = db.execute('SELECT alias FROM vendor_aliases WHERE alias=?', (alias,)).fetchone()
        if not row:
            raise ValueError('Vendor alias not found')
        db.execute('DELETE FROM vendor_aliases WHERE alias=?', (alias,))
        return _reindex_for_raw_vendor(db, alias)


def add_product_alias(vendor: str, alias_product: str, canonical_product: str, reason: str = '') -> int:
    """Create or update a user-approved product alias under canonical vendor and re-index."""
    vendor = (vendor or '').strip()
    alias_product = (alias_product or '').strip()
    canonical_product = (canonical_product or '').strip()
    reason = (reason or '').strip() or 'Added by user'
    if not vendor or not alias_product or not canonical_product:
        raise ValueError('Vendor, alias product, and canonical product are required')
    if alias_product.casefold() == canonical_product.casefold():
        raise ValueError('Alias product and canonical product must differ')
    with database() as db:
        db.execute(
            '''INSERT INTO product_aliases
               (vendor, alias_product, canonical_product, origin, status, confidence, evidence_count, reason, updated_at)
               VALUES (?, ?, ?, 'user', 'approved', 1.0, 0, ?, ?)
               ON CONFLICT(vendor, alias_product) DO UPDATE SET
                   canonical_product=excluded.canonical_product,
                   origin='user',
                   status='approved',
                   confidence=1.0,
                   reason=excluded.reason,
                   updated_at=excluded.updated_at''',
            (vendor, alias_product, canonical_product, reason, now()),
        )
        return _reindex_for_product_alias(db, vendor, alias_product, canonical_product)


def set_product_alias_status(vendor: str, alias_product: str, status: str) -> int:
    """Approve or reject an existing product alias and re-index matching advisories."""
    vendor = (vendor or '').strip()
    alias_product = (alias_product or '').strip()
    if status not in ('approved', 'rejected'):
        raise ValueError("Alias status must be 'approved' or 'rejected'")
    with database() as db:
        row = db.execute(
            'SELECT canonical_product FROM product_aliases WHERE vendor=? AND alias_product=?',
            (vendor, alias_product),
        ).fetchone()
        if not row:
            raise ValueError('Product alias not found')
        db.execute(
            'UPDATE product_aliases SET status=?, updated_at=? WHERE vendor=? AND alias_product=?',
            (status, now(), vendor, alias_product),
        )
        return _reindex_for_product_alias(db, vendor, alias_product, row['canonical_product'])


def delete_product_alias(vendor: str, alias_product: str) -> int:
    """Delete a product alias and re-index matching advisories."""
    vendor = (vendor or '').strip()
    alias_product = (alias_product or '').strip()
    with database() as db:
        row = db.execute(
            'SELECT canonical_product FROM product_aliases WHERE vendor=? AND alias_product=?',
            (vendor, alias_product),
        ).fetchone()
        if not row:
            raise ValueError('Product alias not found')
        db.execute('DELETE FROM product_aliases WHERE vendor=? AND alias_product=?', (vendor, alias_product))
        return _reindex_for_product_alias(db, vendor, alias_product, row['canonical_product'])


def _refresh_alias_suggestions_in_db(db: sqlite3.Connection, vendors: list[str] | None = None) -> int:
    """Populate fuzzy/domain vendor alias suggestions for monitored vendors using advisory_cna_vendors."""
    target_vendors = [v.strip() for v in vendors if v.strip()] if vendors is not None else [
        row['vendor'] for row in db.execute('SELECT vendor FROM coverage')
    ]
    if not target_vendors:
        return 0
    cna_stats = [
        (row['raw_vendor'], int(row['cnt']), row['src_dom'] or '')
        for row in db.execute(
            '''SELECT raw_vendor, COUNT(*) AS cnt, MAX(source_domain) AS src_dom
               FROM advisory_cna_vendors
               GROUP BY raw_vendor'''
        )
    ]
    if not cna_stats:
        return 0
    existing = {row['alias'].casefold() for row in db.execute('SELECT alias FROM vendor_aliases')}
    known_cpe = {
        row['vendor'].casefold()
        for row in db.execute("SELECT DISTINCT vendor FROM advisory_products WHERE source='nvd_cpe'")
    }
    suggestions = enrichment.suggest_vendor_aliases(target_vendors, cna_stats, existing, known_cpe)
    if not suggestions:
        return 0
    stamp = now()
    inserted = 0
    for sug in suggestions:
        cur = db.execute(
            '''INSERT OR IGNORE INTO vendor_aliases
               (alias, canonical_vendor, origin, status, confidence, evidence_count, reason, updated_at)
               VALUES (?, ?, ?, 'suggested', ?, ?, ?, ?)''',
            (sug['alias'], sug['canonical_vendor'], sug['origin'], sug['confidence'],
             sug['evidence_count'], sug['reason'], stamp),
        )
        inserted += cur.rowcount
    return inserted


def refresh_alias_suggestions(vendors: list[str] | None = None) -> int:
    """Refresh fuzzy/domain alias suggestions for all monitored vendors (or a given subset)."""
    with database() as db:
        return _refresh_alias_suggestions_in_db(db, vendors)


def enrichment_needed() -> bool:
    """Return True when the one-time v2 CNA affectedData or CSAF product backfill has not completed yet."""
    with database() as db:
        if not db.execute("SELECT 1 FROM metadata WHERE key='enrich_backfill_v2_done'").fetchone():
            if db.execute('SELECT 1 FROM cves LIMIT 1').fetchone() is not None:
                return True
        if not db.execute("SELECT 1 FROM metadata WHERE key='enrich_csaf_v2_done'").fetchone():
            if db.execute("SELECT 1 FROM cves WHERE sources IN ('csaf', 'nvd,csaf') LIMIT 1").fetchone() is not None:
                return True
        return False


def _upsert_learned_aliases(
    db: sqlite3.Connection,
    learned_vendors: list[dict[str, Any]],
    learned_products: list[dict[str, Any]],
) -> tuple[list[str], list[tuple[str, str, str]]]:
    """Upsert learned aliases without overwriting user/bundled/rejected rows; return newly approved items."""
    stamp = now()
    changed_vendors: list[str] = []
    changed_products: list[tuple[str, str, str]] = []
    for item in learned_vendors:
        existing = db.execute(
            'SELECT canonical_vendor, origin, status FROM vendor_aliases WHERE alias=?',
            (item['alias'],),
        ).fetchone()
        if existing and (existing['origin'] in ('user', 'bundled') or existing['status'] == 'rejected'):
            continue
        db.execute(
            '''INSERT INTO vendor_aliases
               (alias, canonical_vendor, origin, status, confidence, evidence_count, reason, updated_at)
               VALUES (?, ?, 'learned', ?, ?, ?, ?, ?)
               ON CONFLICT(alias) DO UPDATE SET
                   canonical_vendor=excluded.canonical_vendor,
                   origin='learned',
                   status=excluded.status,
                   confidence=excluded.confidence,
                   evidence_count=excluded.evidence_count,
                   reason=excluded.reason,
                   updated_at=excluded.updated_at''',
            (item['alias'], item['canonical_vendor'], item['status'], item['confidence'],
             item['evidence_count'], item['reason'], stamp),
        )
        if item['status'] == 'approved' and (
            not existing or existing['status'] != 'approved'
            or existing['canonical_vendor'].casefold() != item['canonical_vendor'].casefold()
        ):
            changed_vendors.append(item['alias'])

    for item in learned_products:
        existing = db.execute(
            'SELECT canonical_product, origin, status FROM product_aliases WHERE vendor=? AND alias_product=?',
            (item['vendor'], item['alias_product']),
        ).fetchone()
        if existing and (existing['origin'] in ('user', 'bundled') or existing['status'] == 'rejected'):
            continue
        db.execute(
            '''INSERT INTO product_aliases
               (vendor, alias_product, canonical_product, origin, status, confidence, evidence_count, reason, updated_at)
               VALUES (?, ?, ?, 'learned', ?, ?, ?, ?, ?)
               ON CONFLICT(vendor, alias_product) DO UPDATE SET
                   canonical_product=excluded.canonical_product,
                   origin='learned',
                   status=excluded.status,
                   confidence=excluded.confidence,
                   evidence_count=excluded.evidence_count,
                   reason=excluded.reason,
                   updated_at=excluded.updated_at''',
            (item['vendor'], item['alias_product'], item['canonical_product'], item['status'],
             item['confidence'], item['evidence_count'], item['reason'], stamp),
        )
        if item['status'] == 'approved' and (
            not existing or existing['status'] != 'approved'
            or existing['canonical_product'].casefold() != item['canonical_product'].casefold()
        ):
            changed_products.append((item['vendor'], item['alias_product'], item['canonical_product']))

    return changed_vendors, changed_products


def enrich_advisories(
    on_progress: Callable[[str, int, int], None] | None = None,
    *,
    full: bool = False,
    batch_size: int = 500,
) -> dict[str, int]:
    """Run chunked background enrichment: co-occurrence alias learning, CNA affectedData backfill, and fuzzy suggestions.

    Processes rows in small WAL transactions so the web UI stays responsive while enriching large databases.
    """
    with _enrich_lock:
        initialize()
        with database() as db:
            _seed_bundled_aliases(db)
            backfill_done = bool(db.execute("SELECT 1 FROM metadata WHERE key='enrich_backfill_v2_done'").fetchone())
            csaf_done = bool(db.execute("SELECT 1 FROM metadata WHERE key='enrich_csaf_v2_done'").fetchone())

        # Stage 1: Mine 1:1 co-occurrence aliases from analyzed NVD CVEs (with both configurations & affected).
        vendor_counts: dict[str, Counter[str]] = defaultdict(Counter)
        product_counts: dict[tuple[str, str], Counter[tuple[str, str]]] = defaultdict(Counter)
        with database() as db:
            total_analyzed = db.execute(
                '''SELECT COUNT(*) FROM cves c
                   WHERE c.sources IN ('nvd', 'nvd,csaf') AND c.products != ''
                     AND (c.published IS NULL OR c.published >= '2024-01-01' OR c.modified >= '2024-01-01')'''
            ).fetchone()[0]
        last_id = ''
        scanned = 0
        while True:
            if _shutdown_event.is_set():
                return {'learned_vendors': 0, 'learned_products': 0, 'enriched_cves': 0, 'suggestions': 0}
            with database() as db:
                batch = db.execute(
                    '''SELECT c.id, r.raw FROM cves c
                       JOIN advisory_raw r ON r.cve_id = c.id
                       WHERE c.id > ?
                         AND c.sources IN ('nvd', 'nvd,csaf') AND c.products != ''
                         AND (c.published IS NULL OR c.published >= '2024-01-01' OR c.modified >= '2024-01-01')
                       ORDER BY c.id LIMIT ?''',
                    (last_id, batch_size * 4),
                ).fetchall()
            if not batch:
                break
            last_id = batch[-1]['id']
            for row in batch:
                doc = _load_raw(row['raw'])
                if not isinstance(doc, dict):
                    continue
                v_obs, p_obs = enrichment.extract_cooccurrence_observations(doc)
                if v_obs:
                    vendor_counts[v_obs[0]][v_obs[1]] += 1
                if p_obs:
                    product_counts[p_obs[0]][p_obs[1]] += 1
            scanned += len(batch)
            if on_progress:
                on_progress('learning', scanned, max(total_analyzed, scanned))

        learned_vendors, learned_products = enrichment.summarize_cooccurrence(vendor_counts, product_counts)
        with database() as db:
            changed_vendors, changed_products = _upsert_learned_aliases(db, learned_vendors, learned_products)

        # Stage 2: Backfill/re-index NVD CVEs lacking NVD CPE configurations (chunked & resumable).
        enriched_cves = 0
        run_backfill = full or not backfill_done
        if run_backfill:
            with database() as db:
                if full:
                    db.execute("DELETE FROM metadata WHERE key IN ('enrich_backfill_v2_cursor', 'enrich_backfill_v2_done')")
                cursor_row = db.execute("SELECT value FROM metadata WHERE key='enrich_backfill_v2_cursor'").fetchone()
                last_id = cursor_row['value'] if cursor_row else ''
                total_candidates = db.execute(
                    '''SELECT COUNT(*) FROM cves c
                       WHERE c.sources IN ('nvd', 'nvd,csaf')
                         AND NOT EXISTS (
                             SELECT 1 FROM advisory_products ap
                             WHERE ap.cve_id = c.id AND ap.source = 'nvd_cpe'
                         )'''
                ).fetchone()[0]
            processed = 0
            while True:
                if _shutdown_event.is_set():
                    return {
                        'learned_vendors': len(learned_vendors),
                        'learned_products': len(learned_products),
                        'enriched_cves': enriched_cves,
                        'suggestions': 0,
                    }
                with database() as db:
                    batch = db.execute(
                        '''SELECT c.id, r.raw FROM cves c
                           JOIN advisory_raw r ON r.cve_id = c.id
                           WHERE c.id > ?
                             AND c.sources IN ('nvd', 'nvd,csaf')
                             AND NOT EXISTS (
                                 SELECT 1 FROM advisory_products ap
                                 WHERE ap.cve_id = c.id AND ap.source = 'nvd_cpe'
                             )
                           ORDER BY c.id LIMIT ?''',
                        (last_id, batch_size),
                    ).fetchall()
                    if not batch:
                        db.execute("INSERT OR REPLACE INTO metadata(key, value) VALUES ('enrich_backfill_v2_done', ?)", (now(),))
                        db.execute("DELETE FROM metadata WHERE key='enrich_backfill_v2_cursor'")
                        break
                    last_id = batch[-1]['id']
                    active = _enabled(db)
                    monitored = _monitored(db)
                    v_aliases = _approved_vendor_aliases(db)
                    p_aliases = _approved_product_aliases(db)
                    for row in batch:
                        ident = row['id']
                        doc = _load_raw(row['raw'])
                        if not isinstance(doc, dict):
                            continue
                        nvd_pairs = _matches_with_source(doc, v_aliases, p_aliases)
                        has_nvd_cpe = any(src == 'nvd_cpe' for _, _, src in nvd_pairs)
                        db.execute("DELETE FROM advisory_products WHERE cve_id=? AND source != 'csaf'", (ident,))
                        _insert_advisory_products(db, ident, nvd_pairs)
                        _update_cna_vendors(db, ident, doc, has_nvd_cpe)
                        _reindex_csaf_products(db, ident, v_aliases, p_aliases)
                        _refresh_products_text(db, ident)
                        _decision(db, ident, row['raw'], active, monitored, v_aliases, p_aliases)
                        if nvd_pairs:
                            enriched_cves += 1
                    db.execute(
                        "INSERT OR REPLACE INTO metadata(key, value) VALUES ('enrich_backfill_v2_cursor', ?)",
                        (last_id,),
                    )
                processed += len(batch)
                if on_progress:
                    on_progress('backfill', processed, max(total_candidates, processed))
        elif changed_vendors or changed_products:
            # Incremental pass: re-index only CVEs affected by newly learned approved aliases.
            with database() as db:
                for alias in changed_vendors:
                    enriched_cves += _reindex_for_raw_vendor(db, alias)
                for vendor_name, alias_prod, canon_prod in changed_products:
                    enriched_cves += _reindex_for_product_alias(db, vendor_name, alias_prod, canon_prod)

        # Stage 2b: Re-index CSAF-linked advisories so branch-resolved products and provenance are accurate.
        if full or not csaf_done:
            with database() as db:
                total_csaf = db.execute("SELECT COUNT(*) FROM cves WHERE sources IN ('csaf', 'nvd,csaf')").fetchone()[0]
            csaf_last_id = ''
            csaf_processed = 0
            while True:
                if _shutdown_event.is_set():
                    return {
                        'learned_vendors': len(learned_vendors),
                        'learned_products': len(learned_products),
                        'enriched_cves': enriched_cves,
                        'suggestions': 0,
                    }
                with database() as db:
                    batch = db.execute(
                        '''SELECT c.id, r.raw FROM cves c
                           LEFT JOIN advisory_raw r ON r.cve_id = c.id
                           WHERE c.id > ? AND c.sources IN ('csaf', 'nvd,csaf')
                           ORDER BY c.id LIMIT ?''',
                        (csaf_last_id, batch_size),
                    ).fetchall()
                    if not batch:
                        db.execute("INSERT OR REPLACE INTO metadata(key, value) VALUES ('enrich_csaf_v2_done', ?)", (now(),))
                        break
                    csaf_last_id = batch[-1]['id']
                    active = _enabled(db)
                    monitored = _monitored(db)
                    v_aliases = _approved_vendor_aliases(db)
                    p_aliases = _approved_product_aliases(db)
                    for row in batch:
                        ident = row['id']
                        _reindex_advisory_products(db, ident, v_aliases, p_aliases)
                        _decision(db, ident, row['raw'], active, monitored, v_aliases, p_aliases)
                        enriched_cves += 1
                csaf_processed += len(batch)
                if on_progress:
                    on_progress('csaf_backfill', csaf_processed, max(total_csaf, csaf_processed))

        # Stage 3: Refresh fuzzy & domain suggestions for all monitored vendors.
        with database() as db:
            suggestions_added = _refresh_alias_suggestions_in_db(db)

        summary = {
            'learned_vendors': len(learned_vendors),
            'learned_products': len(learned_products),
            'enriched_cves': enriched_cves,
            'suggestions': suggestions_added,
        }
        log.info(
            'Enrichment complete: %s learned vendor aliases, %s learned product aliases, %s advisories enriched, %s new suggestions',
            summary['learned_vendors'], summary['learned_products'], summary['enriched_cves'], summary['suggestions'],
        )
        return summary


def rules_list(include_stats: bool = True) -> list[dict[str, Any]]:
    with database() as db:
        if not include_stats:
            base = [dict(row) for row in db.execute('SELECT * FROM rules ORDER BY id')]
            for rule in base:
                rule['patterns'] = product_patterns(rule['product'])
            return base
        base = [dict(row) for row in db.execute('''SELECT r.*,
            (SELECT COUNT(*) FROM triage_rules tr WHERE tr.rule_id = r.id) AS archived_count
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


def reevaluate(
    db: sqlite3.Connection,
    vendor: str,
    product: str,
    active: list[dict[str, Any]] | None = None,
    monitored: set[str] | None = None,
    vendor_aliases: dict[str, str] | None = None,
    product_aliases: dict[tuple[str, str], str] | None = None,
    skip_ids: set[str] | None = None,
) -> None:
    active_rules = _enabled(db) if active is None else active
    monitored_set = _monitored(db) if monitored is None else monitored
    matched = _matching_db_products(db, vendor, product_patterns(product))
    _reevaluate_vendor_products(db, vendor, matched, active_rules, monitored_set, vendor_aliases, product_aliases, skip_ids)


def rule_archived_count(ident: int) -> int:
    """Return the number of advisories currently auto-filed by a single rule."""
    with database() as db:
        return int(db.execute('SELECT COUNT(*) FROM triage_rules WHERE rule_id=?', (ident,)).fetchone()[0])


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
        return 'older', vendor, normalized_product, None, minimum_version, reason, name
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
        archived_by_rule = db.execute('''SELECT c.id, r.raw FROM triage_rules tr
            JOIN cves c ON c.id=tr.cve_id
            LEFT JOIN advisory_raw r ON r.cve_id=c.id
            WHERE tr.rule_id=?''', (ident,)).fetchall()
        db.execute(
            'UPDATE rules SET name=?,kind=?,vendor=?,product=?,branch=?,minimum_version=?,reason=? WHERE id=?',
            (name, stored_kind, vendor, norm_product, norm_branch, norm_min, reason, ident),
        )
        active = _enabled(db)
        monitored = _monitored(db)
        v_aliases = _approved_vendor_aliases(db)
        p_aliases = _approved_product_aliases(db)
        checked: set[str] = set()
        for row in archived_by_rule:
            checked.add(row['id'])
            _decision(db, row['id'], row['raw'], active, monitored, v_aliases, p_aliases)
        if old['vendor'].casefold() == vendor.casefold():
            combined_products = old['product'] if old['product'] == norm_product else f"{old['product']}\n{norm_product}"
            reevaluate(db, vendor, combined_products, active, monitored, v_aliases, p_aliases, checked)
        else:
            reevaluate(db, old['vendor'], old['product'], active, monitored, v_aliases, p_aliases, checked)
            reevaluate(db, vendor, norm_product, active, monitored, v_aliases, p_aliases, checked)


def add_products_to_rule(ident: int, products: list[str]) -> list[str]:
    """Append one or more exact product names/patterns to an existing rule and re-evaluate."""
    if not products:
        raise ValueError('Specify at least one product')
    with database() as db:
        rule = db.execute('SELECT vendor,product,enabled FROM rules WHERE id=?', (ident,)).fetchone()
        if not rule:
            raise ValueError('Rule not found')
        existing_patterns = product_patterns(rule['product'])
        existing_keys = {pat.casefold() for pat in existing_patterns}
        combined = _normalize_rule_products(existing_patterns + [str(p) for p in products])
        combined_patterns = product_patterns(combined)
        added_patterns = [pat for pat in combined_patterns if pat.casefold() not in existing_keys]
        db.execute('UPDATE rules SET product=? WHERE id=?', (combined, ident))
        if rule['enabled'] and added_patterns:
            # Adding patterns to an enabled rule can only newly cover CVEs matching the added patterns.
            reevaluate(db, rule['vendor'], '\n'.join(added_patterns))
        return combined_patterns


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


def product_version_profile(
    vendor: str,
    product_spec: str | list[str],
    sample_limit: int = 60,
) -> dict[str, Any]:
    """Summarize observed version numbers, branches, and recent samples for matching vendor products."""
    vendor = (vendor or '').strip()
    empty: dict[str, Any] = {
        'vendor': vendor,
        'matched_products': [],
        'sampled_cves': 0,
        'min_version': None,
        'max_version': None,
        'branches': [],
        'examples': [],
        'raw_samples': [],
        'recent_cves': [],
    }
    if not vendor:
        return empty
    try:
        normalized = _normalize_rule_products(product_spec)
    except ValueError:
        return empty
    with database() as db:
        matched = sorted(_matching_db_products(db, vendor, product_patterns(normalized)))
        if not matched:
            return empty
        v_aliases = _approved_vendor_aliases(db)
        p_aliases = _approved_product_aliases(db)
        cap = min(max(int(sample_limit), 1), 200)
        sampled_rows: list[sqlite3.Row] = []
        seen_cves: set[str] = set()
        for i in range(0, len(matched), 500):
            chunk = matched[i:i + 500]
            placeholders = ','.join('?' for _ in chunk)
            for row in db.execute(
                f'''SELECT DISTINCT c.id, c.published, c.sources, r.raw FROM advisory_products ap
                    JOIN cves c ON c.id=ap.cve_id
                    LEFT JOIN advisory_raw r ON r.cve_id=c.id
                    WHERE ap.vendor=? AND ap.product IN ({placeholders})
                    ORDER BY c.published DESC, c.id DESC LIMIT ?''',  # noqa: S608
                (vendor, *chunk, cap),
            ):
                if row['id'] not in seen_cves:
                    seen_cves.add(row['id'])
                    sampled_rows.append(row)
        sampled_rows.sort(key=lambda r: (r['published'] or '', r['id']), reverse=True)
        sampled_rows = sampled_rows[:cap]

        prod_set = {p.casefold() for p in matched}
        v_cf = vendor.casefold()
        versions: dict[tuple[int, ...], str] = {}
        raw_samples: list[str] = []
        seen_raw: set[str] = set()
        recent_cves: list[dict[str, Any]] = []

        def record_ver(raw_val: Any, per_cve: list[str]) -> None:
            if not isinstance(raw_val, str):
                return
            ver = rules_engine._advisory_version(raw_val)
            if ver is not None:
                text = '.'.join(map(str, ver))
                versions.setdefault(ver, text)
                if text not in per_cve:
                    per_cve.append(text)

        def record_raw(text: Any, per_cve: list[str]) -> None:
            if not isinstance(text, str):
                return
            cleaned = ' '.join(text.split()).strip()
            if not cleaned or cleaned in ('*', '-'):
                return
            if cleaned.casefold() not in seen_raw and len(raw_samples) < 6:
                seen_raw.add(cleaned.casefold())
                raw_samples.append(cleaned)
            if cleaned not in per_cve:
                per_cve.append(cleaned)

        for row in sampled_rows:
            doc = _load_raw(row['raw'])
            if not isinstance(doc, dict):
                continue
            cve_vers: list[str] = []
            if 'document' not in doc:
                for cfg in doc.get('configurations') or []:
                    if not isinstance(cfg, dict):
                        continue
                    for node in cfg.get('nodes') or []:
                        stack = [node]
                        while stack:
                            current = stack.pop()
                            if not isinstance(current, dict):
                                continue
                            for match in current.get('cpeMatch') or []:
                                if not isinstance(match, dict) or not match.get('vulnerable', True):
                                    continue
                                parts = rules_engine._cpe_parts(match.get('criteria'))
                                if not parts or parts[3].casefold() != v_cf or parts[4].casefold() not in prod_set:
                                    continue
                                if parts[5] not in ('*', '-'):
                                    record_ver(parts[5], cve_vers)
                                for key in ('versionStartIncluding', 'versionStartExcluding', 'versionEndExcluding', 'versionEndIncluding'):
                                    record_ver(match.get(key), cve_vers)
                            stack.extend(current.get('children') or [])
                if doc.get('affected'):
                    for entry in rules_engine.nvd_affected_entries(doc, v_aliases, p_aliases):
                        if (entry.get('vendor') or '').casefold() != v_cf or (entry.get('product') or '').casefold() not in prod_set:
                            continue
                        bounds = entry.get('bounds')
                        if bounds:
                            lo, _, hi, hi_exc = bounds
                            if lo is not None:
                                text = '.'.join(map(str, lo))
                                versions.setdefault(lo, text)
                                if text not in cve_vers:
                                    cve_vers.append(text)
                            if hi is not None and not hi_exc:
                                text = '.'.join(map(str, hi))
                                versions.setdefault(hi, text)
                                if text not in cve_vers:
                                    cve_vers.append(text)
                        elif entry.get('range_text'):
                            record_raw(entry['range_text'], cve_vers)

            csaf_docs = (
                [doc]
                if 'document' in doc
                else (_linked_csaf_documents(db, row['id']) if 'csaf' in (row['sources'] or '') else [])
            )
            for cd in csaf_docs:
                by_name, by_id, rel_refs, _, branch_ctx = rules_engine._csaf_nodes(cd)
                for vuln in cd.get('vulnerabilities') or []:
                    if not isinstance(vuln, dict):
                        continue
                    status = vuln.get('product_status') or {}
                    if not isinstance(status, dict):
                        continue
                    for key in ('known_affected', 'first_affected', 'under_investigation', 'fixed', 'first_fixed'):
                        for pid in rules_engine._csaf_values(status.get(key)):
                            node = rules_engine._csaf_resolve(pid, by_name, by_id)
                            if not node:
                                continue
                            ident = rules_engine._csaf_identification(node, by_id, rel_refs, branch_ctx, v_aliases, p_aliases)
                            if not ident or ident[0].casefold() != v_cf or ident[1].casefold() not in prod_set:
                                continue
                            rngs = rules_engine._csaf_node_raw_ranges(node)
                            if rngs:
                                for lo, _, hi, hi_exc in rngs:
                                    if lo is not None:
                                        text = '.'.join(map(str, lo))
                                        versions.setdefault(lo, text)
                                        if text not in cve_vers:
                                            cve_vers.append(text)
                                    if hi is not None and not hi_exc:
                                        text = '.'.join(map(str, hi))
                                        versions.setdefault(hi, text)
                                        if text not in cve_vers:
                                            cve_vers.append(text)
                            else:
                                raw_name = node.get('name') or (node.get('product') or {}).get('name')
                                record_raw(raw_name, cve_vers)
            if cve_vers and len(recent_cves) < 5:
                recent_cves.append({
                    'id': row['id'],
                    'published': row['published'],
                    'versions': cve_vers[:6],
                })

        sorted_vers = sorted(versions.keys())
        branches: list[str] = []
        examples: list[str] = []
        seen_branches: set[str] = set()
        for ver in reversed(sorted_vers):
            branch = f'{ver[0]}.{ver[1]}' if len(ver) >= 2 else str(ver[0])
            if branch not in seen_branches:
                seen_branches.add(branch)
                branches.append(branch)
                examples.append(versions[ver])
        return {
            'vendor': vendor,
            'matched_products': matched,
            'sampled_cves': len(sampled_rows),
            'min_version': versions[sorted_vers[0]] if sorted_vers else None,
            'max_version': versions[sorted_vers[-1]] if sorted_vers else None,
            'branches': branches[:8],
            'examples': examples[:6],
            'raw_samples': raw_samples[:4],
            'recent_cves': recent_cves,
        }


def vendor_products(vendor: str) -> list[dict[str, Any]]:
    """All known products for a vendor sorted by CVE count, annotated with matching rules."""
    vendor = (vendor or '').strip()
    if not vendor:
        return []
    with database() as db:
        vendor_rules = [dict(r) for r in db.execute('SELECT * FROM rules WHERE vendor=? ORDER BY id', (vendor,))]
        stats = db.execute('''SELECT ap.product,
                COUNT(*) AS cve_count,
                SUM(CASE WHEN t.completed_at IS NULL AND t.rule_ids IS NULL AND (t.disposition IS NULL OR t.disposition != 'verified') THEN 1 ELSE 0 END) AS inbox_count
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
        archived_by_rule = db.execute('''SELECT c.id, r.raw FROM triage_rules tr
            JOIN cves c ON c.id=tr.cve_id
            LEFT JOIN advisory_raw r ON r.cve_id=c.id
            WHERE tr.rule_id=?''', (ident,)).fetchall()
        db.execute('DELETE FROM rules WHERE id=?', (ident,))
        active = _enabled(db)
        monitored = _monitored(db)
        v_aliases = _approved_vendor_aliases(db)
        p_aliases = _approved_product_aliases(db)
        checked: set[str] = set()
        for row in archived_by_rule:
            checked.add(row['id'])
            _decision(db, row['id'], row['raw'], active, monitored, v_aliases, p_aliases)
        reevaluate(db, rule['vendor'], rule['product'], active, monitored, v_aliases, p_aliases, checked)


def _clean_triage_choice(value: Any, allowed: tuple[str, ...], label: str) -> str | None:
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    if cleaned not in allowed:
        raise ValueError(f'Unknown {label}: {cleaned!r}')
    return cleaned


def set_notes(cve_id: str, notes: str) -> None:
    with database() as db:
        if not db.execute('SELECT 1 FROM cves WHERE id=?', (cve_id,)).fetchone():
            raise ValueError('Advisory not found')
        if not notes:
            row = db.execute(
                '''SELECT completed_at,disposition,rule_ids,
                          remediation_available,remediation_approach,remediation_status
                   FROM triage WHERE cve_id=?''',
                (cve_id,),
            ).fetchone()
            if row is None:
                return
            if (row['completed_at'] is None and row['disposition'] is None and row['rule_ids'] is None
                    and not row['remediation_available'] and not row['remediation_approach'] and not row['remediation_status']):
                db.execute('DELETE FROM triage WHERE cve_id=?', (cve_id,))
                return
        db.execute('INSERT INTO triage(cve_id,notes) VALUES (?,?) ON CONFLICT(cve_id) DO UPDATE SET notes=excluded.notes', (cve_id, notes))


def set_remediation(
    cve_id: str,
    available: Any = _UNSET,
    approach: Any = _UNSET,
    status: Any = _UNSET,
) -> dict[str, str]:
    """Update remediation availability, approach, and/or progress for an advisory."""
    norm_avail = _clean_triage_choice(available, REMEDIATION_AVAILABLE, 'remediation availability') if available is not _UNSET else _UNSET
    norm_app = _clean_triage_choice(approach, REMEDIATION_APPROACH, 'remediation approach') if approach is not _UNSET else _UNSET
    norm_stat = _clean_triage_choice(status, REMEDIATION_STATUS, 'remediation status') if status is not _UNSET else _UNSET
    with database() as db:
        if not db.execute('SELECT 1 FROM cves WHERE id=?', (cve_id,)).fetchone():
            raise ValueError('Advisory not found')
        row = db.execute(
            '''SELECT notes,completed_at,disposition,rule_ids,
                      remediation_available,remediation_approach,remediation_status
               FROM triage WHERE cve_id=?''',
            (cve_id,),
        ).fetchone()
        new_avail = (row['remediation_available'] if row else None) if norm_avail is _UNSET else norm_avail
        new_app = (row['remediation_approach'] if row else None) if norm_app is _UNSET else norm_app
        new_stat = (row['remediation_status'] if row else None) if norm_stat is _UNSET else norm_stat
        if (row and not (row['notes'] or '') and row['completed_at'] is None and row['disposition'] is None
                and row['rule_ids'] is None and not new_avail and not new_app and not new_stat):
            db.execute('DELETE FROM triage WHERE cve_id=?', (cve_id,))
        elif row is not None or new_avail or new_app or new_stat:
            db.execute(
                '''INSERT INTO triage(cve_id,remediation_available,remediation_approach,remediation_status)
                   VALUES (?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
                   remediation_available=excluded.remediation_available,
                   remediation_approach=excluded.remediation_approach,
                   remediation_status=excluded.remediation_status''',
                (cve_id, new_avail, new_app, new_stat),
            )
        return {
            'remediation_available': new_avail or '',
            'remediation_approach': new_app or '',
            'remediation_status': new_stat or '',
        }


def set_disposition(cve_id, disposition):
    if disposition not in (None, 'verified', 'not_applicable', 'resolved'):
        raise ValueError('Unknown disposition')
    with database() as db:
        cve = db.execute('''SELECT c.modified, r.raw FROM cves c
            LEFT JOIN advisory_raw r ON r.cve_id=c.id
            WHERE c.id=?''', (cve_id,)).fetchone()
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
            db.execute('DELETE FROM triage_rules WHERE cve_id=?', (cve_id,))


def _triage_join(state: str) -> str:
    return (
        'INNER JOIN triage t ON t.cve_id=c.id'
        if state in ('verified', 'reviewed', 'auto_archived')
        else 'LEFT JOIN triage t ON t.cve_id=c.id'
    )


def _where(
    search='',
    vendor='',
    product='',
    severity='',
    state='inbox',
    scope='all',
    source='',
    remediation_available='',
    remediation_approach='',
    remediation_status='',
):
    clause: list[str] = []
    params: list[Any] = []
    if search:
        escaped = search.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        clause.append("(c.id LIKE ? ESCAPE '\\' OR c.description LIKE ? ESCAPE '\\')")
        params.extend((f'%{escaped}%', f'%{escaped}%'))
    if vendor or product:
        terms = []
        if vendor:
            terms.append('ap.vendor=?')
            params.append(vendor)
        if product:
            terms.append('instr(lower(ap.product),lower(?))>0')
            params.append(product)
        clause.append('c.id IN (SELECT ap.cve_id FROM advisory_products ap WHERE ' + ' AND '.join(terms) + ')')  # noqa: S608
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
    states: dict[str, str | None] = {
        'inbox': "t.completed_at IS NULL AND t.rule_ids IS NULL AND (t.disposition IS NULL OR t.disposition != 'verified')",
        'verified': "t.disposition='verified'",
        'reviewed': 't.completed_at IS NOT NULL',
        'auto_archived': 't.completed_at IS NULL AND t.rule_ids IS NOT NULL',
        'all': None,
    }
    if state not in states:
        raise ValueError('Unknown state')
    state_clause = states[state]
    if state_clause:
        clause.append(state_clause)
    for col, val, allowed, label in (
        ('t.remediation_available', remediation_available, REMEDIATION_AVAILABLE, 'remediation availability'),
        ('t.remediation_approach', remediation_approach, REMEDIATION_APPROACH, 'remediation approach'),
        ('t.remediation_status', remediation_status, REMEDIATION_STATUS, 'remediation status'),
    ):
        if val == '__unset__':
            clause.append(f"({col} IS NULL OR {col} = '')")
        elif val:
            if val not in allowed:
                raise ValueError(f'Unknown {label}')
            clause.append(f'{col}=?')
            params.append(val)
    scopes = {
        'all': None,
        'covered': 'c.id IN (SELECT ap.cve_id FROM advisory_products ap JOIN coverage v ON v.vendor=ap.vendor)',
        'unmapped': 'NOT EXISTS (SELECT 1 FROM advisory_products ap WHERE ap.cve_id=c.id)',
    }
    if scope not in scopes:
        raise ValueError('Unknown scope')
    scope_clause = scopes[scope]
    if scope_clause:
        clause.append(scope_clause)
    return (' AND '.join(clause) if clause else '1=1'), params


def advisory_count(
    search='',
    vendor='',
    product='',
    severity='',
    state='inbox',
    scope='all',
    source='',
    remediation_available='',
    remediation_approach='',
    remediation_status='',
):
    where, params = _where(
        search, vendor, product, severity, state, scope, source,
        remediation_available, remediation_approach, remediation_status,
    )
    join = _triage_join(state)
    return rows(f'SELECT COUNT(*) AS total FROM cves c {join} WHERE {where}', params)[0]['total']  # noqa: S608


def advisories(
    search='',
    vendor='',
    product='',
    severity='',
    state='inbox',
    limit=50,
    offset=0,
    scope='all',
    source='',
    remediation_available='',
    remediation_approach='',
    remediation_status='',
):
    where, params = _where(
        search, vendor, product, severity, state, scope, source,
        remediation_available, remediation_approach, remediation_status,
    )
    join = _triage_join(state)
    return rows(f'''SELECT c.id,c.description,c.severity,c.published,c.modified,c.products,c.sources,
        CASE WHEN c.sources != 'nvd' THEN
            COALESCE((SELECT d.url FROM csaf_documents d
                      JOIN csaf_document_cves l ON l.doc_id = d.id
                      WHERE l.cve_id=c.id
                      ORDER BY (COALESCE(d.status,'')='superseded') ASC, (d.severity IS NULL) ASC, d.current_release DESC
                      LIMIT 1),'')
        ELSE '' END AS csaf_url,
        CASE WHEN c.sources != 'nvd' THEN
            (SELECT d.severity FROM csaf_documents d
             JOIN csaf_document_cves l ON l.doc_id = d.id
             WHERE l.cve_id=c.id AND d.severity IS NOT NULL
               AND (d.status IS NULL OR d.status != 'superseded')
             ORDER BY CASE d.severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 WHEN 'NONE' THEN 1 ELSE 0 END DESC,
                      d.current_release DESC LIMIT 1)
        ELSE NULL END AS csaf_severity,
        CASE WHEN t.completed_at IS NOT NULL THEN 'reviewed'
             WHEN t.disposition = 'verified' THEN 'verified'
             WHEN t.rule_ids IS NOT NULL THEN 'auto_archived' ELSE 'inbox' END AS state,
        CASE WHEN t.completed_at IS NOT NULL AND t.disposition IS NULL THEN 'completed'
             ELSE t.disposition END AS disposition,
        COALESCE(t.notes,'') AS notes,t.completed_at,t.reviewed_modified,t.rule_ids,
        t.reason,t.evaluated_at,
        COALESCE(t.remediation_available,'') AS remediation_available,
        COALESCE(t.remediation_approach,'') AS remediation_approach,
        COALESCE(t.remediation_status,'') AS remediation_status,
        CASE WHEN t.reviewed_modified IS NOT NULL AND c.modified != t.reviewed_modified THEN 1 ELSE 0 END AS changed_since_review
        FROM cves c {join} WHERE {where}
        ORDER BY c.published DESC,c.id DESC LIMIT ? OFFSET ?''',  # noqa: S608
        (*params, min(max(int(limit), 1), 5000), max(int(offset), 0)))


def rules_covering_cves(
    cve_ids: list[str],
    active_rules: list[dict[str, Any]] | None = None,
    monitored: set[str] | None = None,
) -> dict[str, tuple[list[int], str]]:
    """Read-only check of which advisories (e.g. Verified) are now covered by current active rules."""
    if not cve_ids:
        return {}
    covered: dict[str, tuple[list[int], str]] = {}
    placeholders = ','.join('?' for _ in cve_ids)
    with database() as db:
        active = _enabled(db) if active_rules is None else active_rules
        if not active:
            return {}
        monitored_set = _monitored(db) if monitored is None else monitored
        v_aliases = _approved_vendor_aliases(db)
        p_aliases = _approved_product_aliases(db)
        for row in db.execute(
            f'''SELECT c.id, r.raw FROM cves c
                LEFT JOIN advisory_raw r ON r.cve_id=c.id
                WHERE c.id IN ({placeholders})''',  # noqa: S608
            cve_ids,
        ):
            res = _evaluate(db, row['id'], row['raw'], active, monitored_set, v_aliases, p_aliases)
            if res:
                covered[row['id']] = res
    return covered

def advisory_detail(cve_id: str) -> dict[str, Any]:
    data = rows('''SELECT c.id, r.raw FROM cves c
        LEFT JOIN advisory_raw r ON r.cve_id=c.id
        WHERE c.id=?''', (cve_id,))
    if not data:
        raise ValueError('Advisory not found')
    parsed = _load_raw(data[0]['raw'])
    return parsed if isinstance(parsed, dict) else {}


def advisory_products(cve_id: str) -> list[dict[str, Any]]:
    return rows('SELECT vendor,product,source FROM advisory_products WHERE cve_id=? ORDER BY vendor,product', (cve_id,))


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
        v_aliases = _approved_vendor_aliases(db)
        p_aliases = _approved_product_aliases(db)
        for row in db.execute(
                f'''SELECT c.id, r.raw FROM cves c
                    LEFT JOIN advisory_raw r ON r.cve_id=c.id
                    WHERE c.id IN ({placeholders})''', cve_ids):  # noqa: S608
            ident = row['id']
            doc = _load_raw(row['raw'])
            if not isinstance(doc, dict):
                result[ident] = None
                continue
            uncovered = uncovered_products(doc, rules_list_active, monitored_set, v_aliases, p_aliases)
            if 'document' not in doc:
                unmonitored_nvd = nvd_unmonitored_only(doc, monitored_set)
                has_configs = bool(doc.get('configurations'))
                csaf_handled = False
                if (uncovered is None and not has_configs) or (uncovered != [] and unmonitored_nvd is not None):
                    documents = _linked_csaf_documents(db, ident)
                    if documents and any(_csaf_affected_products(d, v_aliases, p_aliases) for d in documents):
                        uncovered = uncovered_csaf_documents(documents, rules_list_active, monitored_set, v_aliases, p_aliases)
                        csaf_handled = True
                if not has_configs and not csaf_handled and doc.get('affected'):
                    uncovered = uncovered_nvd_affected(doc, rules_list_active, monitored_set, v_aliases, p_aliases)
            result[ident] = uncovered
    return result


def csaf_details(cve_id: str) -> list[dict[str, Any]]:
    """Stored CSAF documents linked to an advisory, prioritizing active/affected advisories first."""
    ranked: list[tuple[tuple[int, int, int], int, dict[str, Any]]] = []
    for idx, row in enumerate(rows('''SELECT d.tracking_id,d.cve_ids,r.raw,d.status,d.title,d.publisher,d.initial_release,
            d.current_release,d.severity,d.url,d.synced_at
            FROM csaf_documents d
            JOIN csaf_document_cves l ON l.doc_id = d.id
            LEFT JOIN csaf_document_raw r ON r.doc_id = d.id
            WHERE l.cve_id=? ORDER BY d.current_release DESC''', (cve_id,))):
        parsed = _load_raw(row['raw'])
        document = parsed if isinstance(parsed, dict) else {}
        try:
            linked_cves = json.loads(row['cve_ids'] or '[]')
        except ValueError:
            linked_cves = []
        product_status = csaf.document_product_status(document, cve_id=cve_id)
        has_affected = bool(product_status.get('known_affected') or product_status.get('first_affected'))
        has_active_status = any(
            product_status.get(k)
            for k in ('known_affected', 'first_affected', 'under_investigation', 'fixed', 'first_fixed')
        )
        not_affected_only = bool(product_status.get('known_not_affected')) and not has_active_status
        is_superseded = (row['status'] or '').casefold() == 'superseded'
        per_cve_severity = csaf.document_severity(document, cve_id=cve_id) if document else row['severity']
        entry = {
            'tracking_id': row['tracking_id'], 'status': row['status'], 'title': row['title'],
            'publisher': row['publisher'], 'initial_release': row['initial_release'],
            'current_release': row['current_release'], 'severity': per_cve_severity, 'url': row['url'],
            'synced_at': row['synced_at'], 'cve_ids': linked_cves,
            'not_affected_only': not_affected_only,
            'scores': csaf.document_scores(document, cve_id=cve_id),
            'impact': csaf.document_impact(document, cve_id=cve_id),
            'notes': csaf.document_notes(document, cve_id=cve_id),
            'threats': csaf.document_threats(document, cve_id=cve_id),
            'references': csaf.document_references(document),
            'product_status': product_status,
            'remediations': csaf.document_remediations(document, cve_id=cve_id),
        }
        priority = (1 if is_superseded else 0, 1 if not_affected_only else 0, 0 if has_affected else 1)
        ranked.append((priority, idx, entry))
    ranked.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in ranked]


def csaf_impacts_by_cve(cve_ids: list[str]) -> dict[str, list[dict[str, str]]]:
    """Return deduplicated vendor impact summaries per advisory ID in one batched SQLite query."""
    if not cve_ids:
        return {}
    result: dict[str, list[dict[str, str]]] = {}
    placeholders = ','.join('?' for _ in cve_ids)
    with database() as db:
        for row in db.execute(
                f'''SELECT l.cve_id, d.tracking_id, d.publisher, r.raw
                    FROM csaf_document_cves l
                    JOIN csaf_documents d ON d.id = l.doc_id
                    JOIN csaf_document_raw r ON r.doc_id = d.id
                    WHERE l.cve_id IN ({placeholders})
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
        db.execute(
            '''DELETE FROM triage
               WHERE notes='' AND completed_at IS NULL AND disposition IS NULL AND rule_ids IS NULL
                 AND COALESCE(remediation_available, '') = ''
                 AND COALESCE(remediation_approach, '') = ''
                 AND COALESCE(remediation_status, '') = '' '''
        )
    for table, pk, start_pk in (('advisory_raw', 'cve_id', ''), ('csaf_document_raw', 'doc_id', 0)):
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
        conn.execute('PRAGMA optimize=0x10002')
    finally:
        conn.close()
    _restrict_file(DB_PATH)
    size_after = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    return size_before, size_after


def iter_export_csv(
    search='',
    vendor='',
    product='',
    severity='',
    state='all',
    scope='all',
    source='',
    remediation_available='',
    remediation_approach='',
    remediation_status='',
):
    """Yield CSV chunks in batches so large exports can be streamed without buffering all rows."""
    # Validate filter arguments eagerly before emitting the header row.
    _where(
        search, vendor, product, severity, state, scope, source,
        remediation_available, remediation_approach, remediation_status,
    )
    header_stream = io.StringIO()
    csv.writer(header_stream).writerow((
        'CVE', 'Source', 'Severity', 'Vendor Severity', 'Published', 'Modified', 'Vendor/Product', 'State',
        'Disposition', 'Remediation Available', 'Remediation Approach', 'Remediation Progress',
        'Automatic rule IDs', 'Automatic reason', 'Notes', 'Completed'))
    yield header_stream.getvalue()
    offset = 0
    while True:
        batch = advisories(
            search, vendor, product, severity, state, 5000, offset, scope, source,
            remediation_available, remediation_approach, remediation_status,
        )
        if not batch:
            break
        chunk = io.StringIO()
        writer = csv.writer(chunk)
        for item in batch:
            fields = (
                item['id'], item['sources'], item['severity'], item['csaf_severity'], item['published'],
                item['modified'], item['products'], item['state'], item['disposition'],
                item['remediation_available'], item['remediation_approach'], item['remediation_status'],
                item['rule_ids'], item['reason'], item['notes'], item['completed_at'],
            )
            writer.writerow([_csv_safe(field) for field in fields])
        yield chunk.getvalue()
        offset += len(batch)
        if len(batch) < 5000:
            break


def export_csv(
    search='',
    vendor='',
    product='',
    severity='',
    state='all',
    scope='all',
    source='',
    remediation_available='',
    remediation_approach='',
    remediation_status='',
):
    return ''.join(iter_export_csv(
        search, vendor, product, severity, state, scope, source,
        remediation_available, remediation_approach, remediation_status,
    ))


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
    enrich_cmd = sub.add_parser('enrich')
    enrich_cmd.add_argument('--full', action='store_true', help='Re-run full CNA affectedData backfill from scratch')
    valias_list = sub.add_parser('vendor-aliases')
    valias_list.add_argument('--vendor', default='')
    valias_list.add_argument('--status', choices=['approved', 'suggested', 'rejected'], default='')
    valias_add = sub.add_parser('add-vendor-alias')
    valias_add.add_argument('alias')
    valias_add.add_argument('canonical_vendor')
    valias_add.add_argument('--reason', default='')
    valias_approve = sub.add_parser('approve-vendor-alias')
    valias_approve.add_argument('alias')
    valias_reject = sub.add_parser('reject-vendor-alias')
    valias_reject.add_argument('alias')
    valias_del = sub.add_parser('remove-vendor-alias')
    valias_del.add_argument('alias')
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
    if args.command in ('serve', 'sync', 'enrich'):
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
        existing = next((r for r in rules_list(include_stats=False) if r['id'] == args.id), None)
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
    elif args.command == 'enrich':
        summary = enrich_advisories(full=args.full)
        print(json.dumps(summary, indent=2))
    elif args.command == 'vendor-aliases':
        print(json.dumps(vendor_aliases(args.vendor, args.status), indent=2))
    elif args.command == 'add-vendor-alias':
        reindexed = add_vendor_alias(args.alias, args.canonical_vendor, args.reason)
        print(json.dumps({'ok': True, 'reindexed': reindexed}))
    elif args.command == 'approve-vendor-alias':
        reindexed = set_vendor_alias_status(args.alias, 'approved')
        print(json.dumps({'ok': True, 'reindexed': reindexed}))
    elif args.command == 'reject-vendor-alias':
        reindexed = set_vendor_alias_status(args.alias, 'rejected')
        print(json.dumps({'ok': True, 'reindexed': reindexed}))
    elif args.command == 'remove-vendor-alias':
        reindexed = delete_vendor_alias(args.alias)
        print(json.dumps({'ok': True, 'reindexed': reindexed}))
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
