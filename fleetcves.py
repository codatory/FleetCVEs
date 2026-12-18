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
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPError, Request, urlopen

import csaf
from rules import _branch_contains, _csaf_affected_products, _version, _vulnerable_matches, evaluate, evaluate_csaf

DB_PATH = Path(os.environ.get('FLEETCVES_DB', 'fleetcves.sqlite3'))
NVD_BASE = os.environ.get('NVD_API_BASE', 'https://services.nvd.nist.gov/rest/json').rstrip('/')
log = logging.getLogger(__name__)
_request_lock = threading.Lock()
_sync_lock = threading.Lock()


def now():
    return datetime.now(UTC).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


@contextmanager
def database():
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


def _severity(cve):
    metrics = cve.get('metrics', {})
    return next((value for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2')
                 for entry in metrics.get(key, [])
                 if (value := entry.get('cvssData', {}).get('baseSeverity') or entry.get('baseSeverity'))), None)


def initialize():
    with database() as db:
        db.execute('PRAGMA journal_mode = WAL')
        db.execute('PRAGMA synchronous = NORMAL')
        db.execute('CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        db.execute('''CREATE TABLE IF NOT EXISTS cves (
            id TEXT PRIMARY KEY, description TEXT NOT NULL, severity TEXT,
            published TEXT, modified TEXT, raw TEXT, products TEXT NOT NULL DEFAULT '')''')
        columns = {row['name'] for row in db.execute('PRAGMA table_info(cves)')}
        if 'raw' not in columns:
            db.execute('ALTER TABLE cves ADD COLUMN raw TEXT')
        if 'products' not in columns:
            db.execute("ALTER TABLE cves ADD COLUMN products TEXT NOT NULL DEFAULT ''")
        if 'sources' not in columns:
            db.execute("ALTER TABLE cves ADD COLUMN sources TEXT NOT NULL DEFAULT 'nvd'")
        db.execute('CREATE TABLE IF NOT EXISTS coverage (vendor TEXT PRIMARY KEY COLLATE NOCASE)')
        db.execute('''CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('exclude','baseline')),
            vendor TEXT NOT NULL, product TEXT NOT NULL, branch TEXT,
            minimum_version TEXT, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)''')
        db.execute('''CREATE TABLE IF NOT EXISTS advisory_products (
            cve_id TEXT NOT NULL REFERENCES cves(id), vendor TEXT NOT NULL COLLATE NOCASE,
            product TEXT NOT NULL COLLATE NOCASE, PRIMARY KEY(cve_id,vendor,product))''')
        db.execute('CREATE INDEX IF NOT EXISTS advisory_products_vendor ON advisory_products(vendor,product,cve_id)')
        db.execute('CREATE INDEX IF NOT EXISTS cves_published ON cves(published DESC,id DESC)')
        if not db.execute("SELECT 1 FROM metadata WHERE key='cvss_v2_severity_v1'").fetchone():
            for record in db.execute('SELECT id,raw FROM cves WHERE severity IS NULL AND raw IS NOT NULL'):
                severity = _severity(json.loads(record['raw']))
                if severity:
                    db.execute('UPDATE cves SET severity=? WHERE id=?', (severity, record['id']))
            db.execute("INSERT INTO metadata VALUES ('cvss_v2_severity_v1','1')")
        if not db.execute("SELECT 1 FROM metadata WHERE key='advisory_products_v1'").fetchone():
            for record in db.execute('SELECT id,raw FROM cves WHERE raw IS NOT NULL'):
                matches = _matches(json.loads(record['raw']))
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
        db.execute('''CREATE TABLE IF NOT EXISTS csaf_providers (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL UNIQUE,
            enabled INTEGER NOT NULL DEFAULT 1, poll_interval INTEGER NOT NULL DEFAULT 21600,
            last_sync_at TEXT, last_error TEXT, checkpoint TEXT)''')
        db.execute('''CREATE TABLE IF NOT EXISTS csaf_documents (
            tracking_id TEXT PRIMARY KEY, provider_id INTEGER REFERENCES csaf_providers(id),
            cve_id TEXT REFERENCES cves(id), cve_ids TEXT NOT NULL DEFAULT '[]', raw TEXT,
            status TEXT, title TEXT, publisher TEXT, initial_release TEXT, current_release TEXT,
            severity TEXT, url TEXT, synced_at TEXT)''')
        db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_cve ON csaf_documents(cve_id)')
        db.execute('''CREATE TABLE IF NOT EXISTS csaf_document_cves (
            tracking_id TEXT NOT NULL REFERENCES csaf_documents(tracking_id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
            PRIMARY KEY(tracking_id, cve_id))''')
        db.execute('CREATE INDEX IF NOT EXISTS csaf_document_cves_cve ON csaf_document_cves(cve_id)')
        db.execute('''INSERT OR IGNORE INTO csaf_document_cves(tracking_id, cve_id)
            SELECT tracking_id, cve_id FROM csaf_documents
            WHERE cve_id IS NOT NULL AND EXISTS (SELECT 1 FROM cves WHERE id = csaf_documents.cve_id)''')
        # Older databases placed user statuses on CPE/CVE edges. Copy them once onto
        # the durable advisory, without deleting the original tables or asserting a patch.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='findings'").fetchone():
            db.execute('''INSERT OR IGNORE INTO triage(cve_id,notes)
                SELECT cve_id, group_concat(cpe_name || ': ' || status, '; ')
                FROM findings WHERE status IS NOT NULL GROUP BY cve_id''')


def rows(sql, params=()):
    with database() as db:
        return [dict(row) for row in db.execute(sql, params)]


def _pace(interval):
    """Pace NVD calls across processes; a wall-clock timestamp beside the DB outlives any single run."""
    path = DB_PATH.parent / f'{DB_PATH.name}.throttle'
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'a+') as handle:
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


def _enabled(db):
    return [dict(row) for row in db.execute('SELECT * FROM rules WHERE enabled=1 ORDER BY id')]


def _evaluate(db, ident, raw, rules):
    """Dispatch automatic filing on the stored record's shape.

    CSAF records use the CSAF engine. NVD configurations remain authoritative for
    merged records; only an NVD record without configurations falls back to linked
    CSAF evidence, and then only when every non-superseded document agrees.
    """
    document = json.loads(raw) if raw else None
    if isinstance(document, dict) and 'document' in document:
        return evaluate_csaf(document, rules)
    if not isinstance(document, dict):
        return None
    result = evaluate(document, rules)
    if result is None and not document.get('configurations'):
        documents = []
        for (doc_raw,) in db.execute(
                '''SELECT d.raw FROM csaf_documents d
                   JOIN csaf_document_cves l ON l.tracking_id = d.tracking_id
                   WHERE l.cve_id=? AND d.raw IS NOT NULL AND (d.status IS NULL OR d.status != 'superseded')''',
                (ident,)):
            try:
                documents.append(json.loads(doc_raw))
            except ValueError:
                continue
        results = [evaluate_csaf(item, rules) for item in documents]
        if results and all(item is not None for item in results):
            ids = sorted({rule_id for item in results for rule_id in item[0]})
            reason = '; '.join(dict.fromkeys(part for item in results for part in item[1].split('; ')))
            return ids, reason
    return result


def _decision(db, ident, raw, rules):
    record = db.execute('SELECT completed_at,disposition FROM triage WHERE cve_id=?', (ident,)).fetchone()
    if record and (record['completed_at'] or record['disposition'] == 'verified'):
        return
    result = _evaluate(db, ident, raw, rules)
    ids, reason = result if result else (None, None)
    db.execute('''INSERT INTO triage(cve_id,rule_ids,reason,evaluated_at) VALUES (?,?,?,?)
        ON CONFLICT(cve_id) DO UPDATE SET rule_ids=excluded.rule_ids,
        reason=excluded.reason,evaluated_at=excluded.evaluated_at''',
        (ident, json.dumps(ids) if ids else None, reason, now()))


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
            params = {'resultsPerPage': 2000}
            if start:
                params.update(lastModStartDate=start.isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
                              lastModEndDate=window_end.isoformat(timespec='milliseconds').replace('+00:00', 'Z'))
            index = int(rows("SELECT value FROM metadata WHERE key='advisory_page_index'")[0]['value']) if not start and crawl else 0
            log.info('NVD %s: starting at offset %s', f'{start.isoformat()} through {window_end.isoformat()}' if start else 'initial crawl', index)
            while True:
                data = request('cves/2.0', {**params, 'startIndex': index})
                items = data.get('vulnerabilities') or []
                count = data.get('totalResults', 0)
                if not items and index < count:
                    raise ValueError('NVD returned an incomplete advisory page')
                with database() as db:
                    active = _enabled(db)
                    for item in items:
                        cve = item.get('cve') or {}
                        ident = cve.get('id')
                        if not ident:
                            continue
                        raw = json.dumps(cve, separators=(',', ':'), sort_keys=True)
                        severity = _severity(cve)
                        description = next((d['value'] for d in cve.get('descriptions', []) if d.get('lang') == 'en'), '')
                        old = db.execute('SELECT raw FROM cves WHERE id=?', (ident,)).fetchone()
                        if old and old['raw'] == raw:
                            continue
                        matches = _matches(cve)
                        db.execute('''INSERT INTO cves(id,description,severity,published,modified,raw,products)
                            VALUES (?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                            description=excluded.description,severity=excluded.severity,
                            published=excluded.published,modified=excluded.modified,
                            raw=excluded.raw,products=excluded.products,
                            sources=CASE WHEN cves.sources='csaf' THEN 'nvd,csaf' ELSE cves.sources END''',
                            (ident, description, severity, cve.get('published'), cve.get('lastModified'), raw,
                             ', '.join(f'{v}/{p}' for v, p in matches)))
                        db.execute('DELETE FROM advisory_products WHERE cve_id=?', (ident,))
                        db.executemany('INSERT OR IGNORE INTO advisory_products VALUES (?,?,?)', ((ident, v, p) for v, p in matches))
                        _reindex_csaf_products(db, ident)
                        _decision(db, ident, raw, active)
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
                checkpoint = crawl_started if not start else window_end.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
                db.execute("INSERT INTO metadata VALUES ('advisory_cursor', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (checkpoint,))
                if not start:
                    db.execute("DELETE FROM metadata WHERE key IN ('advisory_page_index', 'advisory_crawl_started')")
            log.info('NVD checkpoint %s (%s processed this run)', checkpoint, total)
            if not start:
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


def _reindex_csaf_products(db, ident):
    """Keep vendor/product pairs contributed by linked CSAF documents after an NVD reindex."""
    if not db.execute('SELECT 1 FROM csaf_document_cves WHERE cve_id=? LIMIT 1', (ident,)).fetchone():
        return
    for (raw,) in db.execute(
            '''SELECT d.raw FROM csaf_documents d
               JOIN csaf_document_cves l ON l.tracking_id = d.tracking_id
               WHERE l.cve_id=? AND d.raw IS NOT NULL''', (ident,)):
        try:
            document = json.loads(raw)
        except ValueError:
            continue
        pairs = _csaf_pairs(document)
        if pairs:
            db.executemany('INSERT OR IGNORE INTO advisory_products VALUES (?,?,?)', ((ident, v, p) for v, p in pairs))
    _refresh_products_text(db, ident)


def _reindex_advisory_products(db, ident):
    """Rebuild advisory_products from canonical NVD raw (if present) plus all linked CSAF docs."""
    row = db.execute('SELECT raw, sources FROM cves WHERE id=?', (ident,)).fetchone()
    if not row:
        return
    db.execute('DELETE FROM advisory_products WHERE cve_id=?', (ident,))
    if 'nvd' in (row['sources'] or '') and row['raw']:
        try:
            nvd_pairs = _matches(json.loads(row['raw']))
        except ValueError:
            nvd_pairs = []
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


def ingest_csaf_document(document, provider, url):
    """Store one CSAF document under the issue #5 merge rule; True when something changed.

    A document whose CVE(s) already exist in NVD attaches to each matching NVD record as
    enrichment (NVD stays canonical). A vendor-only document gets its own record keyed by
    tracking ID until a referenced CVE appears in NVD, when reconciliation merges the two.
    """
    metadata = csaf.document_metadata(document)
    ident = metadata['tracking_id']
    raw = json.dumps(document, separators=(',', ':'), sort_keys=True)
    with database() as db:
        active = _enabled(db)
        stored = db.execute('SELECT raw FROM csaf_documents WHERE tracking_id=?', (ident,)).fetchone()
        if stored and stored['raw'] == raw:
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
                 metadata['initial_release'], metadata['current_release'], raw, ''))
        db.execute('''INSERT INTO csaf_documents(tracking_id,provider_id,cve_id,cve_ids,raw,status,title,publisher,
                initial_release,current_release,severity,url,synced_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(tracking_id) DO UPDATE SET provider_id=excluded.provider_id,cve_id=excluded.cve_id,
            cve_ids=excluded.cve_ids,raw=excluded.raw,status=excluded.status,title=excluded.title,
            publisher=excluded.publisher,initial_release=excluded.initial_release,current_release=excluded.current_release,
            severity=excluded.severity,url=excluded.url,synced_at=excluded.synced_at''',
            (ident, provider['id'], primary_owner, json.dumps(metadata['cve_ids']), raw, metadata['status'],
             metadata['title'], metadata['publisher'] or provider['name'], metadata['initial_release'],
             metadata['current_release'], metadata['severity'], url, now()))
        previous_links = [row['cve_id'] for row in db.execute(
            'SELECT cve_id FROM csaf_document_cves WHERE tracking_id=?', (ident,))]
        db.execute('DELETE FROM csaf_document_cves WHERE tracking_id=?', (ident,))
        if cve_matches:
            for cve_id in cve_matches:
                db.execute("UPDATE cves SET sources='nvd,csaf' WHERE id=? AND sources='nvd'", (cve_id,))
                db.execute('INSERT OR IGNORE INTO csaf_document_cves(tracking_id, cve_id) VALUES (?, ?)',
                           (ident, cve_id))
            # If this document previously had a CSAF-only tracking-ID row, merge its manual work and remove it.
            if ident not in cve_matches and db.execute(
                    "SELECT 1 FROM cves WHERE id=? AND sources='csaf'", (ident,)).fetchone():
                _retire_csaf_only_record(db, ident, cve_matches, active)
            affected = sorted(set(cve_matches) | {cid for cid in previous_links if cid != ident})
            for cve_id in affected:
                row = db.execute('SELECT raw FROM cves WHERE id=?', (cve_id,)).fetchone()
                if not row:
                    continue
                _reindex_advisory_products(db, cve_id)
                _decision(db, cve_id, row['raw'], active)
        else:
            db.execute('INSERT OR IGNORE INTO csaf_document_cves(tracking_id, cve_id) VALUES (?, ?)', (ident, ident))
            pairs = _csaf_pairs(document)
            db.execute('DELETE FROM advisory_products WHERE cve_id=?', (ident,))
            db.executemany('INSERT OR IGNORE INTO advisory_products VALUES (?,?,?)', ((ident, v, p) for v, p in pairs))
            _refresh_products_text(db, ident)
            _decision(db, ident, db.execute('SELECT raw FROM cves WHERE id=?', (ident,)).fetchone()['raw'], active)
        return True


def sync_csaf_provider(provider, on_progress=None):
    """Sync one CSAF provider: discover indexes, fetch changed documents, ingest.

    Returns (fetched, ingested, failed); provider bookkeeping is always written.
    Raises ValueError when no usable index exists at the configured base URL.
    """
    with _sync_lock:
        base_url = provider['base_url']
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
        for feed_root in csaf.provider_channels(base_url):
            entries = csaf.discover_entries(feed_root, allow_private_host=configured_host)
            if not entries:
                continue
            indexed = True
            for timestamp, path in entries:
                parsed = csaf.parse_timestamp(timestamp)
                if parsed and (max_seen is None or parsed > max_seen):
                    max_seen = parsed
                if cutoff is None or parsed is None or parsed > cutoff:
                    url = urljoin(feed_root, path)
                    fetched += 1
                    try:
                        csaf.validate_url(url, allow_private_host=configured_host)
                        document = csaf.parse_document(csaf.fetch(url, allow_private_host=configured_host))
                        if document is None:
                            failed += 1
                            continue
                        if ingest_csaf_document(document, provider, url):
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
                        on_progress(fetched, ingested)
        if not indexed:
            message = f'No usable CSAF index (changes.csv, index.txt, or index.xml) at {base_url}'
            with database() as db:
                db.execute('UPDATE csaf_providers SET last_sync_at=?, last_error=? WHERE id=?',
                           (now(), message, provider['id']))
            raise ValueError(message)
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


def reconcile_csaf():
    """Link CSAF documents to matching NVD CVEs and retire superseded CSAF-only tracking records."""
    merged = 0
    with database() as db:
        active = _enabled(db)
        pending = db.execute('''SELECT d.tracking_id, d.cve_id AS owner, j.value AS cve
            FROM csaf_documents d, json_each(d.cve_ids) j
            JOIN cves target ON target.id = j.value AND target.sources LIKE '%nvd%'
            WHERE NOT EXISTS (
                SELECT 1 FROM csaf_document_cves l
                WHERE l.tracking_id = d.tracking_id AND l.cve_id = j.value
            )''').fetchall()
        by_owner = {}
        touched_cves = set()
        for row in pending:
            tracking_id, owner, cve = row['tracking_id'], row['owner'], row['cve']
            db.execute('INSERT OR IGNORE INTO csaf_document_cves(tracking_id, cve_id) VALUES (?, ?)',
                       (tracking_id, cve))
            db.execute("UPDATE cves SET sources='nvd,csaf' WHERE id=? AND sources='nvd'", (cve,))
            if owner and owner != cve:
                by_owner.setdefault(owner, []).append(cve)
                owner_row = db.execute('SELECT sources FROM cves WHERE id=?', (owner,)).fetchone()
                if owner_row and owner_row['sources'] == 'csaf':
                    db.execute('UPDATE csaf_documents SET cve_id=? WHERE tracking_id=?', (cve, tracking_id))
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
                _decision(db, cve, row['raw'], active)
    if merged:
        log.info('CSAF reconciliation linked %s document/CVE pair(s) into NVD advisories', merged)
    return merged


def sync_all(force=False, on_progress=None):
    """Sync NVD and due CSAF providers, isolating each source's failures (issue #5)."""
    results = []
    try:
        count = sync_advisories(on_progress)
        reconcile_csaf()
        results.append({'source': 'nvd', 'count': count, 'failed': 0, 'error': None})
    except Exception as exc:
        log.exception('NVD sync failed')
        results.append({'source': 'nvd', 'count': 0, 'failed': 0, 'error': str(exc)})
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


def coverage():
    return rows('SELECT vendor FROM coverage ORDER BY vendor COLLATE NOCASE')


def add_coverage(vendor):
    vendor = vendor.strip()
    if not vendor:
        raise ValueError('Vendor is required')
    with database() as db:
        db.execute('INSERT OR IGNORE INTO coverage VALUES (?)', (vendor,))


def remove_coverage(vendor):
    with database() as db:
        db.execute('DELETE FROM coverage WHERE vendor=?', (vendor,))


def rules_list():
    return rows('''SELECT r.*, (SELECT COUNT(*) FROM triage t WHERE t.rule_ids IS NOT NULL
        AND EXISTS (SELECT 1 FROM json_each(t.rule_ids) WHERE value=r.id)) AS archived_count,
        (SELECT COUNT(*) FROM advisory_products ap WHERE ap.vendor=r.vendor AND ap.product=r.product) AS product_count
        FROM rules r ORDER BY r.id''')


def reevaluate(db, vendor, product):
    active = _enabled(db)
    for row in db.execute('''SELECT c.id,c.raw FROM advisory_products ap
                             JOIN cves c ON c.id=ap.cve_id
                             LEFT JOIN triage t ON t.cve_id=c.id
                             WHERE ap.vendor=? AND ap.product=?
                             AND t.completed_at IS NULL AND t.disposition IS NULL''', (vendor, product)):
        _decision(db, row['id'], row['raw'], active)


def add_rule(kind, vendor, product, branch='', minimum_version='', reason=''):
    vendor, product, branch, minimum_version, reason = (s.strip() for s in (vendor, product, branch, minimum_version, reason))
    parsed_min = _version(minimum_version) if minimum_version else None
    if (kind not in ('exclude', 'baseline', 'older') or not vendor or not product
            or (kind == 'baseline' and (_version(branch) is None or parsed_min is None or not _branch_contains(parsed_min, branch)))
            or (kind == 'exclude' and (branch or minimum_version))
            or (kind == 'older' and (branch or parsed_min is None))):
        raise ValueError('Specify a vendor/product and, for baselines or older versions, valid numeric version fields')
    if kind in ('exclude', 'older') and not reason:
        raise ValueError('Exclusion requires a reason')
    with database() as db:
        ident = db.execute('INSERT INTO rules(kind,vendor,product,branch,minimum_version,reason) VALUES (?,?,?,?,?,?)',
                           ('exclude' if kind == 'older' else kind, vendor, product, branch or None, minimum_version or None, reason)).lastrowid
        reevaluate(db, vendor, product)
        return ident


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


def set_notes(cve_id, notes):
    with database() as db:
        if not db.execute('SELECT 1 FROM cves WHERE id=?', (cve_id,)).fetchone():
            raise ValueError('Advisory not found')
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
    params = []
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
        clause.append('EXISTS (SELECT 1 FROM advisory_products ap WHERE ' + ' AND '.join(terms) + ')')
    if severity:
        clause.append('c.severity=?')
        params.append(severity)
    if source:
        if source not in ('nvd', 'csaf'):
            raise ValueError('Unknown source')
        clause.append('c.sources LIKE ?')
        params.append(f'%{source}%')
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
    if scopes[scope]:
        clause.append(scopes[scope])
    return ' AND '.join(clause), params


def advisory_count(search='', vendor='', product='', severity='', state='inbox', scope='all', source=''):
    where, params = _where(search, vendor, product, severity, state, scope, source)
    return rows(f'SELECT COUNT(*) AS total FROM cves c LEFT JOIN triage t ON t.cve_id=c.id WHERE {where}', params)[0]['total']  # noqa: S608


def advisories(search='', vendor='', product='', severity='', state='inbox', limit=50, offset=0, scope='all', source=''):
    where, params = _where(search, vendor, product, severity, state, scope, source)
    return rows(f'''SELECT c.id,c.description,c.severity,c.published,c.modified,c.products,c.sources,
        COALESCE((SELECT d.url FROM csaf_documents d
                  JOIN csaf_document_cves l ON l.tracking_id = d.tracking_id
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

def advisory_detail(cve_id):
    data = rows('SELECT raw FROM cves WHERE id=?', (cve_id,))
    if not data:
        raise ValueError('Advisory not found')
    return json.loads(data[0]['raw']) if data[0]['raw'] else {}

def advisory_products(cve_id):
    return rows('SELECT vendor,product FROM advisory_products WHERE cve_id=? ORDER BY vendor,product', (cve_id,))


def csaf_details(cve_id):
    """Stored CSAF documents linked to an advisory, with display mappings for the detail view."""
    documents = []
    for row in rows('''SELECT d.tracking_id,d.cve_ids,d.raw,d.status,d.title,d.publisher,d.initial_release,
            d.current_release,d.severity,d.url,d.synced_at
            FROM csaf_documents d
            JOIN csaf_document_cves l ON l.tracking_id = d.tracking_id
            WHERE l.cve_id=? ORDER BY d.current_release DESC''', (cve_id,)):
        try:
            document = json.loads(row['raw']) if row['raw'] else {}
        except ValueError:
            document = {}
        try:
            linked_cves = json.loads(row['cve_ids'] or '[]')
        except ValueError:
            linked_cves = []
        documents.append({
            'tracking_id': row['tracking_id'], 'status': row['status'], 'title': row['title'],
            'publisher': row['publisher'], 'initial_release': row['initial_release'],
            'current_release': row['current_release'], 'severity': row['severity'], 'url': row['url'],
            'synced_at': row['synced_at'], 'cve_ids': linked_cves,
            'references': csaf.document_references(document),
            'product_status': csaf.document_product_status(document),
            'remediations': csaf.document_remediations(document),
        })
    return documents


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
    sub.add_parser('rules')
    rule = sub.add_parser('add-rule')
    rule.add_argument('kind', choices=['exclude', 'baseline', 'older'])
    rule.add_argument('vendor')
    rule.add_argument('product')
    rule.add_argument('--branch', default='')
    rule.add_argument('--minimum-version', default='')
    rule.add_argument('--reason', default='')
    disable = sub.add_parser('disable-rule')
    disable.add_argument('id', type=int)
    remove = sub.add_parser('delete-rule')
    remove.add_argument('id', type=int)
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
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s %(levelname)s %(name)s: %(message)s',
            handlers=[
                logging.StreamHandler(),
                RotatingFileHandler(str(DB_PATH) + '.log', maxBytes=10 * 1024 * 1024, backupCount=5),
            ],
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
    elif args.command == 'rules':
        print(json.dumps(rules_list(), indent=2))
    elif args.command == 'add-rule':
        print(add_rule(args.kind, args.vendor, args.product, args.branch, args.minimum_version, args.reason))
    elif args.command == 'disable-rule':
        set_rule_enabled(args.id, False)
    elif args.command == 'delete-rule':
        delete_rule(args.id)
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
