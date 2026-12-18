"""CSAF provider discovery, fetching, and document parsing (issue #5).

Stdlib only. Discovery is deliberately loose: providers vary in how they publish, so
we probe the mechanisms they actually use and skip anything malformed rather than fail.
"""
import csv
import http.client
import io
import ipaddress
import json
import logging
import re
import socket
import time
import xml.etree.ElementTree as ElementTree
from datetime import UTC, datetime
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

log = logging.getLogger(__name__)

# Cisco's CSAF feed sits behind Akamai, which 403s non-curl User-Agents; send curl's to stay reachable.
_USER_AGENT = 'curl/8.21.0'
MAX_RESPONSE_BYTES = 50 * 1024 * 1024
_TIMESTAMP = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?')
_CVE = re.compile(r'CVE-\d{4}-\d{4,}\Z')
_HEX40 = re.compile(r'[0-9a-fA-F]{40}\Z')
_ATOM = '{http://www.w3.org/2005/Atom}'
_SEVERITY_RANK = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'NONE': 0}


def _check_ip_allowed(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    url: str,
    *,
    host: str,
    allow_private_host: str | None = None,
) -> None:
    """Reject loopback, link-local, unspecified, multicast, and unauthorized private IPs."""
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) consistently on Python 3.11+.
    effective: ipaddress.IPv4Address | ipaddress.IPv6Address = (
        address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address
    )
    if effective.is_loopback or effective.is_link_local or effective.is_unspecified or effective.is_multicast:
        raise ValueError(f'Disallowed IP address in URL: {url}')
    allowed = allow_private_host.lower().rstrip('.') if isinstance(allow_private_host, str) else None
    if (effective.is_private or effective.is_reserved) and host != allowed:
        raise ValueError(f'Private IP address is not allowed: {url}')


def _resolve_host_ips(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve a hostname to distinct IP addresses for SSRF validation."""
    resolved: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for _family, _socktype, _proto, _canonname, sockaddr in socket.getaddrinfo(host, None):
        ip_text = str(sockaddr[0]).split('%', 1)[0]
        addr = ipaddress.ip_address(ip_text)
        if addr not in resolved:
            resolved.append(addr)
    return resolved


def validate_url(url: str, *, allow_private_host: str | None = None, resolve_dns: bool = False) -> str:
    """Ensure a URL uses http(s) and does not target loopback, link-local, or unauthorized private hosts."""
    if not isinstance(url, str):
        raise ValueError('URL must be a string')
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError(f'Unsupported URL scheme or host: {url}')
    host = parsed.hostname.lower().rstrip('.')
    if host in ('localhost', 'localhost.localdomain') or host.endswith('.localhost'):
        raise ValueError(f'Loopback host is not allowed: {url}')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if resolve_dns:
            for resolved_ip in _resolve_host_ips(host):
                _check_ip_allowed(resolved_ip, url, host=host, allow_private_host=allow_private_host)
        return url
    _check_ip_allowed(address, url, host=host, allow_private_host=allow_private_host)
    return url


class _SafeRedirectHandler(HTTPRedirectHandler):
    def __init__(self, allow_private_host: str | None = None) -> None:
        self.allow_private_host = allow_private_host

    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Request | None:
        validate_url(newurl, allow_private_host=self.allow_private_host, resolve_dns=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(
    url: str,
    timeout: int = 45,
    attempts: int = 5,
    max_bytes: int = MAX_RESPONSE_BYTES,
    allow_private_host: str | None = None,
) -> bytes:
    """Fetch one CSAF resource; paced across processes, bounded in size, and retried on transient failures."""
    from fleetcves import _pace  # deferred: fleetcves imports this module
    validate_url(url, allow_private_host=allow_private_host)
    headers = {'User-Agent': _USER_AGENT}
    opener = build_opener(_SafeRedirectHandler(allow_private_host))
    tries = max(1, attempts)
    for attempt in range(tries):
        try:
            validate_url(url, allow_private_host=allow_private_host, resolve_dns=True)
            _pace(1.0)
            with opener.open(Request(url, headers=headers), timeout=timeout) as response:  # noqa: S310 (URL validated above)
                data: bytes = response.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ValueError(f'Response from {url} exceeded {max_bytes} bytes')
                return data
        except HTTPError as exc:
            if exc.code != 429 and exc.code < 500 or attempt == tries - 1:
                raise
            wait = 5 * 2 ** attempt
            try:
                wait = max(wait, min(120, int(exc.headers['Retry-After'])))
            except (KeyError, TypeError, ValueError):
                pass
            exc.close()
        except (OSError, http.client.HTTPException):
            if attempt == tries - 1:
                raise
            wait = 5 * 2 ** attempt
        time.sleep(wait)
    raise RuntimeError(f'Failed to fetch {url}')


def provider_channels(base_url):
    """Feed roots advertised by a provider's metadata, else the base URL itself.

    Probes the CSAF well-known path and a sibling file; a missing or unparseable
    metadata document is not an error, we simply fall back to the configured base URL.
    Advertised distribution channels are authoritative, so the base URL is used only
    as a fallback when metadata declares none.
    """
    roots = []
    # urljoin drops the final path segment unless the base URL ends in a slash.
    base_url = base_url if base_url.endswith('/') else base_url + '/'
    configured_host = urlsplit(base_url).hostname
    validate_url(base_url, allow_private_host=configured_host)
    for path in ('.well-known/csaf/provider-metadata.json', 'provider-metadata.json'):
        target = urljoin(base_url, path)
        try:
            metadata = json.loads(fetch(target, allow_private_host=configured_host))
        except Exception as exc:
            if isinstance(exc, HTTPError):
                exc.close()
            log.debug('CSAF provider metadata %s unavailable: %s', target, exc)
            continue
        if not isinstance(metadata, dict):
            continue
        publisher = metadata.get('publisher')
        if isinstance(publisher, dict) and isinstance(publisher.get('name'), str):
            log.info('CSAF provider %s is %s', base_url, publisher['name'])
        for distribution in metadata.get('distributions') or []:
            if not isinstance(distribution, dict):
                continue
            for key in ('directory_url', 'url'):
                channel = distribution.get(key)
                if not isinstance(channel, str):
                    continue
                try:
                    validate_url(channel, allow_private_host=configured_host)
                except ValueError as exc:
                    log.warning('Skipping disallowed CSAF distribution URL %s: %s', channel, exc)
                    continue
                channel = channel if channel.endswith('/') else channel + '/'
                if channel not in roots:
                    roots.append(channel)
        break
    return roots or [base_url]


def _looks_timestamp(field):
    return bool(_TIMESTAMP.fullmatch(field))


def _looks_path(field):
    # A document path contains a slash or a document extension, and is not a bare sha-1.
    return ('/' in field or field.endswith(('.json', '.csaf'))) and not _HEX40.fullmatch(field)


def parse_changes_csv(text):
    """(timestamp|None, path) entries from a changes.csv index; header rows drop out naturally."""
    entries = []
    for row in csv.reader(io.StringIO(text)):
        timestamp = path = None
        for field in row:
            field = field.strip()
            if not field:
                continue
            if timestamp is None and _looks_timestamp(field):
                timestamp = field
            elif path is None and _looks_path(field):
                path = field
        if path:
            entries.append((timestamp, path))
    return entries


def parse_index_txt(text):
    """(None, path) entries from a plain index.txt listing."""
    return [(None, line.strip()) for line in text.splitlines() if line.strip() and not line.strip().startswith('#')]


def parse_rolie_index(text):
    """(timestamp|None, href) entries from a ROLIE/Atom index feed."""
    try:
        # Python 3.11+ uses Expat >= 2.4.1 with built-in entity expansion limits; payload size is bounded in fetch().
        root = ElementTree.fromstring(text)  # noqa: S314
    except ElementTree.ParseError as exc:
        log.warning('Unparseable ROLIE index: %s', exc)
        return []
    feed_updated = root.findtext(f'{_ATOM}updated') or root.findtext(f'{_ATOM}published')
    entries = []
    for entry in root.iter(f'{_ATOM}entry'):
        updated = entry.findtext(f'{_ATOM}updated') or entry.findtext(f'{_ATOM}published') or feed_updated
        href = None
        for link in entry.findall(f'{_ATOM}link'):
            if link.get('href') and link.get('rel', 'alternate') == 'alternate':
                href = link.get('href')
                break
            if link.get('href') and href is None:
                href = link.get('href')
        if href:
            entries.append(((updated or '').strip() or None, href.strip()))
    return entries


def discover_entries(feed_root, *, allow_private_host=None):
    """Index entries (timestamp, path) for one feed root, preferring the richest index."""
    for name, parser in (('changes.csv', parse_changes_csv), ('index.txt', parse_index_txt), ('index.xml', parse_rolie_index)):
        target = urljoin(feed_root, name)
        try:
            validate_url(target, allow_private_host=allow_private_host)
            text = fetch(target, allow_private_host=allow_private_host).decode('utf-8', 'replace')
        except Exception as exc:
            if isinstance(exc, HTTPError):
                exc.close()
            log.debug('CSAF index %s%s unavailable: %s', feed_root, name, exc)
            continue
        entries = parser(text)
        if entries:
            return entries
    return []


def parse_timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_document(payload):
    """Loosely validate a fetched CSAF document; return the dict or None."""
    try:
        document = json.loads(payload)
    except (ValueError, UnicodeDecodeError) as exc:
        log.warning('Skipping unparseable CSAF document: %s', exc)
        return None
    if not isinstance(document, dict):
        log.warning('Skipping CSAF document that is not a JSON object')
        return None
    container = document.get('document')
    tracking = container.get('tracking') if isinstance(container, dict) else None
    if not isinstance(tracking, dict) or not isinstance(tracking.get('id'), str) or not tracking['id'].strip():
        log.warning('Skipping CSAF document without document.tracking.id')
        return None
    return document


def _text(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def cve_ids(document):
    """CVE IDs referenced by a document, tolerating string, list, and object shapes."""
    found = []
    for vulnerability in document.get('vulnerabilities') or []:
        if not isinstance(vulnerability, dict):
            continue
        candidates = []
        cve = vulnerability.get('cve')
        if isinstance(cve, str):
            candidates.append(cve)
        elif isinstance(cve, list):
            for item in cve:
                if isinstance(item, str):
                    candidates.append(item)
                elif isinstance(item, dict) and isinstance(item.get('cve'), str):
                    candidates.append(item['cve'])
        for ident in vulnerability.get('ids') or []:
            if isinstance(ident, str):
                candidates.append(ident)
            elif isinstance(ident, dict) and isinstance(ident.get('text'), str):
                candidates.append(ident['text'])
        for candidate in candidates:
            candidate = candidate.strip()
            if _CVE.fullmatch(candidate) and candidate not in found:
                found.append(candidate)
    return found


def _score_rank(key, score):
    version = score.get('version')
    text = str(version) if isinstance(version, (str, int, float)) else str(key)
    digits = re.sub(r'[^0-9]', '', text)
    if digits.startswith('4'):
        return (4, 0)
    if digits.startswith('31'):
        return (3, 1)
    if digits.startswith('30') or digits == '3':
        return (3, 0)
    if digits.startswith('2'):
        return (2, 0)
    return (0, 0)


def _severity_from_score(score, rank):
    severity = score.get('baseSeverity')
    if isinstance(severity, str) and severity.strip().upper() in _SEVERITY_RANK:
        return severity.strip().upper()
    base = score.get('baseScore')
    if isinstance(base, (int, float)) and not isinstance(base, bool):
        if rank == (2, 0):
            return 'HIGH' if base >= 7 else 'MEDIUM' if base >= 4 else 'LOW'
        return 'CRITICAL' if base >= 9 else 'HIGH' if base >= 7 else 'MEDIUM' if base >= 4 else 'LOW' if base > 0 else 'NONE'
    return None


def document_severity(document, *, cve_id=None):
    """Worst CVSS severity across matching vulnerabilities, preferring newer CVSS versions per vulnerability."""
    worst = None
    vulns = _matching_vulnerabilities(document, cve_id) if cve_id else _vulnerabilities(document)
    for vulnerability in vulns:
        vuln_best = None
        for score in vulnerability.get('scores') or []:
            if not isinstance(score, dict):
                continue
            for key, value in score.items():
                if not isinstance(value, dict) or not str(key).lower().startswith('cvss'):
                    continue
                if 'baseScore' not in value and 'baseSeverity' not in value:
                    continue
                rank = _score_rank(key, value)
                severity = _severity_from_score(value, rank)
                if severity is None:
                    continue
                if vuln_best is None or (rank, _SEVERITY_RANK[severity]) > (vuln_best[0], vuln_best[1]):
                    vuln_best = (rank, _SEVERITY_RANK[severity], severity)
        if vuln_best and (worst is None or vuln_best[1] > worst[0]):
            worst = (vuln_best[1], vuln_best[2])
    return worst[1] if worst else None


def document_scores(document, *, cve_id=None, product_limit=6) -> list[dict[str, Any]]:
    """Deduplicated CVSS score records from matching vulnerabilities with resolved product names."""
    names = _product_names(document)
    items: list[tuple[tuple[int, int], float, dict[str, Any]]] = []
    seen: set[tuple[str, Any, str | None, str | None]] = set()
    for vulnerability in _matching_vulnerabilities(document, cve_id):
        for score in vulnerability.get('scores') or []:
            if not isinstance(score, dict):
                continue
            raw_pids = score.get('products')
            pids = raw_pids if isinstance(raw_pids, list) else [raw_pids] if isinstance(raw_pids, str) else []
            resolved: list[str] = []
            seen_prods: set[str] = set()
            for pid in pids:
                if not isinstance(pid, (str, int, float)):
                    continue
                label = names.get(str(pid), str(pid))
                if label not in seen_prods:
                    seen_prods.add(label)
                    resolved.append(label)
            for key, value in score.items():
                if not isinstance(value, dict) or not str(key).lower().startswith('cvss'):
                    continue
                if 'baseScore' not in value and 'baseSeverity' not in value:
                    continue
                rank = _score_rank(key, value)
                severity = _severity_from_score(value, rank)
                base_score = value.get('baseScore')
                if isinstance(base_score, bool) or not isinstance(base_score, (int, float)):
                    base_score = None
                version = str(value.get('version') or (f'{rank[0]}.{rank[1]}' if rank[0] else key))
                vector = _text(value.get('vectorString'))
                dedup_key = (version, base_score, severity, vector)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                items.append((
                    rank,
                    float(base_score) if base_score is not None else -1.0,
                    {
                        'version': version,
                        'base_score': base_score,
                        'base_severity': severity,
                        'vector': vector,
                        'products': resolved[:product_limit],
                        'product_count': len(resolved),
                    },
                ))
    items.sort(key=lambda entry: (entry[0], entry[1]), reverse=True)
    return [entry[2] for entry in items]


def document_summary(document):
    """Human-readable summary from document notes (summary > general > details), else ''."""
    container = document.get('document')
    notes = container.get('notes') if isinstance(container, dict) else None
    texts: dict[str, str] = {}
    for note in notes if isinstance(notes, list) else []:
        if isinstance(note, dict) and isinstance(note.get('text'), str):
            texts.setdefault(str(note.get('category', '')).lower(), note['text'])
    for category in ('summary', 'general', 'details'):
        if texts.get(category):
            return texts[category]
    return ''


def document_references(document):
    """Deduplicated http(s) reference URLs from document and vulnerability references."""
    urls, seen = [], set()

    def collect(items):
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and isinstance(item.get('url'), str) and item['url'].startswith(('http://', 'https://')):
                if item['url'] not in seen:
                    seen.add(item['url'])
                    urls.append(item['url'])

    container = document.get('document')
    collect(container.get('references') if isinstance(container, dict) else None)
    for vulnerability in document.get('vulnerabilities') or []:
        if isinstance(vulnerability, dict):
            collect(vulnerability.get('references'))
    return urls


def _vulnerabilities(document):
    return [item for item in document.get('vulnerabilities') or [] if isinstance(item, dict)]


def _matching_vulnerabilities(document, cve_id=None):
    """Vulnerabilities matching cve_id when present, else all vulnerabilities in the document."""
    vulns = _vulnerabilities(document)
    if not cve_id:
        return vulns
    target = str(cve_id).strip().upper()
    matched = [v for v in vulns if target in [cid.upper() for cid in cve_ids({'vulnerabilities': [v]})]]
    return matched or vulns


def _product_names(document) -> dict[str, str]:
    """Map CSAF product_id -> human-readable product name from product_tree."""
    names: dict[str, str] = {}

    def register(node, product_obj=None):
        product = product_obj if isinstance(product_obj, dict) else (
            node.get('product') if isinstance(node.get('product'), dict) else {}
        )
        ident = product.get('product_id') or node.get('product_id')
        name = product.get('name') or node.get('name')
        if isinstance(ident, str) and ident.strip() and isinstance(name, str) and name.strip():
            names.setdefault(ident.strip(), name.strip())

    def visit(nodes, depth=0):
        if depth > 64 or not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            register(node)
            visit(node.get('branches'), depth + 1)

    tree = document.get('product_tree')
    if isinstance(tree, dict):
        visit(tree.get('branches'))
        for full_name in tree.get('full_product_names') or []:
            if isinstance(full_name, dict):
                register(full_name, full_name)
        for rel in tree.get('relationships') or []:
            if isinstance(rel, dict) and isinstance(rel.get('full_product_name'), dict):
                register(rel['full_product_name'], rel['full_product_name'])
    elif isinstance(tree, list):
        visit(tree)
    return names


def _norm_text(text: str) -> str:
    return ' '.join(text.split()).casefold()


def document_notes(document, *, cve_id=None, limit=20) -> list[dict[str, Any]]:
    """Deduplicated document and vulnerability notes for display: category, title, text."""
    items: list[dict[str, Any]] = []
    seen: set[str] = set()

    def collect(raw_notes):
        for note in raw_notes if isinstance(raw_notes, list) else []:
            if not isinstance(note, dict):
                continue
            text = _text(note.get('text'))
            if not text:
                continue
            key = _norm_text(text)
            if key in seen:
                continue
            seen.add(key)
            items.append({
                'category': _text(note.get('category')),
                'title': _text(note.get('title')),
                'text': text,
            })
            if len(items) >= limit:
                return True
        return False

    container = document.get('document')
    if isinstance(container, dict) and collect(container.get('notes')):
        return items
    for vulnerability in _matching_vulnerabilities(document, cve_id):
        if collect(vulnerability.get('notes')):
            return items
    return items


def document_threats(document, *, cve_id=None, limit=20, product_limit=10) -> list[dict[str, Any]]:
    """Deduplicated vulnerability threat/impact statements with resolved product names."""
    names = _product_names(document)
    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for vulnerability in _matching_vulnerabilities(document, cve_id):
        for threat in vulnerability.get('threats') or []:
            if not isinstance(threat, dict):
                continue
            details = _text(threat.get('details'))
            if not details:
                continue
            category = _text(threat.get('category'))
            key = ((category or '').casefold(), _norm_text(details))
            if key in seen:
                continue
            seen.add(key)
            raw_ids = threat.get('product_ids')
            pids = raw_ids if isinstance(raw_ids, list) else [raw_ids] if isinstance(raw_ids, str) else []
            resolved: list[str] = []
            seen_prods: set[str] = set()
            for pid in pids:
                if not isinstance(pid, (str, int, float)):
                    continue
                label = names.get(str(pid), str(pid))
                if label not in seen_prods:
                    seen_prods.add(label)
                    resolved.append(label)
            items.append({
                'category': category,
                'details': details,
                'products': resolved[:product_limit],
                'product_count': len(resolved),
            })
            if len(items) >= limit:
                return items
    return items


def document_impact(document, *, cve_id=None) -> str | None:
    """Primary vendor impact statement from threats (category='impact') or impact notes."""
    for threat in document_threats(document, cve_id=cve_id):
        if (threat.get('category') or '').casefold() == 'impact' and threat.get('details'):
            return str(threat['details'])
    for note in document_notes(document, cve_id=cve_id):
        title = (note.get('title') or '').casefold()
        category = (note.get('category') or '').casefold()
        if (title == 'impact' or category == 'impact') and note.get('text'):
            return str(note['text'])
    return None


def document_product_status(document, limit=10, *, cve_id=None):
    """{status: {count, sample}} across vulnerabilities with resolved product names, truncated for display."""
    names = _product_names(document)
    summary: dict[str, dict[str, Any]] = {}
    for vulnerability in _matching_vulnerabilities(document, cve_id):
        status = vulnerability.get('product_status')
        if not isinstance(status, dict):
            continue
        for key, values in status.items():
            if not isinstance(key, str):
                continue
            items = values if isinstance(values, list) else [values] if isinstance(values, str) else []
            resolved = [names.get(str(item), str(item)) for item in items if isinstance(item, (str, int, float))]
            entry = summary.setdefault(key, {'count': 0, 'sample': []})
            entry['count'] += len(resolved)
            for label in resolved:
                if len(entry['sample']) >= limit:
                    break
                if label not in entry['sample']:
                    entry['sample'].append(label)
    return summary


def document_remediations(document, limit=20, *, cve_id=None):
    """Distinct remediation summaries for display: category, fixed version, details, link."""
    items, seen = [], set()
    for vulnerability in _matching_vulnerabilities(document, cve_id):
        for remediation in vulnerability.get('remediations') or []:
            if not isinstance(remediation, dict):
                continue
            fixed = remediation.get('fixedVersion') or remediation.get('fixedBuild')
            url = remediation.get('url')
            details = _text(remediation.get('details'))
            key = (str(remediation.get('category')), str(fixed), str(url), _norm_text(details) if details else '')
            if key in seen:
                continue
            seen.add(key)
            items.append({
                'category': remediation.get('category') if isinstance(remediation.get('category'), str) else None,
                'fixed_version': fixed if isinstance(fixed, str) else None,
                'details': details,
                'url': url if isinstance(url, str) and url.startswith(('http://', 'https://')) else None,
            })
            if len(items) >= limit:
                return items
    return items


def document_metadata(document):
    """Field mapping onto the advisory model for storage and display."""
    raw_container = document.get('document')
    container: dict[str, Any] = raw_container if isinstance(raw_container, dict) else {}
    raw_tracking = container.get('tracking')
    tracking: dict[str, Any] = raw_tracking if isinstance(raw_tracking, dict) else {}
    raw_publisher = container.get('publisher')
    publisher: dict[str, Any] = raw_publisher if isinstance(raw_publisher, dict) else {}
    return {
        'tracking_id': _text(tracking.get('id')),
        'status': _text(tracking.get('status')),
        'version': _text(tracking.get('version')),
        'title': _text(container.get('title')),
        'publisher': _text(publisher.get('name')),
        'initial_release': _text(tracking.get('initial_release_date')) or _text(tracking.get('current_release_date')),
        'current_release': _text(tracking.get('current_release_date')) or _text(tracking.get('initial_release_date')),
        'severity': document_severity(document),
        'summary': document_summary(document),
        'cve_ids': cve_ids(document),
    }