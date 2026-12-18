"""NiceGUI advisory inbox and localhost JSON API for FleetCVEs."""
import asyncio
import json
import logging
import os
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from nicegui import app, ui
from pydantic import BaseModel

import fleetcves as store
import rules as rules_engine

log = logging.getLogger(__name__)
sync_state = 'Waiting for sync'
enrich_state = ''
_sync_task: asyncio.Task[None] | None = None
_sync_worker_task: asyncio.Task[None] | None = None
_enrich_task: asyncio.Task[None] | None = None
_force_resync_pending = False
sync_generation = 0
_LOCAL_HOSTS = {'127.0.0.1', 'localhost', '::1'}
_MAX_NODE_DEPTH = 64


def _host_without_port(host_header: str | None) -> str:
    if not host_header:
        return ''
    host = host_header.strip().lower()
    if host.startswith('['):
        end = host.find(']')
        return host[1:end] if end != -1 else ''
    return host.split(':', 1)[0]


@app.middleware('http')
async def local_origin_guard(request: Request, call_next):
    """Reject DNS-rebinding Host headers and cross-site browser CSRF requests."""
    host = _host_without_port(request.headers.get('host'))
    if host not in _LOCAL_HOSTS:
        return JSONResponse({'detail': 'Forbidden host'}, status_code=403)
    if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
        if request.headers.get('sec-fetch-site') == 'cross-site':
            return JSONResponse({'detail': 'Cross-site request forbidden'}, status_code=403)
        origin = request.headers.get('origin')
        if origin:
            origin_host = (urlsplit(origin).hostname or '').lower()
            if origin_host not in _LOCAL_HOSTS:
                return JSONResponse({'detail': 'Cross-origin request forbidden'}, status_code=403)
    return await call_next(request)


class Enabled(BaseModel):
    enabled: bool


class Coverage(BaseModel):
    vendor: str


class Rule(BaseModel):
    name: str = ''
    kind: str
    vendor: str
    product: str | list[str]
    branch: str = ''
    minimum_version: str = ''
    reason: str = ''


class RuleProducts(BaseModel):
    products: list[str]


class Notes(BaseModel):
    notes: str


class Disposition(BaseModel):
    disposition: str | None


class CsafProvider(BaseModel):
    base_url: str
    name: str = ''
    poll_interval: int = 21600


class VendorAliasCreate(BaseModel):
    alias: str
    canonical_vendor: str
    reason: str = ''


class ProductAliasCreate(BaseModel):
    vendor: str
    alias_product: str
    canonical_product: str
    reason: str = ''


class AliasStatusUpdate(BaseModel):
    status: str


def apply(fn, *args):
    try:
        return fn(*args)
    except ValueError as exc:
        message = str(exc)
        lowered = message.lower()
        status = 404 if 'not found' in lowered else 409 if 'already configured' in lowered else 400
        raise HTTPException(status_code=status, detail=message) from exc


@app.get('/api/advisories')
def api_advisories(search: str = '', vendor: str = '', product: str = '', severity: str = '', state: str = 'inbox', limit: int = 50, offset: int = 0, scope: str = 'all', source: str = ''):
    return apply(store.advisories, search, vendor, product, severity, state, limit, offset, scope, source)


@app.get('/api/advisories/count')
def api_advisory_count(search: str = '', vendor: str = '', product: str = '', severity: str = '', state: str = 'inbox', scope: str = 'all', source: str = ''):
    return {'total': apply(store.advisory_count, search, vendor, product, severity, state, scope, source)}

@app.get('/api/advisories/{cve_id}')
def api_advisory_detail(cve_id: str):
    return apply(store.advisory_detail, cve_id)


@app.get('/api/advisories/{cve_id}/csaf')
def api_advisory_csaf(cve_id: str):
    return store.csaf_details(cve_id)


@app.put('/api/advisories/{cve_id}/notes')
def api_notes(cve_id: str, data: Notes):
    apply(store.set_notes, cve_id, data.notes)
    return {'ok': True}


@app.put('/api/advisories/{cve_id}/disposition')
def api_disposition(cve_id: str, data: Disposition):
    apply(store.set_disposition, cve_id, data.disposition)
    return {'ok': True}


@app.get('/api/coverage')
def api_coverage():
    return store.coverage()


@app.post('/api/coverage', status_code=201)
def api_add_coverage(data: Coverage):
    apply(store.add_coverage, data.vendor)
    return {'ok': True}


@app.delete('/api/coverage/{vendor:path}')
def api_remove_coverage(vendor: str):
    apply(store.remove_coverage, vendor)
    return {'ok': True}


@app.get('/api/vendor-aliases')
def api_vendor_aliases(vendor: str = '', status: str = ''):
    return apply(store.vendor_aliases, vendor, status)


@app.post('/api/vendor-aliases', status_code=201)
def api_add_vendor_alias(data: VendorAliasCreate):
    reindexed = apply(store.add_vendor_alias, data.alias, data.canonical_vendor, data.reason)
    return {'ok': True, 'reindexed': reindexed}


@app.put('/api/vendor-aliases/{alias:path}/status')
def api_vendor_alias_status(alias: str, data: AliasStatusUpdate):
    reindexed = apply(store.set_vendor_alias_status, alias, data.status)
    return {'ok': True, 'reindexed': reindexed}


@app.delete('/api/vendor-aliases/{alias:path}')
def api_delete_vendor_alias(alias: str):
    reindexed = apply(store.delete_vendor_alias, alias)
    return {'ok': True, 'reindexed': reindexed}


@app.get('/api/product-aliases')
def api_product_aliases(vendor: str = '', status: str = ''):
    return apply(store.product_aliases, vendor, status)


@app.post('/api/product-aliases', status_code=201)
def api_add_product_alias(data: ProductAliasCreate):
    reindexed = apply(store.add_product_alias, data.vendor, data.alias_product, data.canonical_product, data.reason)
    return {'ok': True, 'reindexed': reindexed}


@app.put('/api/product-aliases/{vendor}/{alias_product:path}/status')
def api_product_alias_status(vendor: str, alias_product: str, data: AliasStatusUpdate):
    reindexed = apply(store.set_product_alias_status, vendor, alias_product, data.status)
    return {'ok': True, 'reindexed': reindexed}


@app.delete('/api/product-aliases/{vendor}/{alias_product:path}')
def api_delete_product_alias(vendor: str, alias_product: str):
    reindexed = apply(store.delete_product_alias, vendor, alias_product)
    return {'ok': True, 'reindexed': reindexed}


@app.get('/api/rules')
def api_rules():
    return store.rules_list()


@app.post('/api/rules', status_code=201)
def api_add_rule(data: Rule):
    return {'id': apply(store.add_rule, data.kind, data.vendor, data.product, data.branch, data.minimum_version, data.reason, data.name)}


@app.put('/api/rules/{rule_id}')
def api_update_rule(rule_id: int, data: Rule):
    apply(store.update_rule, rule_id, data.kind, data.vendor, data.product, data.branch, data.minimum_version, data.reason, data.name)
    return {'ok': True}


@app.post('/api/rules/{rule_id}/products')
def api_add_rule_products(rule_id: int, data: RuleProducts):
    return {'products': apply(store.add_products_to_rule, rule_id, data.products)}


@app.get('/api/vendors/{vendor:path}/products')
def api_vendor_products(vendor: str):
    return store.vendor_products(vendor)


@app.put('/api/rules/{rule_id}/enabled')
def api_rule_enabled(rule_id: int, data: Enabled):
    apply(store.set_rule_enabled, rule_id, data.enabled)
    return {'ok': True}


@app.delete('/api/rules/{rule_id}')
def api_delete_rule(rule_id: int):
    apply(store.delete_rule, rule_id)
    return {'ok': True}


@app.get('/api/csaf-providers')
def api_csaf_providers():
    return store.csaf_providers()


@app.post('/api/csaf-providers', status_code=201)
def api_add_csaf_provider(data: CsafProvider):
    apply(store.add_csaf_provider, data.base_url, data.name, data.poll_interval)
    return {'ok': True}


@app.put('/api/csaf-providers/{ident}/enabled')
def api_csaf_provider_enabled(ident: int, data: Enabled):
    apply(store.set_csaf_provider_enabled, ident, data.enabled)
    return {'ok': True}


@app.delete('/api/csaf-providers/{ident}')
def api_remove_csaf_provider(ident: int):
    apply(store.remove_csaf_provider, ident)
    return {'ok': True}


@app.get('/api/export')
@app.get('/api/export.csv')
def api_export_csv(search: str = '', vendor: str = '', product: str = '', severity: str = '', state: str = 'all', scope: str = 'all', source: str = ''):
    # Validate filter arguments eagerly before streaming headers.
    apply(store._where, search, vendor, product, severity, state, scope, source)
    return StreamingResponse(
        store.iter_export_csv(search, vendor, product, severity, state, scope, source),
        media_type='text/csv; charset=utf-8',
        headers={'Content-Disposition': 'attachment; filename="advisories.csv"'},
    )


async def run_sync(force: bool = False) -> None:
    global sync_state, _sync_task, _force_resync_pending
    if _sync_task and not _sync_task.done():
        if force:
            _force_resync_pending = True
        return

    def progress(*args):
        global sync_state
        if args and args[0] == 'csaf':
            _, name, fetched, total, ingested, failed = args
            if total is None:
                sync_state = f'Syncing CSAF ({name}) · discovering index…'
            else:
                suffix = f' · {failed:,} failed' if failed else ''
                sync_state = f'Syncing CSAF ({name}) · {fetched:,}/{total:,} fetched · {ingested:,} new or updated{suffix}'
        elif len(args) >= 3:
            total, index, count = args[:3]
            sync_state = f'Syncing NVD advisories · {index:,}/{count:,} in current window · {total:,} processed this run'
        elif len(args) == 2:
            fetched, ingested = args
            sync_state = f'Syncing CSAF advisories · {fetched:,} fetched · {ingested:,} new or updated'

    async def work(initial_force: bool) -> None:
        global sync_state, sync_generation, _force_resync_pending
        run_force = initial_force
        while True:
            _force_resync_pending = False
            sync_state = 'Syncing…'
            try:
                results = await asyncio.to_thread(store.sync_all, run_force, progress)
                parts = []
                for result in results:
                    label = result.get('name') or str(result.get('source', 'source')).upper()
                    parts.append(f'{label} failed' if result.get('error') else f"{label} · {result.get('count', 0):,} checked")
                sync_state = f"Sync complete {store.now()[11:16]} UTC · " + ' · '.join(parts)
            except Exception as exc:
                sync_state = f'Sync failed: {exc}'
                log.exception('Advisory sync failed')
            sync_generation += 1
            await run_enrich(full=False)
            if not _force_resync_pending:
                break
            run_force = True

    _sync_task = asyncio.create_task(work(force))


async def run_enrich(full: bool = False) -> None:
    global enrich_state, _enrich_task
    if _enrich_task and not _enrich_task.done():
        return

    def progress(stage: str, processed: int, total: int) -> None:
        global enrich_state
        label = (
            'Learning aliases' if stage == 'learning'
            else 'Enriching CSAF products' if stage == 'csaf_backfill'
            else 'Enriching CNA products'
        )
        enrich_state = f'{label} · {processed:,}/{total:,}'

    async def work() -> None:
        global enrich_state, sync_generation
        enrich_state = 'Enriching advisories…'
        try:
            summary = await asyncio.to_thread(store.enrich_advisories, progress, full=full)
            enrich_state = (
                f"Enriched {summary['enriched_cves']:,} advisories · "
                f"{summary['learned_vendors']:,} vendor / {summary['learned_products']:,} product aliases"
            )
        except Exception as exc:
            enrich_state = f'Enrichment failed: {exc}'
            log.exception('Background enrichment failed')
        sync_generation += 1

    _enrich_task = asyncio.create_task(work())


async def sync_worker():
    while True:
        await run_sync()
        if _sync_task:
            await _sync_task
        await asyncio.sleep(3600)


@app.post('/api/sync')
async def api_sync():
    await run_sync(force=True)
    return {'ok': True, 'state': sync_state}


@app.get('/api/sync')
def api_sync_status():
    return {'state': sync_state, 'enrich_state': enrich_state}


@app.post('/api/enrich')
async def api_enrich(full: bool = False):
    await run_enrich(full=full)
    return {'ok': True, 'state': enrich_state}


@app.get('/api/enrich')
def api_enrich_status():
    return {'state': enrich_state, 'needed': store.enrichment_needed()}


@app.on_startup
async def startup():
    global _sync_worker_task
    store.initialize()
    if store.enrichment_needed():
        await run_enrich(full=False)
    _sync_worker_task = asyncio.create_task(sync_worker())


@app.on_shutdown
async def shutdown():
    for task in (_sync_worker_task, _sync_task, _enrich_task):
        if task and not task.done():
            task.cancel()


def readable_date(value):
    if not value:
        return '—'
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).strftime('%b %d, %Y').replace(' 0', ' ')
    except ValueError:
        log.warning('Unparseable advisory date: %r', value)
        return value


def product_summary(products):
    pairs = products.split(', ') if products else []
    if not pairs:
        return 'No NVD product mapping'
    first = pairs[0].replace('/', ' · ', 1).replace('_', ' ')
    return first + (f' +{len(pairs) - 1} more' if len(pairs) > 1 else '')


def _not_deployed_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [rule for rule in rules if rule.get('enabled', True) and rule.get('kind') == 'exclude' and not rule.get('minimum_version')]


def excluded_product_keys(rules: list[dict[str, Any]]) -> set[tuple[str, str]]:
    """Case-insensitive exact (vendor, product) pairs covered by an enabled 'not deployed' exclusion rule."""
    return {
        (str(rule['vendor']).casefold(), pattern.casefold())
        for rule in _not_deployed_rules(rules)
        for pattern in rules_engine.product_patterns(rule.get('product'))
        if '*' not in pattern and '?' not in pattern
    }


def available_rule_products(pairs: list[dict[str, Any]], rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter out vendor/product pairs already marked as not deployed (supporting multi-product and glob rules)."""
    not_deployed = _not_deployed_rules(rules)
    return [
        pair for pair in pairs
        if not any(rules_engine.product_matches_rule(str(pair['vendor']), str(pair['product']), rule) for rule in not_deployed)
    ]


def has_unexcluded_product(
    products_text: str | None,
    excluded: set[tuple[str, str]] | list[dict[str, Any]],
) -> bool:
    """Return True when at least one display vendor/product pair is not already marked not deployed."""
    if not products_text:
        return False
    not_deployed = _not_deployed_rules(excluded) if isinstance(excluded, list) else None
    for entry in products_text.split(', '):
        if '/' not in entry:
            return True
        vendor_name, product_name = entry.split('/', 1)
        if not_deployed is not None:
            if not any(rules_engine.product_matches_rule(vendor_name, product_name, rule) for rule in not_deployed):
                return True
        elif (vendor_name.casefold(), product_name.casefold()) not in excluded:
            return True
    return False


def uncovered_summary(uncovered: list[str] | None, limit: int = 4) -> str:
    """Human-readable Inbox explanation listing which products block auto-filing."""
    if not uncovered:
        return 'Applicability could not be safely auto-resolved.'
    shown = [item.replace('/', ' / ', 1) for item in uncovered[:limit]]
    suffix = f' +{len(uncovered) - limit} more' if len(uncovered) > limit else ''
    return 'Uncovered: ' + ', '.join(shown) + suffix


def rule_short_label(rule: dict[str, Any]) -> str:
    """Short label for dropdowns and product badges."""
    name = (rule.get('name') or '').strip()
    patterns = rules_engine.product_patterns(rule.get('product'))
    base = name or (patterns[0] if len(patterns) == 1 else f"{rule['vendor']} ({len(patterns)} patterns)")
    if rule['kind'] == 'deployed':
        return f"{base} (Deployed {rule.get('minimum_version')})"
    if rule['kind'] == 'baseline':
        return f"{base} (≥ {rule.get('minimum_version')})"
    if rule['kind'] == 'older' or rule.get('minimum_version'):
        return f"{base} (< {rule.get('minimum_version')} retired)"
    return f'{base} (Not deployed)'


def rule_summary(rule: dict[str, Any]) -> str:
    patterns = rules_engine.product_patterns(rule.get('product'))
    if len(patterns) == 1:
        target = f"{rule['vendor']} / {patterns[0]}"
    else:
        target = f"{rule['vendor']} · {len(patterns)} patterns"
    prefix = f"{rule['name'].strip()} · " if (rule.get('name') or '').strip() else ''
    if rule['kind'] == 'deployed':
        tail = f" · {rule['reason']}" if (rule.get('reason') or '').strip() else ''
        return f"{prefix}Deployed version(s) {rule['minimum_version']} · {target}{tail}"
    if rule['kind'] == 'older' or (rule['kind'] == 'exclude' and rule.get('minimum_version')):
        return f"{prefix}Versions below {rule['minimum_version']} not deployed · {target} · {rule['reason']}"
    if rule['kind'] == 'exclude':
        return f"{prefix}Product not deployed · {target} · {rule['reason']}"
    return f"{prefix}Minimum deployed version · {target} · branch {rule['branch']} · ≥ {rule['minimum_version']}"


def change(action, refresh):
    try:
        action()
        refresh()
        return True
    except (ValueError, KeyError) as exc:
        ui.notify(str(exc), type='negative')
        return False


def show_nvd_detail(cve_id):
    try:
        cve = store.advisory_detail(cve_id)
    except ValueError as exc:
        ui.label(str(exc)).classes('text-sm text-gray-600')
        return
    if not isinstance(cve, dict):
        ui.label('No NVD details available.').classes('text-sm text-gray-600')
        return
    ui.label('Source and scoring').classes('font-semibold mt-2')
    ui.label(f"NVD source: {cve.get('sourceIdentifier') or '—'} · Status: {cve.get('vulnStatus') or '—'}").classes('text-sm')
    ui.label(f"Published: {cve.get('published') or '—'} · Modified: {cve.get('lastModified') or '—'}").classes('text-xs text-gray-600 break-all')
    metrics_map = cve.get('metrics')
    if isinstance(metrics_map, dict):
        for key, metrics in metrics_map.items():
            for metric in metrics or []:
                if not isinstance(metric, dict):
                    continue
                raw_data = metric.get('cvssData')
                data = raw_data if isinstance(raw_data, dict) else {}
                ui.label(f"{key}: {data.get('baseScore', '—')} {data.get('baseSeverity') or metric.get('baseSeverity') or ''} · {data.get('vectorString', '—')} ({metric.get('type', '—')})").classes('text-sm break-all')
    for weakness in cve.get('weaknesses') or []:
        if not isinstance(weakness, dict):
            continue
        desc = weakness.get('description') or []
        ui.label('CWE: ' + ', '.join(d.get('value', '') for d in desc if isinstance(d, dict) and d.get('lang') == 'en')).classes('text-sm')
    ui.label('Affected configurations').classes('font-semibold mt-2')
    active_rules = [rule for rule in store.rules_list(include_stats=False) if rule.get('enabled')]
    monitored_vendors = {v['vendor'].casefold() for v in store.coverage()}

    def show_node(node, depth=0, negated=False):
        if depth > _MAX_NODE_DEPTH or not isinstance(node, dict):
            return
        is_negated = negated or bool(node.get('negate'))
        with ui.column().classes('ml-4 border-l pl-3 gap-1'):
            ui.label(f"{node.get('operator', 'OR')}" + (' · NOT' if node.get('negate') else '')).classes('text-sm font-medium')
            for match in node.get('cpeMatch') or []:
                if not isinstance(match, dict):
                    continue
                bounds = ', '.join(f'{key}: {match[key]}' for key in ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding') if key in match)
                text = f"{'Affected' if match.get('vulnerable') else 'Required context'}: {match.get('criteria', '—')}" + (f' · {bounds}' if bounds else '')
                status, rule_id = ('uncovered', None) if is_negated else rules_engine.match_status(match, active_rules, monitored_vendors)
                if status == 'covered':
                    ui.label(f'{text} · covered by rule #{rule_id}').classes('font-mono text-xs break-all line-through text-gray-400')
                elif status == 'unmonitored':
                    ui.label(f'{text} · unmonitored vendor').classes('font-mono text-xs break-all text-gray-400')
                else:
                    ui.label(text).classes('font-mono text-xs break-all')
            for child in node.get('children') or []:
                show_node(child, depth + 1, is_negated)

    configurations = cve.get('configurations') or []
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        for node in configuration.get('nodes') or []:
            show_node(node)
    if not configurations:
        ui.label('No affected CPE configuration supplied by NVD.').classes('text-sm')
    if cve.get('affected'):
        v_aliases, p_aliases = store.approved_alias_maps()
        cna_entries = rules_engine.nvd_affected_entries(cve, v_aliases, p_aliases)
        ui.label('CNA affected products (CVE 5.0)').classes('font-semibold mt-2')
        if configurations:
            ui.label('Informational — NVD CPE configurations (or linked CSAF) take precedence for rule evaluation.').classes('text-xs text-gray-500')
        if not cna_entries:
            ui.label('CNA affected data declares no affected products.').classes('text-sm text-gray-600')
        else:
            for entry in cna_entries[:50]:
                vendor_name = entry.get('vendor') or '—'
                product_name = entry.get('product') or '—'
                raw_label = f"{entry.get('raw_vendor') or '—'} / {entry.get('raw_product') or '—'}"
                canon_label = f'{vendor_name} / {product_name}'
                mapped_note = f' (CNA: {raw_label})' if raw_label.casefold() != canon_label.casefold() else ''
                src_tag = 'CPE' if entry.get('source') == 'nvd_affected_cpe' else 'CNA'
                mods = entry.get('modules') or []
                mod_note = f" · modules: {', '.join(mods[:4])}" + (f' +{len(mods) - 4} more' if len(mods) > 4 else '') if mods else ''
                text = f"[{src_tag}] {canon_label}{mapped_note}{mod_note} · {entry.get('range_text') or 'unspecified versions'}"
                if entry.get('cna_source'):
                    text += f" · source: {entry['cna_source']}"
                status, rule_id = rules_engine.nvd_affected_entry_status(entry, active_rules, monitored_vendors)
                if status == 'covered':
                    ui.label(f'{text} · covered by rule #{rule_id}').classes('font-mono text-xs break-all line-through text-gray-400')
                elif status == 'unmonitored':
                    ui.label(f'{text} · unmonitored vendor').classes('font-mono text-xs break-all text-gray-400')
                else:
                    ui.label(text).classes('font-mono text-xs break-all')
            if len(cna_entries) > 50:
                ui.label(f'+{len(cna_entries) - 50} more CNA affected entries').classes('text-xs text-gray-500')
    references = cve.get('references') or []
    if references:
        ui.label('References').classes('font-semibold mt-2')
        for reference in references:
            if not isinstance(reference, dict):
                continue
            url = reference.get('url') or ''
            if isinstance(url, str) and url.startswith(('https://', 'http://')):
                ui.link(url, url, new_tab=True).classes('text-sm break-all')

def show_csaf_detail(cve_id):
    documents = store.csaf_details(cve_id)
    ui.label('CSAF advisories').classes('font-semibold mt-2')
    if not documents:
        ui.label('No CSAF documents are linked to this advisory.').classes('text-sm')
        return
    for doc in documents:
        with ui.column().classes('ml-1 gap-1.5 border-l pl-3'):
            ui.label(doc.get('title') or doc['tracking_id']).classes('text-sm font-medium')
            meta = f"{doc.get('publisher') or '—'} · {doc['tracking_id']}"
            if doc.get('status'):
                meta += f" · {doc['status']}"
            ui.label(meta).classes('text-xs')
            dates = f"Published {readable_date(doc.get('initial_release'))} · Updated {readable_date(doc.get('current_release'))}"
            if doc.get('severity'):
                dates += f" · {doc['severity']}"
            ui.label(dates).classes('text-xs text-gray-600')
            shown_text: set[str] = set()
            for threat in doc.get('threats') or []:
                details = (threat.get('details') or '').strip()
                if not details:
                    continue
                shown_text.add(' '.join(details.split()).casefold())
                label = (threat.get('category') or 'Threat').replace('_', ' ').capitalize()
                with ui.column().classes('w-full bg-blue-50 rounded px-2 py-1 gap-0.5'):
                    ui.label(label).classes('text-xs font-semibold text-blue-900')
                    ui.label(details).classes('text-xs text-blue-950 whitespace-pre-wrap')
            for note in doc.get('notes') or []:
                text = (note.get('text') or '').strip()
                if not text:
                    continue
                norm = ' '.join(text.split()).casefold()
                if norm in shown_text:
                    continue
                shown_text.add(norm)
                heading = note.get('title') or (note.get('category') or 'Note').replace('_', ' ').capitalize()
                ui.label(heading).classes('text-xs font-semibold mt-1')
                ui.label(text).classes('text-xs text-gray-800 whitespace-pre-wrap')
            statuses = doc.get('product_status') or {}
            if statuses:
                ui.label('Product status').classes('text-xs font-semibold mt-1')
                for status, info in statuses.items():
                    sample = info.get('sample') or []
                    count = info.get('count', 0)
                    extra = f' (+{count - len(sample)} more)' if count > len(sample) else ''
                    label = status.replace('_', ' ')
                    line = f"{label}: {count}" + (f" · {', '.join(sample)}{extra}" if sample else '')
                    ui.label(line).classes('text-xs break-words')
            remediations = doc.get('remediations') or []
            if remediations:
                ui.label('Remediations').classes('text-xs font-semibold mt-1')
                for remediation in remediations:
                    text = (remediation.get('category') or 'Remediation').replace('_', ' ')
                    if remediation.get('fixed_version'):
                        text += f" · fixed in {remediation['fixed_version']}"
                    url = remediation.get('url')
                    if url:
                        ui.link(text, url, new_tab=True).classes('text-xs font-medium break-all')
                    else:
                        ui.label(text).classes('text-xs font-medium')
                    if remediation.get('details'):
                        ui.label(remediation['details']).classes('text-xs text-gray-800 whitespace-pre-wrap ml-2')
            refs = doc.get('references') or []
            if refs:
                ui.label('References').classes('text-xs font-semibold mt-1')
                for url in refs:
                    ui.link(url, url, new_tab=True).classes('text-xs break-all')


def load_detail(expansion, cve_id, sources):
    expansion.clear()
    with expansion:
        if 'csaf' in sources:
            show_csaf_detail(cve_id)
        if 'nvd' in sources:
            show_nvd_detail(cve_id)



@ui.page('/', language='en-US')
def index():
    ui.page_title('FleetCVEs — Inbox')
    ui.colors(primary='#285c86')
    with ui.row().classes('w-full max-w-5xl mx-auto items-center justify-between gap-3 flex-wrap px-2'):
        ui.html('<h1 class="text-2xl font-bold">Advisory inbox</h1>')
        with ui.row().classes('items-center gap-2'):
            with ui.column().classes('items-end gap-0'):
                ui.label().bind_text_from(globals(), 'sync_state').classes('text-xs text-gray-600')
                ui.label().bind_text_from(globals(), 'enrich_state').classes('text-xs text-blue-700')
            ui.button('Sync now', on_click=lambda: asyncio.create_task(sync_and_refresh())).props('flat dense')
    with ui.tabs().classes('w-full max-w-5xl mx-auto') as tabs:
        inbox_tab = ui.tab('Inbox')
        archive_tab = ui.tab('History')
        coverage_tab = ui.tab('Coverage')
        products_tab = ui.tab('Products')
        rules_tab = ui.tab('Rules')
        sources_tab = ui.tab('Sources')
    with ui.tab_panels(tabs, value=inbox_tab).classes('w-full max-w-5xl mx-auto'):
        with ui.tab_panel(coverage_tab):
            ui.label('Monitored vendors').classes('text-lg font-semibold')
            ui.label('These vendors focus the default Inbox. Monitoring never dismisses advisories. Vendor aliases map alternate CNA vendor names onto a canonical monitored vendor.').classes('text-sm text-gray-600')
            with ui.row().classes('items-end gap-2 flex-wrap'):
                vendor_input = ui.input('NVD vendor').props('placeholder="e.g. cisco"').classes('w-64')
                def add_vendor():
                    if change(lambda: store.add_coverage(vendor_input.value or ''), refresh_coverage_views):
                        vendor_input.value = ''
                vendor_input.on('keydown.enter', lambda: add_vendor())
                ui.button('Monitor vendor', on_click=add_vendor)
                ui.button('Run enrichment', on_click=lambda: asyncio.create_task(enrich_and_refresh())).props('outline dense').tooltip('Learn aliases from analyzed CVEs, backfill CNA products, and refresh alias suggestions')

            @ui.refreshable
            def show_coverage():
                vendors = store.coverage()
                all_aliases = store.vendor_aliases()
                approved_by_vendor: dict[str, list[dict[str, Any]]] = {}
                suggested_by_vendor: dict[str, list[dict[str, Any]]] = {}
                for row in all_aliases:
                    key = row['canonical_vendor'].casefold()
                    if row['status'] == 'approved':
                        approved_by_vendor.setdefault(key, []).append(row)
                    elif row['status'] == 'suggested':
                        suggested_by_vendor.setdefault(key, []).append(row)
                if not vendors:
                    ui.label('No vendors monitored yet. Add one above, or use All advisories in the Inbox.').classes('text-sm text-gray-600')
                for item in vendors:
                    vendor = item['vendor']
                    vkey = vendor.casefold()
                    active_aliases = approved_by_vendor.get(vkey, [])
                    suggestions = suggested_by_vendor.get(vkey, [])
                    with ui.column().classes('w-full border-b py-3 gap-2'):
                        with ui.row().classes('w-full items-center gap-3'):
                            ui.label(vendor.replace('_', ' ')).classes('font-medium text-base')
                            ui.label(f'({vendor})').classes('font-mono text-xs text-gray-500')
                            ui.space()
                            ui.button('Remove', on_click=lambda _, v=vendor: change(lambda: store.remove_coverage(v), refresh_coverage_views)).props('flat dense color=negative')
                        if active_aliases:
                            with ui.row().classes('w-full items-center gap-1.5 flex-wrap'):
                                ui.label('Aliases:').classes('text-xs font-medium text-gray-600')
                                for al in active_aliases[:20]:
                                    cnt = al.get('cve_count') or 0
                                    badge_text = f"{al['alias']} ({al['origin']}" + (f', {cnt:,} CNA CVEs)' if cnt else ')')
                                    with ui.row().classes('items-center gap-0.5 bg-gray-100 rounded px-2 py-0.5'):
                                        ui.label(badge_text).classes('text-xs text-gray-800')
                                        ui.button('×', on_click=lambda _, a=al['alias']: change(lambda: store.delete_vendor_alias(a), refresh_coverage_views)).props('flat dense size=xs').tooltip('Remove alias')
                                if len(active_aliases) > 20:
                                    ui.label(f'+{len(active_aliases) - 20} more').classes('text-xs text-gray-500')
                        with ui.row().classes('items-center gap-2 flex-wrap'):
                            alias_input = ui.input(placeholder=f'Add CNA alias for {vendor}…').props('dense').classes('w-64')
                            def add_alias(v=vendor, inp=alias_input):
                                if change(lambda: store.add_vendor_alias(inp.value or '', v), refresh_coverage_views):
                                    inp.value = ''
                            alias_input.on('keydown.enter', lambda _, v=vendor, inp=alias_input: add_alias(v, inp))
                            ui.button('Add alias', on_click=lambda _, v=vendor, inp=alias_input: add_alias(v, inp)).props('outline dense size=sm')
                        if suggestions:
                            with ui.column().classes('w-full bg-amber-50 border border-amber-200 rounded p-2 gap-1'):
                                ui.label(f"Suggested aliases ({len(suggestions)})").classes('text-xs font-semibold text-amber-900')
                                for sug in suggestions[:10]:
                                    cnt = sug.get('cve_count') or sug.get('evidence_count') or 0
                                    conf = int(round((sug.get('confidence') or 0) * 100))
                                    desc = f"{sug['alias']} → {vendor} · {sug.get('reason') or sug['origin']} ({conf}% · {cnt:,} CNA {'CVE' if cnt == 1 else 'CVEs'})"
                                    with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                                        ui.label(desc).classes('text-xs text-amber-950 flex-1')
                                        ui.button('Approve', on_click=lambda _, a=sug['alias']: change(lambda: store.set_vendor_alias_status(a, 'approved'), refresh_coverage_views)).props('outline dense size=sm color=positive')
                                        ui.button('Dismiss', on_click=lambda _, a=sug['alias']: change(lambda: store.set_vendor_alias_status(a, 'rejected'), refresh_coverage_views)).props('flat dense size=sm color=negative')
            show_coverage()

        def open_rule_dialog(
            existing: dict[str, Any] | None = None,
            initial_vendor: str = '',
            initial_products: str = '',
            initial_kind: str = 'exclude',
        ) -> None:
            editing = existing is not None
            default_kind = initial_kind
            if existing is not None:
                default_kind = 'older' if existing['kind'] == 'exclude' and existing.get('minimum_version') else existing['kind']
            with ui.dialog() as dialog, ui.card().classes('w-full max-w-xl'):
                ui.label('Edit rule' if editing else 'Create triage rule').classes('text-lg font-semibold')
                rname = ui.input('Friendly name (optional, e.g. BIG-IP)', value=(existing.get('name') or '') if existing else '').classes('w-full')
                kind = ui.select(
                    {
                        'exclude': 'Product not deployed',
                        'deployed': 'Deployed version(s)',
                        'baseline': 'Minimum deployed version (single branch)',
                        'older': 'Older versions not deployed',
                    },
                    value=default_kind,
                    label='Rule type',
                ).classes('w-full')
                rvendor = ui.input('NVD vendor', value=existing['vendor'] if existing else initial_vendor).classes('w-full')
                rproduct = ui.textarea(
                    'Products or glob patterns (one per line, e.g. nginx* or big-ip_local_traffic_manager)',
                    value=existing['product'] if existing else initial_products,
                ).props('rows=4').classes('w-full font-mono text-xs')
                preview_label = ui.label('').classes('text-xs text-gray-600')

                def update_preview() -> None:
                    matched = store.preview_rule_products(rvendor.value or '', rproduct.value or '')
                    if not (rvendor.value or '').strip() or not (rproduct.value or '').strip():
                        preview_label.text = ''
                    elif not matched:
                        preview_label.text = 'Matches 0 known products currently in DB (will still match future CVEs).'
                    else:
                        sample = ', '.join(matched[:6]) + (f' +{len(matched) - 6} more' if len(matched) > 6 else '')
                        preview_label.text = f"Matches {len(matched)} known {'product' if len(matched) == 1 else 'products'}: {sample}"

                rvendor.on_value_change(lambda _: update_preview())
                rproduct.on_value_change(lambda _: update_preview())
                branch = ui.input('Numeric branch (e.g. 17.6)', value=(existing.get('branch') or '') if existing else '').classes('w-full')
                minimum = ui.input('Version(s)', value=(existing.get('minimum_version') or '') if existing else '').classes('w-full')
                hint = ui.label('').classes('text-xs text-gray-600')
                reason = ui.input('Reason (required for not deployed / older)', value=(existing.get('reason') or '') if existing else '').classes('w-full')

                def sync_visibility(selected_kind: str) -> None:
                    branch.set_visibility(selected_kind == 'baseline')
                    minimum.set_visibility(selected_kind in ('deployed', 'baseline', 'older'))
                    if selected_kind == 'deployed':
                        minimum.props('label="Deployed version(s) (comma-separated, e.g. 17.1.3.1)"')
                        hint.text = 'Auto-files any numeric affected range that does not contain any of your declared deployed versions.'
                    elif selected_kind == 'baseline':
                        minimum.props('label="Minimum deployed version (e.g. 17.6.6)"')
                        hint.text = 'Covers only affected ranges strictly below this version on the specified branch.'
                    elif selected_kind == 'older':
                        minimum.props('label="Version cutoff (e.g. 17.1.3)"')
                        hint.text = 'Excludes every numeric version strictly below the cutoff across all branches.'
                    else:
                        hint.text = 'Excludes matching products regardless of version.'

                kind.on_value_change(lambda e: sync_visibility(e.value))
                sync_visibility(default_kind)
                update_preview()

                def save() -> None:
                    selected_kind = kind.value
                    b_val = (branch.value or '') if selected_kind == 'baseline' else ''
                    m_val = (minimum.value or '') if selected_kind in ('deployed', 'baseline', 'older') else ''
                    if existing is not None:
                        ok = change(
                            lambda: store.update_rule(
                                existing['id'], selected_kind, rvendor.value or '', rproduct.value or '',
                                b_val, m_val, reason.value or '', rname.value or '',
                            ),
                            refresh_rule_views,
                        )
                    else:
                        ok = change(
                            lambda: store.add_rule(
                                selected_kind, rvendor.value or '', rproduct.value or '',
                                b_val, m_val, reason.value or '', rname.value or '',
                            ),
                            refresh_rule_views,
                        )
                    if ok:
                        dialog.close()
                        ui.notify('Rule updated' if editing else 'Rule saved')

                with ui.row():
                    ui.button('Save changes' if editing else 'Create rule', on_click=save)
                    ui.button('Cancel', on_click=dialog.close).props('flat')
            dialog.open()

        with ui.tab_panel(products_tab):
            ui.label('Vendor product catalog').classes('text-lg font-semibold')
            ui.label('Known CPE products seen in the database for a vendor. Select products to bulk-assign them to an existing rule or create a new grouped rule.').classes('text-sm text-gray-600')
            selected_products: set[str] = set()
            def reload_products() -> None:
                selected_products.clear()
                show_products.refresh()

            with ui.row().classes('items-end gap-2 flex-wrap'):
                prod_vendor = ui.input('Vendor', value=(store.coverage()[0]['vendor'] if store.coverage() else '')).props('placeholder="e.g. f5"').classes('w-44')
                prod_search = ui.input('Filter products').props('clearable').classes('w-56')
                prod_status = ui.select({'all': 'All products', 'unclassified': 'Unclassified only', 'covered': 'Covered by rules'}, value='all', label='Status').classes('w-44')
                ui.button('Load', on_click=reload_products).props('outline dense')

            @ui.refreshable
            def show_products():
                vname = (prod_vendor.value or '').strip()
                if not vname:
                    ui.label('Enter a vendor above (or add one in Coverage) to browse its known products.').classes('text-sm text-gray-600')
                    return
                all_items = store.vendor_products(vname)
                prod_aliases = store.product_aliases(vname)
                approved_pa = [pa for pa in prod_aliases if pa['status'] == 'approved']
                suggested_pa = [pa for pa in prod_aliases if pa['status'] == 'suggested']
                with ui.expansion(
                    f"Product aliases ({len(approved_pa)} active" + (f", {len(suggested_pa)} suggested)" if suggested_pa else ')'),
                    value=bool(suggested_pa),
                ).classes('w-full border rounded my-2 text-sm'):
                    ui.label('Map alternate CNA or CSAF product names onto a canonical product so existing rules apply automatically.').classes('text-xs text-gray-600')
                    with ui.row().classes('items-center gap-2 flex-wrap mt-1'):
                        pa_alias_in = ui.input(placeholder='Alias product (e.g. big-ip_cnf)').props('dense').classes('w-60')
                        pa_canon_in = ui.input(placeholder='Canonical product (e.g. big-ip_next)').props('dense').classes('w-60')
                        def add_pa(v=vname, a_in=pa_alias_in, c_in=pa_canon_in):
                            if change(lambda: store.add_product_alias(v, a_in.value or '', c_in.value or ''), refresh_rule_views):
                                a_in.value = ''
                                c_in.value = ''
                        pa_canon_in.on('keydown.enter', lambda _, v=vname, a_in=pa_alias_in, c_in=pa_canon_in: add_pa(v, a_in, c_in))
                        ui.button('Add alias', on_click=lambda _, v=vname, a_in=pa_alias_in, c_in=pa_canon_in: add_pa(v, a_in, c_in)).props('outline dense size=sm')
                    if suggested_pa:
                        with ui.column().classes('w-full bg-amber-50 border border-amber-200 rounded p-2 gap-1 mt-2'):
                            ui.label(f"Suggested product aliases ({len(suggested_pa)})").classes('text-xs font-semibold text-amber-900')
                            for sug in suggested_pa[:15]:
                                conf = int(round((sug.get('confidence') or 0) * 100))
                                desc = f"{sug['alias_product']} → {sug['canonical_product']} · {sug.get('reason') or sug['origin']} ({conf}%)"
                                with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                                    ui.label(desc).classes('font-mono text-xs text-amber-950 flex-1')
                                    ui.button('Approve', on_click=lambda _, v=vname, ap=sug['alias_product']: change(lambda: store.set_product_alias_status(v, ap, 'approved'), refresh_rule_views)).props('outline dense size=sm color=positive')
                                    ui.button('Dismiss', on_click=lambda _, v=vname, ap=sug['alias_product']: change(lambda: store.set_product_alias_status(v, ap, 'rejected'), refresh_rule_views)).props('flat dense size=sm color=negative')
                    if approved_pa:
                        with ui.row().classes('w-full items-center gap-1.5 flex-wrap mt-2'):
                            for pa in approved_pa[:40]:
                                with ui.row().classes('items-center gap-0.5 bg-gray-100 rounded px-2 py-0.5'):
                                    ui.label(f"{pa['alias_product']} → {pa['canonical_product']} ({pa['origin']})").classes('font-mono text-xs text-gray-800')
                                    ui.button('×', on_click=lambda _, v=vname, ap=pa['alias_product']: change(lambda: store.delete_product_alias(v, ap), refresh_rule_views)).props('flat dense size=xs').tooltip('Remove product alias')
                            if len(approved_pa) > 40:
                                ui.label(f'+{len(approved_pa) - 40} more').classes('text-xs text-gray-500')
                needle = (prod_search.value or '').strip().casefold()
                filtered = [
                    item for item in all_items
                    if (not needle or needle in item['product'].casefold())
                    and (
                        prod_status.value == 'all'
                        or (prod_status.value == 'unclassified' and not item['matching_rules'])
                        or (prod_status.value == 'covered' and bool(item['matching_rules']))
                    )
                ]
                vendor_rules = [r for r in store.rules_list(include_stats=False) if r['vendor'].casefold() == vname.casefold()]
                def select_visible() -> None:
                    selected_products.update(i['product'] for i in filtered)
                    show_products.refresh()

                with ui.row().classes('w-full items-center gap-2 flex-wrap py-2 border-b'):
                    ui.label(f"{len(filtered)} of {len(all_items)} products · {len(selected_products)} selected").classes('text-sm font-medium')
                    ui.button('Select visible', on_click=select_visible).props('flat dense')
                    ui.button('Clear', on_click=reload_products).props('flat dense')
                    ui.space()
                    if vendor_rules:
                        target_rule = ui.select({r['id']: f"#{r['id']} · {rule_short_label(r)}" for r in vendor_rules}, value=vendor_rules[0]['id'], label='Existing rule').classes('w-72')

                        def add_selected_to_rule() -> None:
                            if not selected_products or target_rule.value is None:
                                ui.notify('Select at least one product first.', type='warning')
                                return
                            if change(lambda: store.add_products_to_rule(target_rule.value, sorted(selected_products)), refresh_rule_views):
                                count = len(selected_products)
                                selected_products.clear()
                                show_products.refresh()
                                ui.notify(f"Added {count} {'product' if count == 1 else 'products'} to rule #{target_rule.value}")

                        ui.button('Add selected to rule', on_click=add_selected_to_rule).props('outline dense')
                    ui.button(
                        'New rule from selected',
                        on_click=lambda: open_rule_dialog(initial_vendor=vname, initial_products='\n'.join(sorted(selected_products))) if selected_products else ui.notify('Select at least one product first.', type='warning'),
                    ).props('dense')
                if not filtered:
                    ui.label('No matching products found for this vendor.').classes('text-sm text-gray-600')
                    return
                for item in filtered[:250]:
                    prod_name = item['product']
                    with ui.row().classes('w-full items-center gap-3 border-b py-1 flex-wrap'):
                        def toggle_prod(e, p=prod_name):
                            if e.value:
                                selected_products.add(p)
                            else:
                                selected_products.discard(p)
                        ui.checkbox(value=prod_name in selected_products, on_change=toggle_prod).props('dense')
                        ui.label(prod_name).classes('font-mono text-xs flex-1 min-w-52')
                        ui.label(f"{item['cve_count']:,} CVEs · {item['inbox_count']:,} inbox").classes('text-xs text-gray-600')
                        if item['matching_rules']:
                            for mr in item['matching_rules'][:3]:
                                ui.badge(rule_short_label(mr), color='primary' if mr['enabled'] else 'grey').props('outline')
                        else:
                            ui.badge('Unclassified', color='orange').props('outline')
                if len(filtered) > 250:
                    ui.label(f'Showing first 250 of {len(filtered)} matching products; refine the filter above to see more.').classes('text-xs text-gray-500')

            prod_vendor.on('keydown.enter', reload_products)
            prod_search.on('keydown.enter', lambda: show_products.refresh())
            prod_status.on_value_change(lambda _: show_products.refresh())
            show_products()

        with ui.tab_panel(rules_tab):
            with ui.row().classes('w-full items-center justify-between gap-2 flex-wrap'):
                with ui.column().classes('gap-0'):
                    ui.label('Triage rules').classes('text-lg font-semibold')
                    ui.label('Rules support multiple products, glob patterns (e.g. nginx*), in-place editing, and Deployed version(s) matching. Unknown products always stay in the Inbox.').classes('text-sm text-gray-600')
                ui.button('Add rule', on_click=lambda: open_rule_dialog()).props('dense')

            def confirm_delete(rule):
                with ui.dialog() as dialog, ui.card():
                    ui.label(f"Delete rule #{rule['id']} ({rule_short_label(rule)})?").classes('font-semibold')
                    ui.label('Its automatically filed advisories will be re-evaluated.').classes('text-sm')
                    with ui.row():
                        ui.button('Delete rule', on_click=lambda: (change(lambda: store.delete_rule(rule['id']), refresh_rule_views), dialog.close())).props('color=negative')
                        ui.button('Cancel', on_click=dialog.close).props('flat')
                dialog.open()

            @ui.refreshable
            def show_rules():
                rules = store.rules_list()
                active = sum(bool(rule['enabled']) for rule in rules)
                filed = store.advisory_count(state='auto_archived')
                ui.label(f"{active} active {'rule' if active == 1 else 'rules'} · {filed:,} {'advisory' if filed == 1 else 'advisories'} auto-filed").classes('text-sm text-gray-600')
                if not rules:
                    ui.label('No rules yet. Create one from an advisory, the Products tab, or Add rule above.').classes('text-sm text-gray-600')
                for rule in rules:
                    patterns = rule.get('patterns') or rules_engine.product_patterns(rule['product'])
                    pattern_preview = ', '.join(patterns[:5]) + (f' +{len(patterns) - 5} more' if len(patterns) > 5 else '')
                    matched_prods = rule.get('matched_product_count', len(patterns))
                    with ui.row().classes('w-full items-center gap-3 border-b py-3 flex-wrap'):
                        with ui.column().classes('flex-1 min-w-52 gap-1'):
                            ui.label(f"#{rule['id']} · {rule_summary(rule)}").classes('font-medium')
                            if len(patterns) > 1 or any('*' in p or '?' in p for p in patterns):
                                ui.label(f"Patterns: {pattern_preview} ({matched_prods} known {'product' if matched_prods == 1 else 'products'})").classes('font-mono text-xs text-gray-500 break-all')
                            count = rule['archived_count']
                            ui.label(f"{count} {'advisory' if count == 1 else 'advisories'} currently auto-filed · {rule['product_count']:,} mention matching products").classes('text-xs text-gray-600')
                        ui.button('Edit', on_click=lambda _, r=rule: open_rule_dialog(existing=r)).props('flat dense')
                        ui.checkbox('Enabled', value=bool(rule['enabled']), on_change=lambda e, rid=rule['id']: change(lambda: store.set_rule_enabled(rid, e.value), refresh_rule_views))
                        ui.button('Delete', on_click=lambda _, r=rule: confirm_delete(r)).props('flat dense color=negative')
            show_rules()

        with ui.tab_panel(sources_tab):
            ui.label('CSAF providers').classes('text-lg font-semibold')
            ui.label('Additional advisory sources synced alongside NVD. Each provider is polled incrementally; advisories merge with NVD by CVE, and a failing provider never blocks the others or NVD.').classes('text-sm text-gray-600')
            with ui.row().classes('items-end gap-2 flex-wrap'):
                url_input = ui.input('Provider base URL').props('placeholder="https://security.access.redhat.com/data/csaf/v2/advisories/"').classes('w-96')
                name_input = ui.input('Name (optional)').classes('w-40')
                interval_input = ui.input('Poll interval (seconds)').props('placeholder="21600"').classes('w-44')

                def add_provider():
                    interval = (interval_input.value or '').strip()
                    if change(lambda: store.add_csaf_provider(url_input.value or '', name_input.value or '', int(interval) if interval else 21600), show_providers.refresh):
                        url_input.value = ''
                        name_input.value = ''
                        interval_input.value = ''

                url_input.on('keydown.enter', lambda: add_provider())
                ui.button('Add provider', on_click=add_provider)

            @ui.refreshable
            def show_providers():
                providers = store.csaf_providers()
                if not providers:
                    ui.label('No CSAF providers configured yet. Add one above to start ingesting vendor advisories.').classes('text-sm text-gray-600')
                for provider in providers:
                    every = provider['poll_interval']
                    every_text = f'{every // 3600} h' if every >= 3600 and every % 3600 == 0 else f'{every // 60} min'
                    with ui.row().classes('w-full items-center gap-3 border-b py-2 flex-wrap'):
                        with ui.column().classes('flex-1 min-w-52 gap-1'):
                            ui.label(provider['name']).classes('font-medium')
                            ui.label(provider['base_url']).classes('text-xs text-gray-600 break-all')
                            count = provider['document_count']
                            status = f"{count} document{'s' if count != 1 else ''} · every {every_text}"
                            status += f" · last sync {readable_date(provider['last_sync_at'])}" if provider['last_sync_at'] else ' · not synced yet'
                            ui.label(status).classes('text-xs text-gray-500')
                            if provider['last_error']:
                                ui.label(provider['last_error']).classes('text-xs text-red-600')
                        ui.checkbox('Enabled', value=bool(provider['enabled']), on_change=lambda e, pid=provider['id']: change(lambda: store.set_csaf_provider_enabled(pid, e.value), show_providers.refresh))
                        ui.button('Remove', on_click=lambda _, p=provider: change(lambda: store.remove_csaf_provider(p['id']), show_providers.refresh)).props('flat dense color=negative')
            show_providers()

        def advisory_panel(state_filter):
            page = {'offset': 0}
            with ui.row().classes('items-end gap-3 flex-wrap'):
                scope = ui.select({'covered': 'Monitored vendors', 'unmapped': 'No product mapping', 'all': 'All advisories'}, value='covered', label='Scope').classes('w-52')
                search = ui.input('Search CVE or description').props('clearable').classes('w-64')
                severity = ui.select(['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'], value='', label='Severity').classes('w-36')
                ui.button('Search', on_click=lambda: apply_filters()).props('outline dense')
                ui.button('Clear', on_click=lambda: clear_filters()).props('flat dense')
            with ui.expansion('More filters').classes('w-full text-sm'):
                with ui.row().classes('items-end gap-2 flex-wrap'):
                    vendor = ui.input('NVD vendor').props('clearable').classes('w-44')
                    product = ui.input('NVD product').props('clearable').classes('w-44')
                    source = ui.select({'': 'All sources', 'nvd': 'NVD', 'csaf': 'CSAF'}, value='', label='Source').classes('w-40')
                    ui.button('Apply', on_click=lambda: apply_filters()).props('outline dense')

            def apply_filters():
                page['offset'] = 0
                show_items.refresh()

            def clear_filters():
                search.value = ''
                vendor.value = ''
                product.value = ''
                severity.value = ''
                source.value = ''
                apply_filters()
            def edit_notes(item):
                with ui.dialog() as dialog, ui.card().classes('w-full max-w-lg'):
                    ui.label(f"Notes · {item['id']}").classes('font-semibold')
                    notes = ui.textarea('Your notes', value=item.get('notes') or '').classes('w-full')
                    def save():
                        try:
                            store.set_notes(item['id'], notes.value or '')
                        except ValueError as exc:
                            ui.notify(str(exc), type='negative')
                            return
                        dialog.close()
                        show_items.refresh()
                        ui.notify('Notes saved')
                    with ui.row():
                        ui.button('Save notes', on_click=save)
                        ui.button('Cancel', on_click=dialog.close).props('flat')
                dialog.open()

            def product_rule(cve_id):
                all_pairs = store.advisory_products(cve_id)
                all_rules = store.rules_list(include_stats=False)
                pairs = available_rule_products(all_pairs, all_rules)
                if not pairs:
                    ui.notify('All mapped products for this advisory are already marked as not deployed.', type='info')
                    return
                active_rules = [rule for rule in all_rules if rule.get('enabled')]
                uncovered = store.uncovered_by_cve([cve_id], active_rules).get(cve_id) or []
                uncovered_keys = {label.casefold() for label in uncovered}
                if uncovered_keys:
                    pairs = sorted(pairs, key=lambda p: (f"{p['vendor']}/{p['product']}".casefold() not in uncovered_keys, p['vendor'].casefold(), p['product'].casefold()))
                hidden = len(all_pairs) - len(pairs)
                with ui.dialog() as dialog, ui.card().classes('w-full max-w-lg'):
                    ui.label('Add product to rule or create new rule').classes('text-lg font-semibold')
                    ui.label(f'From {cve_id} · Applies to all existing and future matching advisories.').classes('text-sm text-gray-600')
                    if hidden:
                        ui.label(f"{hidden} {'product' if hidden == 1 else 'products'} already marked as not deployed hidden.").classes('text-xs text-gray-500')
                    pair = ui.select({i: f"{p['vendor']} / {p['product']}" for i, p in enumerate(pairs)}, value=0, label='Product').classes('w-full')

                    existing_container = ui.column().classes('w-full gap-1 border rounded p-2')

                    def refresh_existing_rules() -> None:
                        existing_container.clear()
                        if pair.value is None or not (0 <= pair.value < len(pairs)):
                            existing_container.set_visibility(False)
                            return
                        sel = pairs[pair.value]
                        vendor_rules = [r for r in all_rules if r['vendor'].casefold() == sel['vendor'].casefold()]
                        if not vendor_rules:
                            existing_container.set_visibility(False)
                            return
                        existing_container.set_visibility(True)
                        with existing_container:
                            ui.label(f"Add {sel['product']} to an existing {sel['vendor']} rule").classes('text-xs font-semibold text-gray-700')
                            with ui.row().classes('w-full items-center gap-2'):
                                target_select = ui.select(
                                    {r['id']: f"#{r['id']} · {rule_short_label(r)}" for r in vendor_rules},
                                    value=vendor_rules[0]['id'],
                                ).classes('flex-1')

                                def attach_to_existing() -> None:
                                    if target_select.value is None:
                                        return
                                    if change(lambda: store.add_products_to_rule(target_select.value, [sel['product']]), refresh_rule_views):
                                        dialog.close()
                                        ui.notify(f"Added {sel['vendor']}/{sel['product']} to rule #{target_select.value}")

                                ui.button('Add to rule', on_click=attach_to_existing).props('outline dense')

                    pair.on_value_change(lambda _: refresh_existing_rules())
                    refresh_existing_rules()

                    ui.label('Or create a new rule').classes('text-xs font-semibold text-gray-700 mt-1')
                    rule_name = ui.input('Friendly name (optional, e.g. BIG-IP)').classes('w-full')
                    rule_kind = ui.select(
                        {
                            'exclude': 'Product not deployed',
                            'deployed': 'Deployed version(s)',
                            'baseline': 'Minimum deployed version (branch)',
                            'older': 'Older versions not deployed',
                        },
                        value='exclude',
                        label='Rule type',
                    ).classes('w-full')
                    rule_branch = ui.input('Numeric branch (e.g. 17.6)').classes('w-full')
                    rule_minimum = ui.input('Version(s) (e.g. 17.1.3.1)').classes('w-full')
                    rule_branch.set_visibility(False)
                    rule_minimum.set_visibility(False)
                    explanation = ui.label('').classes('text-xs text-gray-600')

                    def sync_kind(val: str) -> None:
                        rule_branch.set_visibility(val == 'baseline')
                        rule_minimum.set_visibility(val in ('deployed', 'baseline', 'older'))
                        if val == 'deployed':
                            explanation.text = 'Auto-files any numeric range that does not contain any of your deployed version(s).'
                        elif val == 'baseline':
                            explanation.text = 'No deployed systems in this branch are older than this version.'
                        elif val == 'older':
                            explanation.text = 'Excludes every numeric version below the cutoff across branches.'
                        else:
                            explanation.text = ''

                    rule_kind.on_value_change(lambda e: sync_kind(e.value))
                    rule_reason = ui.input('Reason (required for not deployed / older)').props('placeholder="Product not deployed"').classes('w-full')
                    def save_rule():
                        if not pairs or pair.value is None or not (0 <= pair.value < len(pairs)):
                            ui.notify('No product mapping available for this advisory.', type='negative')
                            return
                        selected = pairs[pair.value]
                        try:
                            ident = store.add_rule(rule_kind.value, selected['vendor'], [selected['product']],
                                                   (rule_branch.value or '') if rule_kind.value == 'baseline' else '',
                                                   (rule_minimum.value or '') if rule_kind.value in ('deployed', 'baseline', 'older') else '',
                                                   rule_reason.value or '', rule_name.value or '')
                        except ValueError as exc:
                            ui.notify(str(exc), type='negative')
                            return
                        dialog.close()
                        refresh_rule_views()
                        count = next((rule['archived_count'] for rule in store.rules_list() if rule['id'] == ident), None)
                        if count is None:
                            ui.notify('Rule saved')
                        else:
                            ui.notify(f"Rule saved · {count} {'advisory' if count == 1 else 'advisories'} currently auto-filed")
                    with ui.row():
                        ui.button('Create rule', on_click=save_rule)
                        ui.button('Cancel', on_click=dialog.close).props('flat')
                dialog.open()
            @ui.refreshable
            def show_items():
                query = dict(search=search.value or '', vendor=vendor.value or '', product=product.value or '', severity=severity.value or '', source=source.value or '', state=state_filter, scope=scope.value, limit=50, offset=page['offset'])
                total = store.advisory_count(**{k: query[k] for k in ('search', 'vendor', 'product', 'severity', 'state', 'scope', 'source')})
                items = store.advisories(**query)
                all_rules = store.rules_list(include_stats=False) if items else []
                rules = {rule['id']: rule for rule in all_rules}
                monitored = store.coverage()
                monitored_set = {v['vendor'].casefold() for v in monitored}
                active_rules = [rule for rule in all_rules if rule.get('enabled')]
                inbox_ids = [
                    item['id'] for item in items
                    if state_filter == 'inbox' and item.get('products') and not item.get('rule_ids') and item.get('disposition') != 'verified'
                ]
                uncovered_map = store.uncovered_by_cve(inbox_ids, active_rules, monitored_set) if inbox_ids else {}
                csaf_ids = [item['id'] for item in items if 'csaf' in (item.get('sources') or '')]
                impact_map = store.csaf_impacts_by_cve(csaf_ids) if csaf_ids else {}
                with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                    ui.label(f"{total:,} {'advisory' if total == 1 else 'advisories'}").classes('font-medium')
                    if scope.value == 'covered' and monitored:
                        ui.label('Monitored: ' + ', '.join(v['vendor'] for v in monitored)).classes('text-xs text-gray-600')
                    ui.space()
                    ui.button('Refresh', on_click=show_items.refresh).props('flat dense')
                    csv_query = urlencode({k: v for k, v in query.items() if k not in ('limit', 'offset')})
                    ui.button('Export CSV', on_click=lambda: ui.download('/api/export?' + csv_query)).props('flat dense')
                    prev = ui.button('Previous', on_click=lambda: move(-50)).props('flat dense')
                    prev.set_visibility(page['offset'] > 0)
                    next_page = ui.button('Next', on_click=lambda: move(50)).props('flat dense')
                    next_page.set_visibility(page['offset'] + 50 < total)
                if scope.value == 'covered' and not monitored:
                    ui.label('No monitored vendors yet. Add one to focus this inbox, or choose All advisories above.').classes('text-sm text-gray-600')
                    ui.button('Set monitored vendors', on_click=lambda: tabs.set_value(coverage_tab)).props('outline dense')
                elif not items:
                    ui.label('No matching advisories.').classes('text-sm text-gray-600')
                for item in items:
                    sources = item.get('sources') or 'nvd'
                    with ui.column().classes('w-full border-b py-3 gap-1'):
                        with ui.row().classes('items-center gap-2 flex-wrap'):
                            csaf_url = item.get('csaf_url') or ''
                            if 'nvd' in sources:
                                ui.link(item['id'], f"https://nvd.nist.gov/vuln/detail/{quote(item['id'], safe='')}", new_tab=True).classes('font-semibold text-base')
                            elif csaf_url.startswith(('https://', 'http://')):
                                ui.link(item['id'], csaf_url, new_tab=True).classes('font-semibold text-base')
                            else:
                                ui.label(item['id']).classes('font-semibold text-base')
                            ui.badge(item.get('severity') or 'UNRATED')
                            if sources == 'nvd,csaf':
                                ui.badge('NVD + CSAF', color='blue')
                            elif sources == 'csaf':
                                ui.badge('CSAF', color='deep-orange')
                            if item.get('disposition'):
                                ui.badge({'not_applicable': 'N/A', 'verified': 'VERIFIED', 'resolved': 'RESOLVED', 'completed': 'COMPLETED'}.get(item['disposition'], item['disposition'].upper()), color='grey')
                            if item.get('changed_since_review'):
                                ui.badge('Changed since review', color='orange')
                        ui.label(product_summary(item.get('products'))).classes('text-sm font-medium')
                        ui.label(item.get('description') or 'No English description supplied by NVD.').classes('text-sm line-clamp-2')
                        for entry in impact_map.get(item['id']) or ():
                            who = ' · '.join(p for p in (entry.get('publisher'), entry.get('tracking_id')) if p)
                            prefix = f'{who} impact: ' if who else 'Vendor impact: '
                            ui.label(prefix + entry['impact']).classes('text-xs text-blue-900 bg-blue-50 rounded px-2 py-1 line-clamp-2')
                        if item.get('rule_ids'):
                            try:
                                parsed_rids = json.loads(item['rule_ids'])
                            except ValueError:
                                parsed_rids = []
                            if not isinstance(parsed_rids, list):
                                parsed_rids = []
                            matched_rules = [rules[rid] for rid in parsed_rids if rid in rules]
                            for rule in matched_rules:
                                ui.label('Auto-filed by: ' + rule_summary(rule)).classes('text-xs text-gray-700')
                            if not matched_rules:
                                ui.label('Auto-filed by a rule that is no longer present.').classes('text-xs text-gray-700')
                        elif item.get('disposition') == 'verified':
                            ui.label('Verified manually; remains in Inbox.').classes('text-xs text-gray-600')
                        elif not item.get('products'):
                            ui.label('No NVD product mapping · Manual review required.').classes('text-xs text-gray-600')
                        elif state_filter == 'inbox':
                            ui.label(uncovered_summary(uncovered_map.get(item['id']))).classes('text-xs text-gray-600')
                        ui.label(f"Published {readable_date(item.get('published'))} · Updated {readable_date(item.get('modified'))}").classes('text-xs text-gray-500')
                        with ui.row().classes('items-center gap-1 flex-wrap'):
                            for label, disposition, hint in (('N/A', 'not_applicable', 'Not applicable; move to Reviewed'), ('Verified', 'verified', 'Confirmed affected; keep in Inbox'), ('Resolved', 'resolved', 'Remediated; move to Reviewed')):
                                if item.get('disposition') != disposition:
                                    ui.button(label, on_click=lambda _, cid=item['id'], value=disposition: change(lambda: store.set_disposition(cid, value), show_items.refresh)).props('outline dense').tooltip(hint)
                            if item.get('disposition'):
                                ui.button('Reopen', on_click=lambda _, cid=item['id']: change(lambda: store.set_disposition(cid, None), show_items.refresh)).props('flat dense').tooltip('Clear manual decision and reapply rules')
                            ui.button('Edit notes' if item.get('notes') else 'Add note', on_click=lambda _, i=item: edit_notes(i)).props('flat dense')
                            if has_unexcluded_product(item.get('products'), all_rules):
                                ui.button('Rule…', on_click=lambda _, cid=item['id']: product_rule(cid)).props('flat dense').tooltip('Add product to an existing rule or create a new rule')
                        if item.get('notes'):
                            ui.label('Note: ' + item['notes']).classes('text-xs text-gray-600 whitespace-pre-wrap')
                        detail_label = ('View technical details (NVD + CSAF)' if sources == 'nvd,csaf'
                                        else 'View CSAF technical details' if sources == 'csaf'
                                        else 'View NVD technical details')
                        detail = ui.expansion(detail_label).classes('w-full text-xs')
                        detail.on_value_change(lambda e, cid=item['id'], exp=detail, src=sources: load_detail(exp, cid, src) if e.value else None)
            def move(delta):
                page['offset'] = max(0, page['offset'] + delta)
                show_items.refresh()
            for field in (search, vendor, product):
                field.on('keydown.enter', lambda: apply_filters())
            severity.on_value_change(lambda _: apply_filters())
            source.on_value_change(lambda _: apply_filters())
            scope.on_value_change(lambda _: apply_filters())
            show_items()
            return show_items.refresh
        with ui.tab_panel(inbox_tab):
            inbox_refresh = advisory_panel('inbox')
        with ui.tab_panel(archive_tab):
            with ui.tabs().classes('w-full') as archived_tabs:
                auto_filed = ui.tab('Auto-filed')
                completed = ui.tab('Reviewed')
            with ui.tab_panels(archived_tabs, value=auto_filed).classes('w-full'):
                with ui.tab_panel(auto_filed):
                    archive_refresh = advisory_panel('auto_archived')
                with ui.tab_panel(completed):
                    completed_refresh = advisory_panel('reviewed')
    def refresh_rule_views():
        show_rules.refresh()
        show_products.refresh()
        inbox_refresh()
        archive_refresh()
        completed_refresh()
    def refresh_coverage_views():
        show_coverage.refresh()
        show_products.refresh()
        show_rules.refresh()
        inbox_refresh()
        archive_refresh()
        completed_refresh()
    async def sync_and_refresh():
        await run_sync(force=True)
        if _sync_task:
            await _sync_task
        inbox_refresh()
        archive_refresh()
        completed_refresh()
        show_coverage.refresh()
        show_products.refresh()
        show_providers.refresh()
    async def enrich_and_refresh():
        await run_enrich(full=False)
        if _enrich_task:
            await _enrich_task
        refresh_coverage_views()
    last_generation = sync_generation
    def refresh_after_background_sync():
        nonlocal last_generation
        if sync_generation != last_generation:
            last_generation = sync_generation
            inbox_refresh()
            archive_refresh()
            completed_refresh()
            show_coverage.refresh()
            show_products.refresh()
            show_providers.refresh()
    ui.timer(5, refresh_after_background_sync)
    def refresh_active_tab(event):
        selected = event.value
        if selected == inbox_tab._props['name']:
            inbox_refresh()
        elif selected == archive_tab._props['name']:
            if archived_tabs.value == completed._props['name']:
                completed_refresh()
            else:
                archive_refresh()
        elif selected == coverage_tab._props['name']:
            show_coverage.refresh()
        elif selected == products_tab._props['name']:
            show_products.refresh()
        elif selected == rules_tab._props['name']:
            show_rules.refresh()
        elif selected == sources_tab._props['name']:
            show_providers.refresh()

    tabs.on_value_change(refresh_active_tab)
    archived_tabs.on_value_change(lambda e: completed_refresh() if e.value == completed._props['name'] else archive_refresh())


def run():
    store.initialize()
    ui.run(host='127.0.0.1', port=int(os.environ.get('FLEETCVES_PORT', 8080)), reload=False, show=False)
