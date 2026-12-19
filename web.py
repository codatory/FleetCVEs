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
_full_enrich_pending = False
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


class Remediation(BaseModel):
    available: str | None = None
    approach: str | None = None
    status: str | None = None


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
def api_advisories(
    search: str = '',
    vendor: str = '',
    product: str = '',
    severity: str = '',
    state: str = 'inbox',
    limit: int = 50,
    offset: int = 0,
    scope: str = 'all',
    source: str = '',
    remediation_available: str = '',
    remediation_approach: str = '',
    remediation_status: str = '',
):
    return apply(
        store.advisories, search, vendor, product, severity, state, limit, offset, scope, source,
        remediation_available, remediation_approach, remediation_status,
    )


@app.get('/api/advisories/count')
def api_advisory_count(
    search: str = '',
    vendor: str = '',
    product: str = '',
    severity: str = '',
    state: str = 'inbox',
    scope: str = 'all',
    source: str = '',
    remediation_available: str = '',
    remediation_approach: str = '',
    remediation_status: str = '',
):
    return {'total': apply(
        store.advisory_count, search, vendor, product, severity, state, scope, source,
        remediation_available, remediation_approach, remediation_status,
    )}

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


@app.put('/api/advisories/{cve_id}/remediation')
def api_remediation(cve_id: str, data: Remediation):
    fields = data.model_fields_set
    kwargs = {}
    if 'available' in fields:
        kwargs['available'] = data.available
    if 'approach' in fields:
        kwargs['approach'] = data.approach
    if 'status' in fields:
        kwargs['status'] = data.status
    result = apply(lambda: store.set_remediation(cve_id, **kwargs))
    return {'ok': True, **result}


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


@app.get('/api/vendors/{vendor:path}/versions')
def api_vendor_versions(vendor: str, product: str = '', limit: int = 60):
    if not product.strip():
        raise HTTPException(400, 'Specify product')
    return store.product_version_profile(vendor, product, sample_limit=limit)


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
def api_export_csv(
    search: str = '',
    vendor: str = '',
    product: str = '',
    severity: str = '',
    state: str = 'all',
    scope: str = 'all',
    source: str = '',
    remediation_available: str = '',
    remediation_approach: str = '',
    remediation_status: str = '',
):
    # Validate filter arguments eagerly before streaming headers.
    apply(
        store._where, search, vendor, product, severity, state, scope, source,
        remediation_available, remediation_approach, remediation_status,
    )
    return StreamingResponse(
        store.iter_export_csv(
            search, vendor, product, severity, state, scope, source,
            remediation_available, remediation_approach, remediation_status,
        ),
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
            if _force_resync_pending:
                run_force = True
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
            _force_resync_pending = False

    _sync_task = asyncio.create_task(work(force))


async def run_enrich(full: bool = False) -> None:
    global enrich_state, _enrich_task, _full_enrich_pending
    if _enrich_task and not _enrich_task.done():
        if full:
            _full_enrich_pending = True
        return

    def progress(stage: str, processed: int, total: int) -> None:
        global enrich_state
        label = (
            'Learning aliases' if stage == 'learning'
            else 'Enriching CSAF products' if stage == 'csaf_backfill'
            else 'Enriching CNA products'
        )
        enrich_state = f'{label} · {processed:,}/{total:,}'

    async def work(initial_full: bool) -> None:
        global enrich_state, sync_generation, _full_enrich_pending
        run_full = initial_full
        while True:
            if _full_enrich_pending:
                run_full = True
                _full_enrich_pending = False
            enrich_state = 'Enriching advisories…'
            try:
                summary = await asyncio.to_thread(store.enrich_advisories, progress, full=run_full)
                enrich_state = (
                    f"Enriched {summary['enriched_cves']:,} advisories · "
                    f"{summary['learned_vendors']:,} vendor / {summary['learned_products']:,} product aliases"
                )
            except Exception as exc:
                enrich_state = f'Enrichment failed: {exc}'
                log.exception('Background enrichment failed')
            sync_generation += 1
            if not _full_enrich_pending:
                break
            run_full = True
            _full_enrich_pending = False

    _enrich_task = asyncio.create_task(work(full))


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


async def startup() -> None:
    global _sync_worker_task
    store.reset_shutdown()
    store.initialize()
    if store.enrichment_needed():
        await run_enrich(full=False)
    _sync_worker_task = asyncio.create_task(sync_worker())


async def shutdown() -> None:
    store.request_shutdown()
    tasks = [t for t in (_sync_worker_task, _sync_task, _enrich_task) if t and not t.done()]
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


app.on_startup(startup)
app.on_shutdown(shutdown)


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


def version_profile_summary(profile: dict[str, Any] | None) -> str:
    """Compact 1-line summary of observed version numbers for a vendor/product selection."""
    if not profile or not profile.get('sampled_cves'):
        return ''
    examples = profile.get('examples') or []
    if examples:
        lo, hi = profile.get('min_version'), profile.get('max_version')
        span = lo if lo == hi else f'{lo} – {hi}'
        return f"Observed versions: {span} · e.g. {', '.join(examples[:5])}"
    raw = profile.get('raw_samples') or []
    if raw:
        return f"No numeric versions yet ({profile['sampled_cves']} advisories) · seen: {', '.join(raw[:3])}"
    return f"No version numbers observed in {profile['sampled_cves']} advisories"


def inbox_reason_parts(
    uncovered: list[str] | None,
    active_rules: list[dict[str, Any]],
) -> tuple[list[tuple[str, list[dict[str, Any]]]], list[str]]:
    """Split uncovered 'vendor/product' items into (matched_version_rules, unruled_products).

    Items matching an enabled rule (e.g. a deployed/baseline/older version rule) stayed in the
    Inbox because the configured version is affected or could not be safely ruled out — not because
    no rule exists for the product.
    """
    matched_rules: list[tuple[str, list[dict[str, Any]]]] = []
    unruled: list[str] = []
    enabled = [r for r in active_rules if r.get('enabled', True)]
    for entry in uncovered or ():
        if '/' in entry:
            vendor, product = entry.split('/', 1)
            hits = [r for r in enabled if rules_engine.product_matches_rule(vendor, product, r)]
        else:
            hits = []
        if hits:
            matched_rules.append((entry, hits))
        else:
            unruled.append(entry)
    return matched_rules, unruled


def format_inbox_reasons(
    uncovered: list[str] | None,
    active_rules: list[dict[str, Any]],
    limit: int = 3,
) -> tuple[str | None, str | None]:
    """Return (affected_rule_line, unruled_line) explaining why an Inbox item was not auto-filed."""
    matched_rules, unruled = inbox_reason_parts(uncovered, active_rules)
    affected_line: str | None = None
    unruled_line: str | None = None
    if matched_rules:
        if len(matched_rules) == 1:
            entry, hits = matched_rules[0]
            rule_labels = ', '.join(rule_short_label(r) for r in hits)
            affected_line = f"May affect {rule_labels}: {entry.replace('/', ' / ', 1)}"
        else:
            shown = [entry.replace('/', ' / ', 1) for entry, _ in matched_rules[:limit]]
            suffix = f' +{len(matched_rules) - limit} more' if len(matched_rules) > limit else ''
            seen_ids: set[Any] = set()
            rule_names: list[str] = []
            for _, hits in matched_rules:
                for r in hits:
                    key = r.get('id', rule_short_label(r))
                    if key not in seen_ids:
                        seen_ids.add(key)
                        rule_names.append((r.get('name') or '').strip() or rule_short_label(r))
            rules_txt = ', '.join(rule_names[:limit]) + (f' +{len(rule_names) - limit}' if len(rule_names) > limit else '')
            affected_line = f"May affect ({rules_txt}): {', '.join(shown)}{suffix}"
    if unruled:
        shown = [item.replace('/', ' / ', 1) for item in unruled[:limit]]
        suffix = f' +{len(unruled) - limit} more' if len(unruled) > limit else ''
        unruled_line = 'No rule yet: ' + ', '.join(shown) + suffix
    return affected_line, unruled_line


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


_SEVERITY_STYLES: dict[str, tuple[str, str]] = {
    'CRITICAL': ('CRITICAL', 'bg-red-700 text-white'),
    'HIGH': ('HIGH', 'bg-orange-700 text-white'),
    'MEDIUM': ('MEDIUM', 'bg-amber-600 text-white'),
    'LOW': ('LOW', 'bg-slate-600 text-white'),
    'NONE': ('NONE', 'bg-slate-300 text-gray-900'),
}

_RULE_KIND_BADGE: dict[str, tuple[str, str]] = {
    'deployed': ('Deployed', 'bg-blue-100 text-blue-900 border border-blue-200'),
    'exclude': ('Not deployed', 'bg-gray-200 text-gray-900 border border-gray-300'),
    'baseline': ('Baseline', 'bg-indigo-100 text-indigo-900 border border-indigo-200'),
    'older': ('Older retired', 'bg-purple-100 text-purple-900 border border-purple-200'),
}

_REMEDIATION_AVAILABLE_OPTIONS: dict[str, str] = {
    '': 'Unassessed',
    'patch': 'Patch available',
    'workaround': 'Workaround only',
    'none': 'None available',
}

_REMEDIATION_APPROACH_OPTIONS: dict[str, str] = {
    '': 'Not chosen',
    'patch': 'Patch',
    'workaround': 'Workaround',
    'compensating_control': 'Compensating control',
    'not_used': 'Feature / config not used',
    'mitigated': 'Mitigated (auth / policy)',
    'waiting_vendor': 'Waiting on vendor',
}

_REMEDIATION_STATUS_OPTIONS: dict[str, str] = {
    '': 'Not started',
    'investigating': 'Investigating',
    'testing': 'Testing',
    'deploying': 'Deploying',
    'deployed': 'Deployed (rule updated)',
    'in_place': 'Mitigated / in place',
}


def remediation_summary(item: dict[str, Any]) -> str:
    """Compact human-readable remediation summary for badges/history cards."""
    parts = []
    avail = item.get('remediation_available') or ''
    app_val = item.get('remediation_approach') or ''
    stat = item.get('remediation_status') or ''
    if avail:
        parts.append(_REMEDIATION_AVAILABLE_OPTIONS.get(avail, avail))
    if app_val:
        parts.append(_REMEDIATION_APPROACH_OPTIONS.get(app_val, app_val))
    if stat:
        parts.append(_REMEDIATION_STATUS_OPTIONS.get(stat, stat))
    return ' · '.join(parts)


def _short_date(value: str | None) -> str:
    if not value:
        return '—'
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return dt.strftime('%b %d, %Y').replace(' 0', ' ')
    except ValueError:
        return readable_date(value)


_VENDOR_SEVERITY_STYLES: dict[str, str] = {
    'CRITICAL': 'bg-red-50 text-red-900 border border-red-400',
    'HIGH': 'bg-orange-50 text-orange-900 border border-orange-400',
    'MEDIUM': 'bg-amber-50 text-amber-950 border border-amber-400',
    'LOW': 'bg-slate-100 text-slate-800 border border-slate-400',
    'NONE': 'bg-gray-100 text-gray-800 border border-gray-300',
}


def _severity_pill(severity: str | None, csaf_severity: str | None = None) -> None:
    nvd_key = (severity or '').upper()
    csaf_key = (csaf_severity or '').upper()
    if not nvd_key and csaf_key in _SEVERITY_STYLES:
        label, cls = _SEVERITY_STYLES[csaf_key]
        ui.label(f'Vendor: {label}').classes(f'{cls} text-xs font-bold px-2 py-0.5 rounded shrink-0').tooltip(f'Vendor CSAF severity: {label}')
        return
    label, cls = _SEVERITY_STYLES.get(nvd_key, ('UNRATED', 'bg-gray-200 text-gray-800'))
    pill = ui.label(label).classes(f'{cls} text-xs font-bold px-2 py-0.5 rounded shrink-0')
    if csaf_key and csaf_key != nvd_key and csaf_key in _VENDOR_SEVERITY_STYLES:
        pill.tooltip(f'NVD severity: {label}')
        v_cls = _VENDOR_SEVERITY_STYLES[csaf_key]
        ui.label(f'Vendor: {csaf_key}').classes(f'{v_cls} text-xs font-bold px-2 py-0.5 rounded shrink-0').tooltip(
            f'Vendor CSAF severity: {csaf_key} (NVD: {label})'
        )


def _header_status_text() -> str:
    if enrich_state and ('Enriching' in enrich_state or 'Learning' in enrich_state):
        return enrich_state
    if sync_state.startswith('Syncing'):
        return sync_state
    if sync_state.startswith('Sync failed'):
        return 'Sync failed'
    if sync_state.startswith('Sync complete'):
        return sync_state.split(' · ', 1)[0]
    return sync_state


def _header_status_tooltip() -> str:
    parts = [sync_state]
    if enrich_state:
        parts.append(enrich_state)
    return ' · '.join(p for p in parts if p)


def show_nvd_detail(cve_id: str) -> None:
    try:
        cve = store.advisory_detail(cve_id)
    except ValueError as exc:
        ui.label(str(exc)).classes('text-sm text-gray-700')
        return
    if not isinstance(cve, dict):
        ui.label('No NVD details available.').classes('text-sm text-gray-700')
        return

    with ui.column().classes('w-full gap-3'):
        with ui.column().classes('w-full bg-gray-50 border border-gray-200 rounded-md p-3 gap-1'):
            ui.label('Source & scoring').classes('text-xs font-bold uppercase tracking-wide text-gray-700')
            ui.label(f"CNA: {cve.get('sourceIdentifier') or '—'} · Status: {cve.get('vulnStatus') or '—'}").classes('text-sm text-gray-900 break-words')
            ui.label(f"Published {readable_date(cve.get('published'))} · Modified {readable_date(cve.get('lastModified'))}").classes('text-xs text-gray-700')
            metrics_map = cve.get('metrics')
            if isinstance(metrics_map, dict):
                for key, metrics in metrics_map.items():
                    for metric in metrics or []:
                        if not isinstance(metric, dict):
                            continue
                        raw_data = metric.get('cvssData')
                        data = raw_data if isinstance(raw_data, dict) else {}
                        sev = data.get('baseSeverity') or metric.get('baseSeverity') or ''
                        ui.label(
                            f"{key}: {data.get('baseScore', '—')} {sev} · {data.get('vectorString', '—')} ({metric.get('type', '—')})"
                        ).classes('font-mono text-xs text-gray-800 break-all')
            cwes: list[str] = []
            for weakness in cve.get('weaknesses') or []:
                if not isinstance(weakness, dict):
                    continue
                for d in weakness.get('description') or []:
                    if isinstance(d, dict) and d.get('lang') == 'en' and d.get('value'):
                        cwes.append(str(d['value']))
            if cwes:
                ui.label('CWE: ' + ', '.join(dict.fromkeys(cwes))).classes('text-sm text-gray-800')

        active_rules = [rule for rule in store.rules_list(include_stats=False) if rule.get('enabled')]
        monitored_vendors = {v['vendor'].casefold() for v in store.coverage()}
        configurations = cve.get('configurations') or []

        def show_node(node: Any, depth: int = 0, negated: bool = False) -> None:
            if depth > _MAX_NODE_DEPTH or not isinstance(node, dict):
                return
            is_negated = negated or bool(node.get('negate'))
            with ui.column().classes('ml-3 border-l-2 border-gray-300 pl-3 gap-1 w-full'):
                ui.label(f"{node.get('operator', 'OR')}" + (' · NOT' if node.get('negate') else '')).classes('text-xs font-semibold text-gray-700')
                for match in node.get('cpeMatch') or []:
                    if not isinstance(match, dict):
                        continue
                    bounds = ', '.join(
                        f'{k}: {match[k]}'
                        for k in ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding')
                        if k in match
                    )
                    prefix_lbl = 'Affected' if match.get('vulnerable') else 'Context'
                    text = f"{prefix_lbl}: {match.get('criteria', '—')}" + (f' · {bounds}' if bounds else '')
                    status, rule_id = ('uncovered', None) if is_negated else rules_engine.match_status(match, active_rules, monitored_vendors)
                    if status == 'covered':
                        ui.label(f'{text} · rule #{rule_id}').classes('font-mono text-xs break-all line-through text-gray-500')
                    elif status == 'unmonitored':
                        ui.label(f'{text} · unmonitored').classes('font-mono text-xs break-all text-gray-500')
                    else:
                        ui.label(text).classes('font-mono text-xs break-all text-gray-900')
                for child in node.get('children') or []:
                    show_node(child, depth + 1, is_negated)

        if configurations:
            with ui.expansion(f'NVD CPE configurations ({len(configurations)})', value=True).classes('w-full border border-gray-300 rounded-md text-sm bg-white'):
                for configuration in configurations:
                    if isinstance(configuration, dict):
                        for node in configuration.get('nodes') or []:
                            show_node(node)
        else:
            ui.label('No NVD CPE configurations supplied yet.').classes('text-sm text-gray-700')

        if cve.get('affected'):
            v_aliases, p_aliases = store.approved_alias_maps()
            cna_entries = rules_engine.nvd_affected_entries(cve, v_aliases, p_aliases)
            title = f'CNA affected products ({len(cna_entries)})'
            with ui.expansion(title, value=not configurations).classes('w-full border border-gray-300 rounded-md text-sm bg-white'):
                if configurations:
                    ui.label('Informational — NVD CPE configurations or linked CSAF take precedence.').classes('text-xs text-gray-600 mb-1')
                if not cna_entries:
                    ui.label('CNA affected data declares no affected products.').classes('text-sm text-gray-700')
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
                        status, rule_id = rules_engine.nvd_affected_entry_status(entry, active_rules, monitored_vendors)
                        if status == 'covered':
                            ui.label(f'{text} · rule #{rule_id}').classes('font-mono text-xs break-all line-through text-gray-500')
                        elif status == 'unmonitored':
                            ui.label(f'{text} · unmonitored').classes('font-mono text-xs break-all text-gray-500')
                        else:
                            ui.label(text).classes('font-mono text-xs break-all text-gray-900')
                    if len(cna_entries) > 50:
                        ui.label(f'+{len(cna_entries) - 50} more CNA entries').classes('text-xs text-gray-600')

        references = [
            ref['url'] for ref in (cve.get('references') or [])
            if isinstance(ref, dict) and isinstance(ref.get('url'), str) and ref['url'].startswith(('https://', 'http://'))
        ]
        if references:
            with ui.expansion(f'References ({len(references)})', value=False).classes('w-full border border-gray-300 rounded-md text-sm bg-white'):
                for url in references[:30]:
                    ui.link(url, url, new_tab=True).classes('text-sm text-blue-800 break-all block py-0.5')


def show_csaf_detail(cve_id: str) -> None:
    documents = store.csaf_details(cve_id)
    if not documents:
        ui.label('No CSAF documents are linked to this advisory.').classes('text-sm text-gray-700')
        return
    affected_docs = [
        d['tracking_id'] for d in documents
        if (d.get('status') or '').casefold() != 'superseded'
        and ((d.get('product_status') or {}).get('known_affected') or (d.get('product_status') or {}).get('first_affected'))
    ]
    not_affected_docs = [
        d['tracking_id'] for d in documents
        if (d.get('status') or '').casefold() != 'superseded' and d.get('not_affected_only')
    ]
    with ui.column().classes('w-full gap-3'):
        if affected_docs and not_affected_docs:
            with ui.column().classes('w-full bg-amber-50 border border-amber-300 rounded-md p-3 gap-0.5'):
                ui.label('Conflicting vendor advisories').classes('text-xs font-bold text-amber-950')
                ui.label(
                    f"{', '.join(affected_docs)} reports affected products while {', '.join(not_affected_docs)} reports not affected. "
                    'Affected advisories are shown first.'
                ).classes('text-xs text-amber-950 break-words')

        for doc in documents:
            statuses = doc.get('product_status') or {}
            is_superseded = (doc.get('status') or '').casefold() == 'superseded'
            is_not_affected_only = bool(doc.get('not_affected_only'))
            has_affected = bool(statuses.get('known_affected') or statuses.get('first_affected'))
            has_fixed = bool(statuses.get('fixed') or statuses.get('first_fixed'))
            card_cls = 'bg-gray-50 border-gray-200' if (is_superseded or is_not_affected_only) else 'bg-white border-gray-300'

            refs = doc.get('references') or []
            article_url = next(
                (u for u in refs if isinstance(u, str) and u.startswith(('https://', 'http://')) and not u.lower().endswith(('.json', '.csaf'))),
                None,
            )

            with ui.column().classes(f'w-full border rounded-md p-3 gap-2 {card_cls}'):
                with ui.row().classes('w-full items-start justify-between gap-2'):
                    with ui.column().classes('gap-0.5 flex-1 min-w-0'):
                        with ui.row().classes('items-center gap-1.5 flex-wrap'):
                            ui.label(doc.get('title') or doc['tracking_id']).classes('text-sm font-semibold text-gray-900 break-words')
                            if is_superseded:
                                ui.label('SUPERSEDED').classes('text-xs font-bold px-1.5 py-0.5 rounded bg-gray-200 text-gray-700')
                            elif has_affected:
                                ui.label('AFFECTED').classes('text-xs font-bold px-1.5 py-0.5 rounded bg-rose-100 text-rose-900 border border-rose-300')
                            elif has_fixed:
                                ui.label('FIXED').classes('text-xs font-bold px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-900 border border-emerald-300')
                            elif is_not_affected_only:
                                ui.label('NOT AFFECTED').classes('text-xs font-bold px-1.5 py-0.5 rounded bg-slate-200 text-slate-800')
                        meta = f"{doc.get('publisher') or '—'} · {doc['tracking_id']}"
                        if doc.get('status'):
                            meta += f" · {doc['status']}"
                        ui.label(meta).classes('text-xs font-medium text-gray-700')
                        dates = f"Published {readable_date(doc.get('initial_release'))} · Updated {readable_date(doc.get('current_release'))}"
                        if doc.get('severity'):
                            dates += f" · {doc['severity']}"
                        ui.label(dates).classes('text-xs text-gray-600')
                    with ui.row().classes('items-center gap-2 shrink-0'):
                        if article_url:
                            ui.link('Advisory ↗', article_url, new_tab=True).classes('text-xs font-semibold text-blue-800')
                        if (doc.get('url') or '').startswith(('https://', 'http://')):
                            ui.link('CSAF JSON ↗' if article_url else 'Open ↗', doc['url'], new_tab=True).classes('text-xs font-medium text-gray-700 hover:text-blue-800')

                scores = doc.get('scores') or []
                if scores:
                    with ui.column().classes('w-full bg-gray-50 border border-gray-200 rounded p-2.5 gap-0.5'):
                        ui.label('Vendor CVSS score').classes('text-xs font-bold uppercase tracking-wide text-gray-700')
                        for sc in scores:
                            score_val = sc.get('base_score')
                            sev_val = sc.get('base_severity') or ''
                            vec = sc.get('vector') or ''
                            line = f"CVSS {sc.get('version') or '—'}: {score_val if score_val is not None else '—'} {sev_val}".strip()
                            if vec:
                                line += f' · {vec}'
                            ui.label(line).classes('font-mono text-xs text-gray-900 break-all')

                shown_text: set[str] = set()
                for threat in doc.get('threats') or []:
                    details = (threat.get('details') or '').strip()
                    if not details:
                        continue
                    shown_text.add(' '.join(details.split()).casefold())
                    label = (threat.get('category') or 'Threat').replace('_', ' ').capitalize()
                    with ui.column().classes('w-full bg-blue-50 border border-blue-200 rounded p-2.5 gap-0.5'):
                        ui.label(label).classes('text-xs font-bold text-blue-950')
                        ui.label(details).classes('text-sm text-blue-950 whitespace-pre-wrap break-words')

                if statuses:
                    with ui.column().classes('w-full gap-1'):
                        ui.label('Product status').classes('text-xs font-bold uppercase tracking-wide text-gray-700')
                        for status_key, info in statuses.items():
                            sample = info.get('sample') or []
                            count = info.get('count', 0)
                            extra = f' (+{count - len(sample)} more)' if count > len(sample) else ''
                            lbl = status_key.replace('_', ' ').capitalize()
                            tone = 'text-red-800' if 'affected' in status_key and 'not' not in status_key else (
                                'text-emerald-800' if 'fixed' in status_key else 'text-gray-700'
                            )
                            with ui.row().classes('w-full items-baseline gap-2 flex-wrap'):
                                ui.label(f'{lbl} ({count}):').classes(f'text-xs font-semibold {tone}')
                                if sample:
                                    ui.label(', '.join(sample) + extra).classes('text-xs text-gray-800 break-words')

                remediations = doc.get('remediations') or []
                if remediations:
                    with ui.expansion(f'Remediations ({len(remediations)})', value=True).classes('w-full border border-gray-200 rounded text-sm'):
                        for remediation in remediations:
                            text = (remediation.get('category') or 'Remediation').replace('_', ' ').capitalize()
                            if remediation.get('fixed_version'):
                                text += f" · fixed in {remediation['fixed_version']}"
                            url = remediation.get('url')
                            if url:
                                ui.link(text, url, new_tab=True).classes('text-sm font-medium text-blue-800 break-all')
                            else:
                                ui.label(text).classes('text-sm font-medium text-gray-900')
                            if remediation.get('details'):
                                ui.label(remediation['details']).classes('text-xs text-gray-800 whitespace-pre-wrap break-words ml-2 mb-1')

                extra_notes = [
                    n for n in (doc.get('notes') or [])
                    if (n.get('text') or '').strip() and ' '.join((n.get('text') or '').split()).casefold() not in shown_text
                ]
                if extra_notes:
                    with ui.expansion(f'Notes ({len(extra_notes)})', value=False).classes('w-full border border-gray-200 rounded text-sm'):
                        for note in extra_notes:
                            heading = note.get('title') or (note.get('category') or 'Note').replace('_', ' ').capitalize()
                            ui.label(heading).classes('text-xs font-bold text-gray-900 mt-1')
                            ui.label((note.get('text') or '').strip()).classes('text-sm text-gray-800 whitespace-pre-wrap break-words')

                if refs:
                    with ui.expansion(f'References ({len(refs)})', value=False).classes('w-full border border-gray-200 rounded text-sm'):
                        for url in refs[:20]:
                            ui.link(url, url, new_tab=True).classes('text-xs text-blue-800 break-all block py-0.5')


@ui.page('/', language='en-US')
def index():
    ui.page_title('FleetCVEs')
    ui.colors(primary='#285c86')
    ui.query('body').classes('bg-gray-100 text-gray-900 overflow-x-hidden')

    drawer_state: dict[str, Any] = {'item': None}
    fleet_state: dict[str, Any] = {'vendor': None}
    # Permanent root container so dialogs and notifications never die when refreshables clear.
    dialog_host = ui.element('div')

    def notify(message: str, **kwargs: Any) -> None:
        with dialog_host:
            ui.notify(message, **kwargs)

    async def run_change(action, on_done=None, success_msg: str | None = None) -> bool:
        try:
            await asyncio.to_thread(action)
        except (ValueError, KeyError) as exc:
            notify(str(exc), type='negative')
            return False
        if on_done:
            on_done()
        if success_msg:
            notify(success_msg)
        return True

    # --- Top Navigation Header ---
    with ui.header(elevated=False).classes('bg-white text-gray-900 border-b border-gray-300 px-4 py-0 h-14 flex items-center'):
        with ui.row().classes('w-full max-w-5xl mx-auto items-center justify-between gap-4'):
            with ui.row().classes('items-center gap-6'):
                ui.label('FleetCVEs').classes('text-lg font-bold tracking-tight text-gray-900')
                with ui.tabs().props('dense no-caps indicator-color=primary active-color=primary').classes('text-gray-700 font-medium') as tabs:
                    inbox_tab = ui.tab('Inbox')
                    verified_tab = ui.tab('Verified')
                    history_tab = ui.tab('History')
                    fleet_tab = ui.tab('Fleet')
                    sources_tab = ui.tab('Sources')
            with ui.row().classes('items-center gap-2'):
                status_chip = ui.label().classes('text-xs font-medium text-gray-700 bg-gray-100 border border-gray-300 px-2.5 py-1 rounded cursor-default max-w-56 overflow-hidden')
                status_tip = ui.tooltip('')

                def _refresh_header_status() -> None:
                    status_chip.text = _header_status_text()
                    status_tip.text = _header_status_tooltip()

                _refresh_header_status()
                ui.timer(2, _refresh_header_status)
                ui.button('Sync now', icon='sync', on_click=lambda: asyncio.create_task(sync_and_refresh())).props('unelevated dense no-caps size=sm color=primary')

    # --- Slide-Over Right Detail Drawer ---
    with ui.right_drawer(value=False, fixed=True, elevated=True).props('width=600 overlay bordered').classes('bg-white p-0') as detail_drawer:
        detail_container = ui.column().classes('w-full h-full gap-0')

    # --- Shared Dialogs ---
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
        with dialog_host, ui.dialog() as dialog, ui.card().classes('w-full max-w-xl'):
            ui.label('Edit rule' if editing else 'Create triage rule').classes('text-lg font-semibold text-gray-900')
            rname = ui.input('Friendly name (optional, e.g. BIG-IP)', value=(existing.get('name') or '') if existing else '').props('dense outlined').classes('w-full')
            kind = ui.select(
                {
                    'exclude': 'Product not deployed',
                    'deployed': 'Deployed version(s)',
                    'baseline': 'Minimum deployed version (single branch)',
                    'older': 'Older versions not deployed',
                },
                value=default_kind,
                label='Rule type',
            ).props('dense outlined').classes('w-full')
            rvendor = ui.input('Vendor', value=existing['vendor'] if existing else initial_vendor).props('dense outlined').classes('w-full')
            rproduct = ui.textarea(
                'Products or glob patterns (one per line, e.g. nginx* or big-ip_local_traffic_manager)',
                value=existing['product'] if existing else initial_products,
            ).props('rows=4 dense outlined').classes('w-full font-mono text-xs')
            preview_label = ui.label('').classes('text-xs text-gray-700')
            versions_label = ui.label('').classes('text-xs font-medium text-blue-900 bg-blue-50 border border-blue-200 rounded px-2.5 py-1.5 w-full')
            versions_label.set_visibility(False)

            preview_state: dict[str, Any] = {'last': None, 'seq': 0, 'task': None}

            async def _run_preview(seq: int, v_txt: str, p_txt: str, delay: float) -> None:
                try:
                    if delay > 0:
                        await asyncio.sleep(delay)
                    if dialog.is_deleted or seq != preview_state['seq']:
                        return
                    profile = await asyncio.to_thread(store.product_version_profile, v_txt, p_txt, 40)
                    if dialog.is_deleted or seq != preview_state['seq']:
                        return
                    matched = profile['matched_products']
                    if not matched:
                        preview_label.text = 'Matches 0 known products currently in DB (will still match future CVEs).'
                        versions_label.set_visibility(False)
                    else:
                        sample = ', '.join(matched[:6]) + (f' +{len(matched) - 6} more' if len(matched) > 6 else '')
                        preview_label.text = f"Matches {len(matched)} known {'product' if len(matched) == 1 else 'products'}: {sample}"
                        v_summary = version_profile_summary(profile)
                        versions_label.text = v_summary
                        versions_label.set_visibility(bool(v_summary))
                except asyncio.CancelledError:
                    return

            def schedule_preview(delay: float = 0.25) -> None:
                v_txt = (rvendor.value or '').strip()
                p_txt = (rproduct.value or '').strip()
                key = (v_txt, p_txt)
                if key == preview_state['last']:
                    return
                preview_state['last'] = key
                preview_state['seq'] += 1
                seq = preview_state['seq']
                prev_task = preview_state['task']
                if prev_task and not prev_task.done():
                    prev_task.cancel()
                if not v_txt or not p_txt:
                    preview_label.text = ''
                    versions_label.set_visibility(False)
                    preview_state['task'] = None
                    return
                preview_state['task'] = asyncio.create_task(_run_preview(seq, v_txt, p_txt, delay))

            def _cancel_preview_on_close(e: Any) -> None:
                if not e.value:
                    prev_task = preview_state['task']
                    if prev_task and not prev_task.done():
                        prev_task.cancel()

            dialog.on_value_change(_cancel_preview_on_close)
            rvendor.on_value_change(lambda _: schedule_preview())
            rproduct.on_value_change(lambda _: schedule_preview())
            branch = ui.input('Numeric branch (e.g. 17.6)', value=(existing.get('branch') or '') if existing else '').props('dense outlined').classes('w-full')
            minimum = ui.input('Version(s)', value=(existing.get('minimum_version') or '') if existing else '').props('dense outlined').classes('w-full')
            hint = ui.label('').classes('text-xs text-gray-700')
            reason = ui.input('Reason (required for not deployed / older)', value=(existing.get('reason') or '') if existing else '').props('dense outlined').classes('w-full')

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
            schedule_preview(delay=0.0)

            async def save() -> None:
                selected_kind = kind.value
                b_val = (branch.value or '') if selected_kind == 'baseline' else ''
                m_val = (minimum.value or '') if selected_kind in ('deployed', 'baseline', 'older') else ''
                v_val, p_val, reas_val, n_val = rvendor.value or '', rproduct.value or '', reason.value or '', rname.value or ''
                save_btn.disable()
                try:
                    if existing is not None:
                        ok = await run_change(
                            lambda: store.update_rule(
                                existing['id'], selected_kind, v_val, p_val, b_val, m_val, reas_val, n_val,
                            ),
                            refresh_all_views,
                            'Rule updated',
                        )
                    else:
                        ok = await run_change(
                            lambda: store.add_rule(
                                selected_kind, v_val, p_val, b_val, m_val, reas_val, n_val,
                            ),
                            refresh_all_views,
                            'Rule saved',
                        )
                    if ok:
                        dialog.close()
                finally:
                    save_btn.enable()

            with ui.row().classes('w-full justify-end gap-2 mt-2'):
                ui.button('Cancel', on_click=dialog.close).props('outline no-caps color=grey-8')
                save_btn = ui.button('Save changes' if editing else 'Create rule', on_click=save).props('unelevated no-caps color=primary')
        dialog.open()

    def open_product_rule_dialog(cve_id: str) -> None:
        all_pairs = store.advisory_products(cve_id)
        all_rules = store.rules_list(include_stats=False)
        pairs = available_rule_products(all_pairs, all_rules)
        if not pairs:
            notify('All mapped products for this advisory are already marked as not deployed.', type='info')
            return
        active_rules = [rule for rule in all_rules if rule.get('enabled')]
        monitored_set = {v['vendor'].casefold() for v in store.coverage()}
        uncovered = store.uncovered_by_cve([cve_id], active_rules, monitored_set).get(cve_id) or []
        matched_rules, unruled = inbox_reason_parts(uncovered, active_rules)
        unruled_keys = {label.casefold() for label in unruled}
        matched_map = {label.casefold(): hits for label, hits in matched_rules}

        def _pair_rank(p: dict[str, Any]) -> tuple[int, str, str]:
            key = f"{p['vendor']}/{p['product']}".casefold()
            if key in unruled_keys:
                rank = 0
            elif key in matched_map:
                rank = 1
            else:
                rank = 2
            return (rank, p['vendor'].casefold(), p['product'].casefold())

        pairs = sorted(pairs, key=_pair_rank)
        hidden = len(all_pairs) - len(pairs)

        def _pair_option_label(p: dict[str, Any]) -> str:
            base = f"{p['vendor']} / {p['product']}"
            key = f"{p['vendor']}/{p['product']}".casefold()
            if key in unruled_keys:
                return f'{base} (no rule yet)'
            if key in matched_map:
                names = ', '.join((r.get('name') or '').strip() or f"#{r['id']}" for r in matched_map[key])
                return f'{base} (in {names})'
            return base

        with dialog_host, ui.dialog() as dialog, ui.card().classes('w-full max-w-lg'):
            ui.label('Rule for product').classes('text-lg font-semibold text-gray-900')
            ui.label(f'From {cve_id} · Applies to all matching existing and future advisories.').classes('text-sm text-gray-700')
            if hidden:
                ui.label(f"{hidden} already-excluded {'product' if hidden == 1 else 'products'} hidden.").classes('text-xs text-gray-600')
            pair = ui.select({i: _pair_option_label(p) for i, p in enumerate(pairs)}, value=0, label='Product').props('dense outlined').classes('w-full')
            pair_versions_label = ui.label('').classes('text-xs font-medium text-blue-900 bg-blue-50 border border-blue-200 rounded px-2.5 py-1.5 w-full')
            pair_versions_label.set_visibility(False)

            existing_container = ui.column().classes('w-full gap-1.5 bg-gray-50 border border-gray-300 rounded p-3')

            pair_preview_state: dict[str, Any] = {'seq': 0, 'task': None}

            async def _load_pair_versions(seq: int, v_name: str, p_name: str) -> None:
                try:
                    profile = await asyncio.to_thread(store.product_version_profile, v_name, [p_name], 40)
                    if dialog.is_deleted or seq != pair_preview_state['seq']:
                        return
                    v_summary = version_profile_summary(profile)
                    pair_versions_label.text = v_summary
                    pair_versions_label.set_visibility(bool(v_summary))
                except asyncio.CancelledError:
                    return

            def refresh_existing_rules() -> None:
                existing_container.clear()
                pair_preview_state['seq'] += 1
                seq = pair_preview_state['seq']
                prev_task = pair_preview_state['task']
                if prev_task and not prev_task.done():
                    prev_task.cancel()
                if pair.value is None or not (0 <= pair.value < len(pairs)):
                    pair_versions_label.set_visibility(False)
                    existing_container.set_visibility(False)
                    pair_preview_state['task'] = None
                    return
                sel = pairs[pair.value]
                pair_versions_label.set_visibility(False)
                pair_preview_state['task'] = asyncio.create_task(_load_pair_versions(seq, sel['vendor'], sel['product']))
                vendor_rules = [r for r in all_rules if r['vendor'].casefold() == sel['vendor'].casefold()]
                if not vendor_rules:
                    existing_container.set_visibility(False)
                    return
                existing_container.set_visibility(True)
                with existing_container:
                    ui.label(f"Add {sel['product']} to an existing {sel['vendor']} rule").classes('text-xs font-semibold text-gray-800')
                    with ui.row().classes('w-full items-center gap-2'):
                        target_select = ui.select(
                            {r['id']: f"#{r['id']} · {rule_short_label(r)}" for r in vendor_rules},
                            value=vendor_rules[0]['id'],
                        ).props('dense outlined bg-color=white').classes('flex-1')

                        async def attach_to_existing() -> None:
                            if target_select.value is None:
                                return
                            target_id = target_select.value
                            attach_btn.disable()
                            try:
                                ok = await run_change(
                                    lambda: store.add_products_to_rule(target_id, [sel['product']]),
                                    refresh_all_views,
                                    f"Added {sel['vendor']}/{sel['product']} to rule #{target_id}",
                                )
                                if ok:
                                    dialog.close()
                            finally:
                                attach_btn.enable()

                        attach_btn = ui.button('Add to rule', on_click=attach_to_existing).props('unelevated dense no-caps color=primary')

            def _cancel_pair_preview_on_close(e: Any) -> None:
                if not e.value:
                    prev_task = pair_preview_state['task']
                    if prev_task and not prev_task.done():
                        prev_task.cancel()

            dialog.on_value_change(_cancel_pair_preview_on_close)
            pair.on_value_change(lambda _: refresh_existing_rules())
            refresh_existing_rules()

            with ui.expansion('Or create a new rule', value=False).classes('w-full border border-gray-300 rounded text-sm'):
                rule_name = ui.input('Friendly name (optional)').props('dense outlined').classes('w-full')
                rule_kind = ui.select(
                    {
                        'exclude': 'Product not deployed',
                        'deployed': 'Deployed version(s)',
                        'baseline': 'Minimum deployed version (branch)',
                        'older': 'Older versions not deployed',
                    },
                    value='exclude',
                    label='Rule type',
                ).props('dense outlined').classes('w-full')
                rule_branch = ui.input('Numeric branch (e.g. 17.6)').props('dense outlined').classes('w-full')
                rule_minimum = ui.input('Version(s) (e.g. 17.1.3.1)').props('dense outlined').classes('w-full')
                rule_branch.set_visibility(False)
                rule_minimum.set_visibility(False)
                rule_reason = ui.input('Reason (required for not deployed / older)').props('dense outlined placeholder="Product not deployed"').classes('w-full')

                def sync_kind(val: str) -> None:
                    rule_branch.set_visibility(val == 'baseline')
                    rule_minimum.set_visibility(val in ('deployed', 'baseline', 'older'))

                rule_kind.on_value_change(lambda e: sync_kind(e.value))

                async def save_rule() -> None:
                    if not pairs or pair.value is None or not (0 <= pair.value < len(pairs)):
                        notify('No product mapping available for this advisory.', type='negative')
                        return
                    selected = pairs[pair.value]
                    rk = rule_kind.value
                    rb = (rule_branch.value or '') if rk == 'baseline' else ''
                    rm = (rule_minimum.value or '') if rk in ('deployed', 'baseline', 'older') else ''
                    rr = rule_reason.value or ''
                    rn = rule_name.value or ''
                    create_btn.disable()
                    try:
                        ident = await asyncio.to_thread(
                            store.add_rule, rk, selected['vendor'], [selected['product']], rb, rm, rr, rn,
                        )
                    except ValueError as exc:
                        notify(str(exc), type='negative')
                        return
                    finally:
                        create_btn.enable()
                    dialog.close()
                    refresh_all_views()
                    count = await asyncio.to_thread(store.rule_archived_count, ident)
                    notify(f'Rule saved · {count:,} auto-filed')

                create_btn = ui.button('Create rule', on_click=save_rule).props('unelevated dense no-caps color=primary').classes('mt-2')

            with ui.row().classes('w-full justify-end'):
                ui.button('Close', on_click=dialog.close).props('outline no-caps color=grey-8')
        dialog.open()

    def render_detail_drawer() -> None:
        detail_container.clear()
        item = drawer_state['item']
        if not item:
            return
        cid = item['id']
        latest = store.advisories(search=cid, state='all', scope='all', limit=20)
        fresh = next((row for row in latest if row['id'] == cid), item)
        drawer_state['item'] = fresh
        sources = fresh.get('sources') or 'nvd'
        all_rules = store.rules_list(include_stats=False)
        active_rules = [r for r in all_rules if r.get('enabled')]
        monitored_set = {v['vendor'].casefold() for v in store.coverage()}
        rules_by_id = {r['id']: r for r in all_rules}
        uncovered = store.uncovered_by_cve([cid], active_rules, monitored_set).get(cid)
        impacts = store.csaf_impacts_by_cve([cid]).get(cid) or []
        prod_rows = store.advisory_products(cid)

        with detail_container:
            # Drawer header
            with ui.column().classes('w-full border-b border-gray-300 px-4 py-3 bg-gray-50 gap-2.5'):
                with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                    _severity_pill(fresh.get('severity'), fresh.get('csaf_severity'))
                    csaf_url = fresh.get('csaf_url') or ''
                    if 'nvd' in sources:
                        ui.link(cid, f"https://nvd.nist.gov/vuln/detail/{quote(cid, safe='')}", new_tab=True).classes('font-mono font-bold text-base text-gray-900 hover:text-blue-800')
                    elif csaf_url.startswith(('https://', 'http://')):
                        ui.link(cid, csaf_url, new_tab=True).classes('font-mono font-bold text-base text-gray-900 hover:text-blue-800')
                    else:
                        ui.label(cid).classes('font-mono font-bold text-base text-gray-900')
                    if sources == 'nvd,csaf':
                        ui.badge('NVD + CSAF', color='blue-8')
                    elif sources == 'csaf':
                        ui.badge('CSAF', color='deep-orange-8')
                    if fresh.get('disposition'):
                        d_label = {'not_applicable': 'N/A', 'verified': 'VERIFIED', 'resolved': 'RESOLVED', 'completed': 'COMPLETED'}.get(fresh['disposition'], fresh['disposition'].upper())
                        ui.badge(d_label, color='grey-8')
                    if fresh.get('changed_since_review'):
                        ui.badge('Changed', color='orange-9')
                    ui.space()
                    ui.button('Close', icon='close', on_click=lambda: detail_drawer.set_value(False)).props('outline dense no-caps size=sm color=grey-8')

                # Action bar with clear buttons
                with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                    for label, disp_val, color in (('N/A', 'not_applicable', 'grey-9'), ('Verify', 'verified', 'primary'), ('Resolve', 'resolved', 'positive')):
                        if fresh.get('disposition') != disp_val:
                            ui.button(
                                label,
                                on_click=lambda _, v=disp_val: change(lambda: store.set_disposition(cid, v), refresh_all_views),
                            ).props(f'outline dense no-caps size=sm color={color}')
                    if fresh.get('disposition'):
                        ui.button(
                            'Reopen',
                            on_click=lambda: change(lambda: store.set_disposition(cid, None), refresh_all_views),
                        ).props('outline dense no-caps size=sm color=grey-8')
                    if has_unexcluded_product(fresh.get('products'), all_rules):
                        ui.button('Add to rule', icon='tune', on_click=lambda: open_product_rule_dialog(cid)).props('unelevated dense no-caps size=sm color=primary')

            # Drawer tabs
            with ui.tabs().props('dense no-caps align=left indicator-color=primary active-color=primary').classes('w-full border-b border-gray-300 px-3 bg-white text-gray-800') as dtabs:
                d_overview = ui.tab('Overview')
                d_csaf = ui.tab('CSAF') if 'csaf' in sources else None
                d_nvd = ui.tab('NVD / CNA') if 'nvd' in sources else None

            with ui.scroll_area().classes('w-full flex-1'):
                with ui.tab_panels(dtabs, value=d_overview).classes('w-full bg-white'):
                    with ui.tab_panel(d_overview).classes('p-4'):
                        with ui.column().classes('w-full gap-3'):
                            if fresh.get('rule_ids'):
                                try:
                                    rids = json.loads(fresh['rule_ids'])
                                except ValueError:
                                    rids = []
                                matched_rules = [rules_by_id[rid] for rid in (rids if isinstance(rids, list) else []) if rid in rules_by_id]
                                with ui.column().classes('w-full bg-emerald-50 border border-emerald-300 rounded-md p-3 gap-1'):
                                    ui.label('Auto-filed').classes('text-xs font-bold text-emerald-950')
                                    for rule in matched_rules:
                                        ui.label(rule_summary(rule)).classes('text-sm text-emerald-950')
                                    if fresh.get('reason'):
                                        ui.label(fresh['reason']).classes('text-xs text-emerald-900')
                            elif fresh.get('disposition') == 'verified':
                                covering_hit = store.rules_covering_cves([cid], active_rules, monitored_set).get(cid)
                                if covering_hit:
                                    rids_hit, reason_hit = covering_hit
                                    rule_tags = ', '.join(f'#{rid}' for rid in rids_hit)
                                    with ui.row().classes('w-full items-center justify-between gap-2 bg-emerald-50 border border-emerald-300 rounded-md p-3'):
                                        with ui.column().classes('gap-0.5 flex-1 min-w-0'):
                                            ui.label(f'Now covered by your current rules ({rule_tags})').classes('text-sm font-semibold text-emerald-950')
                                            ui.label(reason_hit).classes('text-xs text-emerald-900 break-words')
                                        ui.button(
                                            'Mark deployed & Resolve',
                                            on_click=lambda: change(
                                                lambda: (store.set_remediation(cid, status='deployed'), store.set_disposition(cid, 'resolved')),
                                                refresh_all_views,
                                            ),
                                        ).props('unelevated dense no-caps size=sm color=positive')
                                with ui.column().classes('w-full bg-blue-50 border border-blue-300 rounded-md p-3 gap-2'):
                                    ui.label('Verified — Remediation Tracking').classes('text-xs font-bold uppercase tracking-wide text-blue-950')
                                    with ui.row().classes('w-full gap-2 flex-wrap'):
                                        d_avail = ui.select(
                                            _REMEDIATION_AVAILABLE_OPTIONS,
                                            value=fresh.get('remediation_available') or '',
                                            label='Vendor remediation',
                                        ).props('dense outlined bg-color=white').classes('flex-1 min-w-40')
                                        d_app = ui.select(
                                            _REMEDIATION_APPROACH_OPTIONS,
                                            value=fresh.get('remediation_approach') or '',
                                            label='Approach',
                                        ).props('dense outlined bg-color=white').classes('flex-1 min-w-40')
                                        d_stat = ui.select(
                                            _REMEDIATION_STATUS_OPTIONS,
                                            value=fresh.get('remediation_status') or '',
                                            label='Progress',
                                        ).props('dense outlined bg-color=white').classes('flex-1 min-w-40')
                                        d_avail.on_value_change(lambda e: change(lambda: store.set_remediation(cid, available=e.value), refresh_all_views))
                                        d_app.on_value_change(lambda e: change(lambda: store.set_remediation(cid, approach=e.value), refresh_all_views))
                                        d_stat.on_value_change(lambda e: change(lambda: store.set_remediation(cid, status=e.value), refresh_all_views))
                            elif not fresh.get('products'):
                                ui.label('No product mapping — manual review required.').classes('text-sm text-amber-950 bg-amber-50 border border-amber-300 rounded-md p-3 w-full')
                            elif fresh.get('state') == 'inbox':
                                affected_line, unruled_line = format_inbox_reasons(uncovered, active_rules, limit=4)
                                if affected_line:
                                    with ui.column().classes('w-full bg-rose-50 border border-rose-300 rounded-md p-3 gap-1'):
                                        ui.label(affected_line).classes('text-sm font-semibold text-rose-950 break-words')
                                        ui.label('A rule matches this product, but your configured version is affected or could not be safely ruled out.').classes('text-xs text-rose-900')
                                if unruled_line:
                                    with ui.row().classes('w-full items-center justify-between gap-2 bg-amber-50 border border-amber-300 rounded-md p-3'):
                                        ui.label(unruled_line).classes('text-sm font-medium text-amber-950 flex-1 break-words')
                                        if has_unexcluded_product(fresh.get('products'), all_rules):
                                            ui.button('Rule…', on_click=lambda: open_product_rule_dialog(cid)).props('unelevated dense no-caps size=sm color=primary')
                                if not affected_line and not unruled_line:
                                    ui.label(uncovered_summary(uncovered)).classes('text-sm font-medium text-amber-950 bg-amber-50 border border-amber-300 rounded-md p-3 w-full break-words')
                            elif remediation_summary(fresh):
                                ui.label('Remediation: ' + remediation_summary(fresh)).classes('text-sm font-medium text-gray-900 bg-gray-100 border border-gray-300 rounded-md px-3 py-2 w-full')

                            nvd_sev = (fresh.get('severity') or '').upper()
                            csaf_sev = (fresh.get('csaf_severity') or '').upper()
                            if csaf_sev and nvd_sev and csaf_sev != nvd_sev:
                                ui.label(
                                    f'Vendor CSAF rates this {csaf_sev} vs NVD {nvd_sev} — see the CSAF tab for the vendor CVSS vector.'
                                ).classes('text-xs font-medium text-blue-950 bg-blue-50 border border-blue-200 rounded-md px-3 py-2 w-full')

                            for imp in impacts:
                                who = ' · '.join(p for p in (imp.get('publisher'), imp.get('tracking_id')) if p)
                                with ui.column().classes('w-full bg-blue-50 border border-blue-200 rounded-md p-3 gap-0.5'):
                                    ui.label(f'{who} impact' if who else 'Vendor impact').classes('text-xs font-bold text-blue-950')
                                    ui.label(imp['impact']).classes('text-sm text-blue-950 whitespace-pre-wrap break-words')

                            with ui.column().classes('w-full gap-1'):
                                ui.label('Description').classes('text-xs font-bold uppercase tracking-wide text-gray-700')
                                ui.label(fresh.get('description') or 'No English description supplied.').classes('text-sm text-gray-900 whitespace-pre-wrap break-words leading-relaxed')

                            if prod_rows:
                                with ui.column().classes('w-full gap-1.5'):
                                    ui.label(f'Mapped products ({len(prod_rows)})').classes('text-xs font-bold uppercase tracking-wide text-gray-700')
                                    with ui.row().classes('w-full gap-1.5 flex-wrap'):
                                        for pr in prod_rows[:24]:
                                            is_mon = pr['vendor'].casefold() in monitored_set
                                            chip_cls = 'bg-gray-100 text-gray-900 border-gray-300' if is_mon else 'bg-gray-50 text-gray-600 border-gray-200'
                                            ui.label(f"{pr['vendor']} / {pr['product']}").classes(f'font-mono text-xs px-2 py-0.5 rounded border break-all {chip_cls}')
                                        if len(prod_rows) > 24:
                                            ui.label(f'+{len(prod_rows) - 24} more').classes('text-xs text-gray-600')

                            with ui.column().classes('w-full gap-1.5 pt-2 border-t border-gray-200'):
                                ui.label('Notes').classes('text-xs font-bold uppercase tracking-wide text-gray-700')
                                note_box = ui.textarea(value=fresh.get('notes') or '', placeholder='Add triage notes…').props('rows=2 dense outlined').classes('w-full text-sm')

                                def save_inline_note() -> None:
                                    if change(lambda: store.set_notes(cid, note_box.value or ''), refresh_all_views):
                                        notify('Notes saved')

                                with ui.row().classes('w-full items-center justify-between'):
                                    ui.label(f"Published {_short_date(fresh.get('published'))} · Updated {_short_date(fresh.get('modified'))}").classes('text-xs text-gray-600')
                                    ui.button('Save note', on_click=save_inline_note).props('unelevated dense no-caps size=sm color=primary')

                    if d_csaf is not None:
                        with ui.tab_panel(d_csaf).classes('p-4'):
                            show_csaf_detail(cid)

                    if d_nvd is not None:
                        with ui.tab_panel(d_nvd).classes('p-4'):
                            show_nvd_detail(cid)

    def open_detail(item: dict[str, Any]) -> None:
        drawer_state['item'] = item
        render_detail_drawer()
        detail_drawer.set_value(True)

    # --- Advisory List Panel (Inbox & History) ---
    def advisory_panel(state_filter: str):
        page = {'offset': 0}
        extra_filters = {'vendor': '', 'product': '', 'source': ''}
        current_csv = {'query': ''}

        # Clean bounded toolbar card
        with ui.row().classes('w-full bg-white border border-gray-300 rounded-lg px-3 py-2.5 items-center gap-2.5 flex-wrap'):
            scope = ui.toggle(
                {'covered': 'Monitored', 'unmapped': 'Unmapped', 'all': 'All'},
                value='covered',
            ).props('dense no-caps unelevated toggle-color=primary color=grey-3 text-color=grey-10 size=sm')
            search = ui.input(placeholder='Search CVE or description…').props('dense outlined clearable').classes('w-60')
            severity = ui.select(
                {'': 'All severities', 'CRITICAL': 'Critical', 'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low', 'NONE': 'None'},
                value='',
            ).props('dense outlined').classes('w-36')

            with ui.button('Filters', icon='filter_list').props('outline dense no-caps size=sm color=grey-9') as filter_btn:
                with ui.menu().classes('p-3 w-72') as filter_menu:
                    ui.label('Additional filters').classes('text-xs font-bold text-gray-700 mb-2')
                    vendor_in = ui.input('Vendor').props('dense outlined clearable').classes('w-full mb-2')
                    product_in = ui.input('Product').props('dense outlined clearable').classes('w-full mb-2')
                    source_in = ui.select({'': 'All sources', 'nvd': 'NVD', 'csaf': 'CSAF'}, value='', label='Source').props('dense outlined').classes('w-full mb-2')

                    def apply_extra() -> None:
                        extra_filters['vendor'] = (vendor_in.value or '').strip()
                        extra_filters['product'] = (product_in.value or '').strip()
                        extra_filters['source'] = source_in.value or ''
                        filter_menu.close()
                        apply_filters()

                    with ui.row().classes('w-full justify-end gap-2'):
                        ui.button('Reset', on_click=lambda: (setattr(vendor_in, 'value', ''), setattr(product_in, 'value', ''), setattr(source_in, 'value', ''), apply_extra())).props('outline dense no-caps size=sm color=grey-8')
                        ui.button('Apply', on_click=apply_extra).props('unelevated dense no-caps size=sm color=primary')

            ui.button('Clear', on_click=lambda: clear_filters()).props('outline dense no-caps size=sm color=grey-8')
            ui.space()
            ui.button('Export CSV', icon='download', on_click=lambda: ui.download('/api/export?' + current_csv['query'])).props('outline dense no-caps size=sm color=grey-9')

        def apply_filters() -> None:
            page['offset'] = 0
            has_extra = bool(extra_filters['vendor'] or extra_filters['product'] or extra_filters['source'])
            filter_btn.props('color=primary' if has_extra else 'color=grey-9')
            show_items.refresh()

        def clear_filters() -> None:
            search.value = ''
            severity.value = ''
            vendor_in.value = ''
            product_in.value = ''
            source_in.value = ''
            extra_filters.update(vendor='', product='', source='')
            apply_filters()

        @ui.refreshable
        def show_items() -> None:
            query = dict(
                search=search.value or '',
                vendor=extra_filters['vendor'],
                product=extra_filters['product'],
                severity=severity.value or '',
                source=extra_filters['source'],
                state=state_filter,
                scope=scope.value,
                limit=50,
                offset=page['offset'],
            )
            total = store.advisory_count(**{k: query[k] for k in ('search', 'vendor', 'product', 'severity', 'state', 'scope', 'source')})
            items = store.advisories(**query)
            all_rules = store.rules_list(include_stats=False) if items else []
            rules_by_id = {rule['id']: rule for rule in all_rules}
            monitored = store.coverage()
            monitored_set = {v['vendor'].casefold() for v in monitored}
            active_rules = [rule for rule in all_rules if rule.get('enabled')]
            inbox_ids = [
                item['id'] for item in items
                if state_filter == 'inbox' and item.get('products') and not item.get('rule_ids') and item.get('disposition') != 'verified'
            ]
            uncovered_map = store.uncovered_by_cve(inbox_ids, active_rules, monitored_set) if inbox_ids else {}
            current_csv['query'] = urlencode({k: v for k, v in query.items() if k not in ('limit', 'offset')})

            start_idx = page['offset'] + 1 if items else 0
            end_idx = page['offset'] + len(items)
            with ui.row().classes('w-full items-center justify-between px-1 py-1.5'):
                with ui.row().classes('items-center gap-2'):
                    count_text = f'Showing {start_idx:,}–{end_idx:,} of {total:,}' if total else '0 advisories'
                    ui.label(count_text).classes('text-sm font-medium text-gray-800')
                    if scope.value == 'covered' and monitored:
                        ui.label('· Monitored: ' + ', '.join(v['vendor'] for v in monitored)).classes('text-xs text-gray-600')
                with ui.row().classes('items-center gap-1.5'):
                    prev_btn = ui.button('Previous', icon='chevron_left', on_click=lambda: move(-50)).props('outline dense no-caps size=sm color=grey-9')
                    prev_btn.set_visibility(page['offset'] > 0)
                    next_btn = ui.button('Next', icon='chevron_right', on_click=lambda: move(50)).props('outline dense no-caps size=sm color=grey-9')
                    next_btn.set_visibility(page['offset'] + 50 < total)

            if scope.value == 'covered' and not monitored:
                with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-8 items-center gap-2'):
                    ui.label('No monitored vendors yet').classes('text-base font-semibold text-gray-900')
                    ui.label('Add a vendor in Fleet to focus your Inbox, or switch scope to All.').classes('text-sm text-gray-700')
                    ui.button('Configure Fleet', on_click=lambda: tabs.set_value(fleet_tab)).props('unelevated no-caps color=primary')
                return
            if not items:
                with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-8 items-center gap-1'):
                    ui.label('All clear').classes('text-base font-semibold text-gray-800')
                    ui.label('No matching advisories in this view.').classes('text-sm text-gray-600')
                return

            with ui.column().classes('w-full max-w-full bg-white border border-gray-300 rounded-lg divide-y divide-gray-200 gap-0 overflow-hidden'):
                for item in items:
                    cid = item['id']
                    sources = item.get('sources') or 'nvd'
                    unc = uncovered_map.get(cid)
                    with ui.column().classes('w-full max-w-full px-4 py-3 hover:bg-gray-50 transition-colors gap-1.5 overflow-hidden'):
                        # Top row: identity + badges on left, clear real buttons on right
                        with ui.row().classes('w-full items-center justify-between gap-2 flex-wrap'):
                            with ui.row().classes('items-center gap-2 flex-wrap cursor-pointer').on('click', lambda _, it=item: open_detail(it)):
                                _severity_pill(item.get('severity'), item.get('csaf_severity'))
                                ui.label(cid).classes('font-mono text-sm font-bold text-gray-900 hover:text-blue-800')
                                if sources == 'nvd,csaf':
                                    ui.label('NVD + CSAF').classes('text-xs font-semibold px-2 py-0.5 rounded bg-blue-100 text-blue-900')
                                elif sources == 'csaf':
                                    ui.label('CSAF').classes('text-xs font-semibold px-2 py-0.5 rounded bg-orange-100 text-orange-900')
                                if item.get('disposition'):
                                    d_lbl = {'not_applicable': 'N/A', 'verified': 'VERIFIED', 'resolved': 'RESOLVED', 'completed': 'DONE'}.get(item['disposition'], item['disposition'].upper())
                                    d_cls = 'bg-blue-700 text-white' if item['disposition'] == 'verified' else 'bg-gray-700 text-white'
                                    ui.label(d_lbl).classes(f'text-xs font-semibold px-2 py-0.5 rounded {d_cls}')
                                if item.get('changed_since_review'):
                                    ui.label('Changed since review').classes('text-xs font-semibold px-2 py-0.5 rounded bg-orange-600 text-white')
                                ui.label(_short_date(item.get('published'))).classes('text-xs font-medium text-gray-600')
                                if item.get('notes'):
                                    ui.icon('sticky_note_2', size='16px').classes('text-amber-700').tooltip(item['notes'])

                            with ui.row().classes('items-center gap-1.5 flex-wrap'):
                                if state_filter == 'inbox':
                                    ui.button('N/A', on_click=lambda _, c=cid: change(lambda: store.set_disposition(c, 'not_applicable'), refresh_all_views)).props('outline dense no-caps size=sm color=grey-9')
                                    ui.button(
                                        'Verify',
                                        on_click=lambda _, c=cid: change(lambda: store.set_disposition(c, 'verified'), lambda: (refresh_all_views(), notify(f'Moved {c} to Verified'))),
                                    ).props('outline dense no-caps size=sm color=primary')
                                    ui.button('Resolve', on_click=lambda _, c=cid: change(lambda: store.set_disposition(c, 'resolved'), refresh_all_views)).props('outline dense no-caps size=sm color=positive')
                                    if has_unexcluded_product(item.get('products'), all_rules):
                                        ui.button('Rule', on_click=lambda _, c=cid: open_product_rule_dialog(c)).props('unelevated dense no-caps size=sm color=primary')
                                elif item.get('disposition'):
                                    ui.button('Reopen', on_click=lambda _, c=cid: change(lambda: store.set_disposition(c, None), refresh_all_views)).props('outline dense no-caps size=sm color=grey-9')
                                ui.button('Details', on_click=lambda _, it=item: open_detail(it)).props('outline dense no-caps size=sm color=grey-8')

                        # Body: clickable summary + clamped description (NEVER overflows horizontally)
                        with ui.column().classes('w-full min-w-0 gap-1 cursor-pointer').on('click', lambda _, it=item: open_detail(it)):
                            if state_filter == 'inbox' and unc:
                                affected_line, unruled_line = format_inbox_reasons(unc, active_rules, limit=3)
                                if affected_line:
                                    ui.label(affected_line).classes('text-sm font-semibold text-rose-900 break-words')
                                if unruled_line:
                                    ui.label(unruled_line).classes('text-sm font-medium text-amber-900 break-words')
                                if not affected_line and not unruled_line:
                                    ui.label(uncovered_summary(unc, limit=3)).classes('text-sm font-medium text-gray-900 break-words')
                            elif state_filter == 'auto_archived' and item.get('rule_ids'):
                                try:
                                    rids = json.loads(item['rule_ids'])
                                except ValueError:
                                    rids = []
                                matched = [rule_short_label(rules_by_id[rid]) for rid in (rids if isinstance(rids, list) else []) if rid in rules_by_id]
                                subline = 'Auto-filed by: ' + (', '.join(matched) if matched else (item.get('reason') or 'Rule match'))
                                ui.label(subline).classes('text-sm font-medium text-emerald-900 break-words')
                            elif item.get('products'):
                                ui.label(product_summary(item['products'])).classes('text-sm font-medium text-gray-900 break-words')
                            else:
                                ui.label('No product mapping · Manual review required').classes('text-sm font-medium text-amber-900')

                            if state_filter == 'reviewed' and remediation_summary(item):
                                ui.label('Remediation: ' + remediation_summary(item)).classes('text-xs font-medium text-blue-900')

                            desc = ' '.join((item.get('description') or 'No description supplied.').split())
                            ui.label(desc).classes('text-sm text-gray-700 line-clamp-2 break-words')

        def move(delta: int) -> None:
            page['offset'] = max(0, page['offset'] + delta)
            show_items.refresh()

        search.on('keydown.enter', lambda: apply_filters())
        search.on('clear', lambda: apply_filters())
        severity.on_value_change(lambda _: apply_filters())
        scope.on_value_change(lambda _: apply_filters())
        show_items()
        return show_items.refresh

    # --- Verified Remediation Tracking Panel ---
    def verified_panel():
        page = {'offset': 0}
        current_csv = {'query': ''}

        with ui.row().classes('w-full bg-white border border-gray-300 rounded-lg px-3 py-2.5 items-center gap-2.5 flex-wrap'):
            scope = ui.toggle(
                {'covered': 'Monitored', 'all': 'All'},
                value='all',
            ).props('dense no-caps unelevated toggle-color=primary color=grey-3 text-color=grey-10 size=sm')
            search = ui.input(placeholder='Search verified CVEs…').props('dense outlined clearable').classes('w-52')
            severity = ui.select(
                {'': 'All severities', 'CRITICAL': 'Critical', 'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low', 'NONE': 'None'},
                value='',
            ).props('dense outlined').classes('w-36')
            f_avail = ui.select(
                {'': 'All remediation', '__unset__': 'Unassessed', 'patch': 'Patch available', 'workaround': 'Workaround only', 'none': 'None available'},
                value='',
            ).props('dense outlined').classes('w-40')
            f_app = ui.select(
                {
                    '': 'All approaches', '__unset__': 'Not chosen',
                    'patch': 'Patch', 'workaround': 'Workaround',
                    'compensating_control': 'Compensating control', 'not_used': 'Feature not used',
                    'mitigated': 'Mitigated (auth/policy)', 'waiting_vendor': 'Waiting on vendor',
                },
                value='',
            ).props('dense outlined').classes('w-44')
            f_stat = ui.select(
                {
                    '': 'All progress', '__unset__': 'Not started',
                    'investigating': 'Investigating', 'testing': 'Testing',
                    'deploying': 'Deploying', 'deployed': 'Deployed (rule updated)',
                    'in_place': 'Mitigated / in place',
                },
                value='',
            ).props('dense outlined').classes('w-44')
            ui.button('Clear', on_click=lambda: clear_filters()).props('outline dense no-caps size=sm color=grey-8')
            ui.space()
            ui.button('Export CSV', icon='download', on_click=lambda: ui.download('/api/export?' + current_csv['query'])).props('outline dense no-caps size=sm color=grey-9')

        def apply_filters() -> None:
            page['offset'] = 0
            show_verified.refresh()

        def clear_filters() -> None:
            search.value = ''
            severity.value = ''
            f_avail.value = ''
            f_app.value = ''
            f_stat.value = ''
            apply_filters()

        @ui.refreshable
        def show_verified() -> None:
            query = dict(
                search=search.value or '',
                severity=severity.value or '',
                state='verified',
                scope=scope.value,
                remediation_available=f_avail.value or '',
                remediation_approach=f_app.value or '',
                remediation_status=f_stat.value or '',
                limit=50,
                offset=page['offset'],
            )
            count_kwargs = {k: v for k, v in query.items() if k not in ('limit', 'offset')}
            total = store.advisory_count(**count_kwargs)
            items = store.advisories(**query)
            current_csv['query'] = urlencode(count_kwargs)

            # Live overview counts for current scope
            scope_total = store.advisory_count(state='verified', scope=scope.value)
            unassessed_cnt = store.advisory_count(state='verified', scope=scope.value, remediation_available='__unset__')
            testing_cnt = store.advisory_count(state='verified', scope=scope.value, remediation_status='testing')
            deploying_cnt = store.advisory_count(state='verified', scope=scope.value, remediation_status='deploying')
            in_place_cnt = store.advisory_count(state='verified', scope=scope.value, remediation_status='in_place')
            no_fix_cnt = store.advisory_count(state='verified', scope=scope.value, remediation_available='none')

            with ui.row().classes('w-full items-center justify-between gap-2 flex-wrap px-1 py-1.5'):
                with ui.row().classes('items-center gap-2 flex-wrap'):
                    ui.label(f'{total:,} of {scope_total:,} verified').classes('text-sm font-semibold text-gray-900')
                    if unassessed_cnt:
                        ui.label(f'{unassessed_cnt:,} unassessed').classes('text-xs font-semibold px-2 py-0.5 rounded bg-amber-100 text-amber-950')
                    if testing_cnt or deploying_cnt:
                        ui.label(f'{testing_cnt:,} testing · {deploying_cnt:,} deploying').classes('text-xs font-semibold px-2 py-0.5 rounded bg-blue-100 text-blue-950')
                    if in_place_cnt:
                        ui.label(f'{in_place_cnt:,} mitigated / in place').classes('text-xs font-semibold px-2 py-0.5 rounded bg-emerald-100 text-emerald-950')
                    if no_fix_cnt:
                        ui.label(f'{no_fix_cnt:,} no vendor fix').classes('text-xs font-semibold px-2 py-0.5 rounded bg-rose-100 text-rose-950')
                with ui.row().classes('items-center gap-1.5'):
                    prev_btn = ui.button('Previous', icon='chevron_left', on_click=lambda: move(-50)).props('outline dense no-caps size=sm color=grey-9')
                    prev_btn.set_visibility(page['offset'] > 0)
                    next_btn = ui.button('Next', icon='chevron_right', on_click=lambda: move(50)).props('outline dense no-caps size=sm color=grey-9')
                    next_btn.set_visibility(page['offset'] + 50 < total)

            if not items:
                with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-8 items-center gap-1'):
                    ui.label('No verified advisories' if scope_total == 0 else 'No matching verified advisories').classes('text-base font-semibold text-gray-800')
                    ui.label(
                        'Click Verify on an Inbox item to track remediation availability, mitigation approach, and deployment progress here.'
                        if scope_total == 0 else 'Adjust or clear filters above to see your tracked advisories.'
                    ).classes('text-sm text-gray-600 text-center max-w-lg')
                return

            all_rules = store.rules_list(include_stats=False)
            active_rules = [r for r in all_rules if r.get('enabled')]
            monitored_set = {v['vendor'].casefold() for v in store.coverage()}
            item_ids = [it['id'] for it in items]
            covering_map = store.rules_covering_cves(item_ids, active_rules, monitored_set)

            with ui.column().classes('w-full max-w-full bg-white border border-gray-300 rounded-lg divide-y divide-gray-200 gap-0 overflow-hidden'):
                for item in items:
                    cid = item['id']
                    sources = item.get('sources') or 'nvd'
                    covering = covering_map.get(cid)
                    with ui.column().classes('w-full max-w-full px-4 py-3 hover:bg-gray-50 transition-colors gap-2 overflow-hidden'):
                        # Top row: identity + badges on left, actions on right
                        with ui.row().classes('w-full items-center justify-between gap-2 flex-wrap'):
                            with ui.row().classes('items-center gap-2 flex-wrap cursor-pointer').on('click', lambda _, it=item: open_detail(it)):
                                _severity_pill(item.get('severity'), item.get('csaf_severity'))
                                ui.label(cid).classes('font-mono text-sm font-bold text-gray-900 hover:text-blue-800')
                                if sources == 'nvd,csaf':
                                    ui.label('NVD + CSAF').classes('text-xs font-semibold px-2 py-0.5 rounded bg-blue-100 text-blue-900')
                                elif sources == 'csaf':
                                    ui.label('CSAF').classes('text-xs font-semibold px-2 py-0.5 rounded bg-orange-100 text-orange-900')
                                if item.get('changed_since_review'):
                                    ui.label('Changed since review').classes('text-xs font-semibold px-2 py-0.5 rounded bg-orange-600 text-white')
                                ui.label(_short_date(item.get('published'))).classes('text-xs font-medium text-gray-600')

                            with ui.row().classes('items-center gap-1.5 flex-wrap'):
                                ui.button('Resolve', on_click=lambda _, c=cid: change(lambda: store.set_disposition(c, 'resolved'), refresh_all_views)).props('unelevated dense no-caps size=sm color=positive')
                                ui.button('N/A', on_click=lambda _, c=cid: change(lambda: store.set_disposition(c, 'not_applicable'), refresh_all_views)).props('outline dense no-caps size=sm color=grey-9')
                                ui.button('Return to Inbox', on_click=lambda _, c=cid: change(lambda: store.set_disposition(c, None), refresh_all_views)).props('outline dense no-caps size=sm color=grey-8')
                                if has_unexcluded_product(item.get('products'), all_rules):
                                    ui.button('Rule', on_click=lambda _, c=cid: open_product_rule_dialog(c)).props('outline dense no-caps size=sm color=primary')
                                ui.button('Details', on_click=lambda _, it=item: open_detail(it)).props('outline dense no-caps size=sm color=grey-8')

                        if covering:
                            rids_hit, _ = covering
                            rule_tags = ', '.join(f'#{rid}' for rid in rids_hit)
                            with ui.row().classes('w-full items-center justify-between gap-2 bg-emerald-50 border border-emerald-300 rounded px-3 py-1.5 flex-wrap'):
                                ui.label(f'Now covered by your current rules ({rule_tags}) — rule updated after deployment?').classes('text-xs font-semibold text-emerald-950')
                                ui.button(
                                    'Mark Deployed & Resolve',
                                    on_click=lambda _, c=cid: change(
                                        lambda: (store.set_remediation(c, status='deployed'), store.set_disposition(c, 'resolved')),
                                        refresh_all_views,
                                    ),
                                ).props('unelevated dense no-caps size=xs color=positive')

                        # Summary + description
                        with ui.column().classes('w-full min-w-0 gap-0.5 cursor-pointer').on('click', lambda _, it=item: open_detail(it)):
                            if item.get('products'):
                                ui.label(product_summary(item['products'])).classes('text-sm font-medium text-gray-900 break-words')
                            desc = ' '.join((item.get('description') or 'No description supplied.').split())
                            ui.label(desc).classes('text-sm text-gray-700 line-clamp-2 break-words')
                            if item.get('notes'):
                                note_preview = ' '.join(item['notes'].split())
                                ui.label(f'Note: {note_preview}').classes('text-xs font-medium text-amber-950 bg-amber-50 border border-amber-200 rounded px-2 py-1 mt-0.5 line-clamp-2 break-words')

                        # Inline Remediation Tracking Controls (auto-save on change)
                        with ui.row().classes('w-full items-center gap-2 flex-wrap pt-1'):
                            s_avail = ui.select(
                                _REMEDIATION_AVAILABLE_OPTIONS,
                                value=item.get('remediation_available') or '',
                                label='Vendor remediation',
                            ).props('dense outlined bg-color=white').classes('flex-1 min-w-44')
                            s_app = ui.select(
                                _REMEDIATION_APPROACH_OPTIONS,
                                value=item.get('remediation_approach') or '',
                                label='Approach',
                            ).props('dense outlined bg-color=white').classes('flex-1 min-w-48')
                            s_stat = ui.select(
                                _REMEDIATION_STATUS_OPTIONS,
                                value=item.get('remediation_status') or '',
                                label='Progress',
                            ).props('dense outlined bg-color=white').classes('flex-1 min-w-48')

                            s_avail.on_value_change(lambda e, c=cid: change(lambda: store.set_remediation(c, available=e.value), refresh_all_views))
                            s_app.on_value_change(lambda e, c=cid: change(lambda: store.set_remediation(c, approach=e.value), refresh_all_views))
                            s_stat.on_value_change(lambda e, c=cid: change(lambda: store.set_remediation(c, status=e.value), refresh_all_views))

        def move(delta: int) -> None:
            page['offset'] = max(0, page['offset'] + delta)
            show_verified.refresh()

        search.on('keydown.enter', lambda: apply_filters())
        search.on('clear', lambda: apply_filters())
        severity.on_value_change(lambda _: apply_filters())
        scope.on_value_change(lambda _: apply_filters())
        f_avail.on_value_change(lambda _: apply_filters())
        f_app.on_value_change(lambda _: apply_filters())
        f_stat.on_value_change(lambda _: apply_filters())
        show_verified()
        return show_verified.refresh

    # --- Main Page Content (strictly max-w-5xl, never horizontally scrollable) ---
    with ui.tab_panels(tabs, value=inbox_tab).classes('w-full max-w-5xl mx-auto px-4 py-4 bg-transparent'):
        # 1. INBOX
        with ui.tab_panel(inbox_tab).classes('p-0 w-full'):
            inbox_refresh = advisory_panel('inbox')

        # 2. VERIFIED
        with ui.tab_panel(verified_tab).classes('p-0 w-full'):
            verified_refresh = verified_panel()

        # 3. HISTORY
        with ui.tab_panel(history_tab).classes('p-0 w-full'):
            with ui.tabs().props('dense no-caps align=left indicator-color=primary active-color=primary').classes('mb-3 text-gray-800') as archived_tabs:
                auto_filed = ui.tab('Auto-filed')
                completed = ui.tab('Reviewed')
            with ui.tab_panels(archived_tabs, value=auto_filed).classes('w-full bg-transparent p-0'):
                with ui.tab_panel(auto_filed).classes('p-0 w-full'):
                    archive_refresh = advisory_panel('auto_archived')
                with ui.tab_panel(completed).classes('p-0 w-full'):
                    completed_refresh = advisory_panel('reviewed')

        # 3. FLEET
        with ui.tab_panel(fleet_tab).classes('p-0 w-full'):
            selected_products: set[str] = set()
            prod_filter = {'search': '', 'status': 'all'}

            @ui.refreshable
            def show_fleet() -> None:
                vendors = store.coverage()
                vendor_names = [v['vendor'] for v in vendors]
                if fleet_state['vendor'] not in (*vendor_names, '__all__'):
                    fleet_state['vendor'] = vendor_names[0] if vendor_names else '__all__'
                active_vendor: str = fleet_state['vendor']
                is_all = active_vendor == '__all__'

                with ui.row().classes('w-full bg-white border border-gray-300 rounded-lg px-3 py-2.5 items-center justify-between gap-3 flex-wrap mb-3'):
                    with ui.row().classes('items-center gap-2 flex-wrap'):
                        ui.label('Vendors:').classes('text-sm font-semibold text-gray-800')
                        for vname in vendor_names:
                            selected = vname == active_vendor
                            ui.button(
                                vname,
                                on_click=lambda _, v=vname: (fleet_state.update(vendor=v), selected_products.clear(), show_fleet.refresh()),
                            ).props(f"{'unelevated color=primary' if selected else 'outline color=grey-9'} dense no-caps size=sm")
                        ui.button(
                            'All rules',
                            on_click=lambda: (fleet_state.update(vendor='__all__'), selected_products.clear(), show_fleet.refresh()),
                        ).props(f"{'unelevated color=primary' if is_all else 'outline color=grey-8'} dense no-caps size=sm")

                    with ui.row().classes('items-center gap-2'):
                        new_vendor_in = ui.input(placeholder='Monitor vendor (e.g. cisco)').props('dense outlined').classes('w-52')

                        async def add_monitored_vendor() -> None:
                            val = (new_vendor_in.value or '').strip()
                            if await run_change(lambda: store.add_coverage(val)):
                                fleet_state['vendor'] = val
                                new_vendor_in.value = ''
                                refresh_all_views()

                        new_vendor_in.on('keydown.enter', lambda: asyncio.create_task(add_monitored_vendor()))
                        ui.button('Monitor', icon='add', on_click=add_monitored_vendor).props('unelevated dense no-caps size=sm color=primary')

                if not vendor_names and not store.rules_list(include_stats=False):
                    with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-8 items-center gap-2'):
                        ui.label('Start by monitoring a vendor').classes('text-base font-semibold text-gray-900')
                        ui.label('Add a vendor above (e.g. f5, cisco, paloaltonetworks) to focus your Inbox and manage its rules, products, and aliases here.').classes('text-sm text-gray-700 text-center max-w-md')
                    return

                all_rules = store.rules_list()
                vendor_rules = all_rules if is_all else [r for r in all_rules if r['vendor'].casefold() == active_vendor.casefold()]
                v_aliases = store.vendor_aliases('' if is_all else active_vendor)
                p_aliases = store.product_aliases('' if is_all else active_vendor)
                sug_count = sum(1 for a in v_aliases if a['status'] == 'suggested') + sum(1 for a in p_aliases if a['status'] == 'suggested')

                with ui.row().classes('w-full items-center justify-between mb-2 flex-wrap gap-2'):
                    with ui.tabs().props('dense no-caps indicator-color=primary active-color=primary').classes('text-gray-800') as ftabs:
                        f_rules = ui.tab(f'Rules ({len(vendor_rules)})')
                        f_products = ui.tab('Products') if not is_all else None
                        alias_label = f'Aliases ({sug_count} suggested)' if sug_count else 'Aliases'
                        f_aliases = ui.tab(alias_label)
                    with ui.row().classes('items-center gap-2'):
                        if not is_all:
                            ui.button(
                                f'Remove {active_vendor}',
                                on_click=lambda v=active_vendor: asyncio.create_task(run_change(lambda: store.remove_coverage(v), refresh_all_views)),
                            ).props('outline dense no-caps size=sm color=negative')
                        ui.button(
                            'New rule',
                            icon='add',
                            on_click=lambda: open_rule_dialog(initial_vendor='' if is_all else active_vendor),
                        ).props('unelevated dense no-caps size=sm color=primary')

                def confirm_delete_rule(rule: dict[str, Any]) -> None:
                    with dialog_host, ui.dialog() as dialog, ui.card():
                        ui.label(f"Delete rule #{rule['id']} ({rule_short_label(rule)})?").classes('font-semibold text-gray-900')
                        ui.label('Its automatically filed advisories will be re-evaluated.').classes('text-sm text-gray-700')
                        with ui.row().classes('justify-end w-full gap-2 mt-2'):
                            ui.button('Cancel', on_click=dialog.close).props('outline no-caps color=grey-8')
                            async def do_delete() -> None:
                                dialog.close()
                                await run_change(lambda: store.delete_rule(rule['id']), refresh_all_views, 'Rule deleted')
                            ui.button('Delete', on_click=do_delete).props('unelevated no-caps color=negative')
                    dialog.open()

                with ui.tab_panels(ftabs, value=f_rules).classes('w-full bg-transparent p-0'):
                    # Fleet -> Rules
                    with ui.tab_panel(f_rules).classes('p-0 w-full'):
                        if not vendor_rules:
                            with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-6 items-center gap-1'):
                                ui.label('No rules yet').classes('text-sm font-semibold text-gray-800')
                                ui.label('Create a rule above or from the Products tab to auto-file irrelevant advisories.').classes('text-sm text-gray-600')
                        else:
                            with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg divide-y divide-gray-200 gap-0'):
                                for rule in vendor_rules:
                                    patterns = rule.get('patterns') or rules_engine.product_patterns(rule['product'])
                                    k_label, k_cls = _RULE_KIND_BADGE.get(rule['kind'], (rule['kind'], 'bg-gray-100 text-gray-800'))
                                    title = (rule.get('name') or '').strip() or (patterns[0] if len(patterns) == 1 else f"{rule['vendor']} ({len(patterns)} patterns)")
                                    matched_prods = rule.get('matched_product_count', len(patterns))
                                    with ui.row().classes('w-full items-center justify-between gap-3 px-4 py-3 flex-wrap'):
                                        with ui.column().classes('flex-1 min-w-60 gap-1'):
                                            with ui.row().classes('items-center gap-2 flex-wrap'):
                                                ui.label(title).classes('text-sm font-bold text-gray-900')
                                                ui.label(k_label).classes(f'text-xs font-semibold px-2 py-0.5 rounded {k_cls}')
                                                if rule.get('minimum_version'):
                                                    ver_txt = f"branch {rule['branch']} · ≥ {rule['minimum_version']}" if rule['kind'] == 'baseline' else str(rule['minimum_version'])
                                                    ui.label(ver_txt).classes('font-mono text-xs font-semibold bg-gray-100 border border-gray-300 text-gray-900 px-2 py-0.5 rounded')
                                                if is_all:
                                                    ui.label(rule['vendor']).classes('font-mono text-xs text-gray-600')
                                            meta_bits = [
                                                f"{rule['archived_count']:,} auto-filed",
                                                f"{matched_prods} {'product' if matched_prods == 1 else 'products'}",
                                                f"{rule['product_count']:,} CVEs",
                                            ]
                                            if (rule.get('reason') or '').strip():
                                                meta_bits.append(rule['reason'].strip())
                                            ui.label(' · '.join(meta_bits)).classes('text-xs text-gray-700')
                                        with ui.row().classes('items-center gap-2 shrink-0'):
                                            ui.switch(
                                                'On' if rule['enabled'] else 'Off',
                                                value=bool(rule['enabled']),
                                                on_change=lambda e, rid=rule['id']: asyncio.create_task(
                                                    run_change(lambda: store.set_rule_enabled(rid, e.value), refresh_all_views)
                                                ),
                                            ).props('dense color=primary')
                                            ui.button('Edit', on_click=lambda _, r=rule: open_rule_dialog(existing=r)).props('outline dense no-caps size=sm color=primary')
                                            ui.button('Delete', on_click=lambda _, r=rule: confirm_delete_rule(r)).props('outline dense no-caps size=sm color=negative')

                    # Fleet -> Products
                    if f_products is not None:
                        with ui.tab_panel(f_products).classes('p-0 w-full'):
                            all_items = store.vendor_products(active_vendor)

                            @ui.refreshable
                            def show_vendor_products() -> None:
                                needle = prod_filter['search'].casefold()
                                filtered = [
                                    it for it in all_items
                                    if (not needle or needle in it['product'].casefold())
                                    and (
                                        prod_filter['status'] == 'all'
                                        or (prod_filter['status'] == 'unclassified' and not it['matching_rules'])
                                        or (prod_filter['status'] == 'covered' and bool(it['matching_rules']))
                                    )
                                ]
                                with ui.row().classes('w-full bg-white border border-gray-300 rounded-lg px-3 py-2 items-center gap-2 flex-wrap mb-2'):
                                    p_search = ui.input(value=prod_filter['search'], placeholder='Filter products…').props('dense outlined clearable').classes('w-56')
                                    p_status = ui.toggle(
                                        {'all': 'All', 'unclassified': 'Unclassified', 'covered': 'Covered'},
                                        value=prod_filter['status'],
                                    ).props('dense no-caps unelevated toggle-color=primary color=grey-3 text-color=grey-10 size=sm')
                                    p_search.on('keydown.enter', lambda: (prod_filter.update(search=(p_search.value or '').strip()), show_vendor_products.refresh()))
                                    p_search.on('clear', lambda: (prod_filter.update(search=''), show_vendor_products.refresh()))
                                    p_status.on_value_change(lambda e: (prod_filter.update(status=e.value), show_vendor_products.refresh()))
                                    ui.space()
                                    ui.label(f'{len(filtered)} of {len(all_items)}').classes('text-xs font-medium text-gray-700')
                                    ui.button('Select visible', on_click=lambda: (selected_products.update(i['product'] for i in filtered), show_vendor_products.refresh())).props('outline dense no-caps size=sm color=grey-9')
                                    if selected_products:
                                        ui.button('Clear', on_click=lambda: (selected_products.clear(), show_vendor_products.refresh())).props('outline dense no-caps size=sm color=grey-8')

                                if selected_products:
                                    with ui.row().classes('w-full bg-blue-50 border border-blue-300 rounded-lg px-3 py-2.5 items-center gap-2 flex-wrap mb-2'):
                                        ui.label(f'{len(selected_products)} selected').classes('text-sm font-semibold text-blue-950')
                                        if vendor_rules:
                                            t_rule = ui.select(
                                                {r['id']: f"#{r['id']} · {rule_short_label(r)}" for r in vendor_rules},
                                                value=vendor_rules[0]['id'],
                                            ).props('dense outlined bg-color=white').classes('w-72')

                                            async def assign_selected() -> None:
                                                if t_rule.value is None:
                                                    return
                                                target_id = t_rule.value
                                                prods = sorted(selected_products)
                                                n = len(prods)
                                                if await run_change(
                                                    lambda: store.add_products_to_rule(target_id, prods),
                                                    None,
                                                    f'Added {n} products to rule #{target_id}',
                                                ):
                                                    selected_products.clear()
                                                    refresh_all_views()

                                            ui.button('Add to rule', on_click=assign_selected).props('unelevated dense no-caps size=sm color=primary')
                                        ui.button(
                                            'New rule from selected',
                                            on_click=lambda: open_rule_dialog(initial_vendor=active_vendor, initial_products='\n'.join(sorted(selected_products))),
                                        ).props('outline dense no-caps size=sm color=primary')

                                if not filtered:
                                    ui.label('No matching products.').classes('text-sm text-gray-700 p-4')
                                    return

                                async def open_versions_dialog(vendor_name: str, product_name: str) -> None:
                                    prof = await asyncio.to_thread(store.product_version_profile, vendor_name, [product_name], 80)
                                    with dialog_host, ui.dialog() as vdialog, ui.card().classes('w-full max-w-lg'):
                                        ui.label(f'{vendor_name} / {product_name}').classes('font-mono text-base font-bold text-gray-900 break-all')
                                        ui.label(f"Sampled {prof['sampled_cves']} most recent {'advisory' if prof['sampled_cves'] == 1 else 'advisories'}").classes('text-xs text-gray-600')
                                        if prof['examples']:
                                            lo, hi = prof['min_version'], prof['max_version']
                                            span = lo if lo == hi else f'{lo} – {hi}'
                                            with ui.column().classes('w-full bg-blue-50 border border-blue-200 rounded p-3 gap-1.5'):
                                                ui.label(f'Observed range: {span}').classes('text-sm font-semibold text-blue-950')
                                                if prof['branches']:
                                                    ui.label('Branches: ' + ', '.join(prof['branches'])).classes('text-xs text-blue-900')
                                                ui.label('Example versions: ' + ', '.join(prof['examples'])).classes('font-mono text-xs text-blue-950')
                                        elif prof['raw_samples']:
                                            ui.label('No numeric versions observed yet · seen: ' + ', '.join(prof['raw_samples'])).classes('text-sm text-amber-950 bg-amber-50 border border-amber-300 rounded p-3 w-full')
                                        else:
                                            ui.label('No specific version strings observed in sampled advisories.').classes('text-sm text-gray-700 bg-gray-50 border border-gray-200 rounded p-3 w-full')
                                        if prof['recent_cves']:
                                            with ui.column().classes('w-full gap-1'):
                                                ui.label('Recent advisories').classes('text-xs font-bold uppercase tracking-wide text-gray-700')
                                                for rc in prof['recent_cves']:
                                                    ui.label(f"{rc['id']} ({_short_date(rc['published'])}): {', '.join(rc['versions'])}").classes('font-mono text-xs text-gray-800 break-words')
                                        with ui.row().classes('w-full justify-end gap-2 mt-2'):
                                            ui.button(
                                                'New rule',
                                                on_click=lambda: (vdialog.close(), open_rule_dialog(initial_vendor=vendor_name, initial_products=product_name, initial_kind='deployed')),
                                            ).props('outline dense no-caps color=primary')
                                            ui.button('Close', on_click=vdialog.close).props('unelevated dense no-caps color=grey-8')
                                    vdialog.open()

                                with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg divide-y divide-gray-200 gap-0 overflow-hidden'):
                                    for item in filtered[:250]:
                                        pname = item['product']
                                        with ui.row().classes('w-full items-center gap-3 px-3 py-2 hover:bg-gray-50 flex-wrap'):
                                            def toggle_p(e, p=pname):
                                                if e.value:
                                                    selected_products.add(p)
                                                else:
                                                    selected_products.discard(p)
                                                show_vendor_products.refresh()
                                            ui.checkbox(value=pname in selected_products, on_change=toggle_p).props('dense')
                                            ui.label(pname).classes('font-mono text-sm text-gray-900 flex-1 min-w-48 break-all cursor-pointer hover:text-blue-800').on(
                                                'click', lambda _, v=active_vendor, p=pname: open_versions_dialog(v, p)
                                            )
                                            ui.button('Versions', on_click=lambda _, v=active_vendor, p=pname: open_versions_dialog(v, p)).props('outline dense no-caps size=xs color=grey-8')
                                            ui.label(f"{item['cve_count']:,} CVEs").classes('text-xs font-medium text-gray-700 shrink-0')
                                            inbox_cnt = item['inbox_count'] or 0
                                            if inbox_cnt:
                                                ui.label(f'{inbox_cnt:,} inbox').classes('text-xs font-semibold text-amber-900 bg-amber-100 px-2 py-0.5 rounded shrink-0')
                                            if item['matching_rules']:
                                                mr = item['matching_rules'][0]
                                                extra_r = f' +{len(item["matching_rules"]) - 1}' if len(item['matching_rules']) > 1 else ''
                                                ui.label(rule_short_label(mr) + extra_r).classes('text-xs font-medium px-2 py-0.5 rounded bg-blue-100 text-blue-900 shrink-0')
                                            else:
                                                ui.label('Unclassified').classes('text-xs font-semibold px-2 py-0.5 rounded bg-orange-100 text-orange-900 shrink-0')
                                if len(filtered) > 250:
                                    ui.label(f'Showing first 250 of {len(filtered)}; use the filter above to narrow down.').classes('text-xs text-gray-600 mt-1')

                            show_vendor_products()

                    # Fleet -> Aliases
                    with ui.tab_panel(f_aliases).classes('p-0 w-full'):
                        with ui.column().classes('w-full gap-3'):
                            approved_va = [a for a in v_aliases if a['status'] == 'approved']
                            suggested_va = [a for a in v_aliases if a['status'] == 'suggested']
                            with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-4 gap-3'):
                                with ui.row().classes('w-full items-center justify-between flex-wrap gap-2'):
                                    with ui.column().classes('gap-0'):
                                        ui.label('Vendor aliases').classes('text-base font-semibold text-gray-900')
                                        ui.label('Alternate CNA vendor names mapped to canonical vendor slugs.').classes('text-sm text-gray-700')
                                    if not is_all:
                                        with ui.row().classes('items-center gap-2'):
                                            va_in = ui.input(placeholder=f'Add CNA alias for {active_vendor}…').props('dense outlined').classes('w-56')

                                            def add_va(v=active_vendor, inp=va_in) -> None:
                                                if change(lambda: store.add_vendor_alias(inp.value or '', v), refresh_all_views):
                                                    inp.value = ''

                                            va_in.on('keydown.enter', lambda: add_va())
                                            ui.button('Add alias', on_click=add_va).props('unelevated dense no-caps size=sm color=primary')

                                if suggested_va:
                                    with ui.column().classes('w-full bg-amber-50 border border-amber-300 rounded-md p-3 gap-2'):
                                        ui.label(f'Suggested ({len(suggested_va)})').classes('text-xs font-bold text-amber-950')
                                        for sug in suggested_va[:15]:
                                            cnt = sug.get('cve_count') or sug.get('evidence_count') or 0
                                            conf = int(round((sug.get('confidence') or 0) * 100))
                                            with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                                                ui.label(f"{sug['alias']} → {sug['canonical_vendor']}").classes('font-mono text-sm font-semibold text-amber-950')
                                                ui.label(f"{sug.get('reason') or sug['origin']} · {conf}% · {cnt:,} CVEs").classes('text-xs text-amber-900 flex-1')
                                                ui.button('Approve', on_click=lambda _, a=sug['alias']: change(lambda: store.set_vendor_alias_status(a, 'approved'), refresh_all_views)).props('unelevated dense no-caps size=sm color=positive')
                                                ui.button('Dismiss', on_click=lambda _, a=sug['alias']: change(lambda: store.set_vendor_alias_status(a, 'rejected'), refresh_all_views)).props('outline dense no-caps size=sm color=negative')

                                if approved_va:
                                    with ui.row().classes('w-full gap-2 flex-wrap'):
                                        for al in approved_va[:40]:
                                            cnt = al.get('cve_count') or 0
                                            label_txt = f"{al['alias']} → {al['canonical_vendor']}" if is_all else al['alias']
                                            meta_txt = f" ({al['origin']}" + (f', {cnt:,})' if cnt else ')')
                                            with ui.row().classes('items-center gap-1 bg-gray-100 border border-gray-300 rounded px-2.5 py-1'):
                                                ui.label(label_txt + meta_txt).classes('text-xs font-medium text-gray-900')
                                                ui.button('×', on_click=lambda _, a=al['alias']: change(lambda: store.delete_vendor_alias(a), refresh_all_views)).props('outline dense size=xs color=grey-8').tooltip('Remove alias')
                                        if len(approved_va) > 40:
                                            ui.label(f'+{len(approved_va) - 40} more').classes('text-xs text-gray-600')
                                else:
                                    ui.label('No active vendor aliases for this selection.').classes('text-sm text-gray-600')

                            approved_pa = [a for a in p_aliases if a['status'] == 'approved']
                            suggested_pa = [a for a in p_aliases if a['status'] == 'suggested']
                            with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-4 gap-3'):
                                with ui.row().classes('w-full items-center justify-between flex-wrap gap-2'):
                                    with ui.column().classes('gap-0'):
                                        ui.label('Product aliases').classes('text-base font-semibold text-gray-900')
                                        ui.label('Map alternate CNA or CSAF product names onto canonical products so existing rules apply automatically.').classes('text-sm text-gray-700')
                                    if not is_all:
                                        with ui.row().classes('items-center gap-2 flex-wrap'):
                                            pa_a = ui.input(placeholder='Alias (e.g. big-ip_cnf)').props('dense outlined').classes('w-48')
                                            pa_c = ui.input(placeholder='Canonical (e.g. big-ip_next)').props('dense outlined').classes('w-48')

                                            def add_pa(v=active_vendor, a_in=pa_a, c_in=pa_c) -> None:
                                                if change(lambda: store.add_product_alias(v, a_in.value or '', c_in.value or ''), refresh_all_views):
                                                    a_in.value = ''
                                                    c_in.value = ''

                                            pa_c.on('keydown.enter', lambda: add_pa())
                                            ui.button('Add alias', on_click=add_pa).props('unelevated dense no-caps size=sm color=primary')

                                if suggested_pa:
                                    with ui.column().classes('w-full bg-amber-50 border border-amber-300 rounded-md p-3 gap-2'):
                                        ui.label(f'Suggested ({len(suggested_pa)})').classes('text-xs font-bold text-amber-950')
                                        for sug in suggested_pa[:15]:
                                            conf = int(round((sug.get('confidence') or 0) * 100))
                                            with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                                                ui.label(f"{sug['vendor']}: {sug['alias_product']} → {sug['canonical_product']}").classes('font-mono text-xs font-semibold text-amber-950 flex-1 break-all')
                                                ui.label(f'{conf}%').classes('text-xs text-amber-900')
                                                ui.button('Approve', on_click=lambda _, v=sug['vendor'], ap=sug['alias_product']: change(lambda: store.set_product_alias_status(v, ap, 'approved'), refresh_all_views)).props('unelevated dense no-caps size=sm color=positive')
                                                ui.button('Dismiss', on_click=lambda _, v=sug['vendor'], ap=sug['alias_product']: change(lambda: store.set_product_alias_status(v, ap, 'rejected'), refresh_all_views)).props('outline dense no-caps size=sm color=negative')

                                if approved_pa:
                                    with ui.row().classes('w-full gap-2 flex-wrap'):
                                        for pa in approved_pa[:40]:
                                            prefix = f"{pa['vendor']}: " if is_all else ''
                                            with ui.row().classes('items-center gap-1 bg-gray-100 border border-gray-300 rounded px-2.5 py-1'):
                                                ui.label(f"{prefix}{pa['alias_product']} → {pa['canonical_product']} ({pa['origin']})").classes('font-mono text-xs text-gray-900')
                                                ui.button('×', on_click=lambda _, v=pa['vendor'], ap=pa['alias_product']: change(lambda: store.delete_product_alias(v, ap), refresh_all_views)).props('outline dense size=xs color=grey-8').tooltip('Remove product alias')
                                        if len(approved_pa) > 40:
                                            ui.label(f'+{len(approved_pa) - 40} more').classes('text-xs text-gray-600')
                                else:
                                    ui.label('No active product aliases for this selection.').classes('text-sm text-gray-600')

            show_fleet()

        # 4. SOURCES
        with ui.tab_panel(sources_tab).classes('p-0 w-full'):
            with ui.column().classes('w-full gap-4'):
                with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-4 gap-3'):
                    with ui.row().classes('w-full items-center justify-between flex-wrap gap-2'):
                        with ui.column().classes('gap-0.5'):
                            ui.label('Sync & enrichment').classes('text-base font-semibold text-gray-900')
                            ui.label('NVD and enabled CSAF feeds poll automatically; enrichment learns aliases and backfills CNA/CSAF data.').classes('text-sm text-gray-700')
                        with ui.row().classes('items-center gap-2'):
                            ui.button('Sync now', icon='sync', on_click=lambda: asyncio.create_task(sync_and_refresh())).props('unelevated dense no-caps size=sm color=primary')
                            ui.button('Run enrichment', icon='auto_fix_high', on_click=lambda: asyncio.create_task(enrich_and_refresh())).props('outline dense no-caps size=sm color=primary')
                    with ui.column().classes('w-full bg-gray-50 border border-gray-200 rounded p-3 gap-1'):
                        ui.label().bind_text_from(globals(), 'sync_state').classes('text-sm text-gray-800')
                        ui.label().bind_text_from(globals(), 'enrich_state').classes('text-sm text-blue-800')

                with ui.column().classes('w-full bg-white border border-gray-300 rounded-lg p-4 gap-3'):
                    ui.label('CSAF providers').classes('text-base font-semibold text-gray-900')
                    with ui.row().classes('w-full items-end gap-2 flex-wrap'):
                        url_input = ui.input('Provider base URL', placeholder='https://security.access.redhat.com/data/csaf/v2/advisories/').props('dense outlined').classes('flex-1 min-w-72')
                        name_input = ui.input('Name (optional)').props('dense outlined').classes('w-40')
                        interval_input = ui.input('Poll (sec)', placeholder='21600').props('dense outlined').classes('w-28')

                        def add_provider() -> None:
                            interval = (interval_input.value or '').strip()
                            if change(lambda: store.add_csaf_provider(url_input.value or '', name_input.value or '', int(interval) if interval else 21600), show_providers.refresh):
                                url_input.value = ''
                                name_input.value = ''
                                interval_input.value = ''

                        url_input.on('keydown.enter', lambda: add_provider())
                        ui.button('Add provider', icon='add', on_click=add_provider).props('unelevated dense no-caps size=sm color=primary')

                    @ui.refreshable
                    def show_providers() -> None:
                        providers = store.csaf_providers()
                        if not providers:
                            ui.label('No CSAF providers configured yet.').classes('text-sm text-gray-700 py-2')
                            return
                        with ui.column().classes('w-full divide-y divide-gray-200 gap-0'):
                            for provider in providers:
                                every = provider['poll_interval']
                                every_text = f'{every // 3600}h' if every >= 3600 and every % 3600 == 0 else f'{every // 60}m'
                                with ui.row().classes('w-full items-center justify-between gap-3 py-3 flex-wrap'):
                                    with ui.column().classes('flex-1 min-w-52 gap-0.5'):
                                        ui.label(provider['name']).classes('text-sm font-semibold text-gray-900')
                                        ui.label(provider['base_url']).classes('text-xs text-gray-700 break-all')
                                        count = provider['document_count']
                                        status = f"{count:,} {'document' if count == 1 else 'documents'} · every {every_text}"
                                        status += f" · last sync {readable_date(provider['last_sync_at'])}" if provider['last_sync_at'] else ' · not synced yet'
                                        ui.label(status).classes('text-xs text-gray-600')
                                        if provider['last_error']:
                                            ui.label(provider['last_error']).classes('text-xs font-medium text-red-700')
                                    with ui.row().classes('items-center gap-2 shrink-0'):
                                        ui.switch(
                                            'On' if provider['enabled'] else 'Off',
                                            value=bool(provider['enabled']),
                                            on_change=lambda e, pid=provider['id']: change(lambda: store.set_csaf_provider_enabled(pid, e.value), show_providers.refresh),
                                        ).props('dense color=primary')
                                        ui.button('Remove', on_click=lambda _, p=provider: change(lambda: store.remove_csaf_provider(p['id']), show_providers.refresh)).props('outline dense no-caps size=sm color=negative')
                    show_providers()

    def _tab_name(val: Any) -> str:
        if hasattr(val, '_props') and 'name' in val._props:
            return str(val._props['name'])
        return str(val or '')

    def refresh_tab_by_value(val: Any) -> None:
        selected = _tab_name(val) or inbox_tab._props['name']
        if selected == inbox_tab._props['name']:
            inbox_refresh()
        elif selected == verified_tab._props['name']:
            verified_refresh()
        elif selected == history_tab._props['name']:
            if _tab_name(archived_tabs.value) == completed._props['name']:
                completed_refresh()
            else:
                archive_refresh()
        elif selected == fleet_tab._props['name']:
            show_fleet.refresh()
        elif selected == sources_tab._props['name']:
            show_providers.refresh()

    def refresh_all_views() -> None:
        refresh_tab_by_value(tabs.value)
        if drawer_state['item'] and detail_drawer.value:
            render_detail_drawer()

    async def sync_and_refresh() -> None:
        await run_sync(force=True)
        if _sync_task:
            await _sync_task
        refresh_all_views()
        show_providers.refresh()

    async def enrich_and_refresh() -> None:
        await run_enrich(full=False)
        if _enrich_task:
            await _enrich_task
        refresh_all_views()

    last_generation = sync_generation

    def refresh_after_background_sync() -> None:
        nonlocal last_generation
        if sync_generation != last_generation:
            last_generation = sync_generation
            refresh_all_views()
            show_providers.refresh()

    ui.timer(5, refresh_after_background_sync)

    tabs.on_value_change(lambda e: refresh_tab_by_value(e.value))
    archived_tabs.on_value_change(lambda e: completed_refresh() if _tab_name(e.value) == completed._props['name'] else archive_refresh())


def run():
    store.initialize()
    ui.run(host='127.0.0.1', port=int(os.environ.get('FLEETCVES_PORT', 8080)), reload=False, show=False)
