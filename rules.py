"""Conservative advisory suppression rules for NVD configurations and CSAF advisories."""

import fnmatch
import re
from typing import Any

_NUMERIC = re.compile(r"[0-9]+(?:\.[0-9]+)*\Z")
_DOUBLE_DOT = re.compile(r"([0-9]+(?:\.[0-9]+)*)\.\.[0-9]+(?:\.[0-9]+)*\.?\Z")
_HYPHEN_VERSION = re.compile(r"([0-9]+\.[0-9]+(?:\.[0-9]+)*)-([A-Za-z0-9._+~-]+)\Z")
_SUFFIX_LEAD_VERSION = re.compile(r"[vV]?([0-9]+(?:\.[0-9]+)*)")
_VERS_URI = re.compile(r"vers:[A-Za-z][A-Za-z0-9+.-]*/(.+)\Z")
_VERS_CONSTRAINT = re.compile(r"(>=|<=|>|<|=|!=)?(.+)\Z")
_MAX_DEPTH = 64
_VALID_KINDS = ('exclude', 'baseline', 'deployed')
_Bounds = tuple[tuple[int, ...] | None, bool, tuple[int, ...] | None, bool]


def product_patterns(product_spec: str | list[str] | None) -> list[str]:
    """Return ordered, non-empty product names or glob patterns from a stored rule specification."""
    if isinstance(product_spec, list):
        raw_items = product_spec
    elif isinstance(product_spec, str):
        raw_items = product_spec.splitlines()
    else:
        return []
    patterns: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        cleaned = str(item).strip()
        if cleaned and cleaned.casefold() not in seen:
            seen.add(cleaned.casefold())
            patterns.append(cleaned)
    return patterns


def pattern_matches(product: str, pattern: str) -> bool:
    """Case-insensitive exact or glob (*, ?) match for a single product name."""
    if not product or not pattern:
        return False
    prod_cf = product.casefold()
    pat_cf = pattern.casefold()
    if '*' in pat_cf or '?' in pat_cf:
        if not any(ch.isalnum() for ch in pat_cf):
            return False
        return fnmatch.fnmatchcase(prod_cf, pat_cf)
    return prod_cf == pat_cf


def product_matches_rule(vendor: str, product: str, rule: dict[str, Any]) -> bool:
    """Return True when (vendor, product) matches the rule's vendor and any of its product patterns."""
    if not vendor or not product or vendor in ('*', '-') or product in ('*', '-'):
        return False
    if vendor.casefold() != str(rule.get('vendor', '')).casefold():
        return False
    return any(pattern_matches(product, pattern) for pattern in product_patterns(rule.get('product')))


def parse_deployed_versions(value: str | None) -> list[tuple[int, ...]] | None:
    """Parse one or more comma-separated numeric deployed versions; None if empty or any is invalid."""
    if not isinstance(value, str) or not value.strip():
        return None
    parsed: list[tuple[int, ...]] = []
    seen: set[tuple[int, ...]] = set()
    for token in value.split(','):
        cleaned = token.strip()
        if not cleaned:
            continue
        ver = _version(cleaned)
        if ver is None:
            return None
        if ver not in seen:
            seen.add(ver)
            parsed.append(ver)
    return parsed or None


def _cpe_parts(criteria):
    if not isinstance(criteria, str) or not criteria.startswith('cpe:2.3:'):
        return None
    fields, field, escaped = [], [], False
    for char in criteria:
        if escaped:
            field.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ':':
            fields.append(''.join(field))
            field.clear()
        else:
            field.append(char)
    if escaped:
        return None
    fields.append(''.join(field))
    return fields if len(fields) == 13 and fields[:2] == ['cpe', '2.3'] else None


def _version(value: Any) -> tuple[int, ...] | None:
    if not isinstance(value, str) or not _NUMERIC.fullmatch(value):
        return None
    try:
        return tuple(map(int, value.split('.')))
    except ValueError:
        # Python 3.11+ refuses int() on digit strings over 4300 chars; an
        # unparseable version must read as "not covered" so the advisory stays in the Inbox.
        return None


def _advisory_version(value: Any) -> tuple[int, ...] | None:
    """Parse an advisory version, tolerating a single stray trailing dot (e.g. '15.0.1.1.')."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.endswith('.') and not cleaned.endswith('..'):
        cleaned = cleaned[:-1]
    return _version(cleaned)


def _hyphen_bounds(value: Any) -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]] | None:
    """Widen a hyphenated version (e.g. '14.1.2-0.89.37') to ([major.minor, major.(minor+1)), base).

    Rejects range-like strings where the suffix starts with a version >= base (e.g. '14.1.0-18.0.0').
    """
    if not isinstance(value, str):
        return None
    hit = _HYPHEN_VERSION.fullmatch(value.strip())
    if not hit:
        return None
    base = _version(hit.group(1))
    if base is None or len(base) < 2:
        return None
    suffix_lead = _SUFFIX_LEAD_VERSION.match(hit.group(2))
    if suffix_lead:
        lead = _version(suffix_lead.group(1))
        if lead is None or _compare(lead, base) >= 0:
            return None
    return (base[0], base[1]), (base[0], base[1] + 1), base


def _advisory_lower(value: Any, exclusive: bool) -> tuple[tuple[int, ...] | None, bool, tuple[int, ...] | None]:
    """Parse a range lower bound, widening single double-dot typos or hyphenated versions downward."""
    parsed = _advisory_version(value)
    if parsed is not None:
        return parsed, exclusive, parsed
    if isinstance(value, str):
        hit = _DOUBLE_DOT.fullmatch(value.strip())
        if hit:
            prefix = _version(hit.group(1))
            return prefix, False, prefix
    hyphen = _hyphen_bounds(value)
    if hyphen is not None:
        lo, _, base = hyphen
        return lo, False, base
    return None, exclusive, None


def _advisory_upper(value: Any, exclusive: bool) -> tuple[tuple[int, ...] | None, bool, tuple[int, ...] | None]:
    """Parse a range upper bound, widening hyphenated versions upward to < major.(minor+1)."""
    parsed = _advisory_version(value)
    if parsed is not None:
        return parsed, exclusive, parsed
    hyphen = _hyphen_bounds(value)
    if hyphen is not None:
        _, hi, base = hyphen
        return hi, True, base
    return None, exclusive, None


def _update_overlaps(exact: tuple[int, ...], target: tuple[int, ...]) -> bool:
    """Return True when a CPE update qualifier (e.g. :hf2, :sp9) could overlap target."""
    return _compare(exact, target) == 0 or (len(exact) < len(target) and target[:len(exact)] == exact)


def _range_bounds(
    match: dict[str, Any],
    parts: list[str],
) -> tuple[tuple[int, ...] | None, bool, tuple[int, ...] | None, bool, bool] | None:
    """Return (lower, lower_exc, upper, upper_exc, has_update), or None if unparseable/inverted."""
    start, start_exclusive = match.get('versionStartIncluding'), match.get('versionStartExcluding')
    end, end_exclusive = match.get('versionEndIncluding'), match.get('versionEndExcluding')
    if (start and start_exclusive) or (end and end_exclusive):
        return None
    if start or start_exclusive or end or end_exclusive:
        raw_start = start or start_exclusive
        raw_end = end or end_exclusive
        lower, lower_exc, lower_raw = (
            _advisory_lower(raw_start, bool(start_exclusive)) if raw_start else (None, False, None)
        )
        upper, upper_exc, upper_raw = (
            _advisory_upper(raw_end, bool(end_exclusive)) if raw_end else (None, False, None)
        )
        if (raw_start and lower is None) or (raw_end and upper is None):
            return None
        if lower is not None and upper is not None:
            cmp_bounds = _compare(lower, upper)
            if cmp_bounds > 0 or (cmp_bounds == 0 and (lower_exc or upper_exc)):
                return None
            if lower_raw is not None and upper_raw is not None and _compare(lower_raw, upper_raw) > 0:
                return None
        return lower, lower_exc, upper, upper_exc, False
    raw_exact = match.get('version') or parts[5]
    exact = _advisory_version(raw_exact)
    if exact is not None:
        has_update = not match.get('version') and parts[6] not in ('*', '-')
        return exact, False, exact, False, has_update
    hyphen = _hyphen_bounds(raw_exact)
    if hyphen is not None:
        lo, hi, _ = hyphen
        return lo, False, hi, True, False
    return None


def _compare(left, right):
    size = max(len(left), len(right))
    left, right = left + (0,) * (size - len(left)), right + (0,) * (size - len(right))
    return (left > right) - (left < right)


def _branch_contains(version, branch):
    branch = _version(branch)
    return bool(branch and len(version) >= len(branch) and version[:len(branch)] == branch)


def _baseline_covers(match, parts, rule):
    branch = rule.get('branch', '')
    branch_version = _version(branch)
    minimum = _version(rule.get('minimum_version', ''))
    if not branch_version or minimum is None or not _branch_contains(minimum, branch):
        return False
    parsed = _range_bounds(match, parts)
    if parsed is None:
        return False
    lower, _, upper, upper_exc, has_update = parsed
    # Without an explicit lower bound, an upper-only range may include older branches.
    if lower is None or upper is None or not _branch_contains(lower, branch) or not _branch_contains(upper, branch):
        return False
    if has_update and _update_overlaps(upper, minimum):
        return False
    comparison = _compare(upper, minimum)
    return comparison < 0 or (comparison == 0 and upper_exc)


def _older_covers(match, parts, rule):
    minimum = _version(rule.get('minimum_version'))
    if minimum is None:
        return False
    parsed = _range_bounds(match, parts)
    if parsed is None:
        return False
    _, _, upper, upper_exc, has_update = parsed
    if upper is None:
        return False
    if has_update and _update_overlaps(upper, minimum):
        return False
    comparison = _compare(upper, minimum)
    return comparison < 0 or (comparison == 0 and upper_exc)


def _deployed_covers(match: dict[str, Any], parts: list[str], rule: dict[str, Any]) -> bool:
    """Return True only when every declared deployed version is provably outside the affected range."""
    deployed = parse_deployed_versions(rule.get('minimum_version'))
    if not deployed:
        return False
    parsed = _range_bounds(match, parts)
    if parsed is None:
        return False
    lower, lower_exc, upper, upper_exc, has_update = parsed
    if has_update and upper is not None:
        return all(not _update_overlaps(upper, ver) for ver in deployed)
    for ver in deployed:
        below = lower is not None and (
            _compare(ver, lower) < 0 or (_compare(ver, lower) == 0 and lower_exc)
        )
        above = upper is not None and (
            _compare(ver, upper) > 0 or (_compare(ver, upper) == 0 and upper_exc)
        )
        if not (below or above):
            return False
    return True


def _matches_product(parts, rule):
    vendor, product = parts[3:5]
    return product_matches_rule(vendor, product, rule)


def _vulnerable_matches(cve):
    """Collect every affected product, including nested AND/OR context."""
    configurations = cve.get('configurations')
    if not isinstance(configurations, list) or not configurations:
        return None
    matches = []

    def visit(node, depth=0):
        if (depth > _MAX_DEPTH or not isinstance(node, dict)
                or node.get('operator') not in ('AND', 'OR')
                or node.get('negate', False) is not False):
            return False
        entries, children = node.get('cpeMatch', []), node.get('children', [])
        if (not isinstance(entries, list) or not isinstance(children, list)
                or not (entries or children)):
            return False
        for entry in entries:
            if not isinstance(entry, dict) or type(entry.get('vulnerable')) is not bool:
                return False
            if entry['vulnerable'] is False:
                continue
            parts = _cpe_parts(entry.get('criteria'))
            if parts is None or parts[2] not in ('a', 'o', 'h'):
                return False
            matches.append((entry, parts))
        return all(visit(child, depth + 1) for child in children)

    for configuration in configurations:
        if not isinstance(configuration, dict) or not isinstance(configuration.get('nodes'), list) or not configuration['nodes']:
            return None
        before = len(matches)
        if not all(visit(node) for node in configuration['nodes']) or len(matches) == before:
            return None
    return matches


def _affected_range(match, parts):
    start = match.get('versionStartIncluding') or match.get('versionStartExcluding')
    end = match.get('versionEndIncluding') or match.get('versionEndExcluding')
    if start or end:
        lower = ('>' if match.get('versionStartExcluding') else '≥') + (start or '') if start else 'branch start'
        upper = ('<' if match.get('versionEndExcluding') else '≤') + (end or '') if end else 'unbounded'
        return f'{lower} through {upper}'
    if parts[6] not in ('*', '-'):
        return f'version {parts[5]} ({parts[6]})'
    return f'version {parts[5]}'


def _cover_match(match: dict[str, Any], parts: list[str], rules: list[dict[str, Any]]) -> tuple[dict[str, Any], int] | None:
    """Return the first enabled rule and numeric ID covering one vulnerable NVD match."""
    for rule in rules:
        if not rule.get('enabled', True) or rule.get('kind') not in _VALID_KINDS:
            continue
        if not _matches_product(parts, rule):
            continue
        if rule['kind'] == 'baseline' and not _baseline_covers(match, parts, rule):
            continue
        if rule['kind'] == 'deployed' and not _deployed_covers(match, parts, rule):
            continue
        if rule['kind'] == 'exclude' and rule.get('minimum_version') and not _older_covers(match, parts, rule):
            continue
        try:
            rule_id = int(rule['id'])
        except (KeyError, TypeError, ValueError):
            continue
        return rule, rule_id
    return None


def match_status(
    match: dict[str, Any],
    rules: list[dict[str, Any]],
    monitored_vendors: set[str] | None = None,
) -> tuple[str, int | None]:
    """Classify one NVD cpeMatch as context, covered (with rule_id), unmonitored, or uncovered."""
    if match.get('vulnerable') is False:
        return 'context', None
    if match.get('vulnerable') is not True:
        return 'uncovered', None
    parts = _cpe_parts(match.get('criteria'))
    if parts is None or parts[2] not in ('a', 'o', 'h'):
        return 'uncovered', None
    covered = _cover_match(match, parts, rules)
    if covered is not None:
        return 'covered', covered[1]
    monitored = {vendor.casefold() for vendor in monitored_vendors} if monitored_vendors else None
    vendor_name = parts[3]
    if monitored and vendor_name not in ('*', '-') and vendor_name.casefold() not in monitored:
        return 'unmonitored', None
    return 'uncovered', None


def evaluate(
    cve: dict[str, Any],
    rules: list[dict[str, Any]],
    monitored_vendors: set[str] | None = None,
) -> tuple[list[int], str] | None:
    """Return rule ids and reasons only when every relevant vulnerable match is safely excluded.

    When monitored_vendors is non-empty, uncovered matches belonging to non-monitored vendors
    do not block auto-filing as long as at least one rule matches a vulnerable product (so
    unmonitored-only advisories are never auto-filed).
    """
    matches = _vulnerable_matches(cve)
    if matches is None:
        return None
    monitored = {vendor.casefold() for vendor in monitored_vendors} if monitored_vendors else None
    applied: list[int] = []
    explanations: list[str] = []
    unmonitored: list[str] = []
    unmonitored_seen: set[str] = set()
    for match, parts in matches:
        covered = _cover_match(match, parts, rules)
        if covered is None:
            vendor_name = parts[3]
            if monitored and vendor_name not in ('*', '-') and vendor_name.casefold() not in monitored:
                key = vendor_name.casefold()
                if key not in unmonitored_seen:
                    unmonitored_seen.add(key)
                    unmonitored.append(vendor_name)
                continue
            return None
        rule, rule_id = covered
        if rule_id not in applied:
            applied.append(rule_id)
        product = f"{parts[3]}/{parts[4]}"
        if rule['kind'] == 'baseline':
            text = (f"rule #{rule_id} baseline for {product}, branch {rule.get('branch')} "
                    f"(minimum {rule.get('minimum_version')}), affected {_affected_range(match, parts)}")
        elif rule['kind'] == 'deployed':
            text = (f"rule #{rule_id} deployed version(s) {rule.get('minimum_version')} for {product}, "
                    f"affected {_affected_range(match, parts)}")
        elif rule.get('minimum_version'):
            text = (f"rule #{rule_id} versions below {rule['minimum_version']} not deployed for {product}, "
                    f"affected {_affected_range(match, parts)}")
        else:
            text = f"rule #{rule_id} exclude for {product}, affected {_affected_range(match, parts)}"
        reason = str(rule.get('reason') or '').strip()
        if reason:
            text += f': {reason}'
        if text not in explanations:
            explanations.append(text)
    if not applied:
        return None
    if unmonitored:
        explanations.append(f"unmonitored vendor(s) not evaluated: {', '.join(unmonitored)}")
    return applied, '; '.join(explanations)


def _csaf_values(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _csaf_vendor_product(criteria):
    """(vendor, product) from a CPE 2.3 or legacy 2.2 URI; None when unusable."""
    if not isinstance(criteria, str):
        return None
    if criteria.startswith('cpe:2.3:'):
        parts = _cpe_parts(criteria)
        if parts and parts[2] in ('a', 'o', 'h'):
            vendor, product = parts[3], parts[4]
            if vendor not in ('*', '-') and product not in ('*', '-'):
                return vendor, product
    elif criteria.startswith('cpe:/'):
        fields = criteria.split(':')
        if len(fields) >= 4 and fields[1][1:] in ('a', 'o', 'h'):
            vendor, product = fields[2], fields[3]
            if vendor and product and vendor not in ('*', '-') and product not in ('*', '-'):
                return vendor, product
    return None


def _purl_namespace_name(purl):
    """(namespace, name) from a Package URL; None when no usable namespace and name exist."""
    if not isinstance(purl, str) or not purl.startswith('pkg:'):
        return None
    rest = purl[4:].split('?', 1)[0].split('#', 1)[0]
    if '@' in rest:
        rest = rest.rsplit('@', 1)[0]
    segments = [segment for segment in rest.split('/') if segment]
    if len(segments) < 3:
        # pkg:type/name carries no namespace, so the vendor stays unknown.
        return None
    namespace, name = segments[-2], segments[-1]
    if not namespace or not name:
        return None
    return namespace, name


def _bounds_exclude_deployed(bounds: _Bounds, deployed: list[tuple[int, ...]]) -> bool:
    """Return True when every deployed version lies strictly outside bounds."""
    lower, lower_exc, upper, upper_exc = bounds
    for ver in deployed:
        below = lower is not None and (
            _compare(ver, lower) < 0 or (_compare(ver, lower) == 0 and lower_exc)
        )
        above = upper is not None and (
            _compare(ver, upper) > 0 or (_compare(ver, upper) == 0 and upper_exc)
        )
        if not (below or above):
            return False
    return True


def _bounds_below_baseline(bounds: _Bounds, branch: str, minimum: tuple[int, ...]) -> bool:
    """Return True when bounds lie completely on branch and end strictly below minimum."""
    lower, _, upper, upper_exc = bounds
    if lower is None or upper is None or not _branch_contains(lower, branch) or not _branch_contains(upper, branch):
        return False
    comparison = _compare(upper, minimum)
    return comparison < 0 or (comparison == 0 and upper_exc)


def _bounds_below_cutoff(bounds: _Bounds, minimum: tuple[int, ...]) -> bool:
    """Return True when bounds have an upper bound ending strictly below minimum."""
    _, _, upper, upper_exc = bounds
    if upper is None:
        return False
    comparison = _compare(upper, minimum)
    return comparison < 0 or (comparison == 0 and upper_exc)


def parse_vers_ranges(spec: str) -> list[_Bounds] | None:
    """Parse a purl-spec vers:<scheme>/... URI into numeric (lower, lower_exc, upper, upper_exc) intervals.

    Returns None for wildcards ('*', 'all'), negation ('!='), non-numeric versions, or malformed/inverted constraints.
    """
    if not isinstance(spec, str):
        return None
    hit = _VERS_URI.fullmatch(spec.strip())
    if not hit:
        return None
    body = hit.group(1).strip()
    if not body or body in ('*', 'all'):
        return None
    intervals: list[_Bounds] = []
    pending_lower: tuple[tuple[int, ...], bool] | None = None
    for token in body.split('|'):
        token = token.strip()
        if not token:
            return None
        parsed = _VERS_CONSTRAINT.fullmatch(token)
        if not parsed:
            return None
        op = parsed.group(1) or '='
        raw_ver = parsed.group(2).strip()
        if op == '!=' or raw_ver in ('*', 'all'):
            return None
        ver = _advisory_version(raw_ver)
        if ver is None:
            return None
        if op == '=':
            if pending_lower is not None:
                return None
            intervals.append((ver, False, ver, False))
        elif op in ('>=', '>'):
            if pending_lower is not None:
                return None
            pending_lower = (ver, op == '>')
        elif op in ('<=', '<'):
            if pending_lower is not None:
                lo, lo_exc = pending_lower
                pending_lower = None
                intervals.append((lo, lo_exc, ver, op == '<'))
            else:
                intervals.append((None, False, ver, op == '<'))
    if pending_lower is not None:
        intervals.append((pending_lower[0], pending_lower[1], None, False))
    if not intervals:
        return None
    for lo, lo_exc, hi, hi_exc in intervals:
        if lo is not None and hi is not None:
            cmp_bounds = _compare(lo, hi)
            if cmp_bounds > 0 or (cmp_bounds == 0 and (lo_exc or hi_exc)):
                return None
    return intervals


def _csaf_nodes(document):
    """Product tree nodes indexed by product_id and name, plus relationship component refs and parent branch IDs."""
    by_name: dict[str, dict[str, Any]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    rel_refs: dict[str, str] = {}
    parent_by_id: dict[int, int | None] = {}

    def register(node, product_obj=None, parent_key=None):
        product = product_obj if isinstance(product_obj, dict) else (
            node.get('product') if isinstance(node.get('product'), dict) else {}
        )
        name = product.get('name') or node.get('name')
        ident = product.get('product_id') or node.get('product_id')
        if isinstance(ident, str) and ident:
            by_id.setdefault(ident, node)
        if isinstance(name, str) and name:
            by_name.setdefault(name, node)
        parent_by_id.setdefault(id(node), parent_key)

    def visit(nodes, parent_key=None, depth=0):
        if depth > _MAX_DEPTH or not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            register(node, parent_key=parent_key)
            visit(node.get('branches'), id(node), depth + 1)

    tree = document.get('product_tree')
    if isinstance(tree, dict):
        visit(tree.get('branches'))
        for full_name in tree.get('full_product_names') or []:
            if isinstance(full_name, dict):
                register(full_name, full_name)
        for rel in tree.get('relationships') or []:
            if not isinstance(rel, dict):
                continue
            full_name = rel.get('full_product_name')
            if isinstance(full_name, dict):
                register(full_name, full_name)
                rel_id = full_name.get('product_id')
                prod_ref = rel.get('product_reference')
                if isinstance(rel_id, str) and rel_id and isinstance(prod_ref, str) and prod_ref:
                    rel_refs.setdefault(rel_id, prod_ref)
    elif isinstance(tree, list):
        visit(tree)
    return by_name, by_id, rel_refs, parent_by_id


def _csaf_identification(node, by_id=None, rel_refs=None):
    """(vendor, product) from a node's product_identification_helper; follows relationship product_reference."""
    seen = set()
    current = node
    while isinstance(current, dict):
        raw_product = current.get('product')
        product: dict[str, Any] = raw_product if isinstance(raw_product, dict) else {}
        helper = current.get('product_identification_helper') or product.get('product_identification_helper')
        if isinstance(helper, dict):
            for criteria in _csaf_values(helper.get('cpe')):
                pair = _csaf_vendor_product(criteria)
                if pair:
                    return pair
            for purl in _csaf_values(helper.get('purl')):
                pair = _purl_namespace_name(purl)
                if pair:
                    return pair
        ident = product.get('product_id') or current.get('product_id')
        if not (by_id and rel_refs and isinstance(ident, str) and ident in rel_refs and ident not in seen):
            break
        seen.add(ident)
        current = by_id.get(rel_refs[ident])
    return None


def _csaf_resolve(value, by_name, by_id):
    """Locate the product-tree node a product_status reference points at (product_id first, then name)."""
    return by_id.get(value) or by_name.get(value)


def _csaf_vuln_remediation_fixes(vulnerability):
    """Map product_id to numeric vendor_fix version tuples for one vulnerability.

    A None sentinel in the set marks an unparseable or missing vendor_fix version so it
    cannot be silently ignored when another remediation exists for the same product.
    """
    fixes: dict[str, set[tuple[int, ...] | None]] = {}
    for remediation in vulnerability.get('remediations') or []:
        if not isinstance(remediation, dict):
            continue
        if remediation.get('category') != 'vendor_fix':
            continue
        referenced = _csaf_values(remediation.get('product_ids'))
        if isinstance(remediation.get('product_id'), str):
            referenced.append(remediation['product_id'])
        if not referenced:
            continue
        raw_fixed = remediation.get('fixedVersion') or remediation.get('fixedBuild')
        parsed = _advisory_version(raw_fixed) if isinstance(raw_fixed, str) else None
        for ident in referenced:
            fixes.setdefault(ident, set()).add(parsed)
    return fixes


def _csaf_node_raw_ranges(node: dict[str, Any]) -> list[_Bounds] | None:
    """Extract raw numeric version interval(s) from a CSAF product_version_range or product_version node."""
    category = node.get('category')
    name = node.get('name')
    if not isinstance(name, str) or not name.strip():
        return None
    if category == 'product_version_range':
        return parse_vers_ranges(name)
    if category == 'product_version':
        ver = _advisory_version(name)
        if ver is not None:
            return [(ver, False, ver, False)]
    return None


def _csaf_vuln_status_fixes(
    vulnerability: dict[str, Any],
    by_name: dict[str, dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    rel_refs: dict[str, str],
    parent_by_id: dict[int, int | None],
) -> dict[tuple[int, str, str], list[tuple[tuple[int, ...] | None, tuple[int, ...] | None]]]:
    """Index product_status.fixed sibling version nodes by (parent_branch_id, vendor_cf, product_cf).

    Each entry stores (exact_numeric_or_None, leading_numeric_or_None) so non-numeric hotfix
    labels (e.g. '1.5.4-HR1') prevent unsafe point-release refinement of an inclusive upper bound.
    """
    status = vulnerability.get('product_status')
    if not isinstance(status, dict):
        return {}
    fixes: dict[tuple[int, str, str], list[tuple[tuple[int, ...] | None, tuple[int, ...] | None]]] = {}
    for ref in _csaf_values(status.get('fixed')):
        node = _csaf_resolve(ref, by_name, by_id)
        if node is None:
            continue
        parent_key = parent_by_id.get(id(node))
        if parent_key is None:
            continue
        ident = _csaf_identification(node, by_id, rel_refs)
        if not ident:
            continue
        raw_name = node.get('name')
        if node.get('category') != 'product_version' or not isinstance(raw_name, str) or not raw_name.strip():
            continue
        exact = _advisory_version(raw_name)
        if exact is not None:
            lead: tuple[int, ...] | None = exact
        else:
            lead_hit = _SUFFIX_LEAD_VERSION.match(raw_name.strip())
            lead = _version(lead_hit.group(1)) if lead_hit else None
        key = (parent_key, ident[0].casefold(), ident[1].casefold())
        fixes.setdefault(key, []).append((exact, lead))
    return fixes


def _refine_csaf_bounds(
    bounds: _Bounds,
    sibling_fixes: list[tuple[tuple[int, ...] | None, tuple[int, ...] | None]],
) -> tuple[_Bounds, tuple[int, ...] | None]:
    """Conservatively widen inclusive CSAF upper bounds (<=U) to cover U.* unless a sibling fixed node refines it.

    Vendors such as F5 write '<=17.5.1' (or exact '17.1.0') for an entire maintenance line while
    recording the point-release fix (e.g. '17.5.1.9' or '17.1.0.3') as a sibling product_status.fixed
    node. Without an unambiguous numeric sibling fix strictly extending U (and with no non-numeric
    sibling fix under U such as '1.5.4-HR1'), '<=U' widens to '< next(U)' so U.* stays in the Inbox.
    """
    lo, lo_exc, hi, hi_exc = bounds
    if hi is None or hi_exc:
        return bounds, None
    has_non_numeric_under_hi = any(
        exact is None and lead is not None and len(lead) >= len(hi) and lead[:len(hi)] == hi
        for exact, lead in sibling_fixes
    )
    numeric_under_hi = {
        exact for exact, _ in sibling_fixes
        if exact is not None and len(exact) > len(hi) and exact[:len(hi)] == hi
    }
    if not has_non_numeric_under_hi and len(numeric_under_hi) == 1:
        fix_ver = next(iter(numeric_under_hi))
        return (lo, lo_exc, fix_ver, True), fix_ver
    widened_hi = hi[:-1] + (hi[-1] + 1,)
    return (lo, lo_exc, widened_hi, True), None


def _csaf_bounds_text(bounds: _Bounds, refined_fix: tuple[int, ...] | None) -> str:
    lo, lo_exc, hi, hi_exc = bounds
    lo_str = (('>' if lo_exc else '≥') + '.'.join(map(str, lo))) if lo is not None else 'branch start'
    hi_str = (('<' if hi_exc else '≤') + '.'.join(map(str, hi))) if hi is not None else 'unbounded'
    text = f'{lo_str} through {hi_str}'
    if refined_fix is not None:
        text += f" (fixed in {'.'.join(map(str, refined_fix))})"
    return text


def _csaf_affected_products(document):
    """Potentially affected products as {vendor, product, fixed, bounds, range_text} entries.

    vendor/product are None when no rule-matchable identification exists or a vulnerability
    lacks clear affected-product mapping (the advisory then cannot be auto-filed). fixed is
    the single unambiguous numeric vendor_fix remediation version tuple for that
    vulnerability/product, or None. bounds is a conservatively widened/refined (lower,
    lower_exc, upper, upper_exc) tuple parsed from a CSAF vers: product_version_range or
    product_version branch node, or None when no safe numeric range can be derived.
    """
    if not isinstance(document, dict):
        return []
    by_name, by_id, rel_refs, parent_by_id = _csaf_nodes(document)
    if not by_name and not by_id:
        return []
    vulnerabilities = document.get('vulnerabilities')
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        return []
    entries, seen = [], set()

    def add(vendor, product, fixed, bounds=None, range_text=None):
        key = (vendor, product, fixed, bounds)
        if key not in seen:
            seen.add(key)
            entries.append({
                'vendor': vendor,
                'product': product,
                'fixed': fixed,
                'bounds': bounds,
                'range_text': range_text,
            })

    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            add(None, None, None)
            continue
        status = vulnerability.get('product_status')
        if not isinstance(status, dict):
            add(None, None, None)
            continue
        fixes = _csaf_vuln_remediation_fixes(vulnerability)
        status_fixes = _csaf_vuln_status_fixes(vulnerability, by_name, by_id, rel_refs, parent_by_id)
        affected_refs = []
        for status_key in ('known_affected', 'first_affected', 'last_affected'):
            for name in _csaf_values(status.get(status_key)):
                affected_refs.append((name, True))
        for name in _csaf_values(status.get('under_investigation')):
            # Under investigation products can never be auto-filed by version inference.
            affected_refs.append((name, False))
        if not affected_refs:
            add(None, None, None)
            continue
        for name, allow_version_inference in affected_refs:
            node = _csaf_resolve(name, by_name, by_id)
            if node is None:
                add(None, None, None)
                continue
            ident = _csaf_identification(node, by_id, rel_refs)
            vendor, product = ident if ident else (None, None)
            product_obj = node.get('product') if isinstance(node.get('product'), dict) else {}
            product_id = product_obj.get('product_id') or node.get('product_id')
            fixed = None
            raw_ranges: list[_Bounds] | None = None
            if allow_version_inference:
                versions = set()
                if name in fixes:
                    versions.update(fixes[name])
                if isinstance(product_id, str) and product_id in fixes:
                    versions.update(fixes[product_id])
                if len(versions) == 1 and None not in versions:
                    fixed = next(iter(versions))
                raw_ranges = _csaf_node_raw_ranges(node)
            if raw_ranges and vendor and product:
                parent_key = parent_by_id.get(id(node))
                siblings = (
                    status_fixes.get((parent_key, vendor.casefold(), product.casefold()), [])
                    if parent_key is not None else []
                )
                for raw_bounds in raw_ranges:
                    refined, refined_fix = _refine_csaf_bounds(raw_bounds, siblings)
                    add(vendor, product, fixed, refined, _csaf_bounds_text(refined, refined_fix))
            else:
                add(vendor, product, fixed)
    return entries


def _cover_csaf_entry(
    vendor: str,
    product: str,
    fixed: tuple[int, ...] | None,
    bounds: _Bounds | None,
    rules: list[dict[str, Any]],
) -> tuple[dict[str, Any], int, str] | None:
    """Return (rule, rule_id, via) for the first enabled rule covering one affected CSAF entry."""
    for rule in rules:
        if not rule.get('enabled', True) or rule.get('kind') not in _VALID_KINDS:
            continue
        if not product_matches_rule(vendor, product, rule):
            continue
        try:
            rule_id = int(rule['id'])
        except (KeyError, TypeError, ValueError):
            continue
        if rule['kind'] == 'deployed':
            deployed = parse_deployed_versions(rule.get('minimum_version'))
            if not deployed:
                continue
            if fixed is not None and all(_compare(ver, fixed) >= 0 for ver in deployed):
                return rule, rule_id, 'fixed'
            if bounds is not None and _bounds_exclude_deployed(bounds, deployed):
                return rule, rule_id, 'bounds'
            continue
        minimum = _version(rule.get('minimum_version')) if rule.get('minimum_version') else None
        if rule['kind'] == 'baseline':
            branch = rule.get('branch') or ''
            if minimum is None or not _branch_contains(minimum, branch):
                continue
            if fixed is not None and _branch_contains(fixed, branch) and _compare(fixed, minimum) <= 0:
                return rule, rule_id, 'fixed'
            if bounds is not None and _bounds_below_baseline(bounds, branch, minimum):
                return rule, rule_id, 'bounds'
            continue
        if rule.get('minimum_version'):
            if minimum is None:
                continue
            if fixed is not None and _compare(fixed, minimum) <= 0:
                return rule, rule_id, 'fixed'
            if bounds is not None and _bounds_below_cutoff(bounds, minimum):
                return rule, rule_id, 'bounds'
            continue
        return rule, rule_id, 'exclude'
    return None


def nvd_unmonitored_only(
    cve: dict[str, Any],
    monitored_vendors: set[str] | None,
) -> list[str] | None:
    """Return distinct unmonitored vendor names if every vulnerable NVD match is unmonitored, else None.

    Returns None when monitored_vendors is empty, when NVD has no configurations or malformed/negated
    configurations, or when any vulnerable match has a wildcard or monitored vendor.
    """
    if not monitored_vendors:
        return None
    matches = _vulnerable_matches(cve)
    if not matches:
        return None
    monitored = {vendor.casefold() for vendor in monitored_vendors}
    vendors: list[str] = []
    seen: set[str] = set()
    for _, parts in matches:
        vendor = parts[3]
        if vendor in ('*', '-') or vendor.casefold() in monitored:
            return None
        key = vendor.casefold()
        if key not in seen:
            seen.add(key)
            vendors.append(vendor)
    return vendors


def evaluate_csaf_documents(
    documents: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    monitored_vendors: set[str] | None = None,
    extra_unmonitored: list[str] | None = None,
) -> tuple[list[int], str] | None:
    """Evaluate one or more CSAF documents together under conservative rule parity.

    Auto-files only when every document has parseable affected entries, every monitored affected
    product across all documents is covered, no affected product is unidentified, and at least
    one rule matches. Unmonitored vendors from CSAF (plus any extra_unmonitored vendors from
    an associated NVD record) are noted in the explanation without blocking filing.
    """
    if not documents:
        return None
    all_entries: list[dict[str, Any]] = []
    for document in documents:
        doc_entries = _csaf_affected_products(document)
        if not doc_entries:
            return None
        all_entries.extend(doc_entries)
    monitored = {vendor.casefold() for vendor in monitored_vendors} if monitored_vendors else None
    applied: list[int] = []
    explanations: list[str] = []
    unmonitored: list[str] = []
    unmonitored_seen: set[str] = set()
    for entry in all_entries:
        vendor, product, fixed, bounds = entry['vendor'], entry['product'], entry['fixed'], entry.get('bounds')
        if not vendor or not product:
            return None
        covered = _cover_csaf_entry(vendor, product, fixed, bounds, rules)
        if covered is None:
            if monitored and vendor.casefold() not in monitored:
                key = vendor.casefold()
                if key not in unmonitored_seen:
                    unmonitored_seen.add(key)
                    unmonitored.append(vendor)
                continue
            return None
        rule, rule_id, via = covered
        if rule_id not in applied:
            applied.append(rule_id)
        version_text = '.'.join(map(str, fixed)) if fixed else ''
        range_text = entry.get('range_text') or ''
        if rule['kind'] == 'baseline':
            if via == 'bounds':
                text = (f"rule #{rule_id} baseline for {vendor}/{product}, branch {rule.get('branch')} "
                        f"(minimum {rule.get('minimum_version')}), CSAF affected {range_text}")
            else:
                text = (f"rule #{rule_id} baseline for {vendor}/{product}, branch {rule.get('branch')} "
                        f"(minimum {rule.get('minimum_version')}), CSAF fixed in {version_text} at or below the minimum")
        elif rule['kind'] == 'deployed':
            if via == 'bounds':
                text = (f"rule #{rule_id} deployed version(s) {rule.get('minimum_version')} for {vendor}/{product}, "
                        f"CSAF affected {range_text}")
            else:
                text = (f"rule #{rule_id} deployed version(s) {rule.get('minimum_version')} for {vendor}/{product}, "
                        f"CSAF fixed in {version_text} at or below deployed version(s)")
        elif rule.get('minimum_version'):
            if via == 'bounds':
                text = (f"rule #{rule_id} versions below {rule.get('minimum_version')} not deployed for {vendor}/{product}, "
                        f"CSAF affected {range_text}")
            else:
                text = (f"rule #{rule_id} versions below {rule.get('minimum_version')} not deployed for {vendor}/{product}, "
                        f"CSAF fixed in {version_text} at or below the cutoff")
        else:
            text = f"rule #{rule_id} exclude for {vendor}/{product}, product not deployed"
        reason = str(rule.get('reason') or '').strip()
        if reason:
            text += f': {reason}'
        if text not in explanations:
            explanations.append(text)
    if not applied:
        return None
    for vendor in extra_unmonitored or ():
        key = vendor.casefold()
        if key not in unmonitored_seen:
            unmonitored_seen.add(key)
            unmonitored.append(vendor)
    if unmonitored:
        explanations.append(f"unmonitored vendor(s) not evaluated: {', '.join(unmonitored)}")
    return applied, '; '.join(explanations)


def evaluate_csaf(
    document: dict[str, Any],
    rules: list[dict[str, Any]],
    monitored_vendors: set[str] | None = None,
) -> tuple[list[int], str] | None:
    """Return rule ids and reasons only when every relevant affected CSAF product is safely excluded.

    Mirrors evaluate(): the advisory auto-files only when each monitored affected product is
    covered and at least one rule matches. Unidentified products always keep the advisory in
    the Inbox. Version-based rules (baseline, deployed, and 'older' exclusions) rely on
    fixed-version inference: a numeric vendor_fix remediation version F bounds the affected
    line (fixed in F means the affected versions lie below F). Unparseable versions, ambiguous
    fixes, and unidentified products stay in the Inbox.
    """
    return evaluate_csaf_documents([document], rules, monitored_vendors)


def uncovered_csaf_documents(
    documents: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    monitored_vendors: set[str] | None = None,
) -> list[str] | None:
    """Return deduplicated vendor/product strings blocking auto-filing across CSAF documents, or None if unevaluable."""
    if not documents:
        return None
    monitored = {vendor.casefold() for vendor in monitored_vendors} if monitored_vendors else None
    uncovered: list[str] = []
    seen: set[str] = set()
    unmonitored_labels: list[str] = []
    unmonitored_seen: set[str] = set()
    any_covered = False
    for document in documents:
        entries = _csaf_affected_products(document)
        if not entries:
            return None
        for entry in entries:
            vendor, product, fixed, bounds = entry['vendor'], entry['product'], entry['fixed'], entry.get('bounds')
            if not vendor or not product:
                return None
            covered = _cover_csaf_entry(vendor, product, fixed, bounds, rules) is not None
            if covered:
                any_covered = True
            elif not monitored or vendor.casefold() in monitored:
                label = f'{vendor}/{product}'
                key = label.casefold()
                if key not in seen:
                    seen.add(key)
                    uncovered.append(label)
            else:
                label = f'{vendor}/{product}'
                key = label.casefold()
                if key not in unmonitored_seen:
                    unmonitored_seen.add(key)
                    unmonitored_labels.append(label)
    if uncovered:
        return uncovered
    return [] if any_covered else unmonitored_labels


def uncovered_products(
    document: dict[str, Any],
    rules: list[dict[str, Any]],
    monitored_vendors: set[str] | None = None,
) -> list[str] | None:
    """Return deduplicated vendor/product strings blocking auto-filing, or None if config is unevaluable."""
    if 'document' in document:
        return uncovered_csaf_documents([document], rules, monitored_vendors)
    monitored = {vendor.casefold() for vendor in monitored_vendors} if monitored_vendors else None

    matches = _vulnerable_matches(document)
    if matches is None:
        return None
    uncovered = []
    seen = set()
    unmonitored_labels = []
    unmonitored_seen = set()
    any_covered = False
    for match, parts in matches:
        status, _ = match_status(match, rules, monitored)
        if status == 'covered':
            any_covered = True
        elif status == 'uncovered':
            if parts[3] in ('*', '-') or parts[4] in ('*', '-'):
                return None
            label = f'{parts[3]}/{parts[4]}'
            key = label.casefold()
            if key not in seen:
                seen.add(key)
                uncovered.append(label)
        elif status == 'unmonitored':
            label = f'{parts[3]}/{parts[4]}'
            key = label.casefold()
            if key not in unmonitored_seen:
                unmonitored_seen.add(key)
                unmonitored_labels.append(label)
    if uncovered:
        return uncovered
    return [] if any_covered else unmonitored_labels
