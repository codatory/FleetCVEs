"""Conservative advisory suppression rules for NVD configurations and CSAF advisories."""

import re


_NUMERIC = re.compile(r"[0-9]+(?:\.[0-9]+)*\Z")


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


def _version(value):
    if not isinstance(value, str) or not _NUMERIC.fullmatch(value):
        return None
    try:
        return tuple(map(int, value.split('.')))
    except ValueError:
        # Python 3.11+ refuses int() on digit strings over 4300 chars; an
        # unparseable version must read as "not covered" so the advisory stays in the Inbox.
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
    start, start_exclusive = match.get('versionStartIncluding'), match.get('versionStartExcluding')
    end, end_exclusive = match.get('versionEndIncluding'), match.get('versionEndExcluding')
    if (start and start_exclusive) or (end and end_exclusive):
        return False
    exact = match.get('version') or parts[5]
    lower = _version(start or start_exclusive or exact)
    upper = _version(end or end_exclusive or exact)
    # Without an explicit lower bound, an upper-only range may include older branches.
    if lower is None or upper is None or not _branch_contains(lower, branch) or not _branch_contains(upper, branch):
        return False
    if _compare(lower, upper) > 0:
        return False
    comparison = _compare(upper, minimum)
    return comparison < 0 or (comparison == 0 and bool(end_exclusive))


def _older_covers(match, parts, rule):
    minimum = _version(rule.get('minimum_version'))
    start, start_exclusive = match.get('versionStartIncluding'), match.get('versionStartExcluding')
    end, end_exclusive = match.get('versionEndIncluding'), match.get('versionEndExcluding')
    if minimum is None or (start and start_exclusive) or (end and end_exclusive):
        return False
    lower = _version(start or start_exclusive) if start or start_exclusive else None
    upper = _version(end or end_exclusive or match.get('version') or parts[5])
    if upper is None or ((start or start_exclusive) and lower is None) or (lower and _compare(lower, upper) > 0):
        return False
    comparison = _compare(upper, minimum)
    return comparison < 0 or (comparison == 0 and bool(end_exclusive))

def _matches_product(parts, rule):
    vendor, product = parts[3:5]
    return (vendor not in ('*', '-') and product not in ('*', '-')
            and vendor.casefold() == str(rule.get('vendor', '')).casefold()
            and product.casefold() == str(rule.get('product', '')).casefold())


def _vulnerable_matches(cve):
    """Collect every affected product, including nested AND/OR context."""
    configurations = cve.get('configurations')
    if not isinstance(configurations, list) or not configurations:
        return None
    matches = []

    def visit(node):
        if (not isinstance(node, dict) or node.get('operator') not in ('AND', 'OR')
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
        return all(visit(child) for child in children)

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
    return f'version {parts[5]}'


def evaluate(cve: dict, rules: list[dict]) -> tuple[list[int], str] | None:
    """Return rule ids and reasons only when every vulnerable match is safely excluded."""
    matches = _vulnerable_matches(cve)
    if matches is None:
        return None
    applied, explanations = [], []
    for match, parts in matches:
        covered = None
        for rule in rules:
            if not rule.get('enabled', True) or rule.get('kind') not in ('exclude', 'baseline'):
                continue
            if not _matches_product(parts, rule):
                continue
            if rule['kind'] == 'baseline' and not _baseline_covers(match, parts, rule):
                continue
            if rule['kind'] == 'exclude' and rule.get('minimum_version') and not _older_covers(match, parts, rule):
                continue
            try:
                rule_id = int(rule['id'])
            except (KeyError, TypeError, ValueError):
                continue
            covered = rule, rule_id
            break
        if covered is None:
            return None
        rule, rule_id = covered
        if rule_id not in applied:
            applied.append(rule_id)
        product = f"{parts[3]}/{parts[4]}"
        if rule['kind'] == 'baseline':
            text = (f"rule #{rule_id} baseline for {product}, branch {rule.get('branch')} "
                    f"(minimum {rule.get('minimum_version')}), affected {_affected_range(match, parts)}")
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


def _csaf_nodes(document):
    """Product tree nodes indexed by name and product_id (loose: node or nested product object)."""
    by_name, by_id = {}, {}

    def visit(nodes):
        if not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            product = node.get('product') if isinstance(node.get('product'), dict) else {}
            name = node.get('name') or product.get('name')
            ident = product.get('product_id') or node.get('product_id')
            if isinstance(name, str) and name:
                by_name.setdefault(name, node)
            if isinstance(ident, str) and ident:
                by_id.setdefault(ident, node)
            visit(node.get('branches'))

    tree = document.get('product_tree')
    if isinstance(tree, dict):
        visit(tree.get('branches'))
    elif isinstance(tree, list):
        visit(tree)
    return by_name, by_id


def _csaf_identification(node):
    """(vendor, product) from a node's product_identification_helper; CPE first, then purl."""
    product = node.get('product') if isinstance(node.get('product'), dict) else {}
    helper = node.get('product_identification_helper') or product.get('product_identification_helper')
    if not isinstance(helper, dict):
        helper = {}
    for criteria in _csaf_values(helper.get('cpe')):
        pair = _csaf_vendor_product(criteria)
        if pair:
            return pair
    for purl in _csaf_values(helper.get('purl')):
        pair = _purl_namespace_name(purl)
        if pair:
            return pair
    return None


def _csaf_resolve(value, by_name, by_id):
    """Locate the product-tree node a product_status reference points at.

    Tries an exact name, then an exact product_id, then the segment before the first
    colon (some providers, e.g. Red Hat, reference ``product_id:suffix`` composites).
    Returns the node or None.
    """
    node = by_name.get(value) or by_id.get(value)
    if node is not None:
        return node
    head = value.split(':', 1)[0]
    if head != value:
        return by_name.get(head) or by_id.get(head)
    return None


def _csaf_remediation_fixes(document):
    """Map product_id to the numeric vendor_fix fixedVersion strings it declares."""
    fixes = {}
    vulnerabilities = document.get('vulnerabilities')
    for vulnerability in vulnerabilities if isinstance(vulnerabilities, list) else []:
        if not isinstance(vulnerability, dict):
            continue
        for remediation in vulnerability.get('remediations') or []:
            if not isinstance(remediation, dict):
                continue
            category = remediation.get('category')
            if category is not None and category != 'vendor_fix':
                continue
            fixed = remediation.get('fixedVersion')
            if not isinstance(fixed, str) or _version(fixed) is None:
                continue
            referenced = _csaf_values(remediation.get('product_ids'))
            if isinstance(remediation.get('product_id'), str):
                referenced.append(remediation['product_id'])
            for ident in referenced:
                fixes.setdefault(ident, set()).add(fixed)
    return fixes


def _csaf_affected_products(document):
    """Known-affected products as {vendor, product, fixed} entries.

    vendor/product are None when no rule-matchable identification exists (the advisory
    then cannot be auto-filed). fixed is the single numeric vendor_fix version tuple the
    product's remediations declare, or None when fixed-version inference is not safe.
    """
    if not isinstance(document, dict):
        return []
    by_name, by_id = _csaf_nodes(document)
    if not by_name and not by_id:
        return []
    vulnerabilities = document.get('vulnerabilities')
    if not isinstance(vulnerabilities, list):
        return []
    fixes = _csaf_remediation_fixes(document)
    entries, seen = [], set()

    def add(vendor, product, fixed):
        key = (vendor, product, fixed)
        if key not in seen:
            seen.add(key)
            entries.append({'vendor': vendor, 'product': product, 'fixed': fixed})

    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            continue
        status = vulnerability.get('product_status')
        names = status.get('known_affected') if isinstance(status, dict) else None
        for name in _csaf_values(names):
            node = _csaf_resolve(name, by_name, by_id)
            if node is None:
                add(None, None, None)
                continue
            ident = _csaf_identification(node)
            vendor, product = ident if ident else (None, None)
            product_obj = node.get('product') if isinstance(node.get('product'), dict) else {}
            product_id = product_obj.get('product_id') or node.get('product_id')
            fixed = None
            if isinstance(product_id, str) and product_id in fixes:
                versions = {_version(value) for value in fixes[product_id]}
                if len(versions) == 1:
                    fixed = versions.pop()
            add(vendor, product, fixed)
    return entries


def evaluate_csaf(document, rules):
    """Return rule ids and reasons only when every known-affected CSAF product is safely excluded.

    Mirrors evaluate(): the advisory auto-files only when each affected product is covered.
    Version-based rules (baseline and 'older' exclusions) rely on fixed-version inference:
    a numeric vendor_fix remediation version F bounds the affected line (fixed in F means
    the affected versions lie below F), so F at or below the rule's minimum/cutoff covers
    the advisory. Unparseable versions, ambiguous fixes, and unidentified products stay
    in the Inbox.
    """
    entries = _csaf_affected_products(document)
    if not entries:
        return None
    applied, explanations = [], []
    for entry in entries:
        vendor, product, fixed = entry['vendor'], entry['product'], entry['fixed']
        if not vendor or not product:
            return None
        covered = None
        for rule in rules:
            if not rule.get('enabled', True) or rule.get('kind') not in ('exclude', 'baseline'):
                continue
            if vendor.casefold() != str(rule.get('vendor', '')).casefold() or product.casefold() != str(rule.get('product', '')).casefold():
                continue
            try:
                rule_id = int(rule['id'])
            except (KeyError, TypeError, ValueError):
                continue
            minimum = _version(rule.get('minimum_version')) if rule.get('minimum_version') else None
            if rule['kind'] == 'baseline':
                if (fixed is None or minimum is None
                        or not _branch_contains(minimum, rule.get('branch'))
                        or not _branch_contains(fixed, rule.get('branch'))
                        or _compare(fixed, minimum) > 0):
                    continue
                covered = rule, rule_id
                break
            if rule.get('minimum_version'):
                # 'older' exclusion: only fixed-version inference can prove coverage.
                if fixed is None or minimum is None or _compare(fixed, minimum) > 0:
                    continue
                covered = rule, rule_id
                break
            covered = rule, rule_id
            break
        if covered is None:
            return None
        rule, rule_id = covered
        if rule_id not in applied:
            applied.append(rule_id)
        version_text = '.'.join(map(str, fixed)) if fixed else ''
        if rule['kind'] == 'baseline':
            text = (f"rule #{rule_id} baseline for {vendor}/{product}, branch {rule.get('branch')} "
                    f"(minimum {rule.get('minimum_version')}), CSAF fixed in {version_text} at or below the minimum")
        elif rule.get('minimum_version'):
            text = (f"rule #{rule_id} versions below {rule.get('minimum_version')} not deployed for {vendor}/{product}, "
                    f"CSAF fixed in {version_text} at or below the cutoff")
        else:
            text = f"rule #{rule_id} exclude for {vendor}/{product}, product not deployed"
        reason = str(rule.get('reason') or '').strip()
        if reason:
            text += f': {reason}'
        if text not in explanations:
            explanations.append(text)
    return applied, '; '.join(explanations)
