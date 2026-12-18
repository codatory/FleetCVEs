"""Vendor and product entity resolution, co-occurrence learning, and fuzzy alias suggestions."""

import math
import re
from collections import Counter, defaultdict
from typing import Any

from rules import _PLACEHOLDER_NAMES, _is_affected_item, _vulnerable_matches, slugify_identifier

# Curated starter aliases bridging well-known CNA vendor names to canonical NVD CPE vendor slugs.
# Kept concise and deterministic; co-occurrence learning and user aliases handle the long tail.
BUNDLED_VENDOR_ALIASES: dict[str, str] = {
    'adobe inc.': 'adobe',
    'adobe systems': 'adobe',
    'adobe systems incorporated': 'adobe',
    'advanced micro devices': 'amd',
    'advanced micro devices, inc.': 'amd',
    'amazon web services': 'amazon',
    'apache software foundation': 'apache',
    'apple inc.': 'apple',
    'arista networks': 'arista',
    'aws': 'amazon',
    'broadcom inc.': 'broadcom',
    'canonical ltd.': 'canonical',
    'check point': 'checkpoint',
    'check point software technologies': 'checkpoint',
    'check point software technologies ltd.': 'checkpoint',
    'cisco systems': 'cisco',
    'cisco systems, inc.': 'cisco',
    'citrix netscaler': 'citrix',
    'citrix systems': 'citrix',
    'cloudflare, inc.': 'cloudflare',
    'd-link': 'dlink',
    'dell inc.': 'dell',
    'dell technologies': 'dell',
    'eclipse foundation': 'eclipse',
    'f5 inc': 'f5',
    'f5, inc.': 'f5',
    'f5 networks': 'f5',
    'fortinet, inc.': 'fortinet',
    'google inc.': 'google',
    'google llc': 'google',
    'hcl software': 'hcltech',
    'hewlett packard enterprise': 'hpe',
    'hewlett packard enterprise (hpe)': 'hpe',
    'hp inc': 'hp',
    'hp inc.': 'hp',
    'ibm corporation': 'ibm',
    'intel corporation': 'intel',
    'ivanti, inc.': 'ivanti',
    'jenkins project': 'jenkins',
    'jetbrains s.r.o.': 'jetbrains',
    'juniper networks': 'juniper',
    'lenovo group ltd.': 'lenovo',
    'mediatek, inc.': 'mediatek',
    'microsoft corporation': 'microsoft',
    'nvidia corporation': 'nvidia',
    'oracle corporation': 'oracle',
    'palo alto networks': 'paloaltonetworks',
    'palo_alto_networks': 'paloaltonetworks',
    'progress software': 'progress',
    'qualcomm, inc.': 'qualcomm',
    'red hat': 'redhat',
    'red hat, inc.': 'redhat',
    'rockwell automation': 'rockwellautomation',
    'samsung mobile': 'samsung',
    'sap se': 'sap',
    'sap_se': 'sap',
    'schneider electric': 'schneider-electric',
    'siemens ag': 'siemens',
    'sonicwall inc.': 'sonicwall',
    'suse linux': 'suse',
    'the apache software foundation': 'apache',
    'the wikimedia foundation': 'wikimedia',
    'tp-link systems inc.': 'tp-link',
    'ubiquiti': 'ui',
    'ubiquiti inc': 'ui',
    'ubiquiti inc.': 'ui',
    'vmware by broadcom': 'vmware',
}

_ORG_SUFFIX_RE = re.compile(
    r'(?:,?\s+(?:inc\.?|incorporated|corp\.?|corporation|ltd\.?|limited|llc|l\.l\.c\.|'
    r'gmbh|ag|se|sa|s\.a\.|s\.r\.o\.|b\.v\.|n\.v\.|plc|co\.?|company|'
    r'software\s+foundation|foundation|technologies|technology|systems|networks|'
    r'software|solutions|group|project|labs|security))+\Z',
    re.IGNORECASE,
)
_PAREN_ACRONYM_RE = re.compile(r'\(([A-Za-z0-9]{2,8})\)')
_TOKEN_RE = re.compile(r'[a-z0-9]+')

# Aggregator / generic CNA domains that represent third-party reporters rather than the vendor itself.
_GENERIC_CNA_DOMAINS = frozenset({
    'cert', 'cisa', 'cna', 'cve', 'dhs', 'github', 'gmail', 'googlemail', 'gov',
    'huntr', 'incibe', 'jpcert', 'mitre', 'nist', 'outlook', 'patchstack',
    'proton', 'protonmail', 'snyk', 'talosintelligence', 'twcert', 'vuldb',
    'wordfence', 'wpscan', 'yahoo', 'zerodayinitiative',
})


def source_domain(cve: dict[str, Any]) -> str:
    """Extract a vendor-indicative second-level email domain from NVD sourceIdentifier, or ''."""
    ident = cve.get('sourceIdentifier')
    if not isinstance(ident, str) or '@' not in ident:
        return ''
    host = ident.rsplit('@', 1)[1].strip().casefold()
    labels = [part for part in host.split('.') if part]
    if len(labels) < 2:
        return ''
    # Handle common two-level ccTLDs like .co.uk, .com.cn, .or.jp
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in ('co', 'com', 'org', 'or', 'ne', 'net', 'gov', 'ac'):
        sld = labels[-3]
    else:
        sld = labels[-2]
    if len(sld) < 2 or sld in _GENERIC_CNA_DOMAINS:
        return ''
    return sld


def strip_org_suffix(text: str) -> str:
    """Strip common corporate/legal suffixes and leading 'the ' for normalized comparison."""
    cleaned = re.sub(r'[_\s]+', ' ', (text or '').strip().casefold())
    if cleaned.startswith('the '):
        cleaned = cleaned[4:]
    cleaned = re.sub(r'\s*\([^)]*\)\s*', ' ', cleaned).strip()
    stripped = _ORG_SUFFIX_RE.sub('', cleaned).strip(' ,.-')
    return stripped or cleaned


def _spaceless(text: str) -> str:
    return ''.join(_TOKEN_RE.findall(text.casefold()))


def extract_acronyms(text: str) -> set[str]:
    """Return parenthetical acronyms (e.g. '(HPE)') and multi-word initialisms."""
    out: set[str] = set()
    for hit in _PAREN_ACRONYM_RE.findall(text or ''):
        out.add(hit.casefold())
    tokens = _TOKEN_RE.findall(strip_org_suffix(text))
    if 2 <= len(tokens) <= 6:
        out.add(''.join(tok[0] for tok in tokens))
    raw_tokens = _TOKEN_RE.findall((text or '').casefold())
    if 2 <= len(raw_tokens) <= 6:
        out.add(''.join(tok[0] for tok in raw_tokens))
    return {a for a in out if len(a) >= 2}


def jaro_winkler(left: str, right: str) -> float:
    """Pure-Python Jaro-Winkler similarity in [0.0, 1.0]."""
    if left == right:
        return 1.0
    len1, len2 = len(left), len(right)
    if not len1 or not len2:
        return 0.0
    match_dist = max(len1, len2) // 2 - 1
    if match_dist < 0:
        match_dist = 0
    left_matches = [False] * len1
    right_matches = [False] * len2
    matches = 0
    for i in range(len1):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, len2)
        for j in range(start, end):
            if not right_matches[j] and left[i] == right[j]:
                left_matches[i] = True
                right_matches[j] = True
                matches += 1
                break
    if not matches:
        return 0.0
    transpositions = 0
    k = 0
    for i in range(len1):
        if left_matches[i]:
            while not right_matches[k]:
                k += 1
            if left[i] != right[k]:
                transpositions += 1
            k += 1
    jaro = (matches / len1 + matches / len2 + (matches - transpositions / 2) / matches) / 3.0
    prefix = 0
    for c1, c2 in zip(left, right, strict=False):
        if c1 == c2 and prefix < 4:
            prefix += 1
        else:
            break
    return jaro + prefix * 0.1 * (1.0 - jaro)


def dice_bigrams(left: str, right: str) -> float:
    """Character bigram Dice coefficient in [0.0, 1.0]."""
    if left == right:
        return 1.0
    if len(left) < 2 or len(right) < 2:
        return 0.0
    b1 = Counter(left[i:i + 2] for i in range(len(left) - 1))
    b2 = Counter(right[i:i + 2] for i in range(len(right) - 1))
    overlap = sum((b1 & b2).values())
    return (2.0 * overlap) / (sum(b1.values()) + sum(b2.values()))


def score_vendor_similarity(raw_vendor: str, canonical_vendor: str, src_domain: str = '') -> tuple[float, str]:
    """Return (confidence, reason) measuring how likely raw_vendor aliases canonical_vendor."""
    raw = (raw_vendor or '').strip()
    canon = (canonical_vendor or '').strip().casefold()
    if not raw or not canon:
        return 0.0, ''
    raw_cf = raw.casefold()
    if raw_cf == canon or slugify_identifier(raw) == canon:
        return 1.0, 'Exact name match'

    canon_compact = _spaceless(canon)
    raw_compact = _spaceless(raw)
    stripped_raw = strip_org_suffix(raw)
    stripped_compact = _spaceless(stripped_raw)
    stripped_canon = _spaceless(strip_org_suffix(canon))

    if stripped_compact and stripped_compact == canon_compact:
        return 0.96, 'Normalized name match'
    if raw_compact and raw_compact == canon_compact:
        return 0.96, 'Spacing/punctuation match'
    if stripped_compact and stripped_canon and len(stripped_canon) >= 3 and stripped_compact == stripped_canon:
        return 0.93, 'Normalized name match'

    if canon_compact and canon_compact in extract_acronyms(raw):
        return 0.90, 'Acronym match'

    raw_tokens = _TOKEN_RE.findall(raw_cf)
    canon_tokens = _TOKEN_RE.findall(canon)
    if canon_tokens and raw_tokens:
        if len(canon_compact) >= 3 and canon_tokens == raw_tokens[:len(canon_tokens)]:
            return 0.88, 'Starts with vendor name'
        if len(canon_tokens) == 1 and len(canon_tokens[0]) >= 4 and canon_tokens[0] in raw_tokens:
            return 0.85, 'Contains vendor name'
        if len(raw_tokens) == 1 and len(raw_tokens[0]) >= 2 and raw_tokens[0] == canon_tokens[0] and len(canon_tokens) == 1:
            return 0.90, 'Normalized name match'

    best_score = 0.0
    best_reason = ''
    if len(stripped_compact) >= 4 and len(canon_compact) >= 4:
        jw = jaro_winkler(stripped_compact, canon_compact)
        dice = dice_bigrams(stripped_compact, canon_compact)
        blended = 0.5 * jw + 0.5 * dice
        if blended >= 0.84:
            best_score = round(blended, 3)
            best_reason = f'Fuzzy similarity ({int(round(blended * 100))}%)'

    if src_domain and (src_domain == canon or _spaceless(src_domain) == canon_compact):
        # Domain match is informative when the raw vendor isn't obviously a different organization.
        if best_score >= 0.80:
            return min(0.95, round(best_score + 0.05, 3)), f'{best_reason} + CNA domain @{src_domain}'
        if len(canon_compact) >= 2 and (canon_compact in raw_compact or src_domain in raw_compact):
            return 0.89, f'CNA source domain @{src_domain}'

    return best_score, best_reason


def extract_cooccurrence_observations(
    cve: dict[str, Any],
) -> tuple[tuple[str, str] | None, tuple[tuple[str, str], tuple[str, str]] | None]:
    """Extract 1:1 (CNA -> CPE) vendor and product co-occurrence observations from an analyzed CVE.

    Returns (vendor_obs, product_obs), each None unless the CVE has an unambiguous 1:1 pairing
    between its NVD CPE configurations and its CVE 5.0 affectedData.
    """
    affected_blocks = cve.get('affected')
    if not isinstance(affected_blocks, list) or not affected_blocks:
        return None, None
    matches = _vulnerable_matches(cve)
    if not matches:
        return None, None

    cfg_vendors: set[str] = set()
    cfg_vps: set[tuple[str, str]] = set()
    for _, parts in matches:
        vendor, product = parts[3], parts[4]
        if vendor not in ('*', '-') and product not in ('*', '-'):
            v_cf, p_cf = vendor.casefold(), product.casefold()
            cfg_vendors.add(v_cf)
            cfg_vps.add((v_cf, p_cf))
    if not cfg_vendors:
        return None, None

    aff_vendors: set[str] = set()
    aff_vps: set[tuple[str, str]] = set()
    for block in affected_blocks:
        if not isinstance(block, dict):
            continue
        items = block.get('affectedData')
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict) or not _is_affected_item(item):
                continue
            raw_v = str(item.get('vendor') or '').strip()
            raw_p = str(item.get('product') or '').strip()
            if raw_v and raw_v.casefold() not in _PLACEHOLDER_NAMES:
                v_cf = raw_v.casefold()
                aff_vendors.add(v_cf)
                if raw_p and raw_p.casefold() not in _PLACEHOLDER_NAMES:
                    aff_vps.add((v_cf, raw_p.casefold()))

    vendor_obs: tuple[str, str] | None = None
    if len(aff_vendors) == 1 and len(cfg_vendors) == 1:
        vendor_obs = (next(iter(aff_vendors)), next(iter(cfg_vendors)))

    product_obs: tuple[tuple[str, str], tuple[str, str]] | None = None
    if len(aff_vps) == 1 and len(cfg_vps) == 1:
        product_obs = (next(iter(aff_vps)), next(iter(cfg_vps)))

    return vendor_obs, product_obs


def summarize_cooccurrence(
    vendor_counts: dict[str, Counter[str]],
    product_counts: dict[tuple[str, str], Counter[tuple[str, str]]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Convert raw co-occurrence counters into approved/suggested vendor & product alias records."""
    vendor_aliases: list[dict[str, Any]] = []
    for raw_v, ctr in vendor_counts.items():
        total = sum(ctr.values())
        if total < 2:
            continue
        top_cpe, top_n = ctr.most_common(1)[0]
        if raw_v == top_cpe or slugify_identifier(raw_v) == top_cpe:
            continue
        ratio = top_n / total
        if (top_n >= 3 and ratio >= 0.90) or (top_n >= 2 and ratio == 1.0):
            status = 'approved'
        elif top_n >= 2 and ratio >= 0.75:
            status = 'suggested'
        else:
            continue
        vendor_aliases.append({
            'alias': raw_v,
            'canonical_vendor': top_cpe,
            'origin': 'learned',
            'status': status,
            'confidence': round(ratio, 3),
            'evidence_count': top_n,
            'reason': f'Learned from {top_n}/{total} analyzed CVEs',
        })

    product_aliases: list[dict[str, Any]] = []
    for (_raw_v, raw_p), ctr in product_counts.items():
        total = sum(ctr.values())
        if total < 2:
            continue
        (cpe_v, cpe_p), top_n = ctr.most_common(1)[0]
        if raw_p == cpe_p or slugify_identifier(raw_p) == cpe_p:
            continue
        ratio = top_n / total
        if (top_n >= 3 and ratio >= 0.90) or (top_n >= 2 and ratio == 1.0):
            status = 'approved'
        elif top_n >= 2 and ratio >= 0.80:
            status = 'suggested'
        else:
            continue
        product_aliases.append({
            'vendor': cpe_v,
            'alias_product': raw_p,
            'canonical_product': cpe_p,
            'origin': 'learned',
            'status': status,
            'confidence': round(ratio, 3),
            'evidence_count': top_n,
            'reason': f'Learned from {top_n}/{total} analyzed CVEs',
        })

    return vendor_aliases, product_aliases


def suggest_vendor_aliases(
    monitored_vendors: list[str] | set[str],
    cna_vendor_stats: list[tuple[str, int, str]],
    existing_aliases: set[str],
    known_cpe_vendors: set[str],
    *,
    min_score: float = 0.84,
    max_per_vendor: int = 15,
) -> list[dict[str, Any]]:
    """Recommend fuzzy/normalized CNA vendor aliases for the user's monitored vendors.

    cna_vendor_stats: list of (raw_vendor, cve_count, sample_source_domain).
    existing_aliases: casefolded alias strings already present in vendor_aliases (any status).
    known_cpe_vendors: casefolded NVD CPE vendors known in advisory_products.
    """
    monitored = sorted({v.strip().casefold() for v in monitored_vendors if v and v.strip()})
    if not monitored:
        return []
    monitored_set = set(monitored)
    by_target: dict[str, list[tuple[float, dict[str, Any]]]] = defaultdict(list)

    for raw_vendor, count, src_dom in cna_vendor_stats:
        raw_cf = raw_vendor.strip().casefold()
        slug = slugify_identifier(raw_vendor)
        if not raw_cf or raw_cf in existing_aliases or (slug and slug in existing_aliases):
            continue
        if raw_cf in monitored_set or (slug and slug in monitored_set):
            continue
        # Don't suggest aliasing a vendor that is already an exact distinct NVD CPE vendor
        # unless it literally contains a monitored vendor name (e.g. a subsidiary/product brand).
        is_other_known_cpe = raw_cf in known_cpe_vendors and raw_cf not in monitored_set

        best_canon = ''
        best_score = 0.0
        best_reason = ''
        for canon in monitored:
            score, reason = score_vendor_similarity(raw_vendor, canon, src_dom)
            if is_other_known_cpe and score < 0.95:
                continue
            if score > best_score:
                best_score, best_canon, best_reason = score, canon, reason

        if best_canon and best_score >= min_score:
            rank = best_score * math.log(1.0 + max(1, count))
            by_target[best_canon].append((
                rank,
                {
                    'alias': raw_vendor.strip(),
                    'canonical_vendor': best_canon,
                    'origin': 'fuzzy',
                    'status': 'suggested',
                    'confidence': round(best_score, 3),
                    'evidence_count': int(count),
                    'reason': best_reason,
                },
            ))

    suggestions: list[dict[str, Any]] = []
    for canon in monitored:
        ranked = sorted(by_target.get(canon, []), key=lambda item: (-item[0], item[1]['alias'].casefold()))
        suggestions.extend(item[1] for item in ranked[:max_per_vendor])
    return suggestions
