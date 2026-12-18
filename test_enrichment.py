"""Tests for CVE 5.0 affectedData mapping/rules, entity resolution, aliases, and background enrichment."""

import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import enrichment
import fleetcves as app
import rules
import web


def cna_cve(
    cve_id: str,
    affected_data: list[dict],
    *,
    configurations: list[dict] | None = None,
    source_identifier: str = 'cna@example.com',
    vuln_status: str = 'Awaiting Analysis',
    published: str = '2026-12-15T12:00:00.000',
    modified: str = '2026-12-18T12:00:00.000',
) -> dict:
    doc: dict = {
        'id': cve_id,
        'published': published,
        'lastModified': modified,
        'vulnStatus': vuln_status,
        'sourceIdentifier': source_identifier,
        'descriptions': [{'lang': 'en', 'value': f'Test vulnerability {cve_id}'}],
        'affected': [{'source': source_identifier, 'affectedData': affected_data}],
    }
    if configurations is not None:
        doc['configurations'] = configurations
    return doc


def cpe_config(vendor: str, product: str, version: str = '*', **bounds: str) -> list[dict]:
    match: dict = {
        'vulnerable': True,
        'criteria': f'cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*',
        **bounds,
    }
    return [{'nodes': [{'operator': 'OR', 'negate': False, 'cpeMatch': [match]}]}]


class AffectedRulesTest(unittest.TestCase):
    def test_extracts_cpe22_cpe23_and_freeform_while_skipping_unaffected_and_placeholders(self):
        cve = cna_cve('CVE-2026-90001', [
            # Red Hat style CPE 2.2 + defaultStatus=affected
            {
                'vendor': 'Red Hat',
                'product': 'Red Hat Enterprise Linux 9',
                'defaultStatus': 'affected',
                'cpes': ['cpe:/o:redhat:enterprise_linux:9'],
            },
            # Palo Alto unaffected-only item must be skipped
            {
                'vendor': 'Palo Alto Networks',
                'product': 'Cloud NGFW',
                'defaultStatus': 'unaffected',
                'versions': [{'status': 'unaffected', 'version': 'All'}],
            },
            # F5 free-form product
            {
                'vendor': 'F5',
                'product': 'NGINX Unit',
                'defaultStatus': 'unaffected',
                'versions': [{'status': 'affected', 'version': '1.29.0', 'lessThanOrEqual': '1.35.0', 'versionType': 'semver'}],
            },
            # Placeholder vendor/product must not appear in products list
            {'vendor': 'n/a', 'product': 'n/a', 'defaultStatus': 'affected'},
        ])
        prods = rules.nvd_affected_products(cve)
        self.assertEqual(prods, [
            ('f5', 'nginx_unit', 'nvd_affected'),
            ('redhat', 'enterprise_linux', 'nvd_affected_cpe'),
        ])
        # Unidentified placeholder entry still causes conservative evaluation to fail closed.
        exclude_all = [
            {'id': 1, 'kind': 'exclude', 'vendor': 'f5', 'product': 'nginx_unit', 'reason': 'Not deployed', 'enabled': 1},
            {'id': 2, 'kind': 'exclude', 'vendor': 'redhat', 'product': 'enterprise_linux', 'reason': 'Not deployed', 'enabled': 1},
        ]
        self.assertIsNone(rules.evaluate_nvd_affected(cve, exclude_all))

    def test_version_rules_evaluate_numeric_ranges_and_fail_closed_on_uncertain_inputs(self):
        # F5 NGINX Unit 1.29.0 <= v <= 1.35.0
        cve = cna_cve('CVE-2026-144468', [{
            'vendor': 'F5',
            'product': 'NGINX Unit',
            'defaultStatus': 'unaffected',
            'versions': [{'status': 'affected', 'version': '1.29.0', 'lessThanOrEqual': '1.35.0', 'versionType': 'semver'}],
        }])
        deployed_safe = [{'id': 1, 'kind': 'deployed', 'vendor': 'f5', 'product': 'nginx_unit', 'minimum_version': '1.36.0', 'reason': '', 'enabled': 1}]
        deployed_hit = [{'id': 1, 'kind': 'deployed', 'vendor': 'f5', 'product': 'nginx_unit', 'minimum_version': '1.35.0', 'reason': '', 'enabled': 1}]
        older_safe = [{'id': 2, 'kind': 'older', 'vendor': 'f5', 'product': 'nginx_unit', 'minimum_version': '1.36.0', 'reason': 'Retired', 'enabled': 1}]
        baseline_hit = [{'id': 3, 'kind': 'baseline', 'vendor': 'f5', 'product': 'nginx_unit', 'branch': '1.29', 'minimum_version': '1.29.5', 'reason': '', 'enabled': 1}]

        res = rules.evaluate_nvd_affected(cve, deployed_safe)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res[0], [1])
        self.assertIn('NVD CNA affected', res[1])
        self.assertIsNone(rules.evaluate_nvd_affected(cve, deployed_hit))
        self.assertIsNotNone(rules.evaluate_nvd_affected(cve, older_safe))
        self.assertIsNone(rules.evaluate_nvd_affected(cve, baseline_hit))

        # Fortinet multi-branch with sample CPE: must check versions[], not just the single CPE version
        forti = cna_cve('CVE-2026-142384', [{
            'vendor': 'Fortinet',
            'product': 'FortiMail',
            'defaultStatus': 'unaffected',
            'cpes': ['cpe:2.3:a:fortinet:fortimail:8.0.0:*:*:*:*:*:*:*'],
            'versions': [
                {'status': 'affected', 'version': '8.0.0'},
                {'status': 'affected', 'version': '7.6.0', 'lessThanOrEqual': '7.6.5'},
            ],
        }])
        forti_rule_hit = [{'id': 4, 'kind': 'deployed', 'vendor': 'fortinet', 'product': 'fortimail', 'minimum_version': '7.6.3', 'reason': '', 'enabled': 1}]
        forti_rule_safe = [{'id': 4, 'kind': 'deployed', 'vendor': 'fortinet', 'product': 'fortimail', 'minimum_version': '7.6.6', 'reason': '', 'enabled': 1}]
        self.assertIsNone(rules.evaluate_nvd_affected(forti, forti_rule_hit))
        self.assertIsNotNone(rules.evaluate_nvd_affected(forti, forti_rule_safe))

        # Git commit versions fail closed for version rules, but still work for exclude
        git_cve = cna_cve('CVE-2026-90002', [{
            'vendor': 'Acme',
            'product': 'Widget',
            'defaultStatus': 'unaffected',
            'versions': [{'status': 'affected', 'version': 'a1b2c3d', 'lessThan': 'e4f5a6b', 'versionType': 'git'}],
        }])
        self.assertIsNone(rules.evaluate_nvd_affected(git_cve, [
            {'id': 5, 'kind': 'older', 'vendor': 'acme', 'product': 'widget', 'minimum_version': '9.0', 'reason': 'Old', 'enabled': 1},
        ]))
        self.assertIsNotNone(rules.evaluate_nvd_affected(git_cve, [
            {'id': 6, 'kind': 'exclude', 'vendor': 'acme', 'product': 'widget', 'reason': 'Not deployed', 'enabled': 1},
        ]))

    def test_changes_unaffected_widens_conservatively_and_changes_affected_fails_closed(self):
        # Palo Alto style: unaffected hotfix entries inside range [12.2.0, 12.2.4-h5) -> widened to [12.2.0, 12.3)
        pan = cna_cve('CVE-2026-0343', [{
            'vendor': 'Palo Alto Networks',
            'product': 'PAN-OS',
            'defaultStatus': 'unaffected',
            'cpes': ['cpe:2.3:o:palo_alto_networks:pan-os:12.2.4:h2:*:*:*:*:*:*'],
            'versions': [{
                'status': 'affected',
                'version': '12.2.0',
                'lessThan': '12.2.4-h5',
                'changes': [{'at': '12.2.4-h5', 'status': 'unaffected'}],
            }],
        }])
        v_aliases = {'palo_alto_networks': 'paloaltonetworks'}
        # Deployed 12.2.5 is inside widened [12.2.0, 12.3) -> stays in Inbox conservatively
        self.assertIsNone(rules.evaluate_nvd_affected(
            pan,
            [{'id': 1, 'kind': 'deployed', 'vendor': 'paloaltonetworks', 'product': 'pan-os', 'minimum_version': '12.2.5', 'reason': '', 'enabled': 1}],
            vendor_aliases=v_aliases,
        ))
        # Deployed 12.3.0 is strictly outside [12.2.0, 12.3) -> safely excluded
        self.assertIsNotNone(rules.evaluate_nvd_affected(
            pan,
            [{'id': 1, 'kind': 'deployed', 'vendor': 'paloaltonetworks', 'product': 'pan-os', 'minimum_version': '12.3.0', 'reason': '', 'enabled': 1}],
            vendor_aliases=v_aliases,
        ))

        # Re-introducing 'affected' via changes[] must fail closed even for deployed 12.3.0
        pan_reintro = cna_cve('CVE-2026-0344', [{
            'vendor': 'Palo Alto Networks',
            'product': 'PAN-OS',
            'defaultStatus': 'unaffected',
            'versions': [{
                'status': 'affected',
                'version': '12.2.0',
                'lessThan': '12.2.5',
                'changes': [{'at': '12.3.0', 'status': 'affected'}],
            }],
        }])
        self.assertIsNone(rules.evaluate_nvd_affected(
            pan_reintro,
            [{'id': 1, 'kind': 'deployed', 'vendor': 'paloaltonetworks', 'product': 'pan-os', 'minimum_version': '13.0.0', 'reason': '', 'enabled': 1}],
            vendor_aliases={'palo alto networks': 'paloaltonetworks'},
        ))

    def test_default_affected_single_unaffected_cutoff_and_zero_lower_bound(self):
        # defaultStatus='affected' with single unaffected >= 4.13 -> affected < 4.13
        cve_cutoff = cna_cve('CVE-2026-90003', [{
            'vendor': 'CyberPower',
            'product': 'PowerPanel',
            'defaultStatus': 'affected',
            'versions': [{'status': 'unaffected', 'version': '4.13', 'lessThan': '*'}],
        }])
        self.assertIsNotNone(rules.evaluate_nvd_affected(cve_cutoff, [
            {'id': 1, 'kind': 'older', 'vendor': 'cyberpower', 'product': 'powerpanel', 'minimum_version': '4.13', 'reason': 'Retired', 'enabled': 1},
        ]))
        self.assertIsNone(rules.evaluate_nvd_affected(cve_cutoff, [
            {'id': 1, 'kind': 'older', 'vendor': 'cyberpower', 'product': 'powerpanel', 'minimum_version': '4.12', 'reason': 'Retired', 'enabled': 1},
        ]))

        # version='0', lessThan='4.12.4' -> unbounded below, so baseline refuses it while older accepts it
        cve_zero = cna_cve('CVE-2026-90004', [{
            'vendor': 'CyberPower',
            'product': 'PowerPanel',
            'defaultStatus': 'unaffected',
            'versions': [{'status': 'affected', 'version': '0', 'lessThan': '4.12.4'}],
        }])
        self.assertIsNone(rules.evaluate_nvd_affected(cve_zero, [
            {'id': 1, 'kind': 'baseline', 'vendor': 'cyberpower', 'product': 'powerpanel', 'branch': '4.12', 'minimum_version': '4.12.4', 'reason': '', 'enabled': 1},
        ]))
        self.assertIsNotNone(rules.evaluate_nvd_affected(cve_zero, [
            {'id': 2, 'kind': 'older', 'vendor': 'cyberpower', 'product': 'powerpanel', 'minimum_version': '4.12.4', 'reason': 'Retired', 'enabled': 1},
        ]))

    def test_cna_star_changes_displays_fixes_stays_conservative_on_hotfixes_and_parses_clean_numeric(self):
        # F5 style EHF hotfix in changes[] with lessThan='*' must display fixes but NEVER auto-file by version
        f5_ehf = cna_cve('CVE-2026-121805', [{
            'vendor': 'F5',
            'product': 'BIG-IP',
            'modules': ['PEM', 'PEM::subscriber iRule Command'],
            'defaultStatus': 'unknown',
            'versions': [{
                'version': '17.5.0',
                'lessThan': '*',
                'status': 'affected',
                'changes': [
                    {'at': 'BIGIP-17.5.1.11.0.61.12-ENG', 'status': 'unaffected'},
                    {'at': 'BIGIP-17.5.1.10.0.80.35-ENG', 'status': 'unaffected'},
                ],
            }],
        }])
        entries = rules.nvd_affected_entries(f5_ehf)
        self.assertEqual(len(entries), 1)
        self.assertIsNone(entries[0]['bounds'])
        self.assertIn('BIGIP-17.5.1.11.0.61.12-ENG', entries[0]['range_text'])
        self.assertEqual(entries[0]['modules'], ['PEM', 'PEM::subscriber iRule Command'])
        self.assertIsNone(rules.evaluate_nvd_affected(f5_ehf, [
            {'id': 1, 'kind': 'deployed', 'vendor': 'f5', 'product': 'big-ip', 'minimum_version': '17.5.1.12', 'reason': '', 'enabled': 1},
        ]))

        # Single clean numeric unaffected change on lessThan='*' safely derives < U for historic CVEs
        clean_fix = cna_cve('CVE-2022-99999', [{
            'vendor': 'Acme',
            'product': 'Server',
            'defaultStatus': 'unaffected',
            'versions': [{
                'version': '2.0.0',
                'lessThan': '*',
                'status': 'affected',
                'changes': [{'at': '2.4.1', 'status': 'unaffected'}],
            }],
        }])
        self.assertIsNotNone(rules.evaluate_nvd_affected(clean_fix, [
            {'id': 2, 'kind': 'deployed', 'vendor': 'acme', 'product': 'server', 'minimum_version': '2.5.0', 'reason': '', 'enabled': 1},
        ]))
        self.assertIsNone(rules.evaluate_nvd_affected(clean_fix, [
            {'id': 2, 'kind': 'deployed', 'vendor': 'acme', 'product': 'server', 'minimum_version': '2.4.0', 'reason': '', 'enabled': 1},
        ]))


class EnrichmentUnitTest(unittest.TestCase):
    def test_source_domain_filters_generic_cnas(self):
        self.assertEqual(enrichment.source_domain({'sourceIdentifier': 'f5sirt@f5.com'}), 'f5')
        self.assertEqual(enrichment.source_domain({'sourceIdentifier': 'psirt@cisco.com'}), 'cisco')
        self.assertEqual(enrichment.source_domain({'sourceIdentifier': 'sec@vendor.co.uk'}), 'vendor')
        self.assertEqual(enrichment.source_domain({'sourceIdentifier': 'audit@patchstack.com'}), '')
        self.assertEqual(enrichment.source_domain({'sourceIdentifier': 'ics-cert@hq.dhs.gov'}), '')
        self.assertEqual(enrichment.source_domain({'sourceIdentifier': 'uuid-without-at'}), '')

    def test_cooccurrence_learns_non_lexical_vendor_and_product_aliases(self):
        v_counts: dict = {}
        p_counts: dict = {}
        from collections import Counter, defaultdict
        v_counts = defaultdict(Counter)
        p_counts = defaultdict(Counter)
        for i in range(4):
            cve = cna_cve(
                f'CVE-2026-5000{i}',
                [{'vendor': 'Ubiquiti Inc', 'product': 'UniFi Network Application', 'defaultStatus': 'affected'}],
                configurations=cpe_config('ui', 'unifi_network_application', '8.0.0'),
                vuln_status='Analyzed',
            )
            v_obs, p_obs = enrichment.extract_cooccurrence_observations(cve)
            self.assertEqual(v_obs, ('ubiquiti inc', 'ui'))
            self.assertEqual(p_obs, (('ubiquiti inc', 'unifi network application'), ('ui', 'unifi_network_application')))
            assert v_obs and p_obs
            v_counts[v_obs[0]][v_obs[1]] += 1
            p_counts[p_obs[0]][p_obs[1]] += 1
        # Also add a Cisco product alias where vendor matches but product differs
        for i in range(3):
            cve = cna_cve(
                f'CVE-2026-5010{i}',
                [{'vendor': 'Cisco', 'product': 'Cisco IOS XE Software', 'defaultStatus': 'affected'}],
                configurations=cpe_config('cisco', 'ios_xe', '17.6.1'),
                vuln_status='Analyzed',
            )
            v_obs, p_obs = enrichment.extract_cooccurrence_observations(cve)
            assert v_obs and p_obs
            v_counts[v_obs[0]][v_obs[1]] += 1
            p_counts[p_obs[0]][p_obs[1]] += 1

        v_aliases, p_aliases = enrichment.summarize_cooccurrence(v_counts, p_counts)
        self.assertEqual(len(v_aliases), 1)
        self.assertEqual(v_aliases[0]['alias'], 'ubiquiti inc')
        self.assertEqual(v_aliases[0]['canonical_vendor'], 'ui')
        self.assertEqual(v_aliases[0]['status'], 'approved')
        # Product alias for Cisco IOS XE Software -> ios_xe (unifi already slugifies identically)
        self.assertEqual(len(p_aliases), 1)
        self.assertEqual(p_aliases[0]['vendor'], 'cisco')
        self.assertEqual(p_aliases[0]['alias_product'], 'cisco ios xe software')
        self.assertEqual(p_aliases[0]['canonical_product'], 'ios_xe')
        self.assertEqual(p_aliases[0]['status'], 'approved')

    def test_fuzzy_suggestions_match_acronyms_suffixes_and_skip_distinct_known_vendors(self):
        cna_stats = [
            ('NicheCorp Technologies LLC', 14, 'nichecorp'),
            ('NicheCorp Cloud', 6, 'nichecorp'),
            ('Hewlett Packard Enterprise (HPE)', 50, 'hpe'),
            ('Microsoft', 200, 'microsoft'),
            ('Unrelated Widget Co', 10, 'unrelated'),
        ]
        suggestions = enrichment.suggest_vendor_aliases(
            monitored_vendors=['nichecorp', 'hpe'],
            cna_vendor_stats=cna_stats,
            existing_aliases=set(),
            known_cpe_vendors={'microsoft', 'nichecorp', 'hpe'},
        )
        pairs = {(s['alias'], s['canonical_vendor']) for s in suggestions}
        self.assertIn(('NicheCorp Technologies LLC', 'nichecorp'), pairs)
        self.assertIn(('NicheCorp Cloud', 'nichecorp'), pairs)
        self.assertIn(('Hewlett Packard Enterprise (HPE)', 'hpe'), pairs)
        self.assertNotIn(('Microsoft', 'nichecorp'), pairs)
        self.assertNotIn(('Unrelated Widget Co', 'nichecorp'), pairs)


class EnrichmentStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.prev_db = app.DB_PATH
        app.DB_PATH = Path(self.tmpdir.name) / 'test.sqlite3'
        app.initialize()

    def tearDown(self):
        app.DB_PATH = self.prev_db
        self.tmpdir.cleanup()

    def _sync_nvd(self, cves: list[dict]):
        payload = {'totalResults': len(cves), 'vulnerabilities': [{'cve': c} for c in cves]}
        with patch.object(app, 'request', return_value=payload):
            app.sync_advisories()

    def test_nvd_sync_indexes_affected_with_bundled_aliases_and_upgrades_when_cpe_arrives(self):
        cve_deferred = cna_cve(
            'CVE-2026-144468',
            [
                {'vendor': 'F5 Networks', 'product': 'NGINX Unit', 'defaultStatus': 'unaffected',
                 'versions': [{'status': 'affected', 'version': '1.29.0', 'lessThanOrEqual': '1.35.0'}]},
            ],
            source_identifier='f5sirt@f5.com',
            vuln_status='Deferred',
        )
        self._sync_nvd([cve_deferred])
        app.add_coverage('f5')

        # Bundled alias 'f5 networks' -> 'f5' maps this immediately into Covered!
        covered = app.advisories(scope='covered', state='inbox')
        self.assertEqual([item['id'] for item in covered], ['CVE-2026-144468'])
        prods = app.advisory_products('CVE-2026-144468')
        self.assertEqual(prods, [{'vendor': 'f5', 'product': 'nginx_unit', 'source': 'nvd_affected'}])

        # Deployed rule safely auto-files based on CNA affected versions
        rule_id = app.add_rule('deployed', 'f5', 'nginx_unit', minimum_version='1.36.0')
        self.assertEqual(app.advisory_count(scope='covered', state='inbox'), 0)
        archived = app.advisories(scope='covered', state='auto_archived')
        self.assertEqual(len(archived), 1)
        self.assertIn('NVD CNA affected', archived[0]['reason'])
        self.assertEqual(json.loads(archived[0]['rule_ids']), [rule_id])

        # When NVD later publishes authoritative configurations, provenance upgrades to nvd_cpe
        # and advisory_cna_vendors is cleaned up.
        cve_analyzed = dict(cve_deferred)
        cve_analyzed['vulnStatus'] = 'Analyzed'
        cve_analyzed['lastModified'] = '2026-12-19T00:00:00.000'
        cve_analyzed['configurations'] = cpe_config(
            'f5', 'nginx_unit', '*', versionStartIncluding='1.29.0', versionEndIncluding='1.36.0'
        )
        self._sync_nvd([cve_analyzed])
        prods_after = app.advisory_products('CVE-2026-144468')
        self.assertEqual(prods_after, [{'vendor': 'f5', 'product': 'nginx_unit', 'source': 'nvd_cpe'}])
        # Authoritative NVD CPE now includes 1.36.0, so the advisory reopens into Inbox!
        self.assertEqual(app.advisory_count(scope='covered', state='inbox'), 1)
        with app.database() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM advisory_cna_vendors WHERE cve_id=?', ('CVE-2026-144468',)).fetchone()[0], 0)

    def test_background_enrichment_learns_aliases_and_backfills_unmapped_cves(self):
        # 3 analyzed CVEs teach: 'Niche Systems Corp' -> 'nichesys' AND 'Niche Edge Gateway' -> 'edge_gw'
        analyzed = [
            cna_cve(
                f'CVE-2026-6000{i}',
                [{'vendor': 'Niche Systems Corp', 'product': 'Niche Edge Gateway', 'defaultStatus': 'unaffected',
                  'versions': [{'status': 'affected', 'version': '1.0.0'}]}],
                configurations=cpe_config('nichesys', 'edge_gw', '1.0.0'),
                vuln_status='Analyzed',
            )
            for i in range(3)
        ]
        # 1 unmapped Deferred CVE uses the CNA names (before aliases were learned!)
        unmapped = cna_cve(
            'CVE-2026-60099',
            [{'vendor': 'Niche Systems Corp', 'product': 'Niche Edge Gateway', 'defaultStatus': 'unaffected',
              'versions': [{'status': 'affected', 'version': '1.0.0', 'lessThan': '2.0.0'}]}],
            vuln_status='Deferred',
        )
        # 1 unmapped CVE with a fuzzy variant that has no co-occurrence history yet
        fuzzy_unmapped = cna_cve(
            'CVE-2026-60100',
            [{'vendor': 'NicheSys Security Labs', 'product': 'Console', 'defaultStatus': 'affected'}],
            source_identifier='psirt@nichesys.com',
            vuln_status='Awaiting Analysis',
        )
        self._sync_nvd(analyzed + [unmapped, fuzzy_unmapped])
        app.add_coverage('nichesys')
        app.add_rule('older', 'nichesys', 'edge_gw', minimum_version='2.0.0', reason='Upgraded to 2.x')

        # Before enrichment, CVE-2026-60099 is mapped under raw slug niche_systems_corp/niche_edge_gateway
        self.assertEqual(app.advisory_products('CVE-2026-60099')[0]['vendor'], 'niche_systems_corp')

        progress_events: list[tuple[str, int, int]] = []
        summary = app.enrich_advisories(on_progress=lambda st, p, t: progress_events.append((st, p, t)), full=True)
        self.assertGreaterEqual(summary['learned_vendors'], 1)
        self.assertGreaterEqual(summary['learned_products'], 1)
        self.assertTrue(progress_events)

        # After enrichment, CVE-2026-60099 resolves to nichesys/edge_gw and auto-files alongside the 3 analyzed CVEs!
        self.assertEqual(app.advisory_products('CVE-2026-60099'), [{'vendor': 'nichesys', 'product': 'edge_gw', 'source': 'nvd_affected'}])
        archived_ids = {item['id'] for item in app.advisories(scope='covered', state='auto_archived')}
        self.assertIn('CVE-2026-60099', archived_ids)
        self.assertEqual(len(archived_ids), 4)

        # And fuzzy/domain suggestion was generated for 'NicheSys Security Labs' -> 'nichesys'!
        suggested = app.vendor_aliases(canonical_vendor='nichesys', status='suggested')
        self.assertTrue(any(row['alias'] == 'NicheSys Security Labs' for row in suggested))

        # Approving the suggestion immediately re-indexes CVE-2026-60100 into Covered!
        reindexed = app.set_vendor_alias_status('NicheSys Security Labs', 'approved')
        self.assertEqual(reindexed, 1)
        covered_ids = {item['id'] for item in app.advisories(scope='covered', state='inbox')}
        self.assertIn('CVE-2026-60100', covered_ids)

        # Rejecting it removes it from Covered and prevents re-suggestion on next enrichment pass
        app.set_vendor_alias_status('NicheSys Security Labs', 'rejected')
        covered_ids_after = {item['id'] for item in app.advisories(scope='covered', state='inbox')}
        self.assertNotIn('CVE-2026-60100', covered_ids_after)
        app.enrich_advisories(full=False)
        still_rejected = [r for r in app.vendor_aliases(canonical_vendor='nichesys', status='rejected')
                          if r['alias'] == 'NicheSys Security Labs']
        self.assertEqual(len(still_rejected), 1)

    def test_v1_to_v2_migration_marks_backfill_needed_and_preserves_data(self):
        # Build a genuine v1 database with an unmapped CVE containing affectedData
        v1_path = Path(self.tmpdir.name) / 'v1.sqlite3'
        app.DB_PATH = v1_path
        conn = sqlite3.connect(v1_path)
        conn.row_factory = sqlite3.Row
        app._create_v1_schema(conn)
        cve = cna_cve('CVE-2026-77777', [
            {'vendor': 'Oracle Corporation', 'product': 'Oracle VM VirtualBox', 'defaultStatus': 'affected'},
        ])
        conn.execute(
            "INSERT INTO cves(id, description, severity, published, modified, products, sources) VALUES (?, ?, 'HIGH', ?, ?, '', 'nvd')",
            (cve['id'], 'Test', cve['published'], cve['lastModified']),
        )
        conn.execute('INSERT INTO advisory_raw(cve_id, raw) VALUES (?, ?)', (cve['id'], app._pack_raw(json.dumps(cve))))
        conn.execute('PRAGMA user_version = 1')
        conn.commit()
        conn.close()

        app.initialize()
        self.assertTrue(app.enrichment_needed())
        summary = app.enrich_advisories()
        self.assertGreaterEqual(summary['enriched_cves'], 1)
        self.assertFalse(app.enrichment_needed())
        self.assertEqual(
            app.advisory_products('CVE-2026-77777'),
            [{'vendor': 'oracle', 'product': 'oracle_vm_virtualbox', 'source': 'nvd_affected'}],
        )

    def test_csaf_precedence_blocks_nvd_affected_override(self):
        # NVD has no configurations, has CNA affectedData for f5/nginx_unit, AND has a linked F5 CSAF
        # declaring f5/big-ip_ltm affected (uncovered). CSAF must keep it in Inbox!
        cve = cna_cve('CVE-2026-88888', [
            {'vendor': 'F5', 'product': 'NGINX Unit', 'defaultStatus': 'affected'},
        ])
        self._sync_nvd([cve])
        app.add_coverage('f5')
        app.add_rule('exclude', 'f5', 'nginx_unit', reason='Not deployed')
        self.assertEqual(app.advisory_count(scope='covered', state='auto_archived'), 1)

        # Attach a CSAF document marking f5/big-ip_ltm as known_affected
        csaf_doc = {
            'document': {
                'title': 'F5 Advisory',
                'tracking': {'id': 'K99999999', 'status': 'final', 'current_release_date': '2026-12-18T00:00:00Z'},
                'publisher': {'name': 'F5'},
            },
            'product_tree': {
                'full_product_names': [{
                    'product_id': 'BIGIP',
                    'name': 'BIG-IP LTM',
                    'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:big-ip_local_traffic_manager:17.1.0:*:*:*:*:*:*:*'},
                }],
            },
            'vulnerabilities': [{'cve': 'CVE-2026-88888', 'product_status': {'known_affected': ['BIGIP']}}],
        }
        app.ingest_csaf_document(csaf_doc, {'id': None, 'name': 'F5'}, 'https://f5.example/k99999999.json')
        # Must reopen into Inbox because CSAF declared an uncovered monitored product!
        self.assertEqual(app.advisory_count(scope='covered', state='inbox'), 1)
        self.assertEqual(app.advisory_count(scope='covered', state='auto_archived'), 0)

    def test_csaf_branch_fallback_resolves_missing_cpe_products_and_supports_product_aliases(self):
        # Mirrors F5 K000163946 (CVE-2026-121805): BIG-IP CNF has vendor/product_name branches but NO CPE!
        cve = cna_cve('CVE-2026-121805', [{'vendor': 'F5', 'product': 'BIG-IP', 'defaultStatus': 'affected'}])
        self._sync_nvd([cve])
        app.add_coverage('f5')
        app.add_rule('exclude', 'f5', 'big-ip_next*', reason='Not deployed')
        app.add_rule('exclude', 'f5', 'big-ip_policy_enforcement_manager', reason='Not deployed')

        csaf_doc = {
            'document': {
                'title': 'F5 Advisory K000163946',
                'tracking': {'id': 'K000163946', 'status': 'final', 'current_release_date': '2026-11-20T00:00:00Z'},
                'publisher': {'name': 'F5, Inc.'},
            },
            'product_tree': {
                'branches': [{
                    'category': 'vendor',
                    'name': 'F5, Inc.',
                    'branches': [
                        {
                            'category': 'product_name',
                            'name': 'BIG-IP CNF',
                            'branches': [{
                                'category': 'product_version_range',
                                'name': 'vers:generic/>=2.4.0|<=2.4.2',
                                'product': {'name': 'BIG-IP CNF 2.4.0 - 2.4.2', 'product_id': '1'},
                            }],
                        },
                        {
                            'category': 'product_name',
                            'name': 'BIG-IP PEM',
                            'branches': [{
                                'category': 'product_version_range',
                                'name': 'vers:generic/>=17.5.0|<=17.5.1',
                                'product': {
                                    'name': 'BIG-IP PEM 17.5',
                                    'product_id': '2',
                                    'product_identification_helper': {
                                        'cpe': 'cpe:2.3:a:f5:big-ip_policy_enforcement_manager:*:*:*:*:*:*:*:*',
                                    },
                                },
                            }],
                        },
                    ],
                }],
            },
            'vulnerabilities': [{'cve': 'CVE-2026-121805', 'product_status': {'known_affected': ['1', '2']}}],
        }
        app.ingest_csaf_document(csaf_doc, {'id': None, 'name': 'F5'}, 'https://f5.example/k000163946.json')

        # BIG-IP CNF is now resolved to f5/big-ip_cnf instead of (None, None)!
        prods = {(p['vendor'], p['product']) for p in app.advisory_products('CVE-2026-121805')}
        self.assertIn(('f5', 'big-ip_cnf'), prods)
        self.assertIn(('f5', 'big-ip_policy_enforcement_manager'), prods)
        self.assertEqual(app.uncovered_by_cve(['CVE-2026-121805']), {'CVE-2026-121805': ['f5/big-ip_cnf']})

        # Aliasing big-ip_cnf -> big-ip_next immediately re-indexes CSAF and auto-files under big-ip_next*!
        reindexed = app.add_product_alias('f5', 'big-ip_cnf', 'big-ip_next', reason='CNF is BIG-IP Next')
        self.assertEqual(reindexed, 1)
        self.assertEqual(app.advisory_count(scope='covered', state='auto_archived'), 1)
        self.assertEqual(app.advisory_count(scope='covered', state='inbox'), 0)

    def test_csaf_known_not_affected_sibling_doc_does_not_poison_auto_filing(self):
        # Two CSAF docs for the same CVE: Doc A has excluded product; Doc B declares only known_not_affected.
        cve = cna_cve('CVE-2025-4673', [{'vendor': 'VendorX', 'product': 'Lib', 'defaultStatus': 'affected'}])
        self._sync_nvd([cve])
        app.add_coverage('f5')
        app.add_rule('exclude', 'f5', 'nginx*', reason='Not deployed')

        doc_affected = {
            'document': {
                'title': 'F5 NGINX Advisory',
                'tracking': {'id': 'K1001', 'status': 'final', 'current_release_date': '2026-01-01T00:00:00Z'},
                'publisher': {'name': 'F5, Inc.'},
            },
            'product_tree': {
                'full_product_names': [{
                    'product_id': 'NGX',
                    'name': 'NGINX Plus',
                    'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*'},
                }],
            },
            'vulnerabilities': [{'cve': 'CVE-2025-4673', 'product_status': {'known_affected': ['NGX']}}],
        }
        doc_not_affected = {
            'document': {
                'title': 'F5 BIG-IP Not Affected',
                'tracking': {'id': 'K1002', 'status': 'final', 'current_release_date': '2026-01-02T00:00:00Z'},
                'publisher': {'name': 'F5, Inc.'},
            },
            'product_tree': {
                'full_product_names': [{
                    'product_id': 'BIGIP',
                    'name': 'BIG-IP',
                    'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*'},
                }],
            },
            'vulnerabilities': [{'cve': 'CVE-2025-4673', 'product_status': {'known_not_affected': ['BIGIP']}}],
        }
        app.ingest_csaf_document(doc_affected, {'id': None, 'name': 'F5'}, 'https://f5.example/k1001.json')
        app.ingest_csaf_document(doc_not_affected, {'id': None, 'name': 'F5'}, 'https://f5.example/k1002.json')
        self.assertEqual(app.advisory_count(scope='covered', state='auto_archived'), 1)
        self.assertEqual(app.advisory_count(scope='covered', state='inbox'), 0)

    def test_rule_reevaluation_caches_aliases_once_and_add_products_scopes_to_added(self):
        cves = [
            cna_cve(
                f'CVE-2026-7000{i}',
                [{'vendor': 'F5', 'product': 'prod_a', 'defaultStatus': 'affected'}],
                vuln_status='Deferred',
            )
            for i in range(4)
        ] + [
            cna_cve(
                'CVE-2026-70099',
                [{'vendor': 'F5', 'product': 'prod_b', 'defaultStatus': 'affected'}],
                vuln_status='Deferred',
            ),
        ]
        self._sync_nvd(cves)
        app.add_coverage('f5')

        # Creating a rule covering 4 CVEs must load approved aliases once, not per CVE.
        with patch.object(app, '_approved_vendor_aliases', wraps=app._approved_vendor_aliases) as spy_va:
            rule_id = app.add_rule('exclude', 'f5', 'prod_a', reason='Not deployed')
            self.assertEqual(spy_va.call_count, 1)
        self.assertEqual(app.rule_archived_count(rule_id), 4)

        # Adding prod_b to the rule only re-evaluates CVEs matching prod_b (1 CVE, not the 4 prod_a CVEs).
        with patch.object(app, '_decision', wraps=app._decision) as spy_dec:
            app.add_products_to_rule(rule_id, ['prod_b'])
            evaluated_ids = [call.args[1] for call in spy_dec.call_args_list]
        self.assertEqual(evaluated_ids, ['CVE-2026-70099'])
        self.assertEqual(app.rule_archived_count(rule_id), 5)

        # Disabled rules skip re-evaluation when appending products.
        app.set_rule_enabled(rule_id, False)
        with patch.object(app, '_decision', wraps=app._decision) as spy_dec:
            app.add_products_to_rule(rule_id, ['prod_c'])
            self.assertEqual(spy_dec.call_count, 0)


class EnrichmentApiTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.prev_db = app.DB_PATH
        app.DB_PATH = Path(self.tmpdir.name) / 'api.sqlite3'
        app.initialize()
        self.client = TestClient(web.app, base_url='http://127.0.0.1:8080')

    def tearDown(self):
        if web._enrich_task and not web._enrich_task.done():
            web._enrich_task.cancel()
        web._enrich_task = None
        app.DB_PATH = self.prev_db
        self.tmpdir.cleanup()

    def test_vendor_and_product_alias_and_enrich_endpoints(self):
        # Add vendor alias
        r = self.client.post('/api/vendor-aliases', json={'alias': 'Acme Corp', 'canonical_vendor': 'acme', 'reason': 'Manual'})
        self.assertEqual(r.status_code, 201)
        r = self.client.get('/api/vendor-aliases?vendor=acme&status=approved')
        self.assertEqual(r.status_code, 200)
        self.assertTrue(any(row['alias'] == 'Acme Corp' for row in r.json()))

        # Update status to rejected, then delete
        r = self.client.put('/api/vendor-aliases/Acme%20Corp/status', json={'status': 'rejected'})
        self.assertEqual(r.status_code, 200)
        r = self.client.put('/api/vendor-aliases/Missing/status', json={'status': 'approved'})
        self.assertEqual(r.status_code, 404)
        r = self.client.delete('/api/vendor-aliases/Acme%20Corp')
        self.assertEqual(r.status_code, 200)

        # Product alias CRUD
        r = self.client.post('/api/product-aliases', json={'vendor': 'acme', 'alias_product': 'Acme Router OS', 'canonical_product': 'router_os'})
        self.assertEqual(r.status_code, 201)
        r = self.client.get('/api/product-aliases?vendor=acme')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.json()), 1)
        r = self.client.delete('/api/product-aliases/acme/Acme%20Router%20OS')
        self.assertEqual(r.status_code, 200)

        # Enrich status endpoint
        r = self.client.get('/api/enrich')
        self.assertEqual(r.status_code, 200)
        self.assertIn('needed', r.json())
        self.assertFalse(r.json()['needed'])

        # Wait cleanly on async run_enrich helper
        async def run_once():
            await web.run_enrich(full=False)
            if web._enrich_task:
                await web._enrich_task
        asyncio.run(run_once())


if __name__ == '__main__':
    unittest.main()
