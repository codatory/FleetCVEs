"""End-to-end advisory store tests using NVD-shaped fixtures, without live requests."""
import csv
import http.client
import io
import json
import os
import sqlite3
import stat
import sys
import tempfile
import time
import unittest
import zlib
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import fleetcves as app
import web


def match(product='router', **versions):
    return {'vulnerable': True, 'criteria': f'cpe:2.3:o:acme:{product}:*:*:*:*:*:*:*:*', **versions}


def advisory(ident='CVE-2026-1234', matches=None, modified='2026-01-01T00:00:00.000Z', description='An issue'):
    if matches is None:
        matches = [match()]
    return {'id': ident, 'lastModified': modified, 'published': '2026-01-01T00:00:00.000Z',
            'descriptions': [{'lang': 'en', 'value': description}],
            'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': 'HIGH'}}]},
            'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': matches}]}]}


class AdvisoryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        original = app.DB_PATH
        app.DB_PATH = Path(self.temp.name) / 'data.db'
        self.addCleanup(setattr, app, 'DB_PATH', original)
        app.initialize()

    def sync(self, *records):
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': c} for c in records], 'totalResults': len(records)}):
            return app.sync_advisories()

    def test_cvss_v2_severity_is_available_to_filters(self):
        older = advisory()
        older['metrics'] = {'cvssMetricV2': [{'cvssData': {'baseScore': 7.5}, 'baseSeverity': 'HIGH'}]}
        newer = advisory('CVE-2026-0002')
        newer['metrics']['cvssMetricV2'] = [{'cvssData': {'baseScore': 4.0}, 'baseSeverity': 'MEDIUM'}]
        self.sync(older, newer)
        self.assertEqual(app.advisory_count(severity='HIGH', state='all'), 2)

    def test_existing_cvss_v2_advisory_severity_is_backfilled(self):
        cve = advisory()
        cve['metrics'] = {'cvssMetricV2': [{'cvssData': {'baseScore': 7.5}, 'baseSeverity': 'HIGH'}]}
        with app.database() as db:
            db.execute("DELETE FROM metadata WHERE key='cvss_v2_severity_v1'")
            db.execute('INSERT INTO cves(id,description) VALUES (?,?)', (cve['id'], 'legacy'))
            db.execute('INSERT INTO advisory_raw(cve_id,raw) VALUES (?,?)', (cve['id'], json.dumps(cve)))
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        self.assertEqual(app.advisory_count(severity='HIGH', state='all'), 1)

    def test_ingestion_idempotent_and_manual_work_survives_refresh(self):
        cve = advisory()
        self.assertEqual(self.sync(cve), 1)
        app.set_notes(cve['id'], 'investigating')
        app.set_disposition(cve['id'], 'resolved')
        self.assertEqual(self.sync(cve), 1)
        updated = advisory(matches=[match('changed')], modified='2026-02-01T00:00:00.000Z')
        self.sync(updated)
        entry = app.advisories(state='reviewed')[0]
        self.assertEqual(app.advisory_count(state='all'), 1)
        self.assertEqual(entry['notes'], 'investigating')
        self.assertEqual(entry['disposition'], 'resolved')
        self.assertEqual(entry['changed_since_review'], 1)
        self.assertIn('changed', entry['products'])

    def test_initial_import_resumes_after_failed_page(self):
        first = {'vulnerabilities': [{'cve': advisory()}], 'totalResults': 2}
        with patch.object(app, 'request', side_effect=[first, RuntimeError('second page failed')]):
            with self.assertRaisesRegex(RuntimeError, 'second page failed'):
                app.sync_advisories()
        seen = []
        def resumed(endpoint, params):
            if 'lastModStartDate' in params:
                return {'vulnerabilities': [], 'totalResults': 0}
            seen.append(params['startIndex'])
            return {'vulnerabilities': [{'cve': advisory('CVE-2026-5678')}], 'totalResults': 2}
        with patch.object(app, 'request', side_effect=resumed):
            self.assertEqual(app.sync_advisories(), 1)
        self.assertEqual(seen, [1])
        self.assertEqual(app.advisory_count(state='all'), 2)

    def test_completed_update_window_is_not_replayed_after_failure(self):
        original = (app.datetime.now(app.UTC) - app.timedelta(days=250)).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        with app.database() as db:
            db.execute("INSERT INTO metadata VALUES ('advisory_cursor', ?)", (original,))
        starts = []
        def interrupted(endpoint, params):
            starts.append(params['lastModStartDate'])
            if len(starts) == 2:
                raise RuntimeError('second window failed')
            return {'vulnerabilities': [], 'totalResults': 0}
        with patch.object(app, 'request', side_effect=interrupted):
            with self.assertRaisesRegex(RuntimeError, 'second window failed'):
                app.sync_advisories()
        checkpoint = app.rows("SELECT value FROM metadata WHERE key='advisory_cursor'")[0]['value']
        self.assertGreater(checkpoint, original)
        resumed = []
        def finish(endpoint, params):
            resumed.append(params['lastModStartDate'])
            return {'vulnerabilities': [], 'totalResults': 0}
        with patch.object(app, 'request', side_effect=finish):
            app.sync_advisories()
        self.assertEqual(resumed[0], starts[1])
        self.assertNotIn(starts[0], resumed)

    def test_failure_keeps_prior_successful_cursor_and_rows(self):
        self.sync(advisory())
        before = app.rows("SELECT value FROM metadata WHERE key='advisory_cursor'")[0]['value']
        with patch.object(app, 'request', side_effect=RuntimeError('network down')):
            with self.assertRaisesRegex(RuntimeError, 'network down'):
                app.sync_advisories()
        self.assertEqual(app.rows("SELECT value FROM metadata WHERE key='advisory_cursor'")[0]['value'], before)
        self.assertEqual(app.advisory_count(state='all'), 1)

    def test_multi_page_failure_preserves_cursor_and_prior_advisory(self):
        self.sync(advisory())
        before = app.rows("SELECT value FROM metadata WHERE key='advisory_cursor'")[0]['value']
        def page(endpoint, params):
            if params['startIndex']:
                raise RuntimeError('second page failed')
            return {'vulnerabilities': [{'cve': advisory('CVE-2026-9876')}], 'totalResults': 2}
        with patch.object(app, 'request', side_effect=page):
            with self.assertRaisesRegex(RuntimeError, 'second page'):
                app.sync_advisories()
        self.assertEqual(app.rows("SELECT value FROM metadata WHERE key='advisory_cursor'")[0]['value'], before)
        self.assertEqual(app.advisory_count(state='all'), 2)

    def test_exclusions_require_every_product_and_change_reopens(self):
        cve = advisory(matches=[match('router'), match('switch')])
        self.sync(cve)
        router = app.add_rule('exclude', 'acme', 'router', reason='Not deployed')
        self.assertEqual(app.advisory_count(), 1)
        switch = app.add_rule('exclude', 'acme', 'switch', reason='Not deployed')
        entry = app.advisories(state='auto_archived')[0]
        self.assertEqual(json.loads(entry['rule_ids']), [router, switch])
        self.assertIn('Not deployed', entry['reason'])
        app.set_rule_enabled(switch, False)
        self.assertEqual(app.advisory_count(), 1)
        app.set_rule_enabled(switch, True)
        app.delete_rule(router)
        self.assertEqual(app.advisory_count(), 1)

    def test_new_exclusion_retroactively_archives_nested_existing_advisory(self):
        cve = advisory()
        cve['configurations'][0]['nodes'] = [{'operator': 'AND', 'children': [
            {'operator': 'OR', 'cpeMatch': [match()]},
            {'operator': 'OR', 'cpeMatch': [{'vulnerable': False, 'criteria': 'cpe:2.3:o:acme:platform:*:*:*:*:*:*:*:*'}]},
        ]}]
        self.sync(cve)
        self.assertEqual(app.advisory_count(), 1)
        ident = app.add_rule('exclude', 'acme', 'router', reason='Not deployed')
        self.assertEqual(app.advisories(state='auto_archived')[0]['rule_ids'], json.dumps([ident]))
        app.set_rule_enabled(ident, False)
        self.assertEqual(app.advisory_count(), 1)


    def test_source_correction_reopens_automatic_archive(self):
        self.sync(advisory())
        app.add_rule('exclude', 'acme', 'router', reason='Not deployed')
        self.assertEqual(app.advisory_count(state='auto_archived'), 1)
        self.sync(advisory(matches=[match('router'), match('switch')], modified='2026-02-01T00:00:00.000Z'))
        self.assertEqual(app.advisory_count(), 1)
        self.assertIsNone(app.advisories()[0]['rule_ids'])

    def test_manual_dispositions_survive_sync_and_override_rules(self):
        cve = advisory()
        self.sync(cve)
        app.set_disposition(cve['id'], 'verified')
        app.add_rule('exclude', 'acme', 'router', reason='Not deployed')
        self.assertEqual(app.advisories(state='inbox'), [])
        self.assertEqual(app.advisories(state='verified')[0]['disposition'], 'verified')
        self.assertEqual(app.advisories(state='verified')[0]['state'], 'verified')
        self.sync(advisory(modified='2026-02-01T00:00:00.000Z'))
        self.assertEqual(app.advisories(state='verified')[0]['changed_since_review'], 1)
        app.set_disposition(cve['id'], 'not_applicable')
        self.assertEqual(app.advisories(state='reviewed')[0]['disposition'], 'not_applicable')
        app.set_disposition(cve['id'], 'resolved')
        self.assertEqual(app.advisories(state='reviewed')[0]['disposition'], 'resolved')
        app.set_disposition(cve['id'], None)
        self.assertEqual(app.advisories(state='auto_archived')[0]['disposition'], None)

    def test_verified_remediation_tracking_filters_csv_and_rule_coverage(self):
        cve1 = advisory(ident='CVE-2026-8001', matches=[match('router', versionStartIncluding='1.0', versionEndExcluding='2.0')])
        cve2 = advisory(ident='CVE-2026-8002', matches=[match('switch', versionStartIncluding='1.0', versionEndExcluding='2.0')])
        self.sync(cve1, cve2)
        app.set_disposition('CVE-2026-8001', 'verified')
        app.set_disposition('CVE-2026-8002', 'verified')
        # Verified items move out of Inbox into Verified.
        self.assertEqual(app.advisory_count(state='inbox'), 0)
        self.assertEqual(app.advisory_count(state='verified'), 2)

        # Track patch progress on cve1 and compensating control on cve2.
        res = app.set_remediation('CVE-2026-8001', available='patch', approach='patch', status='testing')
        self.assertEqual(res, {'remediation_available': 'patch', 'remediation_approach': 'patch', 'remediation_status': 'testing'})
        # Partial update only modifies the specified field.
        res2 = app.set_remediation('CVE-2026-8001', status='deploying')
        self.assertEqual(res2, {'remediation_available': 'patch', 'remediation_approach': 'patch', 'remediation_status': 'deploying'})
        app.set_remediation('CVE-2026-8002', available='none', approach='compensating_control', status='in_place')

        # Validation rejects invalid choices.
        with self.assertRaises(ValueError):
            app.set_remediation('CVE-2026-8001', available='bogus')
        with self.assertRaises(ValueError):
            app.set_remediation('CVE-2026-8001', approach='bogus')
        with self.assertRaises(ValueError):
            app.set_remediation('CVE-2026-8001', status='bogus')

        # Filtering on remediation fields works accurately.
        self.assertEqual([r['id'] for r in app.advisories(state='verified', remediation_available='patch')], ['CVE-2026-8001'])
        self.assertEqual([r['id'] for r in app.advisories(state='verified', remediation_approach='compensating_control')], ['CVE-2026-8002'])
        self.assertEqual([r['id'] for r in app.advisories(state='verified', remediation_status='deploying')], ['CVE-2026-8001'])
        self.assertEqual(app.advisory_count(state='verified', remediation_available='__unset__'), 0)

        # Updating deployed rule after patching detects that cve1 is now covered while keeping it in Verified until resolved.
        rid = app.add_rule('deployed', 'acme', 'router', minimum_version='2.0')
        covering = app.rules_covering_cves(['CVE-2026-8001', 'CVE-2026-8002'])
        self.assertIn('CVE-2026-8001', covering)
        self.assertEqual(covering['CVE-2026-8001'][0], [rid])
        self.assertNotIn('CVE-2026-8002', covering)

        # CSV export includes remediation columns.
        csv_text = app.export_csv(state='verified')
        self.assertIn('Remediation Available,Remediation Approach,Remediation Progress', csv_text)
        self.assertIn('patch,patch,deploying', csv_text)
        self.assertIn('none,compensating_control,in_place', csv_text)


    def test_baseline_only_archives_below_boundary_and_manual_wins(self):
        below = advisory(matches=[match(versionStartIncluding='17.6.0', versionEndExcluding='17.6.4')])
        overlap = advisory('CVE-2026-0002', [match(versionEndIncluding='17.6.6')])
        unknown = advisory('CVE-2026-0003', [match(versionEndExcluding='17.6.4b')])
        self.sync(below, overlap, unknown)
        app.add_rule('baseline', 'acme', 'router', branch='17.6', minimum_version='17.6.6')
        self.assertEqual([x['id'] for x in app.advisories(state='auto_archived')], [below['id']])
        self.assertEqual(app.advisory_count(), 2)
        app.set_disposition(below['id'], 'resolved')
        app.delete_rule(1)
        self.assertEqual(app.advisories(state='reviewed')[0]['disposition'], 'resolved')
        app.set_disposition(below['id'], None)
        self.assertEqual(app.advisory_count(), 3)

    def test_export_filters_and_neutralizes_spreadsheet_formulas(self):
        self.sync(advisory(description='=HYPERLINK("bad")'), advisory('CVE-2026-0002', [match('switch')]))
        app.set_notes('CVE-2026-1234', '  @SUM(A1)')
        result = list(csv.DictReader(io.StringIO(app.export_csv(product='router', state='inbox'))))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['CVE'], 'CVE-2026-1234')
        self.assertEqual(result[0]['Notes'], "'  @SUM(A1)")
        self.assertEqual(result[0]['State'], 'inbox')

    def test_coverage_and_vendor_product_filters_use_cpe_fields(self):
        other = advisory('CVE-2026-0002', [{'vulnerable': True, 'criteria': 'cpe:2.3:a:other:acme_router:*:*:*:*:*:*:*:*'}])
        self.sync(advisory(), other)
        app.add_coverage('acme')
        self.assertEqual([r['id'] for r in app.advisories(vendor='acme')], ['CVE-2026-1234'])
        self.assertEqual(app.advisory_count(vendor='acme', product='acme_router'), 0)
        self.assertEqual(app.advisory_count(scope='covered'), 1)
        self.assertEqual(app.advisory_count(scope='all'), 2)
        app.remove_coverage('acme')
        self.assertEqual(app.advisory_count(scope='covered'), 0)

    def test_coverage_changes_reevaluate_mixed_vendor_auto_filing(self):
        mixed = advisory(
            'CVE-2026-123007',
            matches=[
                {'vulnerable': True, 'criteria': 'cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*'},
                {'vulnerable': True, 'criteria': 'cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*'},
            ],
        )
        redhat_only = advisory(
            'CVE-2026-999999',
            matches=[{'vulnerable': True, 'criteria': 'cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*'}],
        )
        self.sync(mixed, redhat_only)
        app.add_rule('exclude', 'f5', 'nginx_plus', reason='Not used')
        # With no monitored vendors configured, redhat blocks auto-filing of the mixed CVE.
        self.assertEqual(app.advisory_count(state='auto_archived'), 0)
        # Adding f5 to coverage immediately auto-files the mixed CVE, leaving redhat-only untouched.
        app.add_coverage('f5')
        archived = app.advisories(state='auto_archived')
        self.assertEqual([item['id'] for item in archived], ['CVE-2026-123007'])
        self.assertIn('unmonitored vendor(s) not evaluated: redhat', archived[0]['reason'])
        self.assertEqual([item['id'] for item in app.advisories(state='inbox')], ['CVE-2026-999999'])
        # Adding redhat to coverage immediately reopens the mixed CVE into the Inbox.
        app.add_coverage('redhat')
        self.assertEqual(app.advisory_count(state='auto_archived'), 0)
        self.assertEqual(app.advisory_count(state='inbox', scope='covered'), 2)
        # Removing redhat from coverage re-files the mixed CVE; removing the last vendor reopens it.
        app.remove_coverage('redhat')
        self.assertEqual([item['id'] for item in app.advisories(state='auto_archived')], ['CVE-2026-123007'])
        app.remove_coverage('f5')
        self.assertEqual(app.advisory_count(state='auto_archived'), 0)

    def test_update_rule_add_products_and_vendor_catalog(self):
        rollup = advisory(
            'CVE-2026-42930',
            matches=[
                {'vulnerable': True, 'criteria': 'cpe:2.3:a:f5:big-ip_ltm:*:*:*:*:*:*:*:*', 'versionStartIncluding': '17.1.0', 'versionEndIncluding': '17.1.3'},
                {'vulnerable': True, 'criteria': 'cpe:2.3:a:f5:big-ip_ltm:*:*:*:*:*:*:*:*', 'versionStartIncluding': '17.5.0', 'versionEndIncluding': '17.5.1'},
                {'vulnerable': True, 'criteria': 'cpe:2.3:a:f5:big-ip_gtm:21.0.0:*:*:*:*:*:*:*'},
            ],
        )
        nginx_cve = advisory('CVE-2026-50001', matches=[{'vulnerable': True, 'criteria': 'cpe:2.3:a:f5:nginx_plus:1.0:*:*:*:*:*:*:*'}])
        self.sync(rollup, nginx_cve)
        # Bare wildcard pattern is rejected.
        with self.assertRaisesRegex(ValueError, 'prefix'):
            app.add_rule('exclude', 'f5', '*', reason='Too broad')
        rid = app.add_rule('deployed', 'f5', 'big-ip_ltm', minimum_version='17.1.3', name='BIG-IP')
        self.assertEqual(app.advisory_count(state='auto_archived'), 0)
        # Attach big-ip_gtm and upgrade deployed version to 17.1.3.1 in place -> auto-files!
        app.add_products_to_rule(rid, ['big-ip_gtm'])
        app.update_rule(rid, 'deployed', 'f5', 'big-ip_ltm\nbig-ip_gtm', minimum_version='17.1.3.1', name='BIG-IP')
        self.assertEqual([x['id'] for x in app.advisories(state='auto_archived')], ['CVE-2026-42930'])
        # Downgrading version back to 17.1.3 immediately reopens it into the Inbox.
        app.update_rule(rid, 'deployed', 'f5', 'big-ip_ltm\nbig-ip_gtm', minimum_version='17.1.3', name='BIG-IP')
        self.assertEqual(app.advisory_count(state='auto_archived'), 0)
        # Glob exclusion matches nginx_plus and appears in vendor_products & preview.
        app.add_rule('exclude', 'f5', 'nginx*', reason='Not deployed', name='NGINX')
        self.assertEqual(app.preview_rule_products('f5', 'nginx*'), ['nginx_plus'])
        catalog = {row['product']: row for row in app.vendor_products('f5')}
        self.assertEqual(catalog['nginx_plus']['matching_rules'][0]['name'], 'NGINX')
        self.assertEqual(catalog['big-ip_ltm']['matching_rules'][0]['name'], 'BIG-IP')

    def test_legacy_rules_table_migrates_to_support_deployed_and_name(self):
        with app.database() as db:
            db.execute('DROP TABLE triage_rules')
            db.execute('DROP TABLE rules')
            db.execute('''CREATE TABLE rules (
                id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('exclude','baseline')),
                vendor TEXT NOT NULL, product TEXT NOT NULL, branch TEXT,
                minimum_version TEXT, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)''')
            db.execute("INSERT INTO rules(id,kind,vendor,product,reason) VALUES (5,'exclude','acme','widget','old')")
            db.execute("INSERT INTO rules(id,kind,vendor,product,minimum_version,reason) VALUES (6,'exclude','acme','legacy','17.0','retired')")
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        rid = app.add_rule('deployed', 'acme', 'router', minimum_version='2.0', name='Core')
        rules_by_id = {r['id']: r for r in app.rules_list()}
        self.assertEqual(rules_by_id[5]['product'], 'widget')
        self.assertEqual(rules_by_id[6]['kind'], 'older')
        self.assertEqual(rules_by_id[rid]['kind'], 'deployed')
        self.assertEqual(rules_by_id[rid]['name'], 'Core')

    def test_source_correction_reindexes_pairs_and_preserves_unmapped(self):
        self.sync(advisory())
        self.sync(advisory(matches=[{'vulnerable': True, 'criteria': 'cpe:2.3:a:other:router:*:*:*:*:*:*:*:*'}],
                           modified='2026-02-01T00:00:00.000Z'))
        self.assertEqual(app.advisory_count(vendor='acme'), 0)
        self.assertEqual(app.advisory_count(vendor='other', product='router'), 1)
        self.sync(advisory(matches=[], modified='2026-03-01T00:00:00.000Z'))
        self.assertEqual(app.advisory_count(scope='unmapped'), 1)
        self.assertEqual(app.advisory_count(vendor='other'), 0)


    def test_existing_raw_advisories_are_backfilled_once(self):
        cve = advisory()
        with app.database() as db:
            db.execute("DELETE FROM metadata WHERE key='advisory_products_v1'")
            db.execute('INSERT INTO cves(id,description) VALUES (?,?)', (cve['id'], 'legacy'))
            db.execute('INSERT INTO advisory_raw(cve_id,raw) VALUES (?,?)', (cve['id'], json.dumps(cve)))
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        app.initialize()
        self.assertEqual(app.advisory_count(vendor='acme', product='router', state='all'), 1)
        self.assertEqual(app.advisory_detail(cve['id'])['configurations'], cve['configurations'])

    def test_backfill_also_fills_products_text_column(self):
        cve = advisory()
        self.sync(cve)
        with app.database() as db:
            db.execute('DELETE FROM advisory_products WHERE cve_id=?', (cve['id'],))
            db.execute("UPDATE cves SET products='' WHERE id=?", (cve['id'],))
            db.execute("DELETE FROM metadata WHERE key='advisory_products_v1'")
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        self.assertEqual(app.advisories(state='all')[0]['products'], 'acme/router')

    def test_repair_pass_fills_products_text_on_already_migrated_databases(self):
        self.sync(advisory())
        with app.database() as db:
            db.execute("UPDATE cves SET products='' WHERE id='CVE-2026-1234'")
            db.execute("DELETE FROM metadata WHERE key='products_text_v1'")
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        self.assertEqual(app.advisories(state='all')[0]['products'], 'acme/router')

    def test_matches_uses_the_conservative_rule_engine(self):
        self.assertEqual(app._matches(advisory()), [('acme', 'router')])
        negated = advisory()
        negated['configurations'][0]['nodes'][0]['negate'] = True
        self.assertEqual(app._matches(negated), [])
        self.assertEqual(app._matches({'id': 'CVE-2026-0000'}), [])
        wildcard = advisory(matches=[{'vulnerable': True, 'criteria': 'cpe:2.3:o:acme:*:*:*:*:*:*:*:*:*'}])
        self.assertEqual(app._matches(wildcard), [])

    def test_sync_skips_records_without_a_cve_id(self):
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': {}}, {'oops': True}, {'cve': advisory()}], 'totalResults': 3}):
            self.assertEqual(app.sync_advisories(), 3)
        self.assertEqual(app.advisory_count(state='all'), 1)

    def test_sync_tolerates_payloads_without_total_results(self):
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': advisory()}]}):
            self.assertEqual(app.sync_advisories(), 1)
        self.assertEqual(app.advisory_count(state='all'), 1)

    def test_request_retries_transient_network_failures(self):
        page = {'vulnerabilities': [], 'totalResults': 0}
        with patch.object(app, 'urlopen', side_effect=[URLError('reset'), URLError('reset'), io.StringIO(json.dumps(page))]) as urlopen_mock, patch('time.sleep'):
            self.assertEqual(app.request('cves/2.0', {}), page)
        self.assertEqual(urlopen_mock.call_count, 3)

    def test_request_fails_fast_on_persistent_client_errors(self):
        err = HTTPError('https://nvd.test', 400, 'Bad Request', {}, io.BytesIO())
        with patch.object(app, 'urlopen', side_effect=err) as urlopen_mock, patch('time.sleep'):
            with self.assertRaises(HTTPError):
                app.request('cves/2.0', {})
        err.close()
        self.assertEqual(urlopen_mock.call_count, 1)

    def test_request_honours_retry_after_on_rate_limits(self):
        page = {'vulnerabilities': [], 'totalResults': 0}
        throttled = HTTPError('https://nvd.test', 429, 'Too Many Requests', {'Retry-After': '30'}, io.BytesIO())
        with patch.object(app, 'urlopen', side_effect=[throttled, io.StringIO(json.dumps(page))]) as urlopen_mock, patch('time.sleep') as sleep_mock:
            self.assertEqual(app.request('cves/2.0', {}), page)
        self.assertEqual(urlopen_mock.call_count, 2)
        self.assertTrue(any(call.args[0] >= 30 for call in sleep_mock.call_args_list))

    def test_request_retries_incomplete_read_and_caps_response_size(self):
        page = {'vulnerabilities': [], 'totalResults': 0}
        with patch.object(app, 'urlopen', side_effect=[http.client.IncompleteRead(b'x'), io.StringIO(json.dumps(page))]) as urlopen_mock, patch('time.sleep'):
            self.assertEqual(app.request('cves/2.0', {}), page)
        self.assertEqual(urlopen_mock.call_count, 2)
        with patch.object(app.csaf, 'MAX_RESPONSE_BYTES', 10), \
                patch.object(app, 'urlopen', return_value=io.StringIO('01234567890')), patch('time.sleep'):
            with self.assertRaisesRegex(ValueError, 'exceeded'):
                app.request('cves/2.0', {})

    def test_baseline_rule_validation_rejects_non_numeric_or_mismatched_branch(self):
        with self.assertRaises(ValueError):
            app.add_rule('baseline', 'acme', 'router', branch='17.6a', minimum_version='17.6.1')
        with self.assertRaises(ValueError):
            app.add_rule('baseline', 'acme', 'router', branch='17.6', minimum_version='18.0.1')
        with self.assertRaises(ValueError):
            app.add_rule('baseline', 'acme', 'router', branch='17.6', minimum_version='bad')

    def test_search_escapes_sql_like_wildcards(self):
        self.sync(advisory('CVE-2026-0001', description='100% cpu usage in ios_xe'),
                  advisory('CVE-2026-0002', description='1000 cpu usage in iosAxe'))
        self.assertEqual([r['id'] for r in app.advisories(search='100%')], ['CVE-2026-0001'])
        self.assertEqual([r['id'] for r in app.advisories(search='ios_xe')], ['CVE-2026-0001'])

    def test_initialize_enables_sqlite_wal_mode(self):
        with app.database() as db:
            mode = db.execute('PRAGMA journal_mode').fetchone()[0]
        self.assertEqual(mode.lower(), 'wal')
        self.assertEqual(stat.S_IMODE(os.stat(app.DB_PATH).st_mode), 0o600)

    def test_triage_stays_sparse_and_raw_is_zlib_compressed(self):
        self.sync(advisory('CVE-2026-0001'), advisory('CVE-2026-0002'))
        # Unreviewed inbox advisories must not create empty triage placeholder rows.
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM triage')[0]['n'], 0)
        raw_type = app.rows("SELECT typeof(raw) AS t FROM advisory_raw WHERE cve_id='CVE-2026-0001'")[0]['t']
        self.assertEqual(raw_type, 'blob')
        self.assertEqual(app.advisory_detail('CVE-2026-0001')['id'], 'CVE-2026-0001')
        # Adding and then clearing notes deletes the empty triage row again.
        app.set_notes('CVE-2026-0001', 'note')
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM triage')[0]['n'], 1)
        app.set_notes('CVE-2026-0001', '')
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM triage')[0]['n'], 0)

    def test_compact_database_compresses_text_raw_prunes_triage_and_drops_legacy(self):
        cve = advisory('CVE-2026-0001', description='A' * 4000)
        with app.database() as db:
            db.execute('CREATE TABLE cpes (name TEXT PRIMARY KEY)')
            db.execute("INSERT INTO cpes VALUES ('cpe:2.3:a:acme:router:1.0:*:*:*:*:*:*:*')")
            db.execute("INSERT INTO cves(id,description) VALUES (?,?)", (cve['id'], cve['descriptions'][0]['value']))
            db.execute("INSERT INTO advisory_raw(cve_id,raw) VALUES (?,?)", (cve['id'], json.dumps(cve)))
            db.execute("INSERT INTO triage(cve_id,notes) VALUES (?,'')", (cve['id'],))
        before, after = app.compact_database(drop_legacy=True)
        self.assertGreater(before, 0)
        self.assertGreater(after, 0)
        self.assertEqual(app.rows("SELECT typeof(raw) AS t FROM advisory_raw WHERE cve_id='CVE-2026-0001'")[0]['t'], 'blob')
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM triage')[0]['n'], 0)
        self.assertEqual(app.rows("SELECT name FROM sqlite_master WHERE type='table' AND name='cpes'"), [])
        self.assertEqual(app.advisory_detail('CVE-2026-0001')['id'], 'CVE-2026-0001')

    def test_malformed_nvd_metrics_and_descriptions_do_not_crash_sync(self):
        broken = {
            'id': 'CVE-2026-4444',
            'metrics': None,
            'descriptions': [None, {'lang': 'en'}, {'lang': 'en', 'value': 'Valid text'}],
        }
        self.assertEqual(self.sync(broken), 1)
        item = app.advisories(state='all')[0]
        self.assertEqual(item['description'], 'Valid text')
        self.assertIsNone(item['severity'])

    def test_pace_serializes_with_a_wall_clock_timestamp_file(self):
        path = app.DB_PATH.parent / f'{app.DB_PATH.name}.throttle'
        with patch('time.sleep') as sleep_mock:
            app._pace(10)
            stamp = float(path.read_text())
            self.assertAlmostEqual(stamp, time.time(), delta=5)
            app._pace(10)
            self.assertTrue(any(call.args[0] >= 9 for call in sleep_mock.call_args_list))
            self.assertGreaterEqual(float(path.read_text()), stamp)


    def test_legacy_completed_record_is_not_relabelled_as_resolved(self):
        self.sync(advisory())
        with app.database() as db:
            db.execute('DROP TABLE triage_rules')
            db.execute('DROP TABLE triage')
            db.execute('''CREATE TABLE triage (
                cve_id TEXT PRIMARY KEY REFERENCES cves(id), notes TEXT NOT NULL DEFAULT '',
                completed_at TEXT, reviewed_modified TEXT, rule_ids TEXT,
                reason TEXT, evaluated_at TEXT)''')
            db.execute('''INSERT INTO triage(cve_id,completed_at,reviewed_modified) VALUES (?,?,?)''',
                       ('CVE-2026-1234', app.now(), '2026-01-01T00:00:00.000Z'))
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        item = app.advisories(state='reviewed')[0]
        self.assertEqual(item['disposition'], 'completed')
        app.set_disposition(item['id'], None)
        self.assertEqual(app.advisory_count(), 1)

    def test_legacy_database_preserves_status_and_original_tables(self):
        with app.database() as db:
            db.execute('CREATE TABLE cpes (name TEXT PRIMARY KEY)')
            db.execute('CREATE TABLE findings (cpe_name TEXT, cve_id TEXT, status TEXT)')
            db.execute("INSERT INTO cves(id,description) VALUES ('CVE-2026-1234','legacy')")
            db.execute("INSERT INTO findings VALUES ('legacy:router','CVE-2026-1234','patched')")
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        app.initialize()
        self.assertIn('patched', app.advisories()[0]['notes'])
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM findings')[0]['n'], 1)

    def test_indexes_and_query_plans_for_covered_triage_and_csaf(self):
        with app.database() as db:
            # Simulate pre-v1 indexes on an upgraded database.
            db.execute('CREATE INDEX IF NOT EXISTS cves_sources_published ON cves(sources,published DESC,id DESC)')
            db.execute('CREATE INDEX IF NOT EXISTS csaf_documents_tracking ON csaf_documents(tracking_id)')
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        index_names = {row['name'] for row in app.rows("SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertNotIn('cves_sources_published', index_names)
        self.assertNotIn('csaf_documents_tracking', index_names)
        self.assertIn('cves_csaf_published', index_names)

        # Seed skewed data so the SQLite planner sees realistic selectivity.
        with app.database() as db:
            db.executemany(
                "INSERT INTO cves(id,description,published,sources) VALUES (?,?,?,?)",
                [(f'CVE-2025-{i:04d}', 'desc', f'2025-01-01T00:{i // 60:02d}:{i % 60:02d}Z', 'nvd') for i in range(400)]
                + [('CVE-2026-9001', 'csaf desc', '2026-01-02T00:00:00Z', 'nvd,csaf')],
            )
            db.execute("INSERT INTO advisory_products(cve_id,vendor,product) VALUES ('CVE-2026-9001','acme','router')")
            db.execute("INSERT INTO coverage(vendor) VALUES ('acme')")
            db.executemany(
                "INSERT INTO triage(cve_id,rule_ids,reason,evaluated_at) VALUES (?,?,?,?)",
                [(f'CVE-2025-{i:04d}', '[1]', 'auto', '2026-01-03T00:00:00Z') for i in range(50)],
            )
            db.execute("INSERT INTO triage(cve_id,disposition,completed_at) VALUES ('CVE-2026-9001','resolved','2026-01-03T00:00:00Z')")
            db.execute('ANALYZE')

        def plan_for(**kwargs):
            state = kwargs.get('state', 'inbox')
            where, params = app._where(**kwargs)
            join = app._triage_join(state)
            sql = f'EXPLAIN QUERY PLAN SELECT c.id FROM cves c {join} WHERE {where} ORDER BY c.published DESC, c.id DESC LIMIT 50'  # noqa: S608
            return ' | '.join(row['detail'] for row in app.rows(sql, params))

        self.assertIn('advisory_products_vendor', plan_for(state='inbox', scope='covered'))
        self.assertIn('triage_reviewed', plan_for(state='reviewed', scope='all'))
        self.assertIn('cves_csaf_published', plan_for(state='inbox', scope='all', source='csaf'))

    def test_rules_list_without_stats_skips_aggregate_counts(self):
        self.sync(advisory('CVE-2026-0001'))
        app.add_rule('exclude', 'acme', 'router\nswitch', reason='Not deployed')
        light = app.rules_list(include_stats=False)
        self.assertEqual(len(light), 1)
        self.assertEqual(light[0]['patterns'], ['router', 'switch'])
        self.assertNotIn('archived_count', light[0])
        self.assertNotIn('product_count', light[0])
        full = app.rules_list()
        self.assertEqual(full[0]['archived_count'], 1)
        self.assertEqual(full[0]['product_count'], 1)

    def test_sync_all_refreshes_sqlite_optimizer_stats(self):
        with patch.object(app, 'sync_advisories', return_value=0), patch.object(app, 'reconcile_csaf', return_value=0):
            with app.database() as db:
                db.executemany(
                    "INSERT INTO cves(id,description,published,sources) VALUES (?,?,?,?)",
                    [(f'CVE-2025-{i:04d}', 'desc', f'2025-01-01T00:00:{i % 60:02d}Z', 'nvd') for i in range(50)],
                )
            app.sync_all()
        stat_tables = {row['tbl'] for row in app.rows('SELECT DISTINCT tbl FROM sqlite_stat1')}
        self.assertIn('cves', stat_tables)

    def test_v0_to_v1_migration_splits_raw_rebuilds_without_rowid_populates_triage_rules_and_compacts_reason(self):
        legacy_db = Path(self.temp.name) / 'legacy_v0.sqlite3'
        cve = advisory('CVE-2026-5001', matches=[
            {'vulnerable': True, 'criteria': f'cpe:2.3:a:acme:router:1.0.{i}:*:*:*:*:*:*:*'}
            for i in range(10)
        ])
        raw_blob = app._pack_raw(json.dumps(cve, separators=(',', ':'), sort_keys=True))
        csaf_doc = {
            'document': {'title': 'Acme Adv', 'tracking': {'id': 'ACME-1', 'status': 'final',
                         'initial_release_date': '2026-01-01T00:00:00Z', 'current_release_date': '2026-01-02T00:00:00Z'},
                         'publisher': {'name': 'Acme'}},
            'vulnerabilities': [{'cve': 'CVE-2026-5001'}],
        }
        csaf_blob = app._pack_raw(json.dumps(csaf_doc, separators=(',', ':'), sort_keys=True))
        conn = sqlite3.connect(legacy_db)
        try:
            conn.executescript('''
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO metadata VALUES ('cvss_v2_severity_v1', '1'), ('advisory_products_v1', '1'),
                    ('products_text_v1', '1'), ('prune_empty_triage_v1', '1'), ('coverage_scoped_rules_v1', '1');
                CREATE TABLE cves (id TEXT PRIMARY KEY, description TEXT NOT NULL, severity TEXT,
                    published TEXT, modified TEXT, raw TEXT, products TEXT NOT NULL DEFAULT '',
                    sources TEXT NOT NULL DEFAULT 'nvd');
                CREATE TABLE coverage (vendor TEXT PRIMARY KEY COLLATE NOCASE);
                CREATE TABLE rules (id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
                    kind TEXT NOT NULL CHECK(kind IN ('exclude','baseline','deployed')),
                    vendor TEXT NOT NULL, product TEXT NOT NULL, branch TEXT,
                    minimum_version TEXT, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE advisory_products (cve_id TEXT NOT NULL REFERENCES cves(id),
                    vendor TEXT NOT NULL COLLATE NOCASE, product TEXT NOT NULL COLLATE NOCASE,
                    PRIMARY KEY(cve_id, vendor, product));
                CREATE TABLE triage (cve_id TEXT PRIMARY KEY REFERENCES cves(id),
                    notes TEXT NOT NULL DEFAULT '', completed_at TEXT, reviewed_modified TEXT,
                    rule_ids TEXT, reason TEXT, evaluated_at TEXT, disposition TEXT);
                CREATE TABLE csaf_providers (id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                    base_url TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1,
                    poll_interval INTEGER NOT NULL DEFAULT 21600, last_sync_at TEXT,
                    last_error TEXT, checkpoint TEXT);
                CREATE TABLE csaf_documents (id INTEGER PRIMARY KEY, doc_key TEXT NOT NULL UNIQUE,
                    tracking_id TEXT NOT NULL, provider_id INTEGER REFERENCES csaf_providers(id),
                    cve_id TEXT REFERENCES cves(id), cve_ids TEXT NOT NULL DEFAULT '[]', raw BLOB,
                    status TEXT, title TEXT, publisher TEXT, initial_release TEXT,
                    current_release TEXT, severity TEXT, url TEXT, synced_at TEXT);
                CREATE TABLE csaf_document_cves (doc_id INTEGER NOT NULL REFERENCES csaf_documents(id) ON DELETE CASCADE,
                    cve_id TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE, PRIMARY KEY(doc_id, cve_id));
            ''')
            conn.execute("INSERT INTO cves VALUES ('CVE-2026-5001','desc','HIGH','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',?,'acme/router','nvd,csaf')", (raw_blob,))
            conn.execute("INSERT INTO advisory_products VALUES ('CVE-2026-5001','acme','router')")
            conn.execute("INSERT INTO rules VALUES (7,'Old','exclude','acme','router',NULL,'2.0','Retired',1)")
            verbose_reason = '; '.join(f'rule #7 versions below 2.0 not deployed for acme/router, affected version 1.0.{i}: Retired' for i in range(10))
            conn.execute("INSERT INTO triage VALUES ('CVE-2026-5001','',NULL,NULL,'[7]',?,'2026-01-01T00:00:00Z',NULL)", (verbose_reason,))
            conn.execute("INSERT INTO csaf_providers(id,name,base_url) VALUES (1,'Acme','https://acme.example/csaf/')")
            conn.execute("INSERT INTO csaf_documents VALUES (1,'1:https://acme.example/csaf/a.json','ACME-1',1,'CVE-2026-5001','[\"CVE-2026-5001\"]',?,'final','Acme Adv','Acme','2026-01-01T00:00:00Z','2026-01-02T00:00:00Z','HIGH','https://acme.example/csaf/a.json','2026-01-02T00:00:00Z')", (csaf_blob,))
            conn.execute("INSERT INTO csaf_document_cves VALUES (1,'CVE-2026-5001')")
            conn.commit()
        finally:
            conn.close()

        app.DB_PATH = legacy_db
        app.initialize()
        with app.database() as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], app.SCHEMA_VERSION)
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
            self.assertNotIn('raw', {r['name'] for r in db.execute('PRAGMA table_info(cves)')})
            self.assertNotIn('raw', {r['name'] for r in db.execute('PRAGMA table_info(csaf_documents)')})
            ap_sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='advisory_products'").fetchone()[0]
            self.assertIn('WITHOUT ROWID', ap_sql)
            cdc_sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='csaf_document_cves'").fetchone()[0]
            self.assertIn('WITHOUT ROWID', cdc_sql)
            self.assertEqual(db.execute('SELECT kind FROM rules WHERE id=7').fetchone()['kind'], 'older')
            self.assertEqual(db.execute('SELECT rule_id, cve_id FROM triage_rules').fetchall()[0][:], (7, 'CVE-2026-5001'))
            compacted_reason = db.execute("SELECT reason FROM triage WHERE cve_id='CVE-2026-5001'").fetchone()['reason']
            self.assertLess(len(compacted_reason), 200)
            self.assertIn('(+7 more)', compacted_reason)
        self.assertEqual(app.advisory_detail('CVE-2026-5001')['id'], 'CVE-2026-5001')
        self.assertEqual(app.csaf_details('CVE-2026-5001')[0]['tracking_id'], 'ACME-1')
        self.assertEqual(app.rules_list()[0]['archived_count'], 1)

        # Future schema version must fail safely rather than downgrade.
        with app.database() as db:
            db.execute(f'PRAGMA user_version = {app.SCHEMA_VERSION + 1}')
        with self.assertRaises(RuntimeError):
            app.initialize()

    def test_v1_check_constraints_and_triage_rules_sync_on_delete_and_disposition(self):
        self.sync(advisory('CVE-2026-6001'))
        rid = app.add_rule('older', 'acme', 'router', minimum_version='2.0', reason='Retired')
        self.assertEqual(app.rules_list()[0]['kind'], 'older')
        # Add an exact-version advisory that gets auto-archived by the older rule.
        self.sync(advisory('CVE-2026-6002', matches=[{'vulnerable': True, 'criteria': 'cpe:2.3:o:acme:router:1.0:*:*:*:*:*:*:*'}]))
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM triage_rules WHERE rule_id=?', (rid,))[0]['n'], 1)
        app.set_disposition('CVE-2026-6002', 'verified')
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM triage_rules WHERE rule_id=?', (rid,))[0]['n'], 0)
        app.set_disposition('CVE-2026-6002', None)
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM triage_rules WHERE rule_id=?', (rid,))[0]['n'], 1)
        app.delete_rule(rid)
        self.assertEqual(app.rows('SELECT COUNT(*) AS n FROM triage_rules')[0]['n'], 0)
        self.assertEqual(app.advisory_count(state='auto_archived'), 0)

        with self.assertRaises(sqlite3.IntegrityError):
            with app.database() as db:
                db.execute("INSERT INTO cves(id,description,sources) VALUES ('CVE-BAD','x','bogus')")
        with self.assertRaises(sqlite3.IntegrityError):
            with app.database() as db:
                db.execute("INSERT INTO triage(cve_id,disposition,completed_at) VALUES ('CVE-2026-6001','verified','2026-01-01T00:00:00Z')")
        with self.assertRaises(sqlite3.IntegrityError):
            with app.database() as db:
                db.execute("INSERT INTO triage(cve_id,completed_at,rule_ids) VALUES ('CVE-2026-6001','2026-01-01T00:00:00Z','[1]')")

    def test_remediation_tracking_survives_unverify_and_compact_without_notes(self):
        self.sync(advisory('CVE-2026-7001'))
        app.set_disposition('CVE-2026-7001', 'verified')
        app.set_remediation('CVE-2026-7001', available='patch', approach='patch', status='testing')
        # Returning to Inbox runs _decision(); remediation fields must be preserved even when notes is empty.
        app.set_disposition('CVE-2026-7001', None)
        item = app.advisories(state='all')[0]
        self.assertEqual(item['remediation_available'], 'patch')
        self.assertEqual(item['remediation_approach'], 'patch')
        self.assertEqual(item['remediation_status'], 'testing')
        # compact_database() must also preserve triage rows that carry remediation tracking.
        app.compact_database()
        item = app.advisories(state='all')[0]
        self.assertEqual(item['remediation_available'], 'patch')
        self.assertEqual(item['remediation_approach'], 'patch')
        self.assertEqual(item['remediation_status'], 'testing')

    def test_set_notes_empty_does_not_create_spurious_triage_row(self):
        self.sync(advisory('CVE-2026-7002'))
        app.set_notes('CVE-2026-7002', '')
        self.assertEqual(app.rows('SELECT * FROM triage WHERE cve_id=?', ('CVE-2026-7002',)), [])

    def test_corrupt_zlib_blobs_do_not_break_load_nvd_sync_or_csaf_ingest(self):
        self.sync(advisory('CVE-2026-7003'))
        bad_blob = zlib.compress(b'{"id": "CVE-2026-7003"}')[:-4]
        self.assertIsNone(app._load_raw(bad_blob))
        with app.database() as db:
            db.execute('UPDATE advisory_raw SET raw=? WHERE cve_id=?', (bad_blob, 'CVE-2026-7003'))
        # Re-syncing NVD treats the unreadable blob as changed and overwrites it cleanly.
        self.sync(advisory('CVE-2026-7003'))
        self.assertEqual(app.advisory_detail('CVE-2026-7003')['id'], 'CVE-2026-7003')

        app.add_csaf_provider('https://csaf.test/feed/', name='TestCSAF')
        provider = app.csaf_providers()[0]
        doc = {
            'document': {
                'category': 'csaf_vex', 'title': 'Vendor advisory',
                'tracking': {'id': 'TEST-2026-7003', 'status': 'final', 'version': '1', 'current_release_date': '2026-01-01T00:00:00Z'},
                'publisher': {'name': 'Acme'},
            },
            'vulnerabilities': [{'cve': 'CVE-2026-7003'}],
        }
        self.assertTrue(app.ingest_csaf_document(doc, provider, 'https://csaf.test/feed/a.json'))
        with app.database() as db:
            db.execute('UPDATE csaf_document_raw SET raw=?', (bad_blob,))
        # Re-ingesting the same CSAF document recovers from the corrupt blob instead of raising zlib.error.
        self.assertTrue(app.ingest_csaf_document(doc, provider, 'https://csaf.test/feed/a.json'))

    def test_request_shutdown_interrupts_sync_all_cleanly(self):
        app.request_shutdown()
        self.addCleanup(app.reset_shutdown)
        with patch.object(app, 'request') as req_mock:
            results = app.sync_all()
        self.assertEqual(results, [])
        req_mock.assert_not_called()


class PresentationTest(unittest.TestCase):
    def test_product_and_rule_summaries_keep_decision_context(self):
        self.assertEqual(web.product_summary('cisco/ios_xe, hpe/server'), 'cisco · ios xe +1 more')
        self.assertEqual(web.product_summary(''), 'No NVD product mapping')
        self.assertEqual(web.rule_summary({'kind': 'exclude', 'vendor': 'cisco', 'product': 'unused_ap', 'reason': 'No access points'}),
                         'Product not deployed · cisco / unused_ap · No access points')
        self.assertEqual(web.rule_summary({'kind': 'baseline', 'vendor': 'cisco', 'product': 'ios_xe', 'branch': '17.6', 'minimum_version': '17.6.6'}),
                         'Minimum deployed version · cisco / ios_xe · branch 17.6 · ≥ 17.6.6')
        self.assertEqual(web.readable_date('2026-09-18T10:00:00.000Z'), 'Sep 18, 2026')

    def test_unparseable_dates_render_verbatim_instead_of_raising(self):
        self.assertEqual(web.readable_date('not-a-date'), 'not-a-date')
        self.assertEqual(web.readable_date(None), '—')


class CliTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_file = str(Path(self.temp.name) / 'cli.sqlite3')
        original = app.DB_PATH
        self.addCleanup(setattr, app, 'DB_PATH', original)

    def _run_cli(self, *argv):
        buf = io.StringIO()
        with patch.object(sys, 'argv', ['fleetcves', '--db', self.db_file, *argv]), redirect_stdout(buf):
            app.main()
        return buf.getvalue()

    def test_cli_sync_exits_nonzero_when_any_source_fails(self):
        with patch.object(app, 'sync_all', return_value=[{'source': 'nvd', 'count': 0, 'failed': 0, 'error': 'boom'}]):
            with self.assertRaises(SystemExit) as ctx:
                self._run_cli('sync')
        self.assertEqual(ctx.exception.code, 1)

    def test_cli_coverage_rules_and_export_subcommands(self):
        self._run_cli('add-coverage', 'cisco')
        self.assertEqual(json.loads(self._run_cli('coverage')), [{'vendor': 'cisco'}])
        self._run_cli('remove-coverage', 'cisco')
        self.assertEqual(json.loads(self._run_cli('coverage')), [])
        rule_id = int(self._run_cli('add-rule', 'exclude', 'cisco', 'unused', '--reason', 'Retired').strip())
        self.assertEqual(len(json.loads(self._run_cli('rules'))), 1)
        self._run_cli('disable-rule', str(rule_id))
        self.assertEqual(json.loads(self._run_cli('rules'))[0]['enabled'], 0)
        self._run_cli('enable-rule', str(rule_id))
        self.assertEqual(json.loads(self._run_cli('rules'))[0]['enabled'], 1)
        self._run_cli('delete-rule', str(rule_id))
        self.assertEqual(json.loads(self._run_cli('rules')), [])
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': advisory()}], 'totalResults': 1}):
            app.DB_PATH = Path(self.db_file)
            app.sync_advisories()
        self._run_cli('set-notes', 'CVE-2026-1234', 'cli note')
        self._run_cli('set-disposition', 'CVE-2026-1234', 'verified')
        item = json.loads(self._run_cli('inbox', '--state', 'verified'))[0]
        self.assertEqual(item['notes'], 'cli note')
        self._run_cli('set-disposition', 'CVE-2026-1234', 'reopen')
        self.assertEqual(json.loads(self._run_cli('inbox', '--state', 'verified')), [])
        dep_id = int(self._run_cli('add-rule', 'deployed', 'acme', 'router', '--name', 'Core', '--minimum-version', '17.1.3').strip())
        self._run_cli('edit-rule', str(dep_id), '--minimum-version', '17.1.3.1')
        self._run_cli('add-rule-product', str(dep_id), 'switch')
        updated_rule = json.loads(self._run_cli('rules'))[0]
        self.assertEqual(updated_rule['minimum_version'], '17.1.3.1')
        self.assertEqual(updated_rule['patterns'], ['router', 'switch'])
        self.assertIn('Compacted', self._run_cli('compact'))
        self.assertTrue(self._run_cli('export').startswith('CVE,Source,'))


if __name__ == '__main__':
    unittest.main()
