"""HTTP API and localhost security tests for web.py."""
import asyncio
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import fleetcves as app
import web


def _nvd_cve(ident='CVE-2026-1234'):
    return {
        'id': ident,
        'lastModified': '2026-01-01T00:00:00.000Z',
        'published': '2026-01-01T00:00:00.000Z',
        'descriptions': [{'lang': 'en', 'value': 'An API test issue'}],
        'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': 'HIGH'}}]},
        'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': [
            {'vulnerable': True, 'criteria': 'cpe:2.3:o:acme:router:*:*:*:*:*:*:*:*'},
        ]}]}],
    }


class WebApiTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        original = app.DB_PATH
        app.DB_PATH = Path(self.temp.name) / 'web.db'
        self.addCleanup(setattr, app, 'DB_PATH', original)
        app.initialize()
        self.client = TestClient(web.app, base_url='http://127.0.0.1:8080')
        self.addCleanup(self.client.close)

    def _seed(self, *cves):
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': c} for c in cves], 'totalResults': len(cves)}):
            app.sync_advisories()

    def test_host_and_origin_guards_block_dns_rebinding_and_cross_site_csrf(self):
        self.assertEqual(self.client.get('/api/advisories').status_code, 200)
        self.assertEqual(self.client.get('/api/advisories', headers={'Host': 'evil.example:8080'}).status_code, 403)
        self.assertEqual(self.client.get('/api/advisories', headers={'Host': 'localhost:8080'}).status_code, 200)
        self.assertEqual(self.client.get('/api/advisories', headers={'Host': '[::1]:8080'}).status_code, 200)
        self.assertEqual(self.client.post('/api/sync', headers={'Origin': 'https://evil.example'}).status_code, 403)
        self.assertEqual(self.client.post('/api/sync', headers={'Sec-Fetch-Site': 'cross-site'}).status_code, 403)
        self.assertEqual(
            self.client.post('/api/coverage', json={'vendor': 'cisco'}, headers={'Origin': 'https://evil.example'}).status_code,
            403,
        )
        # Same-origin local browser and curl (no Origin) are permitted.
        self.assertEqual(
            self.client.post('/api/coverage', json={'vendor': 'cisco'}, headers={'Origin': 'http://127.0.0.1:8080'}).status_code,
            201,
        )

    def test_advisory_notes_disposition_and_status_codes(self):
        self._seed(_nvd_cve())
        self.assertEqual(self.client.get('/api/advisories/count').json(), {'total': 1})
        self.assertEqual(self.client.get('/api/advisories/CVE-2026-1234').status_code, 200)
        self.assertEqual(self.client.get('/api/advisories/CVE-9999-0000').status_code, 404)
        self.assertEqual(self.client.put('/api/advisories/CVE-2026-1234/notes', json={'notes': 'triaged'}).status_code, 200)
        self.assertEqual(self.client.put('/api/advisories/CVE-9999-0000/notes', json={'notes': 'x'}).status_code, 404)
        self.assertEqual(self.client.put('/api/advisories/CVE-2026-1234/disposition', json={'disposition': 'verified'}).status_code, 200)
        self.assertEqual(self.client.put('/api/advisories/CVE-2026-1234/disposition', json={'disposition': 'bogus'}).status_code, 400)
        self.assertEqual(self.client.get('/api/advisories/count?state=inbox').json(), {'total': 0})
        self.assertEqual(
            self.client.put('/api/advisories/CVE-2026-1234/remediation', json={'available': 'patch', 'approach': 'patch', 'status': 'testing'}).status_code,
            200,
        )
        self.assertEqual(
            self.client.put('/api/advisories/CVE-2026-1234/remediation', json={'status': 'bogus'}).status_code,
            400,
        )
        items = self.client.get('/api/advisories?state=verified&remediation_status=testing').json()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]['notes'], 'triaged')
        self.assertEqual(items[0]['remediation_available'], 'patch')
        self.assertEqual(items[0]['remediation_approach'], 'patch')
        self.assertEqual(items[0]['remediation_status'], 'testing')
        self.assertEqual(self.client.get('/api/advisories/CVE-2026-1234/csaf').json(), [])

    def test_rules_coverage_and_csaf_provider_crud(self):
        self.assertEqual(self.client.post('/api/coverage', json={'vendor': 'acme'}).status_code, 201)
        self.assertEqual(self.client.get('/api/coverage').json(), [{'vendor': 'acme'}])
        self.assertEqual(self.client.delete('/api/coverage/acme').status_code, 200)

        created = self.client.post('/api/rules', json={
            'name': 'Core routers', 'kind': 'exclude', 'vendor': 'acme', 'product': 'router', 'reason': 'Not deployed',
        })
        self.assertEqual(created.status_code, 201)
        rule_id = created.json()['id']
        self.assertEqual(
            self.client.put(f'/api/rules/{rule_id}', json={
                'name': 'Core', 'kind': 'deployed', 'vendor': 'acme', 'product': 'router', 'minimum_version': '17.1.3.1',
            }).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(f'/api/rules/{rule_id}/products', json={'products': ['switch']}).json(),
            {'products': ['router', 'switch']},
        )
        self.assertEqual(self.client.put('/api/rules/999', json={'kind': 'deployed', 'vendor': 'acme', 'product': 'router', 'minimum_version': '1.0'}).status_code, 404)
        self.assertEqual(self.client.post('/api/rules/999/products', json={'products': ['switch']}).status_code, 404)
        self._seed(_nvd_cve())
        catalog = self.client.get('/api/vendors/acme/products').json()
        self.assertEqual(catalog[0]['product'], 'router')
        self.assertEqual(catalog[0]['matching_rules'][0]['name'], 'Core')
        self.assertEqual(self.client.put(f'/api/rules/{rule_id}/enabled', json={'enabled': False}).status_code, 200)
        self.assertEqual(self.client.delete(f'/api/rules/{rule_id}').status_code, 200)
        self.assertEqual(self.client.delete(f'/api/rules/{rule_id}').status_code, 404)

        resp = self.client.post('/api/csaf-providers', json={'base_url': 'https://csaf.test/feed/'})
        self.assertEqual(resp.status_code, 201)
        # Duplicate provider returns 409 Conflict; loopback URL returns 400.
        self.assertEqual(self.client.post('/api/csaf-providers', json={'base_url': 'https://csaf.test/feed/'}).status_code, 409)
        self.assertEqual(self.client.post('/api/csaf-providers', json={'base_url': 'http://127.0.0.1:8080/'}).status_code, 400)
        pid = self.client.get('/api/csaf-providers').json()[0]['id']
        self.assertEqual(self.client.put(f'/api/csaf-providers/{pid}/enabled', json={'enabled': False}).status_code, 200)
        self.assertEqual(self.client.delete(f'/api/csaf-providers/{pid}').status_code, 200)
        self.assertEqual(self.client.delete(f'/api/csaf-providers/{pid}').status_code, 404)

    def test_streaming_csv_export_and_filter_validation(self):
        self._seed(_nvd_cve())
        resp = self.client.get('/api/export.csv?state=all')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('text/csv', resp.headers['content-type'])
        self.assertIn('attachment; filename="advisories.csv"', resp.headers['content-disposition'])
        self.assertIn('CVE-2026-1234', resp.text)
        self.assertEqual(self.client.get('/api/export?state=invalid').status_code, 400)

    def test_sync_status_endpoint(self):
        resp = self.client.get('/api/sync')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('state', resp.json())

    def test_forced_sync_queues_followup_pass_when_non_forced_sync_in_flight(self):
        calls = []

        async def run():
            started = threading.Event()
            release = threading.Event()

            def fake_sync(force, progress):
                calls.append(force)
                if len(calls) == 1:
                    started.set()
                    release.wait(timeout=2)
                return [{'source': 'nvd', 'count': 0, 'failed': 0, 'error': None}]

            with patch.object(app, 'sync_all', side_effect=fake_sync):
                await web.run_sync(force=False)
                await asyncio.to_thread(started.wait, 2)
                await web.run_sync(force=True)
                release.set()
                await web._sync_task

        asyncio.run(run())
        self.assertEqual(calls, [False, True])

    def test_forced_sync_not_dropped_when_arriving_before_work_starts(self):
        calls = []

        async def run():
            def fake_sync(force, progress):
                calls.append(force)
                return [{'source': 'nvd', 'count': 0, 'failed': 0, 'error': None}]

            with patch.object(app, 'sync_all', side_effect=fake_sync), patch.object(app, 'enrich_advisories', return_value={'learned_vendors': 0, 'learned_products': 0, 'enriched_cves': 0, 'suggestions': 0}):
                await web.run_sync(force=False)
                await web.run_sync(force=True)
                await web._sync_task
                if web._enrich_task:
                    await web._enrich_task

        asyncio.run(run())
        self.assertIn(True, calls)

    def test_full_enrich_queued_when_incremental_enrich_is_running(self):
        calls = []

        async def run():
            started = threading.Event()
            release = threading.Event()

            def fake_enrich(progress, full=False):
                calls.append(full)
                if len(calls) == 1:
                    started.set()
                    release.wait(timeout=2)
                return {'learned_vendors': 0, 'learned_products': 0, 'enriched_cves': 0, 'suggestions': 0}

            with patch.object(app, 'enrich_advisories', side_effect=fake_enrich):
                await web.run_enrich(full=False)
                await asyncio.to_thread(started.wait, 2)
                await web.run_enrich(full=True)
                release.set()
                await web._enrich_task

        asyncio.run(run())
        self.assertEqual(calls, [False, True])

    def test_shutdown_signals_store_and_awaits_cancelled_tasks(self):
        async def run():
            web._sync_worker_task = asyncio.create_task(asyncio.sleep(60))
            await asyncio.sleep(0)
            try:
                await web.shutdown()
                self.assertTrue(web._sync_worker_task.done())
                self.assertTrue(app._shutdown_event.is_set())
            finally:
                web._sync_worker_task = None
                app.reset_shutdown()

        asyncio.run(run())

    def test_csaf_progress_updates_sync_state_with_provider_and_totals(self):
        seen_states = []

        async def run():
            def fake_sync(force, progress):
                progress('csaf', 'F5', 0, None, 0, 0)
                seen_states.append(web.sync_state)
                progress('csaf', 'F5', 25, 5600, 24, 1)
                seen_states.append(web.sync_state)
                return [{'source': 'csaf', 'name': 'F5', 'count': 24, 'failed': 1, 'error': '1 document(s) failed'}]

            with patch.object(app, 'sync_all', side_effect=fake_sync):
                await web.run_sync(force=True)
                await web._sync_task

        asyncio.run(run())
        self.assertEqual(seen_states, [
            'Syncing CSAF (F5) · discovering index…',
            'Syncing CSAF (F5) · 25/5,600 fetched · 24 new or updated · 1 failed',
        ])

    def test_available_rule_products_hides_only_enabled_not_deployed_exclusions(self):
        pairs = [
            {'vendor': 'f5', 'product': 'nginx_plus'},
            {'vendor': 'f5', 'product': 'big-ip_ltm'},
            {'vendor': 'f5', 'product': 'waf'},
            {'vendor': 'f5', 'product': 'dos'},
        ]
        rules = [
            {'kind': 'exclude', 'vendor': 'F5', 'product': 'nginx_plus', 'minimum_version': None, 'enabled': 1},
            # Disabled exclusion must NOT hide the product.
            {'kind': 'exclude', 'vendor': 'f5', 'product': 'waf', 'minimum_version': None, 'enabled': 0},
            # Older-version cutoff and baseline rules must NOT hide the product.
            {'kind': 'exclude', 'vendor': 'f5', 'product': 'dos', 'minimum_version': '4.0.0', 'enabled': 1},
            {'kind': 'baseline', 'vendor': 'f5', 'product': 'big-ip_ltm', 'branch': '17.1', 'minimum_version': '17.1.2', 'enabled': 1},
        ]
        remaining = web.available_rule_products(pairs, rules)
        self.assertEqual([p['product'] for p in remaining], ['big-ip_ltm', 'waf', 'dos'])
        excluded = web.excluded_product_keys(rules)
        self.assertFalse(web.has_unexcluded_product('f5/nginx_plus', excluded))
        self.assertTrue(web.has_unexcluded_product('f5/nginx_plus, f5/big-ip_ltm', excluded))
        self.assertFalse(web.has_unexcluded_product('', excluded))
        self.assertEqual(
            web.uncovered_summary(['f5/a', 'f5/b']),
            'Uncovered: f5 / a, f5 / b',
        )
        self.assertEqual(
            web.uncovered_summary(['f5/a', 'f5/b', 'f5/c', 'f5/d', 'f5/e']),
            'Uncovered: f5 / a, f5 / b, f5 / c, f5 / d +1 more',
        )
        self.assertEqual(web.uncovered_summary(None), 'Applicability could not be safely auto-resolved.')
        # Glob exclusion hides matching products in both available_rule_products and has_unexcluded_product.
        glob_rules = [{'kind': 'exclude', 'vendor': 'f5', 'product': 'nginx*', 'minimum_version': None, 'enabled': 1}]
        self.assertEqual(web.available_rule_products([{'vendor': 'f5', 'product': 'nginx_plus'}, {'vendor': 'f5', 'product': 'f5os'}], glob_rules),
                         [{'vendor': 'f5', 'product': 'f5os'}])
        self.assertFalse(web.has_unexcluded_product('f5/nginx_plus, f5/nginx_agent', glob_rules))
        self.assertTrue(web.has_unexcluded_product('f5/nginx_plus, f5/f5os', glob_rules))
        self.assertEqual(
            web.rule_summary({'name': 'BIG-IP', 'kind': 'deployed', 'vendor': 'f5', 'product': 'a\nb', 'minimum_version': '17.1.3.1', 'reason': ''}),
            'BIG-IP · Deployed version(s) 17.1.3.1 · f5 · 2 patterns',
        )

    def test_format_inbox_reasons_distinguishes_deployed_version_hits_from_unruled_products(self):
        active_rules = [
            {'id': 1, 'name': 'BIG-IP', 'kind': 'deployed', 'vendor': 'f5', 'product': 'big-ip_dns\nbig-ip', 'minimum_version': '17.1.3.6, 17.5.1.10', 'enabled': 1},
            {'id': 2, 'name': 'Disabled', 'kind': 'deployed', 'vendor': 'f5', 'product': 'f5_ai_gateway', 'minimum_version': '1.0', 'enabled': 0},
        ]
        # Single product matched by an enabled deployed rule -> clearly states rule matched, version may be affected
        affected, unruled = web.format_inbox_reasons(['f5/big-ip_dns'], active_rules)
        self.assertEqual(affected, 'May affect BIG-IP (Deployed 17.1.3.6, 17.5.1.10): f5 / big-ip_dns')
        self.assertIsNone(unruled)

        # Product with only a disabled rule or no rule -> shown as "No rule yet"
        affected2, unruled2 = web.format_inbox_reasons(['f5/f5_ai_gateway'], active_rules)
        self.assertIsNone(affected2)
        self.assertEqual(unruled2, 'No rule yet: f5 / f5_ai_gateway')

        # Mixed advisory shows both clearly
        affected3, unruled3 = web.format_inbox_reasons(['f5/big-ip_dns', 'f5/f5os'], active_rules)
        self.assertIn('May affect BIG-IP', affected3)
        self.assertEqual(unruled3, 'No rule yet: f5 / f5os')

    def test_product_version_profile_api_and_summary(self):
        cve_v1 = {
            'id': 'CVE-2026-2001',
            'lastModified': '2026-02-01T00:00:00.000Z',
            'published': '2026-02-01T00:00:00.000Z',
            'descriptions': [{'lang': 'en', 'value': 'BIG-IQ ADC bug'}],
            'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': 'HIGH'}}]},
            'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': [
                {'vulnerable': True, 'criteria': 'cpe:2.3:a:f5:big-iq_adc:*:*:*:*:*:*:*:*', 'versionStartIncluding': '4.5.0', 'versionEndIncluding': '5.3.0'},
            ]}]}],
        }
        self._seed(cve_v1)
        self.assertEqual(self.client.get('/api/vendors/f5/versions').status_code, 400)
        resp = self.client.get('/api/vendors/f5/versions?product=big-iq_adc')
        self.assertEqual(resp.status_code, 200)
        prof = resp.json()
        self.assertEqual(prof['min_version'], '4.5.0')
        self.assertEqual(prof['max_version'], '5.3.0')
        self.assertEqual(prof['branches'], ['5.3', '4.5'])
        self.assertEqual(prof['examples'], ['5.3.0', '4.5.0'])
        self.assertEqual(prof['recent_cves'][0]['id'], 'CVE-2026-2001')
        self.assertEqual(
            web.version_profile_summary(prof),
            'Observed versions: 4.5.0 – 5.3.0 · e.g. 5.3.0, 4.5.0',
        )
        self.assertEqual(
            web.version_profile_summary({'sampled_cves': 3, 'examples': [], 'raw_samples': ['1.x all']}),
            'No numeric versions yet (3 advisories) · seen: 1.x all',
        )


if __name__ == '__main__':
    unittest.main()
