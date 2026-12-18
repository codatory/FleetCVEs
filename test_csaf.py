"""End-to-end CSAF provider tests using fixture feeds and documents, without live requests."""
import http.client
import io
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import csaf
import fleetcves as app

FEED = 'https://csaf.test/feed/'


def http_error(url, code=404, msg='Not Found', headers=None):
    return HTTPError(url, code, msg, headers or {}, io.BytesIO())


def changes_csv(rows):
    return '\n'.join(f'"{path}","{ts}"' for ts, path in rows).encode()


def csaf_document(tracking_id='RHSA-2026:0001', cve='CVE-2026-0001', status='final', version='1',
                  known_affected=('Widget Pro',), fixed_version=None, remediation_product='widget-pro',
                  initial='2026-01-01T00:00:00+00:00', current='2026-01-02T00:00:00+00:00',
                  severity='HIGH', summary='A test advisory'):
    document = {
        'document': {
            'category': 'csaf_security_advisory', 'title': f'Test advisory {tracking_id}',
            'tracking': {'id': tracking_id, 'status': status, 'version': version,
                         'initial_release_date': initial, 'current_release_date': current},
            'publisher': {'name': 'Test Vendor'},
            'notes': [{'category': 'summary', 'text': summary}],
        },
        'product_tree': {'branches': [
            {'category': 'product_name', 'name': 'Widget Pro',
             'product': {'name': 'Widget Pro', 'product_id': 'widget-pro',
                         'product_identification_helper': {'cpe': 'cpe:2.3:a:acme:widget_pro:1.0:*:*:*:*:*:*:*'}}},
            {'category': 'product_name', 'name': 'Other Product',
             'product': {'name': 'Other Product', 'product_id': 'other-product',
                         'product_identification_helper': {'cpe': 'cpe:2.3:a:acme:other:1.0:*:*:*:*:*:*:*'}}},
        ]},
        'vulnerabilities': [{
            'cve': cve,
            'product_status': {'known_affected': list(known_affected)},
            'scores': [{'cvss_v3': {'baseScore': 7.5, 'baseSeverity': severity, 'version': '3.1'}}],
        }],
    }
    if fixed_version is not None:
        document['vulnerabilities'][0]['remediations'] = [
            {'category': 'vendor_fix', 'fixedVersion': fixed_version, 'product_ids': [remediation_product]}]
    return document


def nvd_cve(ident='CVE-2026-0001', with_configurations=True):
    cve = {'id': ident, 'lastModified': '2026-01-02T00:00:00.000Z', 'published': '2026-01-01T00:00:00.000Z',
           'descriptions': [{'lang': 'en', 'value': 'An NVD advisory'}],
           'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': 'HIGH'}}]}}
    if with_configurations:
        cve['configurations'] = [{'nodes': [{'operator': 'OR', 'cpeMatch': [
            {'vulnerable': True, 'criteria': 'cpe:2.3:a:acme:widget_pro:1.0:*:*:*:*:*:*:*'}]}]}]
    return cve


ROLIE_INDEX = b'''<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <updated>2026-01-02T00:00:00Z</updated>
  <entry>
    <title>doc</title>
    <updated>2026-01-02T00:00:00Z</updated>
    <link rel="alternate" href="2026/doc.json"/>
  </entry>
</feed>'''


class CsafTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        original = app.DB_PATH
        app.DB_PATH = Path(self.temp.name) / 'data.db'
        self.addCleanup(setattr, app, 'DB_PATH', original)
        app.initialize()

    def add_provider(self, base_url=FEED, **kwargs):
        app.add_csaf_provider(base_url, **kwargs)
        return app.csaf_providers()[-1]

    def fake_fetch(self, changes=None, documents=None, metadata='missing', txt=None, rolie=None):
        """Serve a fake provider; `documents` maps absolute URL -> bytes/dict/Exception."""
        def fetch(url, **kwargs):
            if url.endswith('provider-metadata.json'):
                if metadata == 'missing':
                    raise http_error(url)
                return json.dumps(metadata).encode() if not isinstance(metadata, bytes) else metadata
            if url.endswith('changes.csv'):
                if changes is None:
                    raise http_error(url)
                return changes
            if url.endswith('index.txt'):
                if txt is None:
                    raise http_error(url)
                return txt
            if url.endswith('index.xml'):
                if rolie is None:
                    raise http_error(url)
                return rolie
            for target, payload in (documents or {}).items():
                if url == target:
                    if isinstance(payload, Exception):
                        raise payload
                    return json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
            raise http_error(url)
        return fetch

    def sync_provider(self, provider):
        return app.sync_csaf_provider(provider)

    def test_provider_crud_validation_and_normalization(self):
        app.add_csaf_provider('https://csaf.test/feed', name='Test', poll_interval=3600)
        provider = app.csaf_providers()[0]
        self.assertEqual(provider['base_url'], FEED)
        self.assertEqual(provider['name'], 'Test')
        with self.assertRaisesRegex(ValueError, 'already configured'):
            app.add_csaf_provider(FEED)
        with self.assertRaisesRegex(ValueError, 'http'):
            app.add_csaf_provider('ftp://csaf.test/feed/')
        with self.assertRaisesRegex(ValueError, '60 seconds'):
            app.add_csaf_provider('https://other.test/feed/', poll_interval=10)
        app.set_csaf_provider_enabled(provider['id'], False)
        self.assertEqual(app.csaf_providers()[0]['enabled'], 0)
        app.remove_csaf_provider(provider['id'])
        self.assertEqual(app.csaf_providers(), [])
        with self.assertRaisesRegex(ValueError, 'not found'):
            app.remove_csaf_provider(provider['id'])

    def test_provider_without_provider_metadata_is_not_an_error(self):
        provider = self.add_provider()
        document = csaf_document()
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document}, metadata=b'not json')):
            self.assertEqual(self.sync_provider(provider), (1, 1, 0))
        self.assertEqual(app.advisory_count(state='all'), 1)

    def test_ingestion_creates_csaf_record_with_mapped_fields(self):
        provider = self.add_provider()
        document = csaf_document()
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})):
            self.assertEqual(self.sync_provider(provider), (1, 1, 0))
        item = app.advisories(state='all')[0]
        self.assertEqual(item['id'], 'RHSA-2026:0001')
        self.assertEqual(item['sources'], 'csaf')
        self.assertEqual(item['severity'], 'HIGH')
        self.assertEqual(item['description'], 'A test advisory')
        self.assertEqual(item['products'], 'acme/widget_pro')
        self.assertEqual(item['csaf_url'], FEED + '2026/doc.json')
        stored = app.csaf_details('RHSA-2026:0001')
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]['tracking_id'], 'RHSA-2026:0001')
        self.assertEqual(stored[0]['cve_ids'], ['CVE-2026-0001'])
        self.assertEqual(stored[0]['publisher'], 'Test Vendor')
        self.assertEqual(stored[0]['product_status']['known_affected']['count'], 1)

    def test_incremental_sync_is_idempotent_and_checkpoints(self):
        provider = self.add_provider()
        changes = changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json'),
                               ('2025-01-01T00:00:00+00:00', '2025/old.json')])
        fetch = self.fake_fetch(changes=changes, documents={
            FEED + '2026/doc.json': csaf_document(),
            FEED + '2025/old.json': csaf_document(tracking_id='RHSA-2025:0001', cve='CVE-2025-0001')})
        with patch.object(csaf, 'fetch', fetch):
            # No checkpoint yet, so the first sync pulls every listed document.
            self.assertEqual(self.sync_provider(provider), (2, 2, 0))
        self.assertEqual(app.advisory_count(state='all'), 2)
        # Second run: the fresh document is still within the overlap window but unchanged,
        # the old one is outside it and must not be fetched at all.
        with patch.object(csaf, 'fetch', fetch):
            self.assertEqual(self.sync_provider(provider), (1, 0, 0))
        self.assertEqual(app.advisory_count(state='all'), 2)
        self.assertEqual(app.csaf_providers()[0]['last_error'], None)
        self.assertIsNotNone(app.csaf_providers()[0]['checkpoint'])

    def test_malformed_documents_are_skipped_without_breaking_the_run(self):
        provider = self.add_provider()
        documents = {
            FEED + 'good.json': csaf_document(),
            FEED + 'broken.json': b'{not json',
            FEED + 'trackingless.json': {'document': {}},
            FEED + 'down.json': OSError('network down'),
        }
        changes = changes_csv([('2026-01-02T00:00:00+00:00', path) for path in
                               ('good.json', 'broken.json', 'trackingless.json', 'down.json')])
        with patch.object(csaf, 'fetch', self.fake_fetch(changes=changes, documents=documents)):
            fetched, ingested, failed = self.sync_provider(provider)
        self.assertEqual((fetched, ingested, failed), (4, 1, 3))
        self.assertEqual([item['id'] for item in app.advisories(state='all')], ['RHSA-2026:0001'])
        self.assertIn('3 CSAF document(s) failed', app.csaf_providers()[0]['last_error'])

    def test_rolie_index_discovery(self):
        provider = self.add_provider()
        document = csaf_document()
        with patch.object(csaf, 'fetch', self.fake_fetch(documents={FEED + '2026/doc.json': document},
                                                          rolie=ROLIE_INDEX)):
            self.assertEqual(self.sync_provider(provider), (1, 1, 0))
        self.assertEqual(app.advisories(state='all')[0]['id'], 'RHSA-2026:0001')

    def test_index_txt_fallback_fetches_every_listed_document(self):
        provider = self.add_provider()
        document = csaf_document()
        with patch.object(csaf, 'fetch', self.fake_fetch(
                txt=b'2026/doc.json\n', documents={FEED + '2026/doc.json': document})):
            self.assertEqual(self.sync_provider(provider), (1, 1, 0))
        self.assertIsNone(app.csaf_providers()[0]['checkpoint'])

    def test_provider_metadata_distribution_channels_are_synced(self):
        provider = self.add_provider()
        metadata = {'publisher': {'name': 'Test Vendor'},
                    'distributions': [{'directory_url': 'https://alt.test/csaf/'}]}
        document = csaf_document()
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={'https://alt.test/csaf/2026/doc.json': document}, metadata=metadata)):
            self.assertEqual(self.sync_provider(provider), (1, 1, 0))
        self.assertEqual(app.advisories(state='all')[0]['csaf_url'], 'https://alt.test/csaf/2026/doc.json')

    def test_distribution_channel_without_trailing_slash_is_normalized(self):
        # Real providers (e.g. F5) publish directory_url without a trailing slash; urljoin would
        # otherwise drop the final path segment and probe the wrong index URLs.
        provider = self.add_provider()
        metadata = {'distributions': [{'directory_url': 'https://alt.test/csaf'}]}
        document = csaf_document()
        changes = changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')])

        def fetch(url, **kwargs):
            if url.endswith('provider-metadata.json'):
                return json.dumps(metadata).encode()
            if url == 'https://alt.test/csaf/changes.csv':
                return changes
            if url == 'https://alt.test/csaf/2026/doc.json':
                return json.dumps(document).encode()
            raise http_error(url)

        with patch.object(csaf, 'fetch', fetch):
            self.assertEqual(self.sync_provider(provider), (1, 1, 0))
        self.assertEqual(app.advisories(state='all')[0]['csaf_url'], 'https://alt.test/csaf/2026/doc.json')

    def test_provider_without_any_index_fails_itself_with_a_recorded_error(self):
        provider = self.add_provider()
        with patch.object(csaf, 'fetch', self.fake_fetch()):
            with self.assertRaisesRegex(ValueError, 'No usable CSAF index'):
                self.sync_provider(provider)
        self.assertIn('No usable CSAF index', app.csaf_providers()[0]['last_error'])

    def test_sync_all_isolates_nvd_and_provider_failures(self):
        good = self.add_provider('https://good.test/feed/')
        bad = self.add_provider('https://bad.test/feed/')
        document = csaf_document()

        def fetch(url, **kwargs):
            if url.startswith('https://bad.test/'):
                raise http_error(url)
            return self.fake_fetch(changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                                   documents={'https://good.test/feed/2026/doc.json': document})(url, **kwargs)

        with patch.object(csaf, 'fetch', fetch), \
                patch.object(app, 'request', side_effect=RuntimeError('nvd down')):
            results = app.sync_all(force=True)
        by_source = {(result['source'], result.get('name')): result for result in results}
        self.assertEqual(by_source[('nvd', None)]['error'], 'nvd down')
        self.assertIn('No usable CSAF index', by_source[('csaf', bad['name'])]['error'])
        self.assertIsNone(by_source[('csaf', good['name'])]['error'])
        self.assertEqual(by_source[('csaf', good['name'])]['count'], 1)
        self.assertEqual(app.advisories(state='all')[0]['id'], 'RHSA-2026:0001')

    def test_same_cve_from_nvd_and_csaf_produces_one_merged_record(self):
        self.add_provider()
        document = csaf_document()
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})), \
                patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve()}], 'totalResults': 1}):
            app.sync_all(force=True)
        items = app.advisories(state='all')
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]['id'], 'CVE-2026-0001')
        self.assertEqual(items[0]['sources'], 'nvd,csaf')
        self.assertEqual(items[0]['description'], 'An NVD advisory')
        self.assertEqual(len(app.csaf_details('CVE-2026-0001')), 1)
        # The NVD record stays canonical: its raw is served to the detail view.
        self.assertIn('configurations', app.advisory_detail('CVE-2026-0001'))

    def test_late_cve_reconciliation_merges_tracking_record_and_keeps_manual_work(self):
        provider = self.add_provider()
        document = csaf_document()
        fetch = self.fake_fetch(changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                                documents={FEED + '2026/doc.json': document})
        with patch.object(csaf, 'fetch', fetch):
            self.sync_provider(provider)
        app.set_notes('RHSA-2026:0001', 'checking exposure')
        app.set_disposition('RHSA-2026:0001', 'verified')
        with patch.object(csaf, 'fetch', fetch), \
                patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve()}], 'totalResults': 1}):
            results = app.sync_all(force=True)
        self.assertIsNone(results[0]['error'])
        items = app.advisories(state='all')
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]['id'], 'CVE-2026-0001')
        self.assertEqual(items[0]['sources'], 'nvd,csaf')
        self.assertEqual(items[0]['notes'], 'checking exposure')
        self.assertEqual(items[0]['disposition'], 'verified')
        self.assertEqual(app.csaf_details('CVE-2026-0001')[0]['tracking_id'], 'RHSA-2026:0001')
        self.assertEqual(app.rows("SELECT 1 AS x FROM cves WHERE id='RHSA-2026:0001'"), [])

    def test_document_revision_updates_in_place(self):
        provider = self.add_provider()
        document = csaf_document()
        fetch = self.fake_fetch(changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                                documents={FEED + '2026/doc.json': document})
        with patch.object(csaf, 'fetch', fetch):
            self.sync_provider(provider)
        revised = csaf_document(version='2', current='2026-02-01T00:00:00+00:00', summary='Revised advisory')
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-02-01T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': revised})):
            self.assertEqual(self.sync_provider(provider), (1, 1, 0))
        self.assertEqual(app.advisory_count(state='all'), 1)
        item = app.advisories(state='all')[0]
        self.assertEqual(item['description'], 'Revised advisory')
        self.assertEqual(item['modified'], '2026-02-01T00:00:00+00:00')

    def test_exclude_rule_files_csaf_record_when_every_product_is_covered(self):
        provider = self.add_provider()
        document = csaf_document(known_affected=('Widget Pro', 'Other Product'))
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})):
            self.sync_provider(provider)
        self.assertEqual(app.advisory_count(), 1)
        app.add_rule('exclude', 'acme', 'widget_pro', reason='Not deployed')
        self.assertEqual(app.advisory_count(), 1)
        app.add_rule('exclude', 'acme', 'other', reason='Not deployed')
        self.assertEqual(app.advisory_count(state='auto_archived'), 1)
        entry = app.advisories(state='auto_archived')[0]
        self.assertIn('product not deployed', entry['reason'])
        self.assertIn('Not deployed', entry['reason'])

    def test_unidentified_affected_product_blocks_filing(self):
        provider = self.add_provider()
        document = csaf_document(known_affected=('Widget Pro', 'Mystery Product'))
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})):
            self.sync_provider(provider)
        app.add_rule('exclude', 'acme', 'widget_pro', reason='Not deployed')
        self.assertEqual(app.advisory_count(), 1)

    def test_fixed_version_inference_covers_baseline_and_older_rules(self):
        provider = self.add_provider()
        document = csaf_document(fixed_version='1.2.4')
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})):
            self.sync_provider(provider)
        rule_id = app.add_rule('baseline', 'acme', 'widget_pro', branch='1.2', minimum_version='1.2.5')
        self.assertEqual(app.advisory_count(state='auto_archived'), 1)
        self.assertIn('CSAF fixed in 1.2.4', app.advisories(state='auto_archived')[0]['reason'])
        app.delete_rule(rule_id)
        rule_id = app.add_rule('older', 'acme', 'widget_pro', minimum_version='1.2.4', reason='Older retired')
        self.assertEqual(app.advisory_count(state='auto_archived'), 1)
        app.delete_rule(rule_id)
        rule_id = app.add_rule('baseline', 'acme', 'widget_pro', branch='1.2', minimum_version='1.2.3')
        self.assertEqual(app.advisory_count(), 1)
        app.delete_rule(rule_id)

    def test_ambiguous_or_unparseable_fixed_versions_stay_inbox(self):
        provider = self.add_provider()
        document = csaf_document(fixed_version='1.2.4-rc1')
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})):
            self.sync_provider(provider)
        app.add_rule('baseline', 'acme', 'widget_pro', branch='1.2', minimum_version='1.2.5')
        self.assertEqual(app.advisory_count(), 1)

    def test_nvd_record_without_configurations_falls_back_to_csaf_evidence(self):
        self.add_provider()
        document = csaf_document()
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})), \
                patch.object(app, 'request', return_value={
                    'vulnerabilities': [{'cve': nvd_cve(with_configurations=False)}], 'totalResults': 1}):
            app.sync_all(force=True)
        self.assertEqual(app.advisory_count(), 1)
        app.add_rule('exclude', 'acme', 'widget_pro', reason='Not deployed')
        self.assertEqual(app.advisory_count(state='auto_archived'), 1)
        # A superseded CSAF document no longer vouches for the record.
        with app.database() as db:
            db.execute("UPDATE csaf_documents SET status='superseded'")
            app.reevaluate(db, 'acme', 'widget_pro')
        self.assertEqual(app.advisory_count(), 1)

    def test_source_filter_and_export_column(self):
        provider = self.add_provider()
        document = csaf_document(cve='CVE-2026-0009')
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})), \
                patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve()}], 'totalResults': 1}):
            app.sync_all(force=True)
        self.assertEqual(app.advisory_count(source='nvd'), 1)
        self.assertEqual(app.advisory_count(source='csaf'), 1)  # CSAF-only record; CVEs differ so no merge
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': csaf_document(tracking_id='RHSA-2026:0002', cve='CVE-2026-0010')})):
            self.sync_provider(provider)
        self.assertEqual(app.advisory_count(source='csaf'), 2)
        self.assertEqual(app.advisory_count(source='nvd'), 1)
        with self.assertRaisesRegex(ValueError, 'Unknown source'):
            app.advisory_count(source='bogus')
        self.assertIn('Source', app.export_csv(state='all').splitlines()[0])

    def test_provider_due_respects_interval_and_last_sync(self):
        provider = self.add_provider(poll_interval=3600)
        self.assertTrue(app._provider_due(provider))
        with app.database() as db:
            db.execute('UPDATE csaf_providers SET last_sync_at=? WHERE id=?', (app.now(), provider['id']))
        provider = app.csaf_providers()[0]
        self.assertFalse(app._provider_due(provider))
        with app.database() as db:
            db.execute('UPDATE csaf_providers SET last_sync_at=? WHERE id=?',
                       ('2020-01-01T00:00:00.000Z', provider['id']))
        self.assertTrue(app._provider_due(app.csaf_providers()[0]))

    def test_removing_a_provider_keeps_imported_advisories(self):
        provider = self.add_provider()
        document = csaf_document()
        with patch.object(csaf, 'fetch', self.fake_fetch(
                changes=changes_csv([('2026-01-02T00:00:00+00:00', '2026/doc.json')]),
                documents={FEED + '2026/doc.json': document})):
            self.sync_provider(provider)
        app.remove_csaf_provider(provider['id'])
        self.assertEqual(app.advisories(state='all')[0]['id'], 'RHSA-2026:0001')
        self.assertIsNone(app.rows('SELECT provider_id FROM csaf_documents')[0]['provider_id'])

    def test_multi_cve_csaf_enriches_every_cve_and_reconcile_never_deletes_nvd_cves(self):
        provider = self.add_provider()
        with patch.object(app, 'request', return_value={
            'vulnerabilities': [{'cve': nvd_cve('CVE-2026-0001')}, {'cve': nvd_cve('CVE-2026-0002')}],
            'totalResults': 2,
        }):
            app.sync_advisories()
        doc = csaf_document(tracking_id='RHSA-2026:9001', cve='CVE-2026-0001')
        doc['vulnerabilities'].append({'cve': 'CVE-2026-0002', 'product_status': {'known_affected': ['Widget Pro']}})
        app.ingest_csaf_document(doc, provider, FEED + 'multi.json')
        self.assertEqual(app.reconcile_csaf(), 0)
        items = {item['id']: item for item in app.advisories(state='all')}
        self.assertEqual(set(items), {'CVE-2026-0001', 'CVE-2026-0002'})
        self.assertEqual(items['CVE-2026-0001']['sources'], 'nvd,csaf')
        self.assertEqual(items['CVE-2026-0002']['sources'], 'nvd,csaf')
        self.assertEqual(app.csaf_details('CVE-2026-0001')[0]['tracking_id'], 'RHSA-2026:9001')
        self.assertEqual(app.csaf_details('CVE-2026-0002')[0]['tracking_id'], 'RHSA-2026:9001')

    def test_multi_cve_csaf_links_second_cve_when_it_arrives_later(self):
        provider = self.add_provider()
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve('CVE-2026-0001')}], 'totalResults': 1}):
            app.sync_advisories()
        doc = csaf_document(tracking_id='RHSA-2026:9002', cve='CVE-2026-0001')
        doc['vulnerabilities'].append({'cve': 'CVE-2026-0002', 'product_status': {'known_affected': ['Widget Pro']}})
        app.ingest_csaf_document(doc, provider, FEED + 'multi2.json')
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve('CVE-2026-0002')}], 'totalResults': 1}):
            app.sync_advisories()
        self.assertEqual(app.reconcile_csaf(), 1)
        items = {item['id']: item for item in app.advisories(state='all')}
        self.assertEqual(set(items), {'CVE-2026-0001', 'CVE-2026-0002'})
        self.assertEqual(items['CVE-2026-0002']['sources'], 'nvd,csaf')
        self.assertEqual(app.csaf_details('CVE-2026-0002')[0]['tracking_id'], 'RHSA-2026:9002')

    def test_merging_verified_csaf_record_onto_auto_archived_nvd_keeps_it_in_inbox(self):
        provider = self.add_provider()
        app.add_rule('exclude', 'acme', 'widget_pro', reason='Not deployed')
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve('CVE-2026-0001')}], 'totalResults': 1}):
            app.sync_advisories()
        self.assertEqual(app.advisory_count(state='auto_archived'), 1)
        doc = csaf_document(tracking_id='RHSA-2026:7777', cve='CVE-2026-0001')
        raw = json.dumps(doc)
        with app.database() as db:
            db.execute("INSERT INTO cves(id,description,sources) VALUES ('RHSA-2026:7777','desc','csaf')")
            db.execute("INSERT INTO advisory_raw(cve_id,raw) VALUES ('RHSA-2026:7777',?)", (raw,))
            cur = db.execute(
                "INSERT INTO csaf_documents(doc_key,tracking_id,provider_id,cve_id,cve_ids) VALUES ('1:RHSA-2026:7777','RHSA-2026:7777',?,'RHSA-2026:7777','[\"CVE-2026-0001\"]')",
                (provider['id'],),
            )
            db.execute('INSERT INTO csaf_document_raw(doc_id,raw) VALUES (?,?)', (cur.lastrowid, raw))
            db.execute("INSERT INTO csaf_document_cves(doc_id,cve_id) VALUES (?,'RHSA-2026:7777')", (cur.lastrowid,))
        app.set_disposition('RHSA-2026:7777', 'verified')
        app.reconcile_csaf()
        self.assertEqual(app.advisories(state='inbox'), [])
        verified = app.advisories(state='verified')
        self.assertEqual([item['id'] for item in verified], ['CVE-2026-0001'])
        self.assertEqual(verified[0]['disposition'], 'verified')
        self.assertIsNone(verified[0]['rule_ids'])
        self.assertEqual(app.advisory_count(state='auto_archived'), 0)

    def test_csaf_tracking_id_collision_with_nvd_cve_does_not_overwrite_nvd(self):
        provider = self.add_provider()
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve('CVE-2026-0001')}], 'totalResults': 1}):
            app.sync_advisories()
        doc = csaf_document(tracking_id='CVE-2026-0001', cve='', summary='CSAF summary')
        doc['vulnerabilities'] = []
        app.ingest_csaf_document(doc, provider, FEED + 'cve.json')
        item = app.advisories(state='all')[0]
        self.assertEqual(item['description'], 'An NVD advisory')
        self.assertEqual(item['sources'], 'nvd,csaf')
        self.assertIn('configurations', app.advisory_detail('CVE-2026-0001'))

    def test_permanent_malformed_doc_advances_checkpoint_and_updates_last_sync_at(self):
        provider = self.add_provider(poll_interval=3600)
        changes = changes_csv([('2026-01-02T00:00:00+00:00', 'good.json'),
                               ('2026-01-02T00:00:00+00:00', 'broken.json')])
        docs = {FEED + 'good.json': csaf_document(), FEED + 'broken.json': b'{not json'}
        with patch.object(csaf, 'fetch', self.fake_fetch(changes=changes, documents=docs)):
            self.assertEqual(self.sync_provider(provider), (2, 1, 1))
        updated = app.csaf_providers()[0]
        self.assertIsNotNone(updated['last_sync_at'])
        self.assertIsNotNone(updated['checkpoint'])
        self.assertFalse(app._provider_due(updated))

    def test_transient_fetch_failure_keeps_checkpoint_but_respects_poll_interval(self):
        provider = self.add_provider(poll_interval=3600)
        changes = changes_csv([('2026-01-02T00:00:00+00:00', 'down.json')])
        with patch.object(csaf, 'fetch', self.fake_fetch(changes=changes, documents={FEED + 'down.json': OSError('timeout')})):
            self.assertEqual(self.sync_provider(provider), (1, 0, 1))
        updated = app.csaf_providers()[0]
        self.assertIsNotNone(updated['last_sync_at'])
        self.assertIsNone(updated['checkpoint'])
        self.assertFalse(app._provider_due(updated))

    def test_disallowed_schemes_and_loopback_urls_are_rejected(self):
        for bad in ('file:///etc/hosts', 'data:application/json,{}', 'ftp://csaf.test/',
                    'http://127.0.0.1:8080/', 'http://localhost/csaf/', 'http://169.254.169.254/latest/'):
            with self.assertRaises(ValueError):
                csaf.validate_url(bad)
        # Private RFC1918 host is rejected unless explicitly matching configured provider host.
        with self.assertRaises(ValueError):
            csaf.validate_url('https://10.0.0.5/csaf/')
        self.assertEqual(csaf.validate_url('https://10.0.0.5/csaf/', allow_private_host='10.0.0.5'),
                         'https://10.0.0.5/csaf/')
        with self.assertRaises(ValueError):
            app.add_csaf_provider('http://127.0.0.1:8080/csaf/')
        # Malicious index entries pointing to file:// or loopback must be blocked before fetch.
        provider = self.add_provider()
        called = []
        base_fetch = self.fake_fetch(txt=b'file:///etc/hosts\nhttp://127.0.0.1:8080/secret.json\n')
        def spy_fetch(url, **kwargs):
            called.append(url)
            return base_fetch(url, **kwargs)
        with patch.object(csaf, 'fetch', spy_fetch):
            self.assertEqual(self.sync_provider(provider), (2, 0, 2))
        self.assertFalse(any(u.startswith('file:') or '127.0.0.1' in u for u in called))

    def test_dns_resolution_blocks_hostnames_resolving_to_loopback_or_private(self):
        with patch.object(csaf, '_resolve_host_ips', return_value=[ipaddress.ip_address('127.0.0.1')]):
            with self.assertRaisesRegex(ValueError, 'Disallowed IP'):
                csaf.validate_url('https://rebind.example/csaf/', resolve_dns=True)
        with patch.object(csaf, '_resolve_host_ips', return_value=[ipaddress.ip_address('::ffff:127.0.0.1')]):
            with self.assertRaisesRegex(ValueError, 'Disallowed IP'):
                csaf.validate_url('https://rebind6.example/csaf/', resolve_dns=True)
        with patch.object(csaf, '_resolve_host_ips', return_value=[ipaddress.ip_address('10.0.0.1')]):
            with self.assertRaisesRegex(ValueError, 'Private IP'):
                csaf.validate_url('https://internal.example/csaf/', resolve_dns=True)
            self.assertEqual(
                csaf.validate_url('https://internal.example/csaf/', allow_private_host='internal.example', resolve_dns=True),
                'https://internal.example/csaf/',
            )

    def test_same_tracking_id_across_providers_or_channels_does_not_overwrite(self):
        p1 = self.add_provider('https://p1.test/feed/', name='P1')
        p2 = self.add_provider('https://p2.test/feed/', name='P2')
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve('CVE-2026-0001')}], 'totalResults': 1}):
            app.sync_advisories()
        d1 = csaf_document(tracking_id='CVE-2026-0001', cve='CVE-2026-0001', summary='Advisory copy')
        d2 = csaf_document(tracking_id='CVE-2026-0001', cve='CVE-2026-0001', summary='VEX copy')
        self.assertTrue(app.ingest_csaf_document(d1, p1, 'https://p1.test/advisories/CVE-2026-0001.json'))
        self.assertTrue(app.ingest_csaf_document(d2, p2, 'https://p2.test/vex/CVE-2026-0001.json'))
        details = app.csaf_details('CVE-2026-0001')
        self.assertEqual(len(details), 2)
        self.assertEqual({d['url'] for d in details},
                         {'https://p1.test/advisories/CVE-2026-0001.json', 'https://p2.test/vex/CVE-2026-0001.json'})

    def test_csaf_revision_dropping_cve_resets_sources_back_to_nvd(self):
        provider = self.add_provider()
        with patch.object(app, 'request', return_value={
            'vulnerabilities': [{'cve': nvd_cve('CVE-2026-0001')}, {'cve': nvd_cve('CVE-2026-0002')}],
            'totalResults': 2,
        }):
            app.sync_advisories()
        doc = csaf_document(tracking_id='RHSA-2026:5555', cve='CVE-2026-0001')
        doc['vulnerabilities'].append({'cve': 'CVE-2026-0002', 'product_status': {'known_affected': ['Widget Pro']}})
        app.ingest_csaf_document(doc, provider, FEED + 'rev.json')
        revised = csaf_document(tracking_id='RHSA-2026:5555', cve='CVE-2026-0001', version='2')
        app.ingest_csaf_document(revised, provider, FEED + 'rev.json')
        items = {item['id']: item for item in app.advisories(state='all')}
        self.assertEqual(items['CVE-2026-0001']['sources'], 'nvd,csaf')
        self.assertEqual(items['CVE-2026-0002']['sources'], 'nvd')

    def test_legacy_csaf_documents_table_migrates_to_doc_key_schema(self):
        provider = self.add_provider()
        doc = csaf_document()
        with app.database() as db:
            db.execute('DROP TABLE csaf_document_cves')
            db.execute('DROP TABLE csaf_document_raw')
            db.execute('DROP TABLE csaf_documents')
            db.execute('''CREATE TABLE csaf_documents (
                tracking_id TEXT PRIMARY KEY, provider_id INTEGER REFERENCES csaf_providers(id),
                cve_id TEXT REFERENCES cves(id), cve_ids TEXT NOT NULL DEFAULT '[]', raw TEXT,
                status TEXT, title TEXT, publisher TEXT, initial_release TEXT, current_release TEXT,
                severity TEXT, url TEXT, synced_at TEXT)''')
            db.execute("INSERT INTO cves(id,description,sources) VALUES ('RHSA-2026:0001','desc','csaf')")
            db.execute("INSERT INTO advisory_raw(cve_id,raw) VALUES ('RHSA-2026:0001',?)", (json.dumps(doc),))
            db.execute("INSERT INTO csaf_documents(tracking_id,provider_id,cve_id,cve_ids,raw,url) VALUES ('RHSA-2026:0001',?,'RHSA-2026:0001','[\"CVE-2026-0001\"]',?,?)",
                       (provider['id'], json.dumps(doc), FEED + '2026/doc.json'))
            db.execute('PRAGMA user_version = 0')
        app.initialize()
        self.assertEqual(len(app.csaf_details('RHSA-2026:0001')), 1)

    def test_unmonitored_only_nvd_falls_back_to_csaf_for_filing_and_uncovered_products(self):
        provider = self.add_provider(name='F5')
        app.add_coverage('f5')
        nvd_third_party = {
            'id': 'CVE-2023-4236',
            'lastModified': '2026-01-02T00:00:00.000Z',
            'published': '2023-09-20T13:15:12.313Z',
            'descriptions': [{'lang': 'en', 'value': 'BIND vulnerability'}],
            'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': 'HIGH'}}]},
            'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': [
                {'vulnerable': True, 'criteria': 'cpe:2.3:a:isc:bind:9.18.0:*:*:*:*:*:*:*'},
                {'vulnerable': True, 'criteria': 'cpe:2.3:o:debian:debian_linux:11.0:*:*:*:*:*:*:*'},
            ]}]}],
        }
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_third_party}], 'totalResults': 1}):
            app.sync_advisories()
        f5_doc = csaf_document(tracking_id='K000137038', cve='CVE-2023-4236', known_affected=('Traffix SDC',))
        f5_doc['product_tree'] = {'branches': [
            {'category': 'product_name', 'name': 'Traffix SDC',
             'product': {'name': 'Traffix SDC', 'product_id': 'traffix-sdc',
                         'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:traffix_sdc:*:*:*:*:*:*:*:*'}}},
        ]}
        app.ingest_csaf_document(f5_doc, provider, FEED + 'K000137038.json')
        # Before excluding f5/traffix_sdc, advisory stays in Inbox and shows the monitored CSAF product as uncovered.
        self.assertEqual(app.advisory_count(state='inbox', scope='covered'), 1)
        self.assertEqual(app.uncovered_by_cve(['CVE-2023-4236']), {'CVE-2023-4236': ['f5/traffix_sdc']})
        # Adding an exclusion for f5/traffix_sdc auto-files the merged CVE and notes unmonitored NVD vendors.
        app.add_rule('exclude', 'f5', 'traffix_sdc', reason='Not deployed')
        self.assertEqual(app.advisory_count(state='inbox', scope='covered'), 0)
        self.assertEqual(app.advisory_count(state='auto_archived', scope='covered'), 1)
        archived = app.advisories(state='auto_archived', scope='covered')[0]
        self.assertIn('f5/traffix_sdc', archived['reason'])
        self.assertIn('unmonitored vendor(s) not evaluated: isc, debian', archived['reason'])
        # A second CSAF document mentioning only an unmonitored vendor does not block auto-filing.
        rh_provider = self.add_provider('https://redhat.test/feed/', name='Red Hat')
        rh_doc = csaf_document(tracking_id='RHSA-2023:9999', cve='CVE-2023-4236', known_affected=('RHEL',))
        rh_doc['product_tree'] = {'branches': [
            {'category': 'product_name', 'name': 'RHEL',
             'product': {'name': 'RHEL', 'product_id': 'rhel',
                         'product_identification_helper': {'cpe': 'cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*'}}},
        ]}
        app.ingest_csaf_document(rh_doc, rh_provider, 'https://redhat.test/feed/rhsa.json')
        self.assertEqual(app.advisory_count(state='auto_archived', scope='covered'), 1)
        # Removing coverage reopens it because NVD vendors are no longer unmonitored.
        app.remove_coverage('f5')
        self.assertEqual(app.advisory_count(state='inbox', scope='all'), 1)
        self.assertEqual(app.advisory_count(state='auto_archived', scope='all'), 0)

    def test_sync_csaf_provider_logs_progress_and_reports_totals(self):
        provider = self.add_provider(name='F5')
        changes = changes_csv([
            ('2026-01-02T00:00:00+00:00', 'a.json'),
            ('2026-01-02T00:01:00+00:00', 'b.json'),
        ])
        docs = {
            FEED + 'a.json': csaf_document(tracking_id='K1', cve='CVE-2026-0001'),
            FEED + 'b.json': csaf_document(tracking_id='K2', cve='CVE-2026-0002'),
        }
        events = []
        with patch.object(csaf, 'fetch', self.fake_fetch(changes=changes, documents=docs)), \
                self.assertLogs('fleetcves', level='INFO') as captured:
            result = app.sync_csaf_provider(provider, on_progress=lambda *a: events.append(a))
        self.assertEqual(result, (2, 2, 0))
        self.assertEqual(events, [
            ('csaf', 'F5', 0, None, 0, 0),
            ('csaf', 'F5', 0, 2, 0, 0),
            ('csaf', 'F5', 1, 2, 1, 0),
            ('csaf', 'F5', 2, 2, 2, 0),
        ])
        joined = '\n'.join(captured.output)
        self.assertIn('CSAF F5: discovering index', joined)
        self.assertIn('CSAF F5: 2/2 document(s) due', joined)
        self.assertIn('CSAF F5: 2/2 fetched (2 new or updated, 0 failed)', joined)
        self.assertIn('CSAF F5 sync complete (2 fetched, 2 new or updated, 0 failed)', joined)

    def test_merged_f5_csaf_vers_ranges_auto_file_against_deployed_rule(self):
        provider = self.add_provider(name='F5')
        app.add_coverage('f5')
        nvd_third_party = {
            'id': 'CVE-2020-2756',
            'lastModified': '2026-01-02T00:00:00.000Z',
            'published': '2020-04-15T14:15:12.000Z',
            'descriptions': [{'lang': 'en', 'value': 'Third-party library vuln'}],
            'metrics': {'cvssMetricV31': [{'cvssData': {'baseSeverity': 'MEDIUM'}}]},
            'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': [
                {'vulnerable': True, 'criteria': 'cpe:2.3:a:oracle:jdk:11.0.6:*:*:*:*:*:*:*'},
            ]}]}],
        }
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_third_party}], 'totalResults': 1}):
            app.sync_advisories()
        f5_doc = csaf_document(tracking_id='K000134793', cve='CVE-2020-2756', known_affected=('aff-171', 'aff-175'))
        f5_doc['product_tree'] = {'branches': [
            {'category': 'product_name', 'name': 'BIG-IP (all modules)', 'branches': [
                {'category': 'product_family', 'name': '17.x', 'branches': [
                    {'category': 'product_version_range', 'name': 'vers:generic/>=17.0.0|<=17.1.3',
                     'product': {'name': 'BIG-IP 17.0.0 - 17.1.3', 'product_id': 'aff-171',
                                 'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*'}}},
                    {'category': 'product_version', 'name': '17.1.3.5',
                     'product': {'name': 'BIG-IP 17.1.3.5', 'product_id': 'fix-171',
                                 'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*'}}},
                    {'category': 'product_version_range', 'name': 'vers:generic/>=17.5.0|<=17.5.1',
                     'product': {'name': 'BIG-IP 17.5.0 - 17.5.1', 'product_id': 'aff-175',
                                 'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*'}}},
                    {'category': 'product_version', 'name': '17.5.1.9',
                     'product': {'name': 'BIG-IP 17.5.1.9', 'product_id': 'fix-175',
                                 'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*'}}},
                ]},
            ]},
        ]}
        f5_doc['vulnerabilities'][0]['product_status'] = {
            'known_affected': ['aff-171', 'aff-175'],
            'fixed': ['fix-171', 'fix-175'],
        }
        app.ingest_csaf_document(f5_doc, provider, FEED + 'K000134793.json')
        # Deployed 17.1.3.4 is still vulnerable -> stays in Inbox.
        rule_id = app.add_rule('deployed', 'f5', 'big-ip', minimum_version='17.1.3.4, 17.5.1.9', name='BIG-IP')
        self.assertEqual(app.advisory_count(state='inbox', scope='covered'), 1)
        # Upgrading deployed rule to 17.1.3.5, 17.5.1.9 auto-files the advisory.
        app.update_rule(rule_id, 'deployed', 'f5', 'big-ip', '', '17.1.3.5, 17.5.1.9', '', 'BIG-IP')
        self.assertEqual(app.advisory_count(state='inbox', scope='covered'), 0)
        self.assertEqual(app.advisory_count(state='auto_archived', scope='covered'), 1)
        archived = app.advisories(state='auto_archived', scope='covered')[0]
        self.assertIn('fixed in 17.1.3.5', archived['reason'])
        self.assertIn('fixed in 17.5.1.9', archived['reason'])
        self.assertIn('unmonitored vendor(s) not evaluated: oracle', archived['reason'])

    def test_csaf_details_and_impacts_by_cve_expose_vendor_impact_and_skip_superseded(self):
        provider = self.add_provider(name='F5')
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve('CVE-2022-3996')}], 'totalResults': 1}):
            app.sync_advisories()
        doc = csaf_document(tracking_id='K000130024', cve='CVE-2022-3996')
        doc['document']['notes'].append({'category': 'general', 'title': 'Impact', 'text': 'There is no impact.'})
        doc['vulnerabilities'][0]['threats'] = [{'category': 'impact', 'details': 'There is no impact.', 'product_ids': ['widget-pro']}]
        doc['vulnerabilities'][0]['remediations'] = [{'category': 'workaround', 'details': 'Disable feature X.'}]
        app.ingest_csaf_document(doc, provider, FEED + 'K000130024.json')
        details = app.csaf_details('CVE-2022-3996')
        self.assertEqual(details[0]['impact'], 'There is no impact.')
        self.assertEqual(details[0]['threats'][0]['details'], 'There is no impact.')
        self.assertEqual(details[0]['remediations'][0]['details'], 'Disable feature X.')
        self.assertEqual(details[0]['product_status']['known_affected']['sample'], ['Widget Pro'])
        impacts = app.csaf_impacts_by_cve(['CVE-2022-3996'])
        self.assertEqual(impacts['CVE-2022-3996'][0]['impact'], 'There is no impact.')
        with app.database() as db:
            db.execute("UPDATE csaf_documents SET status='superseded' WHERE tracking_id='K000130024'")
        self.assertEqual(app.csaf_impacts_by_cve(['CVE-2022-3996']), {})

    def test_csaf_details_sorts_affected_before_newer_not_affected_and_exposes_scores_and_severity(self):
        provider = self.add_provider(name='F5')
        with patch.object(app, 'request', return_value={'vulnerabilities': [{'cve': nvd_cve('CVE-2026-126714')}], 'totalResults': 1}):
            app.sync_advisories()
        doc_affected = {
            'document': {
                'tracking': {'id': 'K000164320', 'status': 'final', 'current_release_date': '2026-11-20T08:47:53Z'},
                'title': 'PHP vulnerability CVE-2026-126714',
                'publisher': {'name': 'F5, Inc.'},
                'references': [{'url': 'https://my.f5.com/manage/s/article/K000164320'}],
            },
            'product_tree': {'full_product_names': [{
                'product_id': 'BIP', 'name': 'BIG-IP 17.5.0 - 17.5.1',
                'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:big-ip:*:*:*:*:*:*:*:*'},
            }]},
            'vulnerabilities': [{
                'cve': 'CVE-2026-126714',
                'product_status': {'known_affected': ['BIP']},
                'scores': [{
                    'products': ['BIP'],
                    'cvss_v3': {
                        'version': '3.1', 'baseScore': 6.6, 'baseSeverity': 'MEDIUM',
                        'vectorString': 'CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H',
                    },
                }],
            }],
        }
        doc_not_affected = {
            'document': {
                'tracking': {'id': 'K000164314', 'status': 'final', 'current_release_date': '2026-11-20T08:55:58Z'},
                'title': 'Multiple PHP vulnerabilities',
                'publisher': {'name': 'F5, Inc.'},
            },
            'product_tree': {'full_product_names': [{'product_id': 'ALL', 'name': 'BIG-IP All'}]},
            'vulnerabilities': [{
                'cve': 'CVE-2026-126714',
                'product_status': {'known_not_affected': ['ALL']},
            }],
        }
        app.ingest_csaf_document(doc_not_affected, provider, 'https://f5.test/K000164314.json')
        app.ingest_csaf_document(doc_affected, provider, 'https://f5.test/K000164320.json')

        details = app.csaf_details('CVE-2026-126714')
        # Affected K000164320 must come first even though K000164314 has a newer release date.
        self.assertEqual([d['tracking_id'] for d in details], ['K000164320', 'K000164314'])
        self.assertFalse(details[0]['not_affected_only'])
        self.assertTrue(details[1]['not_affected_only'])
        self.assertEqual(details[0]['severity'], 'MEDIUM')
        self.assertIsNone(details[1]['severity'])
        self.assertEqual(details[0]['scores'][0]['base_score'], 6.6)
        self.assertEqual(details[0]['scores'][0]['vector'], 'CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H')

        rows = app.advisories(search='CVE-2026-126714', state='all', scope='all')
        self.assertEqual(rows[0]['csaf_severity'], 'MEDIUM')
        self.assertEqual(rows[0]['csaf_url'], 'https://f5.test/K000164320.json')


class CsafUnitTest(unittest.TestCase):
    def test_fetch_enforces_size_limit_and_retries_incomplete_read(self):
        class FakeResponse:
            def __init__(self, data):
                self._buf = io.BytesIO(data)
            def read(self, n=-1):
                return self._buf.read(n)
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        opener = MagicMock()
        opener.open.side_effect = [http.client.IncompleteRead(b'part'), FakeResponse(b'ok')]
        public_ip = [ipaddress.ip_address('93.184.216.34')]
        with patch.object(csaf, 'build_opener', return_value=opener), \
                patch.object(csaf, '_resolve_host_ips', return_value=public_ip), \
                patch('fleetcves._pace'), patch('time.sleep'):
            self.assertEqual(csaf.fetch('https://csaf.test/doc.json'), b'ok')
        self.assertEqual(opener.open.call_count, 2)

        opener.open.side_effect = [FakeResponse(b'0123456789')]
        with patch.object(csaf, 'build_opener', return_value=opener), \
                patch.object(csaf, '_resolve_host_ips', return_value=public_ip), \
                patch('fleetcves._pace'):
            with self.assertRaisesRegex(ValueError, 'exceeded'):
                csaf.fetch('https://csaf.test/huge.json', max_bytes=5)

    def test_document_severity_prefers_worst_across_vulnerabilities(self):
        doc = {'vulnerabilities': [
            {'scores': [{'cvss_v3': {'version': '3.1', 'baseScore': 9.8, 'baseSeverity': 'CRITICAL'}}]},
            {'scores': [{'cvss_v4': {'version': '4.0', 'baseScore': 2.0, 'baseSeverity': 'LOW'}}]},
        ]}
        self.assertEqual(csaf.document_severity(doc), 'CRITICAL')
        v2_doc = {'vulnerabilities': [{'scores': [{'cvss_v2': {'version': '2.0', 'baseScore': 7.5}}]}]}
        self.assertEqual(csaf.document_severity(v2_doc), 'HIGH')
        per_cve_doc = {
            'product_tree': {'full_product_names': [{'product_id': 'P1', 'name': 'BIG-IP'}]},
            'vulnerabilities': [
                {'cve': 'CVE-2026-0001', 'scores': [{'products': ['P1'], 'cvss_v3': {'version': '3.1', 'baseScore': 6.6, 'baseSeverity': 'MEDIUM', 'vectorString': 'CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H'}}]},
                {'cve': 'CVE-2026-0002', 'scores': [{'products': ['P1'], 'cvss_v3': {'version': '3.1', 'baseScore': 9.8, 'baseSeverity': 'CRITICAL'}}]},
            ],
        }
        self.assertEqual(csaf.document_severity(per_cve_doc, cve_id='CVE-2026-0001'), 'MEDIUM')
        scores = csaf.document_scores(per_cve_doc, cve_id='CVE-2026-0001')
        self.assertEqual(len(scores), 1)
        self.assertEqual(scores[0]['base_score'], 6.6)
        self.assertEqual(scores[0]['products'], ['BIG-IP'])

    def test_cve_ids_extracts_csaf_2_0_id_objects(self):
        doc = {'vulnerabilities': [
            {'cve': ['CVE-2026-0001', {'cve': 'CVE-2026-0002'}],
             'ids': [{'system_name': 'NVD', 'text': 'CVE-2026-0003'}, 'not-a-cve']},
        ]}
        self.assertEqual(csaf.cve_ids(doc), ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003'])

    def test_parsers_handle_headers_sha1_and_malformed_rolie(self):
        sha1 = 'a' * 40
        csv_text = f'path,timestamp,sha1\n"2026/a.json","2026-01-01T00:00:00Z","{sha1}"\n"{sha1}","2026-01-01T00:00:00Z"\n'
        self.assertEqual(csaf.parse_changes_csv(csv_text), [('2026-01-01T00:00:00Z', '2026/a.json')])
        self.assertEqual(csaf.parse_rolie_index('<not xml'), [])
        doc = {'document': {'references': [{'url': 'javascript:alert(1)'}, {'url': 'https://vendor.test/a'}]},
               'vulnerabilities': [{'remediations': [{'category': 'vendor_fix', 'fixedBuild': '2.0', 'url': 'https://vendor.test/fix'}]}]}
        self.assertEqual(csaf.document_references(doc), ['https://vendor.test/a'])
        self.assertEqual(csaf.document_remediations(doc)[0]['fixed_version'], '2.0')

    def test_csaf_notes_threats_impact_remediation_details_and_product_names(self):
        doc = {
            'document': {
                'tracking': {'id': 'K000130024', 'status': 'final', 'version': '1'},
                'title': 'OpenSSL vulnerability CVE-2022-3996',
                'publisher': {'name': 'F5, Inc.'},
                'notes': [
                    {'category': 'summary', 'title': 'Security Advisory Description', 'text': 'X.509 policy lock bug.'},
                    {'category': 'general', 'title': 'Impact', 'text': 'There is no impact; F5 products are not affected.'},
                ],
            },
            'product_tree': {'branches': [
                {'category': 'product_version_range', 'name': 'vers:generic/all',
                 'product': {'name': 'BIG-IP (all modules) All all', 'product_id': '1'}},
                {'category': 'product_version_range', 'name': 'vers:generic/all',
                 'product': {'name': 'F5OS-A All all', 'product_id': '2'}},
            ]},
            'vulnerabilities': [{
                'cve': 'CVE-2022-3996',
                'notes': [
                    # Duplicate of document summary should be deduplicated.
                    {'category': 'description', 'title': 'CVE description', 'text': 'X.509 policy lock bug.'},
                ],
                'threats': [
                    {'category': 'impact', 'details': 'There is no impact; F5 products are not affected.', 'product_ids': ['1', '2']},
                ],
                'product_status': {'known_not_affected': ['1', '2']},
                'remediations': [
                    {'category': 'workaround', 'details': 'Restrict access to management interface.'},
                ],
            }],
        }
        self.assertEqual(csaf.document_impact(doc, cve_id='CVE-2022-3996'), 'There is no impact; F5 products are not affected.')
        notes = csaf.document_notes(doc, cve_id='CVE-2022-3996')
        self.assertEqual([n['title'] for n in notes], ['Security Advisory Description', 'Impact'])
        threats = csaf.document_threats(doc, cve_id='CVE-2022-3996')
        self.assertEqual(threats[0]['products'], ['BIG-IP (all modules) All all', 'F5OS-A All all'])
        status = csaf.document_product_status(doc, cve_id='CVE-2022-3996')
        self.assertEqual(status['known_not_affected'], {'count': 2, 'sample': ['BIG-IP (all modules) All all', 'F5OS-A All all']})
        rems = csaf.document_remediations(doc, cve_id='CVE-2022-3996')
        self.assertEqual(rems[0]['details'], 'Restrict access to management interface.')


if __name__ == '__main__':
    unittest.main()