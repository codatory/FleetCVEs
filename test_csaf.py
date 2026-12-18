"""End-to-end CSAF provider tests using fixture feeds and documents, without live requests."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

import csaf
import fleetcves as app

FEED = 'https://csaf.test/feed/'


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
                    raise HTTPError(url, 404, 'Not Found', {}, None)
                return json.dumps(metadata).encode() if not isinstance(metadata, bytes) else metadata
            if url.endswith('changes.csv'):
                if changes is None:
                    raise HTTPError(url, 404, 'Not Found', {}, None)
                return changes
            if url.endswith('index.txt'):
                if txt is None:
                    raise HTTPError(url, 404, 'Not Found', {}, None)
                return txt
            if url.endswith('index.xml'):
                if rolie is None:
                    raise HTTPError(url, 404, 'Not Found', {}, None)
                return rolie
            for target, payload in (documents or {}).items():
                if url == target:
                    if isinstance(payload, Exception):
                        raise payload
                    return json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
            raise HTTPError(url, 404, 'Not Found', {}, None)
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
            raise HTTPError(url, 404, 'Not Found', {}, None)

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
                raise HTTPError(url, 404, 'Not Found', {}, None)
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
        provider = self.add_provider()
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
        provider = self.add_provider()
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


if __name__ == '__main__':
    unittest.main()