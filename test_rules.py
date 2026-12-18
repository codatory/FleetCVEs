"""Focused behavioral checks for conservative advisory rules."""

import unittest

from rules import _csaf_affected_products, _version, evaluate, evaluate_csaf, match_status, uncovered_products


def cpe(product='widget', version='1.4', vendor='acme'):
    return f'cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*'


def advisory(*entries, operator='OR', negate=False, children=None):
    node = {'operator': operator, 'negate': negate, 'cpeMatch': list(entries)}
    if children is not None:
        node['children'] = children
    return {'configurations': [{'nodes': [node]}]}


def match(criteria, **bounds):
    return {'vulnerable': True, 'criteria': criteria, **bounds}


def rule(identifier, kind='exclude', **fields):
    return {'id': identifier, 'kind': kind, 'vendor': 'acme', 'product': 'widget',
            'enabled': True, **fields}


class EvaluateTest(unittest.TestCase):
    def test_exclusion_parses_cpe_and_covers_all_products(self):
        cve = advisory(match(cpe()), match(cpe(r'widget\:pro')))
        rules = [rule(8, product='widget'), rule(9, product='widget:pro', reason='Retired')]
        ids, reason = evaluate(cve, rules)
        self.assertEqual(ids, [8, 9])
        self.assertIn('#8', reason)
        self.assertIn('#9', reason)
        self.assertIn('Retired', reason)

    def test_uncovered_or_alternative_stays_inbox(self):
        self.assertIsNone(evaluate(advisory(match(cpe()), match(cpe('other'))), [rule(1)]))
        nested = advisory(match(cpe()), children=[{'operator': 'OR', 'cpeMatch': [match(cpe('other'))]}])
        self.assertIsNone(evaluate(nested, [rule(1)]))

    def test_baseline_covers_only_numeric_versions_below_branch_floor(self):
        baseline = rule(3, 'baseline', branch='1.2', minimum_version='1.2.5')
        explanation = evaluate(advisory(match(cpe(version='1.2.4'))), [baseline])
        self.assertEqual(explanation[0], [3])
        self.assertIn('baseline', explanation[1])
        self.assertIn('1.2.4', explanation[1])
        self.assertIsNone(evaluate(advisory(match(cpe(version='1.2.5'))), [baseline]))
        self.assertIsNone(evaluate(advisory(match(cpe(version='1.2.4-rc1'))), [baseline]))

    def test_baseline_ranges_need_a_safe_branch_and_upper_boundary(self):
        baseline = rule(4, 'baseline', branch='17.6', minimum_version='17.6.6')
        covered = advisory(match(cpe(version='*'), versionStartIncluding='17.6.0', versionEndExcluding='17.6.4'))
        ids, reason = evaluate(covered, [baseline])
        self.assertEqual(ids, [4])
        self.assertIn('rule #4 baseline', reason)
        self.assertIn('<17.6.4', reason)
        self.assertIn('17.6.6', reason)
        self.assertIsNone(evaluate(advisory(match(cpe(version='*'), versionEndExcluding='17.6.4')), [baseline]))
        self.assertIsNone(evaluate(advisory(match(cpe(version='*'), versionEndIncluding='17.6.6')), [baseline]))
        self.assertIsNone(evaluate(advisory(match(cpe(version='*'), versionEndIncluding='18.0')), [baseline]))
        self.assertIsNone(evaluate(advisory(match(cpe(version='*'), versionStartIncluding='17.5.0', versionEndIncluding='17.6.4')), [baseline]))

    def test_older_cutoff_covers_cross_branch_and_upper_only_ranges(self):
        older = rule(5, 'exclude', minimum_version='17.1.3', reason='Older releases retired')
        cases = [
            match(cpe(version='*'), versionStartIncluding='13.1.0', versionEndIncluding='17.1.2'),
            match(cpe(version='*'), versionEndExcluding='17.1.3'),
            match(cpe(version='11.6.0')),
        ]
        for affected in cases:
            result = evaluate(advisory(affected), [older])
            self.assertEqual(result[0], [5])
            self.assertIn('versions below 17.1.3 not deployed', result[1])
        for affected in (match(cpe(version='17.1.3')),
                         match(cpe(version='*'), versionEndIncluding='17.1.3'),
                         match(cpe(version='*'), versionEndExcluding='17.1.3-hotfix'),
                         match(cpe(version='*'), versionStartIncluding='18.0', versionEndExcluding='17.1.3')):
            self.assertIsNone(evaluate(advisory(affected), [older]))
        self.assertIsNone(evaluate(advisory(cases[0], match(cpe('other'))), [older]))

    def test_disabled_negated_or_unsupported_configurations_stay_inbox(self):
        self.assertIsNone(evaluate(advisory(match(cpe())), [rule(1, enabled=False)]))
        for cve in (advisory(match(cpe()), negate=True),
                     advisory(match(cpe()), children=[{'operator': 'OR', 'negate': True, 'cpeMatch': [match(cpe())]}]),
                     {'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': [
                         {'vulnerable': False, 'criteria': cpe()}]}]}]},
                     {'configurations': [{'nodes': [{'operator': 'OR', 'cpeMatch': [
                         {'vulnerable': True, 'criteria': 'not-a-cpe'}]}]}]}):
            self.assertIsNone(evaluate(cve, [rule(1)]))

    def test_missing_configuration_is_not_assumed_safe(self):
        self.assertIsNone(evaluate({}, [rule(1)]))

    def test_unrepresentable_versions_stay_inbox_instead_of_crashing(self):
        huge = '9' * 5000
        self.assertIsNone(_version(huge))
        self.assertIsNone(evaluate(advisory(match(cpe(version=huge))),
                                   [rule(5, 'exclude', minimum_version='17.1.3', reason='Older releases retired')]))
        self.assertIsNone(evaluate(advisory(match(cpe(version=huge))),
                                   [rule(3, 'baseline', branch='17.6', minimum_version='17.6.6')]))

    def test_unbounded_range_with_concrete_cpe_version_stays_inbox(self):
        unbounded = advisory(match(cpe(version='17.6.0'), versionStartIncluding='17.6.0'))
        baseline = rule(1, 'baseline', branch='17.6', minimum_version='17.6.6')
        older = rule(2, 'exclude', minimum_version='17.6.6', reason='Older retired')
        self.assertIsNone(evaluate(unbounded, [baseline]))
        self.assertIsNone(evaluate(unbounded, [older]))

    def test_non_wildcard_cpe_update_field_stays_inbox_for_version_rules(self):
        with_update = advisory(match('cpe:2.3:a:acme:widget:17.6:sp9:*:*:*:*:*:*'))
        baseline = rule(1, 'baseline', branch='17.6', minimum_version='17.6.6')
        older = rule(2, 'exclude', minimum_version='17.6.6', reason='Older retired')
        deployed = rule(3, 'deployed', minimum_version='17.6.6')
        self.assertIsNone(evaluate(with_update, [baseline]))
        self.assertIsNone(evaluate(with_update, [older]))
        self.assertIsNone(evaluate(with_update, [deployed]))
        # Same-prefix update (17.1.3:hf2 vs deployed 17.1.3.1 or 17.1.3) also stays conservative.
        same_base = advisory(match('cpe:2.3:a:acme:widget:17.1.3:hf2:*:*:*:*:*:*'))
        self.assertIsNone(evaluate(same_base, [rule(4, 'deployed', minimum_version='17.1.3.1')]))
        self.assertIsNone(evaluate(same_base, [rule(5, 'deployed', minimum_version='17.1.3')]))
        # Disjoint base version with hotfix qualifier (e.g. 11.1.0:hf2 vs 17.1.3.1) IS covered.
        older_hf = advisory(match('cpe:2.3:a:acme:widget:11.1.0:hf2:*:*:*:*:*:*'))
        res = evaluate(older_hf, [rule(6, 'deployed', minimum_version='17.1.3.1')])
        self.assertIsNotNone(res)
        self.assertEqual(res[0], [6])
        self.assertIn('11.1.0 (hf2)', res[1])
        self.assertEqual(evaluate(older_hf, [rule(7, 'exclude', minimum_version='17.1.3')])[0], [7])
        self.assertEqual(evaluate(older_hf, [rule(8, 'baseline', branch='11.1', minimum_version='11.1.1')])[0], [8])

    def test_advisory_version_trailing_dot_and_double_dot_lower_bound(self):
        deployed = rule(10, 'deployed', minimum_version='17.1.3.1')
        # Single stray trailing dot in NVD upper/lower/exact version (e.g. CVE-2020-5878: '15.0.1.1.').
        trailing_dot = advisory(match(cpe(version='*'), versionStartIncluding='15.0.0', versionEndIncluding='15.0.1.1.'))
        self.assertEqual(evaluate(trailing_dot, [deployed])[0], [10])
        self.assertEqual(evaluate(trailing_dot, [rule(11, 'exclude', minimum_version='16.0.0')])[0], [11])
        self.assertIsNone(evaluate(trailing_dot, [rule(12, 'deployed', minimum_version='15.0.1.1')]))
        # Double trailing dots stay rejected.
        self.assertIsNone(evaluate(advisory(match(cpe(version='*'), versionStartIncluding='15.0.0', versionEndIncluding='15.0.1.1..')), [deployed]))
        # Single double-dot typo in lower bound (e.g. CVE-2021-23028: '13.1..3.5' .. '13.1.3.6'):
        # widened conservatively to >= 13.1, so 17.1.3.1 and 12.0.0 are excluded while 13.1.0..13.1.3.6 stay Inbox.
        double_dot = advisory(match(cpe(version='*'), versionStartIncluding='13.1..3.5', versionEndIncluding='13.1.3.6'))
        self.assertEqual(evaluate(double_dot, [deployed])[0], [10])
        self.assertEqual(evaluate(double_dot, [rule(13, 'deployed', minimum_version='12.0.0')])[0], [13])
        self.assertEqual(evaluate(double_dot, [rule(14, 'baseline', branch='13.1', minimum_version='13.1.4')])[0], [14])
        for inside in ('13.1', '13.1.0', '13.1.2', '13.1.3.5', '13.1.3.6'):
            self.assertIsNone(evaluate(double_dot, [rule(15, 'deployed', minimum_version=inside)]))
        # Double-dot in upper bound or inverted lower bound stays in Inbox.
        self.assertIsNone(evaluate(advisory(match(cpe(version='*'), versionStartIncluding='13.1.0', versionEndIncluding='13.1..3.6')), [deployed]))
        self.assertIsNone(evaluate(advisory(match(cpe(version='*'), versionStartIncluding='18.1..0', versionEndIncluding='17.1.3')), [deployed]))

    def test_hyphenated_versions_widen_to_minor_train_and_reject_ranges(self):
        deployed = rule(20, 'deployed', minimum_version='17.1.3.1')
        # F5 EHF build bound (CVE-2020-5913): 14.1.0 .. <14.1.2-0.89.37 -> widened to [14.1.0, 14.2).
        ehf_range = advisory(match(cpe(version='*'), versionStartIncluding='14.1.0', versionEndExcluding='14.1.2-0.89.37'))
        self.assertEqual(evaluate(ehf_range, [deployed])[0], [20])
        self.assertEqual(evaluate(ehf_range, [rule(21, 'deployed', minimum_version='14.2.0')])[0], [21])
        self.assertEqual(evaluate(ehf_range, [rule(22, 'deployed', minimum_version='14.0.9')])[0], [22])
        self.assertEqual(evaluate(ehf_range, [rule(23, 'exclude', minimum_version='14.2.0')])[0], [23])
        for same_minor in ('14.1.0', '14.1.2', '14.1.9'):
            self.assertIsNone(evaluate(ehf_range, [rule(24, 'deployed', minimum_version=same_minor)]))
        # Suffix-tagged ENG hotfix ranges and exact versions (CVE-2019-6675, CVE-2025-22846).
        eng_range = advisory(match(cpe(version='*'), versionStartIncluding='15.1.0', versionEndExcluding='15.1.10.6.0.11.6-ENG'))
        self.assertEqual(evaluate(eng_range, [deployed])[0], [20])
        self.assertIsNone(evaluate(eng_range, [rule(25, 'deployed', minimum_version='15.1.10.7')]))
        eng_exact = advisory(
            match(cpe(version='14.1.0.3.0.79.6-eng_hotfix')),
            match(cpe(version='*'), versionStartIncluding='15.0.1.0.33.11-eng_hotfix', versionEndIncluding='15.0.1.0.48.11-eng_hotfix'),
        )
        self.assertEqual(evaluate(eng_exact, [deployed])[0], [20])
        self.assertIsNone(evaluate(eng_exact, [rule(26, 'deployed', minimum_version='14.1.9')]))
        self.assertIsNone(evaluate(eng_exact, [rule(27, 'deployed', minimum_version='15.0.9')]))
        # Range-like hyphenated strings (right side >= base) and inverted hyphenated ranges stay in Inbox.
        for suspicious in (
            advisory(match(cpe(version='14.1.0-18.0.0'))),
            advisory(match(cpe(version='14.1.0-v18.0'))),
            advisory(match(cpe(version='14.1.0-14.2.0'))),
            advisory(match(cpe(version='14-18'))),
            advisory(match(cpe(version='*'), versionStartIncluding='14.1.5-eng', versionEndIncluding='14.1.0')),
        ):
            self.assertIsNone(evaluate(suspicious, [deployed]))

    def test_deeply_nested_configurations_stay_inbox_without_recursion_error(self):
        node = {'operator': 'OR', 'cpeMatch': [match(cpe())]}
        for _ in range(120):
            node = {'operator': 'OR', 'children': [node]}
        self.assertIsNone(evaluate({'configurations': [{'nodes': [node]}]}, [rule(1)]))

    def test_monitored_vendors_ignore_unmonitored_vendors_when_rule_matches(self):
        mixed = advisory(
            match(cpe(vendor='f5', product='nginx_plus')),
            match(cpe(vendor='redhat', product='enterprise_linux')),
        )
        f5_rule = rule(7, vendor='f5', product='nginx_plus', reason='Not used')
        # Without monitored vendors, the uncovered redhat CPE blocks auto-filing.
        self.assertIsNone(evaluate(mixed, [f5_rule]))
        # With only f5 monitored, all monitored matches are covered so it auto-files.
        result = evaluate(mixed, [f5_rule], monitored_vendors={'f5'})
        self.assertIsNotNone(result)
        self.assertEqual(result[0], [7])
        self.assertIn('unmonitored vendor(s) not evaluated: redhat', result[1])
        # Unmonitored-only advisories must NEVER auto-file without a matching rule.
        redhat_only = advisory(match(cpe(vendor='redhat', product='enterprise_linux')))
        self.assertIsNone(evaluate(redhat_only, [f5_rule], monitored_vendors={'f5'}))
        # An uncovered product on a monitored vendor still blocks auto-filing.
        partial_f5 = advisory(
            match(cpe(vendor='f5', product='nginx_plus')),
            match(cpe(vendor='f5', product='big-ip_ltm')),
            match(cpe(vendor='redhat', product='enterprise_linux')),
        )
        self.assertIsNone(evaluate(partial_f5, [f5_rule], monitored_vendors={'f5'}))

    def test_match_status_and_uncovered_products_mirror_evaluate(self):
        covered_m = match(cpe(vendor='f5', product='nginx_plus'))
        uncovered_m = match(cpe(vendor='f5', product='big-ip_ltm'))
        other_m = match(cpe(vendor='redhat', product='enterprise_linux'))
        ctx_m = {'vulnerable': False, 'criteria': cpe(vendor='f5', product='platform')}
        f5_rule = rule(7, vendor='f5', product='nginx_plus', reason='Not used')
        self.assertEqual(match_status(covered_m, [f5_rule], {'f5'}), ('covered', 7))
        self.assertEqual(match_status(uncovered_m, [f5_rule], {'f5'}), ('uncovered', None))
        self.assertEqual(match_status(other_m, [f5_rule], {'f5'}), ('unmonitored', None))
        self.assertEqual(match_status(ctx_m, [f5_rule], {'f5'}), ('context', None))
        cve = advisory(covered_m, uncovered_m, other_m, ctx_m)
        self.assertEqual(uncovered_products(cve, [f5_rule], {'f5'}), ['f5/big-ip_ltm'])
        self.assertEqual(uncovered_products(cve, [f5_rule]), ['f5/big-ip_ltm', 'redhat/enterprise_linux'])
        self.assertIsNone(uncovered_products(advisory(covered_m, negate=True), [f5_rule], {'f5'}))

    def test_deployed_version_rule_covers_multi_branch_rollups_and_stays_conservative(self):
        deployed_rule = rule(
            10, 'deployed', vendor='f5',
            product='big-ip_local_traffic_manager\nbig-ip_global_traffic_manager',
            minimum_version='17.1.3.1',
        )
        # Multi-branch F5 rollup where 17.1.3.1 is outside every affected range.
        patched_rollup = advisory(
            match(cpe(vendor='f5', product='big-ip_local_traffic_manager', version='*'), versionStartIncluding='16.1.0', versionEndIncluding='16.1.6'),
            match(cpe(vendor='f5', product='big-ip_local_traffic_manager', version='*'), versionStartIncluding='17.1.0', versionEndIncluding='17.1.3'),
            match(cpe(vendor='f5', product='big-ip_local_traffic_manager', version='*'), versionStartIncluding='17.5.0', versionEndIncluding='17.5.1'),
            match(cpe(vendor='f5', product='big-ip_global_traffic_manager', version='21.0.0')),
        )
        result = evaluate(patched_rollup, [deployed_rule])
        self.assertIsNotNone(result)
        self.assertEqual(result[0], [10])
        self.assertIn('deployed version(s) 17.1.3.1', result[1])
        # If 17.1.3.1 IS inside any range, or range is unbounded/wildcard/non-numeric, stay in Inbox.
        for vulnerable in (
            advisory(match(cpe(vendor='f5', product='big-ip_local_traffic_manager', version='*'), versionStartIncluding='17.1.0', versionEndIncluding='17.1.3.1')),
            advisory(match(cpe(vendor='f5', product='big-ip_local_traffic_manager', version='*'), versionEndIncluding='17.1.3.1')),
            advisory(match(cpe(vendor='f5', product='big-ip_local_traffic_manager', version='*'), versionStartIncluding='17.1.0')),
            advisory(match(cpe(vendor='f5', product='big-ip_local_traffic_manager', version='*'))),
            advisory(match(cpe(vendor='f5', product='big-ip_local_traffic_manager', version='r34'))),
        ):
            self.assertIsNone(evaluate(vulnerable, [deployed_rule]))
        # Multiple deployed versions: stays in Inbox if EITHER version is affected.
        two_trains = rule(11, 'deployed', vendor='f5', product='big-ip_local_traffic_manager', minimum_version='17.1.3.1, 17.5.1')
        self.assertIsNone(evaluate(patched_rollup, [two_trains]))

    def test_glob_product_patterns_match_family_and_reject_bare_wildcard(self):
        glob_rule = rule(12, 'exclude', vendor='f5', product='nginx*\nnjs', reason='Not used')
        cve = advisory(
            match(cpe(vendor='f5', product='nginx_plus')),
            match(cpe(vendor='f5', product='nginx_ingress_controller')),
            match(cpe(vendor='f5', product='njs')),
        )
        self.assertEqual(evaluate(cve, [glob_rule])[0], [12])
        bare_star = rule(13, 'exclude', vendor='f5', product='*', reason='Too broad')
        self.assertIsNone(evaluate(cve, [bare_star]))


class EvaluateCsafTest(unittest.TestCase):
    def _doc(self, vulnerabilities, product_tree=None):
        if product_tree is None:
            product_tree = {'branches': [
                {'name': 'Widget', 'product': {'name': 'Widget', 'product_id': 'w1',
                    'product_identification_helper': {'cpe': 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*'}}},
                {'name': 'Other', 'product': {'name': 'Other', 'product_id': 'o1',
                    'product_identification_helper': {'cpe': 'cpe:2.3:a:acme:other:1.0:*:*:*:*:*:*:*'}}},
            ]}
        return {'document': {'tracking': {'id': 'ADV-1'}}, 'product_tree': product_tree,
                'vulnerabilities': vulnerabilities}

    def test_multi_vulnerability_remediations_do_not_bleed_across_vulnerabilities(self):
        doc = self._doc([
            {'cve': 'CVE-2026-0001', 'product_status': {'known_affected': ['w1']},
             'remediations': [{'category': 'vendor_fix', 'fixedVersion': '1.2.4', 'product_ids': ['w1']}]},
            {'cve': 'CVE-2026-0002', 'product_status': {'known_affected': ['w1']}},
        ])
        baseline = rule(3, 'baseline', branch='1.2', minimum_version='1.2.5')
        self.assertIsNone(evaluate_csaf(doc, [baseline]))

    def test_unparseable_vendor_fix_taints_product_even_with_another_numeric_fix(self):
        doc = self._doc([{
            'cve': 'CVE-2026-0001',
            'product_status': {'known_affected': ['w1']},
            'remediations': [
                {'category': 'vendor_fix', 'fixedVersion': '1.2.4', 'product_ids': ['w1']},
                {'category': 'vendor_fix', 'fixedVersion': '1.3.0-rc1', 'product_ids': ['w1']},
            ],
        }])
        baseline = rule(3, 'baseline', branch='1.2', minimum_version='1.2.5')
        self.assertIsNone(evaluate_csaf(doc, [baseline]))

    def test_missing_remediation_category_is_not_treated_as_vendor_fix(self):
        doc = self._doc([{
            'cve': 'CVE-2026-0001',
            'product_status': {'known_affected': ['w1']},
            'remediations': [{'fixedVersion': '1.2.4', 'product_ids': ['w1']}],
        }])
        baseline = rule(3, 'baseline', branch='1.2', minimum_version='1.2.5')
        self.assertIsNone(evaluate_csaf(doc, [baseline]))

    def test_fixed_build_is_accepted_on_vendor_fix_remediation(self):
        doc = self._doc([{
            'cve': 'CVE-2026-0001',
            'product_status': {'known_affected': ['w1']},
            'remediations': [{'category': 'vendor_fix', 'fixedBuild': '1.2.4', 'product_ids': ['w1']}],
        }])
        baseline = rule(3, 'baseline', branch='1.2', minimum_version='1.2.5')
        self.assertEqual(evaluate_csaf(doc, [baseline])[0], [3])

    def test_under_investigation_and_missing_status_block_auto_archive(self):
        doc_ui = self._doc([{
            'cve': 'CVE-2026-0001',
            'product_status': {'known_affected': ['w1'], 'under_investigation': ['o1']},
        }])
        self.assertIsNone(evaluate_csaf(doc_ui, [rule(1)]))
        doc_partial = self._doc([
            {'cve': 'CVE-2026-0001', 'product_status': {'known_affected': ['w1']}},
            {'cve': 'CVE-2026-0002'},
        ])
        self.assertIsNone(evaluate_csaf(doc_partial, [rule(1)]))

    def test_product_tree_relationships_and_full_product_names_resolve_component_product(self):
        tree = {
            'branches': [
                {'name': 'AppStream-9', 'product': {'name': 'AppStream-9', 'product_id': 'AppStream-9',
                    'product_identification_helper': {'cpe': 'cpe:/a:redhat:enterprise_linux:9::appstream'}}},
                {'name': 'openssl', 'product': {'name': 'openssl', 'product_id': 'openssl-3.0',
                    'product_identification_helper': {'purl': 'pkg:rpm/redhat/openssl@3.0'}}},
            ],
            'full_product_names': [
                {'name': 'Standalone', 'product_id': 'standalone-1',
                 'product_identification_helper': {'cpe': 'cpe:2.3:a:acme:standalone:1.0:*:*:*:*:*:*:*'}},
            ],
            'relationships': [
                {'product_reference': 'openssl-3.0', 'relates_to_product_reference': 'AppStream-9',
                 'full_product_name': {'product_id': 'AppStream-9:openssl-3.0', 'name': 'openssl on AppStream 9'}},
            ],
        }
        doc = self._doc([
            {'cve': 'CVE-2026-0005', 'product_status': {'known_affected': ['AppStream-9:openssl-3.0', 'standalone-1']}},
        ], product_tree=tree)
        pairs = {(e['vendor'], e['product']) for e in _csaf_affected_products(doc)}
        self.assertEqual(pairs, {('redhat', 'openssl'), ('acme', 'standalone')})
        # Excluding the OS container must NOT auto-archive an openssl vulnerability.
        os_rule = rule(1, vendor='redhat', product='enterprise_linux')
        self.assertIsNone(evaluate_csaf(doc, [os_rule]))

    def test_deeply_nested_csaf_branches_do_not_raise_recursion_error(self):
        branch = {'name': 'Leaf', 'product': {'name': 'Leaf', 'product_id': 'leaf',
                  'product_identification_helper': {'cpe': 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*'}}}
        for _ in range(120):
            branch = {'name': 'Nested', 'branches': [branch]}
        doc = self._doc([{'cve': 'CVE-2026-0006', 'product_status': {'known_affected': ['leaf']}}],
                        product_tree={'branches': [branch]})
        self.assertIsNone(evaluate_csaf(doc, [rule(1)]))

    def test_csaf_monitored_vendors_ignore_unmonitored_but_keep_unidentified_in_inbox(self):
        tree = {'branches': [
            {'name': 'Nginx', 'product': {'name': 'Nginx', 'product_id': 'n1',
                'product_identification_helper': {'cpe': 'cpe:2.3:a:f5:nginx:1.0:*:*:*:*:*:*:*'}}},
            {'name': 'RHEL', 'product': {'name': 'RHEL', 'product_id': 'r1',
                'product_identification_helper': {'cpe': 'cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*'}}},
        ]}
        doc = self._doc([{'cve': 'CVE-2026-0007', 'product_status': {'known_affected': ['n1', 'r1']}}], product_tree=tree)
        f5_rule = rule(1, vendor='f5', product='nginx', reason='Not used')
        self.assertIsNone(evaluate_csaf(doc, [f5_rule]))
        result = evaluate_csaf(doc, [f5_rule], monitored_vendors={'f5'})
        self.assertIsNotNone(result)
        self.assertEqual(result[0], [1])
        self.assertIn('unmonitored vendor(s) not evaluated: redhat', result[1])
        # Unidentified product still blocks auto-filing even with monitored_vendors set.
        unidentified = self._doc(
            [{'cve': 'CVE-2026-0008', 'product_status': {'known_affected': ['n1', 'unknown-id']}}],
            product_tree=tree,
        )
        self.assertIsNone(evaluate_csaf(unidentified, [f5_rule], monitored_vendors={'f5'}))


if __name__ == '__main__':
    unittest.main()
