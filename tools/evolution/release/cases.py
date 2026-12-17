"""Only reviewed local functional cases. No implicit permission for new test names."""

from collections import Counter
from pathlib import Path
import re

from collect import require
from release.cargo_build import digest, run

# Exact libtest names, not substring filters or negative guard lists.
LOCAL = {
    'nozdormu-ctrl': '''
policy::tests::allocator_requires_exact_registry_pair_and_sole_parent
policy::tests::parses_cargo_tree_package_lines
policy::tests::rejects_banned_and_disallowed_sys_packages
policy::tests::spdx_expressions_evaluate_correctly
ctrl_and_dns_frames_roundtrip_with_postcard_and_json
ctrl_and_edge_frames_roundtrip_with_postcard_framing
dns_ctrl_models_json_roundtrip
dns_zone_origin_and_gslb_coords_helpers_work
sealed_blob_legacy_json_and_pqc_fields_roundtrip
site_pool_and_cert_models_json_roundtrip
tenant_and_rbac_models_json_roundtrip
upstream_pool_pqc_strict_defaults_and_roundtrips
redb_store::revision_write_tests::failed_revision_write_neither_notifies_nor_survives_reopen
redb_atomic_revisions_and_snapshot_projection
redb_cluster_ca_and_leader_leases
redb_delta_compaction_and_reopen_persistence
redb_dns_crud_cascade_delete_ml_kem_dnssec_and_changelog
redb_lers_storage_adapter_roundtrip
pg_ddl_migrations_are_idempotent_and_complete
pg_ml_kem_1024_envelope_cipher_roundtrip
hub::tests::http01_challenges_prune_expired_entries_on_upsert_and_sweep
embedded_dns_config_validation_behavior
cluster_cert_algorithm_parsing_display_and_serde
''',
    'nozdormu-edge': '''
policy::tests::allocator_requires_exact_registry_pair_and_sole_parent
policy::tests::spdx_expressions_evaluate_correctly
key::tests::primary_and_variance_keys_are_deterministic_and_normalized
key::tests::vary_index_respects_bounded_capacity
l1_s3fifo::tests::p2c_shard_eviction_and_read_lock_concurrency
l1_s3fifo::tests::s3fifo_scan_resistance_and_ghost_promotion
lock::tests::dangling_write_permit_self_heals_waiting_readers
lock::tests::header_ready_watch_and_cursor_isolated_streaming
meta::tests::byte_range_parsing_and_chunk_mapping
meta::tests::cache_control_and_tags_parse_cleanly
predictor::tests::predictor_marks_expires_and_bounds_memory
purge::tests::prefetch_queue_deduplicates_concurrent_urls
purge::tests::watermarks_support_delete_and_expire_across_all_scopes
checkpoint_reopens_all_64_mib_after_l1_eviction
concurrent_singleflight_dangling_and_prefetch_engine
l1_to_l2_promotion_checkpoint_flush_and_reopen
swr_and_sie_windows_are_half_open_and_do_not_stack
two_phase_vary_and_304_in_place_revival
legacy_unknown_exit_and_number_reuse_never_reassign_existing_traffic
quinn_public_factory_and_rotated_ids_follow_owner_across_migration_and_reorder
readiness_and_rollback_only_change_new_admissions
compression::tests::compresses_gzip_and_brotli_and_skips_excluded_responses
pipeline::tests::alt_svc_injected_only_on_h1_h2_https_and_preserves_existing
encoding::tests::mutates_header_only_when_present
encoding::tests::normalizes_accept_encoding_with_priority_and_qvalues
table::tests::arcswap_table_reloads_atomically
circuit_breaker::tests::transitions_closed_open_half_open_closed
lb::tests::ketama_is_deterministic_and_skips_unhealthy
lb::tests::p2c_ewma_prefers_lower_latency_endpoint
cluster_toml_config_parses_and_validates_for_check_mode
''',
    'nozdormu-dns': '''
policy::tests::allocator_requires_exact_registry_pair_and_sole_parent
policy::tests::parses_cargo_tree_package_lines
policy::tests::rejects_banned_geoip_dns_and_disallowed_sys_packages
policy::tests::spdx_expressions_evaluate_correctly
applier_delta_continuity_and_cold_disk_restore
full_chain_ds_ksk_dnskey_zsk_rrsig_and_canonical_sorting
key_tag_and_ds_sha256_verification
nodata_white_lie_nsec_synthesis_and_verification
nxdomain_white_lie_nsec_with_wildcard_proof_and_boundary_cases
sharded_rrsig_cache_hits_misses_slot_windows_key_tag_isolation_and_eviction
wildcard_labels_rfc4034_and_wire_roundtrip
zone_bounded_nsec_neighbors_and_wraparound
mmdb::tests::decodes_all_four_pointer_tiers
mmdb::tests::decodes_all_mmdb_data_types_including_booleans_and_extended
geo_engine_partial_overlay_and_concurrent_arcswap_reload
geo_lookup_ref_zero_copy_matches_owned_lookup_with_overrides
haversine_distance_accuracy_and_antipodal_stability
mmdb_builder_and_reader_roundtrip_24_28_32_bits
radix_override_trie_lpm_dual_stack_and_v4_mapped
acme_challenge_overlay_and_expiration
ecs_geo_asn_distance_load_and_scope_writeback
full_dnssec_verification_chain_and_rfc_semantics
ipv4_only_pool_returns_nodata_for_aaaa_without_backup_or_fail_open
zone_apex_alias_flattening_and_dynamic_https_synthesis
all_record_types_roundtrip_with_compression
canonical_rdata_lowercases_embedded_names_and_uncompresses
dns_name_validation_and_helpers
dns_name_white_lie_zero_octets_and_rfc4034_canonical_order
edns_extended_rcode_badvers_roundtrip
encode_message_truncation_policy
header_flags_and_length_roundtrip
nsec_type_bitmap_rfc4034_vector_and_validation
record_class_and_record_type_helpers
tcp_framing_half_packet_and_coalesced_sticky_packets
''',
    'zephrys': '''
step1_tests::arena_zero_copy_on_unchanged_transform
step1_tests::memory_fs_lexicographical_glob
step1_tests::collections_extract_exceptions_and_counts
step1_tests::macro_expansion_supports_args_tx_and_unset
pingora_ext::tests::h2_authority_supplies_missing_host
''',
    'dredge': '''
literal_som_and_singlematch
mixed_som_and_end_of_data
repeated_fields_empty_and_absent_groups_and_termination
aligned_slab_zero_copy_and_crc_verification
char_reach_algebra_and_byte_classes
packed_pair_matches_scalar_reference_across_alignments
''',
    'lers': '''
a_failed_deploy_hook_keeps_the_new_certificate
certificates_lacking_a_requested_subject_are_renewed_at_once
certificates_unknown_to_the_ca_are_renewed_without_replaces
due_certificates_are_renewed_with_replaces
failures_back_off_and_follow_the_ca_retry_after
invalid_windows_and_ignored_ari_fall_back_to_the_threshold
issues_a_missing_certificate_then_waits_for_the_ari_window
lead_times_not_shorter_than_the_lifetime_give_way_to_the_percentage
merkle_tree_certificates::failed_downloads_back_off
merkle_tree_certificates::landmark_relative_certificates_are_downloaded_once_the_ca_has_them
merkle_tree_certificates::nothing_is_downloaded_for_expired_certificates_or_plain_chains
renewal_clock_expiry_skips_old_ari_and_repeated_deployment
renewal_clock_preserves_retry_after_and_deploys_once
base64url::tests::round_trips_without_padding
ari_cert_id_matches_rfc9773_example
''',
}
EARLY = {
    ('nozdormu-ctrl-store/test/pg_store_tests', 'pg_live_crud_revisions_leases_concurrency_and_listen_notify'):
        'crates/nozdormu-ctrl-store/tests/pg_store_tests.rs:440',
    ('zephrys-injection/lib/zephrys_injection', 'tests::upstream_libinjection_test_files_parity'):
        'crates/zephrys-injection/src/lib.rs:47',
    ('zephrys-testing/lib/zephrys_testing', 'tests::owasp_crs_v4_25_2_full_ftw_regression'):
        'crates/zephrys-testing/src/lib.rs:190',
}


def listing(text):
    lines = text.splitlines()
    require(lines and re.fullmatch(r'\d+ tests?, 0 benchmarks', lines[-1]))
    names = []
    for line in lines[:-1]:
        if line:
            require(re.fullmatch(r'[\w:]+: test', line))
            names.append(line[:-6])
    require(len(set(names)) == len(names) == int(lines[-1].split()[0]))
    return names


def harness(output, name):
    # Only retain libtest's exact case/status and numeric summary; never stdout from the case.
    lines = output.decode(errors='replace').splitlines()
    result = [s for s in lines if s in (f'test {name} ... ok', f'test {name} ... FAILED')]
    summaries = [s.split('; finished in')[0] for s in lines if s.startswith('test result: ')]
    return [s for s in result + summaries if re.fullmatch(r'[\w: ;.]+', s)]


def selected(repo, target, name):
    return (target, name) not in EARLY and name in LOCAL[repo].split() and 'challenger' not in target


def execute(work, repo, target, artifact):
    exe = artifact['exe']
    path = work / 'targets' / repo / Path(exe).relative_to('/target')
    require(path.resolve() == path and digest(path) == artifact['sha256'])
    for label, args in [('list', []), ('ignored', ['--ignored'])]:
        record, out = run(work, repo, [exe, '--list', *args], timeout=30)
        artifact[label] = record
        if record['exit'] != 0:
            return
        text = out.decode()
        listing(text)
        record['stdout'] = text
    ignored = set(listing(artifact['ignored']['stdout']))
    runs = artifact['runs'] = {}
    for name in listing(artifact['list']['stdout']):
        if name not in ignored and selected(repo, target, name):
            record, out = run(work, repo, [exe, '--exact', name, '--test-threads=1'], timeout=90)
            runs[name] = dict(record, harness=harness(out, name))
    require(digest(path) == artifact['sha256'])


def classify(repo, target, artifact):
    exe = artifact['exe']
    for key, flags in [('list', []), ('ignored', ['--ignored'])]:
        item = artifact[key]
        require(item['argv'] == [exe, '--list', *flags])
        require(item['exit'] is None or type(item['exit']) is int)
        if item['exit'] != 0:
            require(not artifact.get('runs'))
            return None
    names = listing(artifact['list']['stdout'])
    ignored = set(listing(artifact['ignored']['stdout']))
    runs = artifact['runs']
    require(ignored <= set(names) and runs.keys() <= set(names) - ignored)
    counts = Counter()
    cases = {}
    for name in names:
        if name in ignored:
            state = 'ignored'
        elif (target, name) in EARLY:
            require(name not in runs)
            state = 'conditional_return'
        elif not selected(repo, target, name):
            require(name not in runs)
            state = 'filtered'
        elif name not in runs:
            state = 'not_started'
        else:
            record = runs[name]
            require(record['argv'] == [exe, '--exact', name, '--test-threads=1'])
            code = record['exit']
            require(code is None or type(code) is int)
            if code is None:
                state = 'timeout'
            elif code != 0:
                state = 'failed'
            else:
                require(type(code) is int and record['harness'] == [f'test {name} ... ok',
                        'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; '
                        f'{len(names)-1} filtered out'])
                state = 'passed'
        counts[state] += 1
        cases[name] = state
    return cases, counts
