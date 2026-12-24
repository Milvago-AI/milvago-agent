#!/usr/bin/env bash
# Linux CI, with synthetic fixtures only. Release trust needs a separate signed bundle.
set -euo pipefail
cd "$(dirname "$0")/.."
result=$(mktemp -d)
trap 'rm -f -- "$result/channel" "$result/proxy" "$result/acvp" && rmdir -- "$result"' EXIT

cargo test --locked --lib --features hybrid-channel --color never -- \
  --test-threads=2 --format pretty \
  agent_channel:: hybrid:: signed_documents:: publisher::tests:: extension_update::tests:: \
  shadow::delivery_tests::ack_preserves_metadata_arriving_during_event_delivery \
  shadow::delivery_tests::ack_preserves_completion_extended_during_delivery \
  shadow::delivery_tests::unacknowledged_event_keeps_concurrent_fields_in_place \
  shadow::delivery_tests::completion_receipt_is_limited_to_the_submitted_batch \
  shadow::delivery_tests::concurrent_stale_success_cannot_restore_revoked_authorization \
  | tee "$result/channel"

# Keep the channel-only build and exercise the proxy-enabled build separately.
# Limit peak compiler memory for the combined library. Test concurrency stays at two.
cargo test --locked --lib --jobs 1 --features hybrid-channel,portable-proxy --color never -- \
  --test-threads=2 --format pretty proxy::worker:: \
  | tee "$result/proxy"

# This integration target is empty without hybrid-channel. Require both
# signature verifiers to run on the public ACVP vectors in the proxy build.
cargo test --locked --test acvp_hybrid --jobs 1 --features hybrid-channel,portable-proxy --color never -- \
  --format pretty --exact acvp_signatures_bind_message_and_key \
  | tee "$result/acvp"
if [ "$(grep -Fxc 'test acvp_signatures_bind_message_and_key ... ok' "$result/acvp")" != 1 ]; then
  echo 'Expected exactly one successful hybrid ACVP test' >&2
  exit 1
fi

# Cargo succeeds even when a filter matches nothing. Require actual passes.
for name in \
  proxy::worker::application::tests::proxy_application_binary_worker_keeps_legacy_wire_and_separates_request_reply_forms \
  proxy::worker::application::tests::proxy_application_binary_worker_refuses_truncation_extra_fields_wrong_label_and_reply_binding \
  proxy::worker::application::tests::proxy_application_worker_frames_roundtrip_without_helper_confusion \
  proxy::worker::application::tests::proxy_application_worker_rejects_truncation_excess_bad_identity_and_version \
  proxy::worker::application::tests::proxy_application_worker_replies_bind_frame_nonce_exact_hash_and_type \
  proxy::worker::tests::proxy_application_supervisor_shares_limits_cleanup_and_refuses_helper_results \
  proxy::worker::tests::proxy_worker_accepts_only_a_complete_successful_owned_reply \
  proxy::worker::tests::proxy_worker_capacity_and_expiry_do_not_start_extra_jobs \
  proxy::worker::tests::proxy_worker_kills_private_group_before_reaping_the_leader \
  proxy::worker::tests::proxy_worker_lost_child_ownership_never_issues_a_later_group_kill \
  proxy::worker::tests::proxy_worker_never_inherits_the_parent_environment \
  proxy::worker::tests::proxy_worker_protocol_is_closed_and_bound_to_input_nonce_and_version \
  proxy::worker::tests::proxy_worker_refuses_auto_reaping_without_starting_a_child \
  proxy::worker::tests::proxy_worker_rejects_wrong_nonce_digest_extra_bytes_and_exit_status \
  proxy::worker::tests::proxy_worker_timeout_releases_caller_and_cleans_its_job \
  agent_channel::tests::client_identity_is_confined_to_https_origin \
  agent_channel::tests::classical_provider_cannot_silently_substitute_x25519 \
  agent_channel::tests::only_a_valid_self_signed_ml_dsa_authority_is_accepted \
  agent_channel::tests::certificate_must_match_the_local_device_key_before_connecting \
  hybrid::first_contact::tests::invalid_public_provisioning_never_creates_a_client \
  hybrid::machine::tests::private_key_requires_machine_secret_and_context \
  hybrid::tests::device_identity_uses_the_compiled_package_edition \
  hybrid::tests::successor_requires_new_keys_and_preserves_every_transport_anchor \
  hybrid::tests::renewal_window_and_retry_fence \
  signed_documents::tests::ed25519_alone_cannot_authorize_policy \
  publisher::tests::extension_identity \
  publisher::tests::publisher_context \
  extension_update::tests::firefox_tls_requires_trust_and_matching_hostname \
  extension_update::tests::firefox_tls_rejects_classical_key_exchange_and_tls12 \
  shadow::delivery_tests::ack_preserves_metadata_arriving_during_event_delivery \
  shadow::delivery_tests::ack_preserves_completion_extended_during_delivery \
  shadow::delivery_tests::unacknowledged_event_keeps_concurrent_fields_in_place \
  shadow::delivery_tests::completion_receipt_is_limited_to_the_submitted_batch \
  shadow::delivery_tests::concurrent_stale_success_cannot_restore_revoked_authorization
do
  # A pass must come from the build that selected the case.
  case "$name" in
    proxy::*) log="$result/proxy" ;;
    *) log="$result/channel" ;;
  esac
  if ! grep -Fxq "test $name ... ok" "$log"; then
    echo "Missing hybrid test result for $name" >&2
    exit 1
  fi
done
