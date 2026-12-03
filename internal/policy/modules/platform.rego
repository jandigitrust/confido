package policy

# Values are rendered from the closed, independently admitted configuration.
platform_requirements = {{json .Platform}}

tcb_at_least(actual, minimum) {
 count(actual) == 4
 actual[0] >= minimum[0]
 actual[1] >= minimum[1]
 actual[2] >= minimum[2]
 actual[3] >= minimum[3]
}

update_acceptable(platform) {
 platform_requirements.update_policy == "allow-provisional"
}
update_acceptable(platform) {
 platform_requirements.update_policy == "committed-only"
 platform.firmware_committed == true
}

mitigations_acceptable(required, enabled, available) {
 count(required) == 0
}
mitigations_acceptable(required, enabled, available) {
 available == true
 need := {bit | bit := required[_]}
 have := {bit | bit := enabled[_]}
 count(need - have) == 0
}

configuration = APPROVED_CONFIG {
 evidence.confido_authenticated_v1.verified == true
 evidence.confido_authenticated_v1.guest_svn >= {{.MinimumGuestSVN}}
 evidence.confido_authenticated_v1.vmpl == 0
 evidence.confido_authenticated_v1.debug == false
 evidence.confido_authenticated_v1.migration == false
 evidence.confido_authenticated_v1.snapshot_verified == true
 evidence.confido_authenticated_v1.snapshot_reference_match == true
 evidence.confido_authenticated_v1.measurement.boot == "match"
 evidence.confido_authenticated_v1.measurement.exact == true
 evidence.confido_authenticated_v1.replay.match == true
 evidence.confido_authenticated_v1.vcek_correspondence == true
 platform := evidence.confido_authenticated_v1.platform
 update_acceptable(platform)
 tcb_at_least(platform.current_tcb, platform_requirements.minimum_current_tcb)
 tcb_at_least(platform.committed_tcb, platform_requirements.minimum_committed_tcb)
 tcb_at_least(platform.launch_tcb, platform_requirements.minimum_launch_tcb)
 mitigations_acceptable(platform_requirements.required_current_mitigations, platform.current_mitigations, platform.mitigation_vectors_available)
 mitigations_acceptable(platform_requirements.required_launch_mitigations, platform.launch_mitigations, platform.mitigation_vectors_available)
} else = UNSUPPORTABLE_CONFIG

added_claims = {"model": "snapshot-baseline/4", "minimum_guest_svn": {{.MinimumGuestSVN}}, "platform": platform_requirements}
