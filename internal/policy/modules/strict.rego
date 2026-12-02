package policy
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
} else = UNSUPPORTABLE_CONFIG
added_claims = {"model": "snapshot-baseline/3", "minimum_guest_svn": {{.MinimumGuestSVN}}}
