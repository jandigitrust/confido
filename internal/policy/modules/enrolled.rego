package policy
configuration = APPROVED_CONFIG {
 evidence.confido_authenticated_v1.verified == true
 evidence.confido_authenticated_v1.guest_svn >= {{.MinimumGuestSVN}}
 evidence.confido_authenticated_v1.vmpl == 0
 evidence.confido_authenticated_v1.debug == false
 evidence.confido_authenticated_v1.migration == false
 evidence.confido_authenticated_v1.snapshot_verified == true
 evidence.confido_authenticated_v1.snapshot_reference_match == true
} else = UNSUPPORTABLE_CONFIG
added_claims = {"model": "snapshot-baseline/1", "minimum_guest_svn": {{.MinimumGuestSVN}}}
