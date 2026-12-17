// Reusable Cedar hold rules correlating edge recon taint and concurrent IP/JA4 swarm breadth
// with high-impact business mutations.
//
// Security boundaries:
// - context.reconTainted is strictly session-confirmed (this session tripped a decoy or enforced
//   replay) and can hold an unattested mutation directly.
// - context.canaryIPTainted (non-cross-origin canary hit/replay on the same egress IP) and
//   context.swarmElevated (concurrent IP+JA4 / IP session breadth) are IP-shared signals and
//   require corroboration (cross-account entity fan-in or high-risk control-plane precursors) so
//   a co-tenant behind a corporate NAT or a cross-site browser request cannot hold an unrelated
//   clean single-account write.

@reason("Unattested mutation from a recon-tainted session")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.reconTainted &&
    !(context.slsaVerified && context.ciTrusted)
};

@reason("Unattested corroborated mutation from a canary-tainted egress IP")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.canaryIPTainted &&
    (
        context.destination.accounts >= 2 ||
        context.credential.accounts >= 2 ||
        context.prior has mfa_swap ||
        context.prior has email_change ||
        context.credential.prior has token_create
    ) &&
    !(context.slsaVerified && context.ciTrusted)
};

@reason("Unattested cross-account mutation during elevated swarm breadth")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.swarmElevated &&
    (
        context.destination.accounts >= 2 ||
        context.credential.accounts >= 2
    ) &&
    !(context.slsaVerified && context.ciTrusted)
};

@reason("Unattested adaptive schema-repair write corroborated by swarm, canary IP, or multi-session fan-in")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.schemaRepair &&
    (
        context.canaryIPTainted ||
        context.swarmElevated ||
        context.resource.sessions >= 2 ||
        context.destination.accounts >= 2 ||
        context.credential.accounts >= 2
    ) &&
    !(context.slsaVerified && context.ciTrusted)
};
