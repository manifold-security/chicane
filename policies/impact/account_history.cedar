@reason("Email and MFA changed in sequence within five minutes of payout")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.mutation == "payout_update" &&
    context.prior has email_change &&
    context.prior has mfa_swap &&
    context.prior.email_change < context.prior.mfa_swap &&
    context.atMs - context.prior.email_change <= 300000
};
