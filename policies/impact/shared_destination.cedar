@reason("At least three accounts used the same payout destination")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.mutation == "payout_update" &&
    context.destination.accounts >= 3
};
