// Replay only. Each approval clears just its own signal. Reuse overrides either approval.
@reason("Payout signal without a matching approval and exclusive credential")
@action("observe")
permit (
    principal == Service::"replay",
    action == Action::"hold",
    resource is Transaction
) when {
    context.mutation == "payout_update" &&
    (context.accountHistorySignal || context.sharedDestinationSignal) &&
    (
        !context.exclusiveOwnerVerified ||
        context.credential.accounts != 1 ||
        (context.accountHistorySignal && !context.recoveryVerified) ||
        (context.sharedDestinationSignal && !context.poolMembershipVerified)
    )
};
