@reason("Two publishers used the same newly created credential")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.mutation == "package_publish" &&
    context.credential.accounts >= 2 &&
    context.credential.prior has token_create &&
    context.atMs - context.credential.prior.token_create <= 600000
};
