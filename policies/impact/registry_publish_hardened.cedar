@reason("Two publishers used the same newly created credential within 24 hours")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.mutation == "package_publish" &&
    context.credential.accounts >= 2 &&
    context.credential.prior has token_create &&
    context.atMs - context.credential.prior.token_create <= 86400000
};

@reason("Unattested publish on a newly created credential without SLSA provenance and trusted CI")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.mutation == "package_publish" &&
    context.credential.prior has token_create &&
    context.atMs - context.credential.prior.token_create <= 86400000 &&
    !(context.slsaVerified && context.ciTrusted)
};

@reason("Unattested publish on a package whose prior releases were all SLSA and CI attested")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.mutation == "package_publish" &&
    context.resource.priorCount >= 2 &&
    context.resource.priorAllAttested &&
    !(context.slsaVerified && context.ciTrusted)
};

@reason("Unattested first-time publisher on a package after maintainer addition or long dormancy")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.mutation == "package_publish" &&
    !context.resource.accountPriorOnResource &&
    (
        (context.resource.prior has maintainer_add &&
         context.atMs - context.resource.prior.maintainer_add <= 86400000) ||
        (context.resource has lastMutationAgeMs &&
         context.resource.lastMutationAgeMs >= 604800000)
    ) &&
    !(context.slsaVerified && context.ciTrusted)
};

@reason("Unattested burst publish across 4 or more packages within 60 seconds on a single credential")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    context.mutation == "package_publish" &&
    context.credential.burstResources >= 4 &&
    !(context.slsaVerified && context.ciTrusted)
};
