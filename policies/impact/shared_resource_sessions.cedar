@reason("At least three distinct sessions submitted the same shared resource")
@action("observe")
permit (
    principal is Service,
    action == Action::"hold",
    resource is Transaction
) when {
    (principal == Service::"replay" || principal == Service::"guard") &&
    !context.resource.exclusive &&
    (
        context.resource.sessions >= 3 ||
        (context.resource has allSessions && context.resource.allSessions >= 3)
    )
};
