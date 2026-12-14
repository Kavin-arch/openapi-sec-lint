# Gateway contract and runtime validation

## Repository boundary

This repository contains the OpenAPI linter and sample contracts. It does not
contain the gateway's Gin application, route registration, middleware, test
identity provider, or a deployed test instance. The linter CI therefore cannot
truthfully verify gateway route drift, authorization middleware, or runtime
alerts. A spec-only comparison would merely compare two descriptions and could
not establish that the handlers or middleware are wired correctly.

## Checks to add with the gateway source

The gateway CI should build route and policy inventories from the actual Gin
router registration, not maintain a second hand-written route list. Associate
each route with its authentication and authorization policy when registering
the route, then export a test-only inventory. Compare that inventory with the
checked-in OpenAPI operations in both directions so that undocumented routes
and unimplemented contract operations fail CI. Also fail when a protected
route is missing an OpenAPI security requirement or when a public route lacks
an explicit `x-security-public` reason.

Use `httptest` against the real router to test representative public,
authenticated, and role-restricted operations with no credentials, valid
credentials, and insufficient roles. This exercises the actual middleware and
handler wiring; checking annotations alone does not.

## Runtime checks when a test deployment is available

After the gateway has its production-shaped auth and alert endpoints, deploy an
ephemeral test instance and run integration tests plus a dynamic API scan
against that instance. Use dedicated test identities, credentials, and data.
Keep the dynamic scan output and its CI status separate from
`openapi-sec-lint`'s contract findings: one measures observed behavior in a
specific deployment, while the other reports static specification signals.
Do not feed dynamic results into the contract precision review.

These checks are pending the gateway repository and a test deployment; there
is no target in this repository against which to run them today.
