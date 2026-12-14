# Extended coverage checks

These checks add low-confidence contract review signals. They do not verify
runtime behavior.

| Rule | Trigger | Important limitation |
|---|---|---|
| `AUTH-004` | Admin or privileged-looking path/operation without declared authentication and role-like scopes | Names do not prove function-level authorization is missing. |
| `AUTH-005` | OAuth implicit or password flow in OpenAPI 3.x or Swagger 2.0 | Legacy clients may still document these flows intentionally. |
| `FLOW-001` | Write operation name/description resembles payment, transfer, invitation, vote, or similar sensitive flow | The rule cannot determine whether rate, replay, or eligibility controls exist. |
| `CONFIG-001` | Verbose-looking 5xx schema, wildcard request media type, or localhost/internal server URL | Schema text and addresses are hints; deployment behavior may differ. |
| `INV-001` | Deprecated operation or route under `/v1`, `/beta`, `/alpha`, or `/preview` | Versioned routes are often intentional and version number alone is not a defect. |
| `CONSUME-001` | Operation metadata suggests importing, fetching, or consuming partner/provider data | This is a workflow hint; it does not inspect upstream trust or response validation. |
| `CONTRACT-001` | Credential-like query/cookie parameter, conditionally applicable error response, unbounded input string, missing password format, or multipart body | 401 is expected only with authentication; 403 with scopes or `x-security-authorization`; 429 with `x-security-rate-limit`. Related gaps are grouped per operation. OpenAPI cannot express gateway byte limits portably; document them in deployment controls. |

Intent annotations are reason strings on operations. `x-security-public` marks an
intentionally public route and suppresses `AUTH-001`; when a global security
requirement exists, the operation must also set `security: []`. Use
`x-security-authorization` to indicate authorization controls beyond
authentication, and `x-security-rate-limit` to indicate that rate limiting is
part of the operation's design.

`DATA-001` ignores common cursor, continuation, and pagination token field names
to reduce noise from tokens used only to traverse a collection.
