# SSRF Lead Discovery

## Source order

1. **OpenAPI declarations.** Prefer concrete operations, declared query locations, string/URI schema
   formats, and JSON Pointer provenance. Operation-level parameters override same-name/location
   path-level parameters. Unresolved path templates, unavailable required query inputs, relative
   servers without an origin, and non-concrete operations stay skipped.
2. **Replayable observed exchanges.** Use real method/query shapes and `ev_*` provenance. Duplicate
   selected values and blank values are valid lead shapes. Redacted, credential-templated,
   secret-bearing, quarantined, one-time, or otherwise non-replayable captures are skipped.
3. **JavaScript and source-assisted review.** Use endpoints, URL-valued examples, render/import
   features, and HTTP-client sinks to prioritize a candidate corroborated by a declaration or observed
   exchange. A source-to-sink path alone is not a finding. Never execute target JavaScript or spray
   generic URL parameters across all discovered endpoints.

## Parameter-name tiers

Names are normalized case-insensitively across camelCase and separator variants.

| Tier | Examples | Rule |
|---|---|---|
| Redirect | `redirect`, `redirect_uri`, `next`, `return_to`, `return_url`, `continue`, `goto` | `open-redirect`, not SSRF. |
| Strong URL-fetch | `url`, `uri`, `target_url`, `dest`, `callback`, `webhook`, `image_url`, `avatar_url`, `link`, `fetch`, `src`, `feed`, `import_url`, `proxy_url`, `base_url`, `api_url`, `instance_url`, `endpoint` | SSRF lead when the operation and location are otherwise eligible. |
| Weak/generic | `path`, `page`, `to`, `out`, `ref`, `load`, `file`, `document`, `host`, `domain`, `site` | Require a declared URI/URL format or an observed absolute HTTP(S) value; otherwise do not activate. |

A strong name is still only a lead. Feature behavior, parameter location, scope, and evidence determine
whether it becomes a candidate.

## Feature leads

Link previews, remote avatars/images, feed importers, URL health checks, PDF/screenshot renderers,
GraphQL resolvers, OIDC/JWKS fetchers, and background crawlers can indicate server-side retrieval.
Markdown/HTML submission, PDF generation, and stored callbacks are often write-mediated and therefore
remain follow-ups rather than initial GET candidates.

Stored/second-order fields such as `base_url`, `api_url`, `instance_url`, `auth_url`, `endpoint`,
`webhook_url`, and `callback_url`, followed by `test`, `validate`, `sync`, `refresh`, or `connect`, are
especially useful passive leads. Never create, modify, trigger, or delete the resource in #196/#365.

## Candidate identity and deduplication

Use the normalized outer method + URL with all selected values removed + exact parameter name + lead
class as the stable identity. Merge evidence IDs and factual observations only for an exact match.

- Different observed values of the same selected parameter deduplicate.
- Different parameters, methods, entry paths, lead classes, or fetch/trigger operations do not merge.
- A shared HTTP client, callback destination, CWE, remediation, or suspected impact is not an identity.
- OpenAPI and observed evidence for the same operation/parameter merge provenance without losing the
  declaration versus observation distinction.

## Capability worksheet

Record only observed or declared facts: source kind, URL-format corroboration, response body
observability/incompleteness, redirect observation, credential-header presence, and skipped reason.
Where source is available, also review scheme/host/port validation, resolved-address handling,
redirect revalidation, post-validation mutation, credential forwarding, timeouts, and response-size
limits. Do not infer that any unobserved control is absent.
