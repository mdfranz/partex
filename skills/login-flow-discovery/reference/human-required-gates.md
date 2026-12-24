# Human-required Gates

Signals that show a login or signup step needs a human, for `SKILL.md` §1 and **Human-required
login**. Any one **step-scoped** passive signal is enough to classify that login or signup step
before any login `POST`. **App-wide** signals show the client loads a challenge widget somewhere in
the application and trigger checking public configuration flags and the target endpoint's call site
before classifying that login step. A rejection confirms the gate on the rejected request but is
not needed to classify it.

## Gate signals

| Signal | Scope | Where it appears | What it proves | Seen in a partex run |
| --- | --- | --- | --- | --- |
| A method-specific CAPTCHA flag | Step-scoped | Body of a public configuration or feature response (for example a boolean or mode flag naming a login or signup method, often alongside a site key) | A CAPTCHA is configured for the method the flag names; it does not show which other methods are gated | yes |
| Client code that sends a challenge token or reads a rejection header | Step-scoped | A bundle: a form field, hidden input, or request payload key named like `cf-turnstile-response`, `g-recaptcha-response`, `h-captcha-response`, or `altcha`, or a response header check containing `captcha-rejection` | The call site's endpoint carries a challenge token or handles a challenge rejection | yes (rejection header) |
| A rejection response | Step-scoped (confirmatory) | `400` or `422` with an `application/problem+json` body and a vendor-specific response header or body field naming the challenge | The rejected endpoint checks the token for that request | yes (`400`) |
| A bare global site key | App-wide | Body of a public configuration response or bundle constant holding a challenge site key without naming which flows enforce it | A challenge provider is configured; check method flags and call sites to see which endpoints enforce it | yes |
| The challenge host in a Content-Security-Policy | App-wide | `script-src` or `frame-src` of any response, such as `challenges.cloudflare.com` | The application permits loading a challenge widget; it does not say which endpoint checks the token | yes |
| The challenge loader path | App-wide | A bundle, such as `/turnstile/v0/api.js` in a loader or Trusted Types allowlist | Same as the CSP host: the widget can be loaded by the client | yes |

Rows marked "not yet observed" come from vendor documentation and general knowledge, not from a
partex run; treat them as leads.

| Signal | Scope | Where it appears | What it proves | Seen in a partex run |
| --- | --- | --- | --- | --- |
| reCAPTCHA, hCaptcha, or Altcha loader | App-wide | `google.com/recaptcha/api.js`, `recaptcha.net/recaptcha/api.js`, `hcaptcha.com/1/api.js`, or an `altcha` widget import in HTML or a bundle | The page loads that provider's widget; trace the form or call site to see which step enforces it | not yet observed |
| Other rejection statuses | Step-scoped (confirmatory) | `403` or `429` from the application with a challenge-specific header or body | Same as the `400` row | not yet observed |

## CDN edge block or application gate

A `Server: <cdn>` banner and request-ID or cache headers on normal responses show that a CDN is in
front of the application. They do not show a bot challenge: hundreds of requests from the partex
client have passed such a CDN with normal application responses.

| | CDN edge block | Application CAPTCHA gate |
| --- | --- | --- |
| Decided by | The CDN, before the request reaches the application | The application |
| Response | The CDN's own challenge page or JSON, usually `403`, `429` or `503` (Cloudflare: a `cf-mitigated` header; not yet observed in a partex run) | The application's usual error format, with a header or body field naming the challenge |
| Scope | Many or all paths, regardless of the login flow | The specific endpoint that checks the token |
| What to do | Report the block with the evidence ID. Do not change headers, user agent or timing to get around it; ask the operator how to proceed. | Classify the login as human-required and follow **Human-required login** in `SKILL.md`. |

## Scope of a rejection

A rejection proves the gate for the request that was rejected only. An endpoint shared by signup and
login, or a configuration flag that names one signup method, does not show that login for an
existing account or another signup method is gated the same way. Report the gate with the endpoint
and method it was seen on.
