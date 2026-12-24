# Human-required Gates

Signals that show a login or signup step needs a human, for `SKILL.md` §1 and **Human-required
login**. Any one signal in the first table is enough to classify the flow before any login `POST`.
A rejection confirms the gate but is not needed to classify it.

## Gate signals

| Signal | Where it appears | What it proves | Seen in a partex run |
| --- | --- | --- | --- |
| A CAPTCHA flag or site key | Body of a public configuration or feature response (a JSON key naming a CAPTCHA method and a key holding a site key) | A CAPTCHA is configured for the method the flag names; it does not show which other methods are gated | yes |
| The challenge host in a Content-Security-Policy | `script-src` or `frame-src` of any response, such as `challenges.cloudflare.com` | The page loads a challenge widget somewhere; it does not say which endpoint checks the token | yes |
| The challenge loader path | A bundle, such as `/turnstile/v0/api.js` in a Trusted Types allowlist | Same as the CSP host: the widget is loaded by the client | yes |
| Client code that reads a challenge token or a rejection header | A bundle: a field or hidden input named like `cf-turnstile-response`, `g-recaptcha-response` or `h-captcha-response`, or a response header whose name contains `captcha-rejection` | A request carries a token or a response carries a rejection; the call site shows the gated endpoint | yes (rejection header) |
| A rejection response | `400` or `422` with an `application/problem+json` body and a vendor-specific response header naming the challenge | The rejected endpoint checks the token | yes (`400`) |

Rows marked "not yet observed" come from vendor documentation and general knowledge, not from a
partex run; treat them as leads.

| Signal | Where it appears | What it proves | Seen in a partex run |
| --- | --- | --- | --- |
| reCAPTCHA or hCaptcha loader | `google.com/recaptcha/api.js`, `hcaptcha.com/1/api.js` in HTML or a bundle | The page loads that provider's widget | not yet observed |
| Other rejection statuses | `403` or `429` from the application with a challenge-specific header or body | Same as the `400` row | not yet observed |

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
