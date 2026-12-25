"""Tests for the privacy-signals passive check (issue #224).

Hermetic: the check is a pure function over validated evidence. Fixtures mirror what a real corpus showed: real
tracker markers (GTM/gtag loader, Sentry ingest host, a PostHog config key) and the false positives the signatures
must not start matching ("amplitude" as an SVG attribute, "Intercom" as a hardware product name).
"""

import hashlib
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from partex.artifacts import read_verified_artifact
from partex.checks import js_analysis, privacy_signals
from partex.checks.privacy_signals import CONSENT_MARKERS, TRACKERS, PrivacySignalsCheck
from partex.ids import evidence_id
from partex.models import (
    ArtifactAsset,
    ArtifactEvidence,
    Evidence,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
)

check = PrivacySignalsCheck()
SIGNATURE_DOC = Path(__file__).parent.parent / 'skills' / 'privacy-review' / 'reference' / 'tracker-signatures.md'


def _http(
    body: str, url: str = 'https://app.test/main.js', content_type: str = 'application/javascript'
) -> HttpEvidence:
    ev = HttpEvidence(
        id='placeholder',
        source='test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url=url, headers=[]),
            response=HttpResponse(status_code=200, headers=[('Content-Type', content_type)], body=body),
        ),
    )
    ev.id = evidence_id(ev)
    return ev


def _subjects(evidence: Sequence[Evidence]) -> dict[str, str]:
    return {draft.subject: draft.severity for draft in check.review(evidence)}


def _stored_artifact(
    tmp_path: Path,
    body: bytes,
    *,
    url: str = 'https://app.test/static/main.js',
    content_type: str | None = 'application/javascript',
    status_code: int = 200,
    in_run_subdir: bool = False,
) -> ArtifactEvidence:
    digest = hashlib.sha256(body).hexdigest()
    directory = tmp_path / 'run.db.artifacts'
    if in_run_subdir:
        directory = directory / 'run_test123'
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / digest
    path.write_bytes(body)
    headers = [('Content-Type', content_type)] if content_type is not None else []
    ev = ArtifactEvidence(
        id='placeholder',
        source='capture:test',
        artifact=ArtifactAsset(
            url=url,
            status_code=status_code,
            headers=headers,
            content_type=content_type,
            sha256=digest,
            size_bytes=len(body),
        ),
        file_path=str(path),
    )
    return ev.model_copy(update={'id': evidence_id(ev)})


def test_real_loaders_and_hosts_are_reported_one_finding_per_vendor() -> None:
    gtag = _http('s.src="https://www.googletagmanager.com/gtag/js?id=G-ABCDEFGH12";gtag("config","G-ABCDEFGH12")')
    sentry = _http('dsn:"https://k@o1.ingest.sentry.io/2"', url='https://app.test/vendor.js')
    drafts = {d.subject: d for d in check.review([gtag, sentry])}
    assert set(drafts) == {
        'tracker:google-tag-analytics-gtag-js',
        'tracker:sentry',
        'consent:no-cmp-signal',
    }
    assert drafts['tracker:sentry'].evidence_ids == [sentry.id]
    assert drafts['tracker:google-tag-analytics-gtag-js'].severity == 'info'


def test_findings_never_copy_matched_text_such_as_keys_or_ids() -> None:
    key = 'phc_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4'
    ga_id = 'G-ABCDEFGH12'
    dsn = 'https://secretkey@o1.ingest.sentry.io/2'
    ev = _http(
        f"window.config = {{ posthogApiKey: '{key}', dsn: '{dsn}' }}; gtag('config', '{ga_id}')",
        url='https://user:urlsecret@app.test/config.js?token=querysecret',
    )
    drafts = check.review([ev])
    subjects = {d.subject for d in drafts}
    assert {'tracker:posthog', 'tracker:sentry', 'tracker:google-tag-analytics-gtag-js'} <= subjects
    for draft in drafts:
        text = f'{draft.title}\n{draft.description}\n{draft.remediation}'
        for secret in (key, ga_id, dsn, 'urlsecret', 'querysecret'):
            assert secret not in text


def test_vendor_words_that_are_not_trackers_do_not_fire() -> None:
    # "amplitude" as an SVG attribute name, "Intercom" as a hardware product, "posthog" in a build comment.
    svg = _http('{alphabetic:1,amplitude:2,arabicForm:3}')
    product = _http('{title:"UniFi Access G3 Intercom",mapping:["/ua-g3-intercom"]}')
    comment = _http('/* bundled for posthog-style dashboards */ var x = 1;')
    assert check.review([svg, product, comment]) == []


def test_weak_marker_alone_is_not_enough() -> None:
    assert check.review([_http('e._posthogChunkIds=e._posthogChunkIds||{}')]) == []
    assert check.review([_http('"GTM-ABCDEF"')]) == []


def test_session_replay_and_advertising_are_low_error_monitoring_is_info() -> None:
    evidence = [
        _http(
            '<script src="https://static.hotjar.com/c/hotjar-1.js"></script>',
            url='https://app.test/',
            content_type='text/html',
        ),
        _http('fbq("init","123")', url='https://app.test/fb.js'),
        _http('Sentry.init({})', url='https://app.test/s.js'),
    ]
    subjects = _subjects(evidence)
    assert subjects['tracker:hotjar'] == 'low'
    assert subjects['tracker:meta-facebook-pixel'] == 'low'
    assert subjects['tracker:sentry'] == 'info'


def test_consent_platform_suppresses_the_missing_consent_note() -> None:
    tracker = _http('posthog.init("k")')
    cmp = _http(
        '<script src="https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"></script>',
        url='https://app.test/',
        content_type='text/html',
    )
    assert 'consent:no-cmp-signal' in _subjects([tracker])
    assert 'consent:no-cmp-signal' not in _subjects([tracker, cmp])


def test_essential_only_trackers_do_not_trigger_the_consent_note() -> None:
    subjects = _subjects(
        [
            _http('Sentry.init({}); grecaptcha.execute("k")'),
            _http('<script src="https://www.google.com/recaptcha/api.js"></script>', content_type='text/html'),
        ]
    )
    assert {'tracker:sentry', 'tracker:google-recaptcha'} <= set(subjects)
    assert 'consent:no-cmp-signal' not in subjects


def test_consent_finding_is_worded_as_a_static_evidence_limit() -> None:
    [*_, consent] = [d for d in check.review([_http('mixpanel.init("t")')]) if d.subject == 'consent:no-cmp-signal']
    assert 'limitation of static evidence' in consent.description
    assert 'Confirm in a browser' in consent.description
    assert 'violat' not in consent.description.lower()


def test_non_2xx_and_binary_responses_are_ignored() -> None:
    err = _http('Sentry.init({})', url='https://app.test/missing')
    err.http.response.status_code = 404
    image = _http('Sentry.init({})', url='https://app.test/logo', content_type='image/png')
    assert not check.applies_to([err, image]) and check.review([err, image]) == []


def test_output_order_is_deterministic_regardless_of_evidence_order() -> None:
    """Regression (issue #228): findings follow TRACKERS declaration order, not capture order."""
    gtm = _http('fetch("https://www.googletagmanager.com/gtm.js")')
    posthog = _http('posthog.init("phc_k1")', url='https://app.test/analytics.js')
    sentry = _http('Sentry.init({})', url='https://app.test/error.js')
    forward = [d.model_dump() for d in check.review([posthog, sentry, gtm])]
    backward = [d.model_dump() for d in check.review([sentry, gtm, posthog])]
    assert forward == backward
    assert [d['subject'] for d in forward] == [
        'tracker:google-tag-manager',
        'tracker:sentry',
        'tracker:posthog',
        'consent:no-cmp-signal',
    ]
    assert forward[-1]['evidence_ids'] == sorted([gtm.id, posthog.id])


def test_skill_signature_table_names_every_vendor_in_the_check() -> None:
    """Skills are data the check never imports; this keeps the human-readable table in step with the code."""
    table = SIGNATURE_DOC.read_text(encoding='utf-8')
    for tracker in TRACKERS:
        assert f'| {tracker.vendor} | {tracker.category} |' in table, tracker.vendor
    for marker in CONSENT_MARKERS:
        assert re.split(r'[ (]', marker.label)[0].lower() in table.lower(), marker.label


def test_js_artifact_evidence_is_scanned_and_redacts_keys(tmp_path: Path) -> None:
    key = 'phc_' + 'x9Y8z7A6b5C4d3E2f1G0h9I8j7K6'
    flat_js = _stored_artifact(
        tmp_path,
        f'posthog.init("{key}");'.encode(),
        url='https://user:urlsecret@app.test/bundle.js?token=querysecret',
    )
    run_js = _stored_artifact(
        tmp_path,
        b'Sentry.init({dsn:"https://k@o1.ingest.sentry.io/2"});',
        url='https://app.test/sentry.js',
        in_run_subdir=True,
    )
    assert check.applies_to([flat_js, run_js]) is True
    drafts = {d.subject: d for d in check.review([flat_js, run_js])}
    assert set(drafts) == {'tracker:posthog', 'tracker:sentry', 'consent:no-cmp-signal'}
    assert drafts['tracker:posthog'].evidence_ids == [flat_js.id]
    assert drafts['tracker:sentry'].evidence_ids == [run_js.id]
    for draft in drafts.values():
        text = f'{draft.title}\n{draft.description}\n{draft.remediation}'
        for secret in (key, 'urlsecret', 'querysecret'):
            assert secret not in text


def test_non_js_artifact_evidence_scans_json_config_and_html_pages(tmp_path: Path) -> None:
    key = 'phc_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4'
    dsn = 'https://secret@o1.ingest.sentry.io/99'
    json_cfg = _stored_artifact(
        tmp_path,
        f'{{"posthogApiKey":"{key}","sentryDsn":"{dsn}"}}'.encode(),
        url='https://app.test/runtime-config.json',
        content_type='application/json',
    )
    html_page = _stored_artifact(
        tmp_path,
        b'<html><script src="https://static.hotjar.com/c/hotjar-1.js"></script></html>',
        url='https://app.test/index.html',
        content_type='text/html; charset=utf-8',
    )
    assert check.applies_to([json_cfg]) is True
    assert check.applies_to([html_page]) is True
    subjects = _subjects([json_cfg, html_page])
    assert subjects == {
        'tracker:posthog': 'info',
        'tracker:sentry': 'info',
        'tracker:hotjar': 'low',
        'consent:no-cmp-signal': 'info',
    }
    for draft in check.review([json_cfg]):
        text = f'{draft.title}\n{draft.description}\n{draft.remediation}'
        assert key not in text and dsn not in text

    cmp_html = _stored_artifact(
        tmp_path,
        b'<html><script src="https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"></script></html>',
        url='https://app.test/consent.html',
        content_type='text/html',
        in_run_subdir=True,
    )
    assert 'consent:no-cmp-signal' not in _subjects([json_cfg, cmp_html])

    no_ctype_json = _stored_artifact(
        tmp_path,
        b'{"mixpanel":"https://api-eu.mixpanel.com/track"}',
        url='https://app.test/config.json?v=1',
        content_type=None,
    )
    assert 'tracker:mixpanel' in _subjects([no_ctype_json])


def test_artifact_evidence_rejects_binary_non_2xx_missing_forged_and_tampered(tmp_path: Path) -> None:
    payload = b'Sentry.init({}); posthog.init("phc_' + b'A' * 24 + b'");'
    binary_png = _stored_artifact(tmp_path, payload, url='https://app.test/logo.png', content_type='image/png')
    binary_octet = _stored_artifact(
        tmp_path, payload, url='https://app.test/blob.bin', content_type='application/octet-stream'
    )
    unknown_no_ctype = _stored_artifact(tmp_path, payload, url='https://app.test/blob.bin', content_type=None)
    non_2xx = _stored_artifact(
        tmp_path, payload, url='https://app.test/missing.html', content_type='text/html', status_code=404
    )
    missing_file = _stored_artifact(
        tmp_path, payload + b' /* gone */', url='https://app.test/gone.json', content_type='application/json'
    )
    assert missing_file.file_path is not None
    Path(missing_file.file_path).unlink()
    no_file_path = _stored_artifact(
        tmp_path, payload + b' /* none */', url='https://app.test/none.json', content_type='application/json'
    ).model_copy(update={'file_path': None})

    outside_file = tmp_path / 'outside.json'
    outside_payload = payload + b' /* forged */'
    outside_file.write_bytes(outside_payload)
    forged = _stored_artifact(
        tmp_path, outside_payload, url='https://app.test/forged.json', content_type='application/json'
    ).model_copy(update={'file_path': str(outside_file)})

    tampered = _stored_artifact(tmp_path, b'{}', url='https://app.test/tampered.json', content_type='application/json')
    assert tampered.file_path is not None
    Path(tampered.file_path).write_bytes(payload)

    # Media types that merely contain "xml"/"text" are not text documents to scan (#287 review).
    svg = _stored_artifact(
        tmp_path, payload + b' /* svg */', url='https://app.test/i.svg', content_type='image/svg+xml'
    )
    xlsx = _stored_artifact(
        tmp_path,
        payload + b' /* xlsx */',
        url='https://app.test/r.xlsx',
        content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    )
    css = _stored_artifact(tmp_path, payload + b' /* css */', url='https://app.test/s.css', content_type='text/css')

    rejected = [
        binary_png,
        binary_octet,
        unknown_no_ctype,
        non_2xx,
        missing_file,
        no_file_path,
        forged,
        tampered,
        svg,
        xlsx,
        css,
    ]
    assert check.applies_to(rejected) is False
    assert check.review(rejected) == []


def test_mixed_http_and_artifact_evidence_is_order_independent(tmp_path: Path) -> None:
    http_gtm = _http('fetch("https://www.googletagmanager.com/gtm.js")')
    js_art = _stored_artifact(
        tmp_path,
        b'posthog.init("phc_' + b'B' * 24 + b'");',
        url='https://app.test/analytics.js',
    )
    json_art = _stored_artifact(
        tmp_path,
        b'{"sentry":"https://k@o1.ingest.sentry.io/2"}',
        url='https://app.test/config.json',
        content_type='application/json',
    )
    forward = [d.model_dump() for d in check.review([http_gtm, js_art, json_art])]
    backward = [d.model_dump() for d in check.review([json_art, js_art, http_gtm])]
    assert forward == backward
    assert [d['subject'] for d in forward] == [
        'tracker:google-tag-manager',
        'tracker:sentry',
        'tracker:posthog',
        'consent:no-cmp-signal',
    ]
    assert forward[-1]['evidence_ids'] == sorted([http_gtm.id, js_art.id])


@pytest.mark.parametrize(
    'content_type', ['application/json; charset=utf-8', 'application/ld+json', 'TEXT/HTML', 'text/javascript']
)
def test_artifact_text_media_types_with_parameters_or_json_suffix_are_scanned(
    tmp_path: Path, content_type: str
) -> None:
    payload = b'Sentry.init({}); posthog.init("phc_' + b'A' * 24 + b'");'
    artifact = _stored_artifact(tmp_path, payload, url='https://app.test/config', content_type=content_type)
    assert check.applies_to([artifact]) is True


@pytest.mark.parametrize('content_type', ['application/octet-stream', 'Binary/Octet-Stream; charset=binary', None])
def test_generic_content_type_falls_back_to_the_url_extension(tmp_path: Path, content_type: str | None) -> None:
    """#292: static hosting often serves runtime config as a generic binary type."""
    config = _stored_artifact(
        tmp_path,
        b'{"posthogApiKey":"x","note":"' + 'é'.encode() * 1000 + b'"}',  # a character straddles the sniffed prefix
        url='https://app.test/runtime-config.json?v=1',
        content_type=content_type,
    )
    assert check.applies_to([config]) is True
    assert 'tracker:posthog' in _subjects([config])


def test_binary_content_and_non_text_types_stay_unscanned_despite_a_text_extension(tmp_path: Path) -> None:
    marker = b'posthog.init("x")'
    rejected = [
        _stored_artifact(tmp_path, b'\x00' + marker, url='https://app.test/a.json', content_type=None),
        _stored_artifact(
            tmp_path, b'\xff\xfe' + marker, url='https://app.test/b.json', content_type='application/octet-stream'
        ),
        _stored_artifact(tmp_path, marker, url='https://app.test/c.json', content_type='image/png'),
        _stored_artifact(tmp_path, marker + b' ', url='https://app.test/d.json', content_type='image/svg+xml'),
    ]
    assert check.applies_to(rejected) is False
    assert check.review(rejected) == []


def test_each_artifact_is_read_once_per_pass_and_scanned_only_to_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#291: applies_to and review share one read, including for a JavaScript file that cannot be read."""
    reads: list[str] = []

    def counting(item: ArtifactEvidence) -> tuple[bytes | None, str | None]:
        reads.append(item.artifact.url)
        return read_verified_artifact(item)

    monkeypatch.setattr(js_analysis, 'read_verified_artifact', counting)
    monkeypatch.setattr(privacy_signals, 'read_verified_artifact', counting)
    monkeypatch.setattr(privacy_signals, 'MAX_SCAN_CHARS', 100)

    page = _stored_artifact(
        tmp_path,
        'é'.encode() * 60 + b' Sentry.init( ' + b' ' * 1000 + b'posthog.init(',
        url='https://app.test/big.html',
        content_type='text/html',
    )
    script = _stored_artifact(tmp_path, b'mixpanel.init(', url='https://app.test/main.js')
    gone = _stored_artifact(tmp_path, b'// gone', url='https://app.test/gone.js')
    assert gone.file_path is not None
    Path(gone.file_path).unlink()
    evidence = [page, script, gone]

    assert check.applies_to(evidence) is True
    subjects = {draft.subject for draft in check.review(evidence)}
    assert {'tracker:sentry', 'tracker:mixpanel'} <= subjects
    assert 'tracker:posthog' not in subjects  # past the limit
    assert sorted(reads) == sorted(item.artifact.url for item in evidence)

    # The cache is for one pass only: a later review reads again, and so sees a file that has since gone.
    assert page.file_path is not None
    Path(page.file_path).unlink()
    assert 'tracker:sentry' not in _subjects(evidence)


def test_csp_headers_and_split_captcha_providers_report_without_echoing_keys() -> None:
    """#439: CSP headers, relative Turnstile paths, token fields, and site-key config fields report per provider."""
    site_key = '0x4AAAAAAABkMYinukE_S3cr3tSiteKey99'
    html_with_csp = HttpEvidence(
        id='placeholder',
        source='test',
        http=HttpExchange(
            request=HttpRequest(method='GET', url='https://app.test/', headers=[]),
            response=HttpResponse(
                status_code=200,
                headers=[
                    ('Content-Type', 'text/html; charset=utf-8'),
                    (
                        'Content-Security-Policy',
                        "default-src 'self'; script-src 'self' https://challenges.cloudflare.com https://js.hcaptcha.com",
                    ),
                ],
                body='<html><body><div id="root"></div></body></html>',
            ),
        ),
    )
    html_with_csp.id = evidence_id(html_with_csp)

    config_json = _http(
        f'{{"turnstile_site_key": "{site_key}", "recaptchaSiteKey": "{site_key}"}}',
        url='https://app.test/ui-api/platform-config/',
        content_type='application/json',
    )
    bundle_rel = _http(
        'const loader = "/turnstile/v0/api.js"; const f = "cf-turnstile-response"; turnstile.render("#el", {});',
        url='https://app.test/assets/main.js',
    )

    assert check.applies_to([html_with_csp]) is True
    drafts = {d.subject: d for d in check.review([html_with_csp, config_json, bundle_rel])}
    assert set(drafts) == {
        'tracker:google-recaptcha',
        'tracker:hcaptcha',
        'tracker:cloudflare-turnstile',
    }
    assert 'consent:no-cmp-signal' not in drafts
    assert drafts['tracker:cloudflare-turnstile'].evidence_ids == sorted(
        [html_with_csp.id, config_json.id, bundle_rel.id]
    )
    assert 'Turnstile challenge host' in drafts['tracker:cloudflare-turnstile'].description
    assert 'Turnstile loader path' in drafts['tracker:cloudflare-turnstile'].description
    assert 'Turnstile token field' in drafts['tracker:cloudflare-turnstile'].description
    assert 'Turnstile site-key field' in drafts['tracker:cloudflare-turnstile'].description
    assert 'turnstile call' in drafts['tracker:cloudflare-turnstile'].description
    for draft in drafts.values():
        assert site_key not in f'{draft.title}\n{draft.description}\n{draft.remediation}'


def test_bare_captcha_or_turnstile_words_and_weak_calls_alone_do_not_fire() -> None:
    """#439: prose mentions of 'captcha'/'turnstile', lookalike hosts, and bare SDK calls without a strong marker stay silent."""
    prose = _http('/* Subway turnstile counter and generic captcha error message */ var turnstileCount = 1;')
    weak_only = _http('turnstile.reset(); hcaptcha.reset(); grecaptcha.ready(fn);')
    lookalike_host = _http(
        'fetch("https://not-hcaptcha.com/1/api.js"); fetch("https://evil-challenges.cloudflare.com");'
    )
    assert check.review([prose, weak_only, lookalike_host]) == []
