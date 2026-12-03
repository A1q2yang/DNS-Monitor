from dnswatch.models import TargetInput
from dnswatch.probes import _extract_response_content
from dnswatch.rules import _page_assessment
from conftest import add_target


DOMAIN = "portal.example"
URL = "https://portal.example/"
CHECKS = {"strategy": "identity", "ignore": "div#build", "element": "form#login",
          "description": "Portal", "canonical_path": "/", "form_path": "/sign-in",
          "form_method": "post", "script_host": "portal.example"}
HTML = """<title>Portal（Login）</title><meta name="description" content="Example Portal">
<link rel="canonical" href="/"><form id="login" method="POST" action="/sign-in"></form>
<div id="build">Build 123<br><span>Node 4</span><script src="/app.js"></script></div>
<main>Stable content</main>"""


def page(html=HTML, checks=CHECKS):
    response = {"body": html.encode(), "headers": {"content-type": "text/html"}, "truncated": False, "status": 200}
    return _extract_response_content(response, DOMAIN, URL, set(), checks)[0]


def assess(p, checks=CHECKS, **fields):
    return _page_assessment({"domain": DOMAIN, "page_checks": checks, **fields}, p, [])


def test_identity_without_baseline_and_unicode_matching():
    assert assess(page(), expected_title="Portal（Login）")[0] == "pass"
    for before, after in [('method="POST"', 'method="GET"'), ('action="/sign-in"', 'action="https://outside.example/sign-in"'),
                          ('rel="canonical"', 'rel="alternate"'), ('id="login"', 'id="other"'), ('Example Portal', 'Other')]:
        assert assess(page(HTML.replace(before, after)))[0] == "fail"


def test_ignore_only_affects_filtered_text():
    sample = page()
    assert "Build 123" in sample["text"]
    filtered = sample["fingerprint"]["comparison_text"]
    assert "Build" not in filtered and "Node" not in filtered and "Stable content" in filtered
    assert sample["script_hosts"] == [DOMAIN]
    assert assess(page(HTML.replace('/app.js', 'https://changed.example/app.js')))[0] == "fail"


def test_unconfigured_content_and_unavailable_pages():
    reference = {"content": page()}
    # Same security-sensitive resources, different layout and prose.
    changed = page(HTML.replace('Stable content', 'changed text ' * 45), {})
    assert _page_assessment({"domain": DOMAIN}, changed, [reference])[0] == "unknown"
    assert assess({"status": "unknown", "reason_code": "http_status", "status_code": 403})[0] == "unknown"
    assert assess(page(), {"strategy": "availability"})[0] == "unknown"
    assert assess({"status":"fail","reason_code":"unsafe_redirect"}, {"strategy":"availability"})[0] == "fail"


def test_save_reload_and_validation(client, db):
    target = add_target(db)
    url = "/api/targets/" + str(target["id"])
    response = client.patch(url, json={"page_checks": CHECKS})
    assert response.status_code == 200
    assert db.get_config("targets", target["id"])["page_checks"] == TargetInput(domain=DOMAIN, page_checks=CHECKS).page_checks.model_dump()
    assert client.patch(url, json={"page_checks": {"ignore": "body *"}}).status_code == 422

def test_filtered_baseline_uses_compatible_text_only():
    checks = {**CHECKS, "strategy": "baseline"}
    original = HTML.replace("Stable content", "This is a known trusted page with the usual support and login instructions. " * 3)
    current = page(original.replace("Build 123", "Build 987"), checks)
    old_reference = {"content": page(original, {})}
    compatible = page(original, checks)
    target = {"domain": DOMAIN, "page_checks": checks, "expected_title": "Portal"}
    without_history = _page_assessment(target, current, [old_reference])
    assert without_history[0] == "pass" and without_history[4]["text_similarity"] is None
    with_history = _page_assessment(target, current, [old_reference], [compatible])
    assert with_history[0] == "pass" and with_history[4]["text_similarity"] == 1.0
    wrong = page(original.replace("This is a known trusted page with the usual support and login instructions. ",
                                  "Unexpected replacement unrelated to the original contents. " ), checks)
    assert _page_assessment(target, wrong, [old_reference], [compatible])[0] == "fail"
