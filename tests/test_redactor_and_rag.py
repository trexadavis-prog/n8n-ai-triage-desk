from app.policies import PolicyRegistry
from app.rag import retrieve_policies
from app.redactor import redact_sensitive


def test_redactor_strips_pii_and_secrets():
    raw = (
        "Contact jane.doe@example.org or 555-867-5309. "
        "SSN 123-45-6789, card 4111-2222-3333-4444, "
        "token sk-live-9876543210abcdef123456."
    )
    res = redact_sensitive(raw)
    assert "jane.doe@example.org" not in res.redacted_text
    assert "555-867-5309" not in res.redacted_text
    assert "123-45-6789" not in res.redacted_text
    assert "4111-2222-3333-4444" not in res.redacted_text
    assert "sk-live-9876543210abcdef123456" not in res.redacted_text
    assert res.has_secret_leak is True
    assert res.counts == {"secret": 1, "ssn": 1, "credit_card": 1, "email": 1, "phone": 1}


def test_policy_registry_loads_all_three_packs():
    reg = PolicyRegistry()
    ids = {p.pack_id for p in reg.list_packs()}
    assert ids == {"it_ops", "saas_support", "vendor_security"}


def test_hybrid_rag_cites_correct_policy_across_packs():
    reg = PolicyRegistry()

    it_hits = retrieve_policies(reg.get("it_ops"), "phishing link and production database breach")
    assert it_hits[0].rule_id == "IT-SEC-01"

    sup_hits = retrieve_policies(
        reg.get("saas_support"), "requesting SLA credit and billing dispute"
    )
    assert sup_hits[0].rule_id == "SUP-BILL-02"

    vnd_hits = retrieve_policies(
        reg.get("vendor_security"), "vendor has no soc2 and trains on customer data"
    )
    assert vnd_hits[0].rule_id == "VND-CRIT-01"
