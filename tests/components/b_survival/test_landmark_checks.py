"""Tests for the vendor/product labels of landmark_checks."""

import gzip
import json

from vesper.components.b_survival.landmark_checks import vendor_label, vendor_products


def nvd_record(cve_id, affected, cpe=None, text="A flaw in OTP."):
    cve = {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": text}],
        "affected": [{"affectedData": affected}],
    }
    if cpe:
        cve["configurations"] = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]}]
    return {"cve": cve}


def write_nvd(folder, records, month="2025-04"):
    folder.mkdir(parents=True, exist_ok=True)
    with gzip.open(folder / f"nvd_{month}.json.gz", "wt", encoding="utf-8") as handle:
        json.dump({"vulnerabilities": records}, handle)


def test_the_label_comes_from_the_cna_affected_data_not_the_cpe(tmp_path):
    # The CPE has an escaped slash (erlang\/otp) that gave "erlang/erlang/otp"
    write_nvd(
        tmp_path,
        [
            nvd_record(
                "CVE-2025-32433",
                [{"vendor": "Erlang", "product": "OTP"}],
                cpe="cpe:2.3:a:erlang:erlang\\/otp:*:*:*:*:*:*:*:*",
            )
        ],
    )

    found = vendor_products(tmp_path, ["CVE-2025-32433"])

    assert found["CVE-2025-32433"][0] == "Erlang / OTP"


def test_placeholder_vendors_are_skipped_and_a_missing_one_leaves_the_product(tmp_path):
    write_nvd(
        tmp_path,
        [
            nvd_record(
                "CVE-2025-0001",
                [{"vendor": "n/a", "product": "n/a"}, {"vendor": "", "product": "Widget"}],
            ),
            nvd_record("CVE-2025-0002", []),
        ],
    )

    found = vendor_products(tmp_path, ["CVE-2025-0001", "CVE-2025-0002"])

    assert found["CVE-2025-0001"][0] == "Widget"
    assert found["CVE-2025-0002"][0] == ""
    assert found["CVE-2025-0001"][1] == "A flaw in OTP."


def test_vendor_label_joins_the_known_parts():
    assert vendor_label("Apache", "Tomcat") == "Apache / Tomcat"
    assert vendor_label(None, "Tomcat") == "Tomcat"
    assert vendor_label(None, None) == ""
