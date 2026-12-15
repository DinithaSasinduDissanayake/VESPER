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


OPENSSH_TEXT = (
    "A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). "
    "There is a race condition which can lead sshd to handle some signals in an unsafe manner."
)


def openssh_record():
    """CVE-2024-6387 as NVD has it: the CNA entries are downstream products (Red Hat,
    Siemens) and the first vulnerable CPE is a SonicWall appliance."""
    record = nvd_record(
        "CVE-2024-6387",
        [
            {"packageName": "OpenSSH"},
            {"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9"},
            {"vendor": "Siemens", "product": "SINEMA Remote Connect Server"},
        ],
        text=OPENSSH_TEXT,
    )
    criteria = [
        "cpe:2.3:o:sonicwall:sma_6200_firmware:-:*:*:*:*:*:*:*",
        "cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*",
        "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
    ]
    record["cve"]["configurations"] = [
        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": c}]}]} for c in criteria
    ]
    return record


def test_openssh_is_labelled_from_the_cpe_named_in_the_description(tmp_path):
    write_nvd(tmp_path, [openssh_record()], month="2024-07")

    found = vendor_products(tmp_path, ["CVE-2024-6387"])

    assert found["CVE-2024-6387"][0] == "OpenBSD / OpenSSH"


def test_a_cna_product_named_in_the_description_wins_over_the_cpe(tmp_path):
    record = nvd_record(
        "CVE-2025-0003",
        [
            {"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9"},
            {"vendor": "Apache Software Foundation", "product": "Apache Tomcat"},
        ],
        cpe="cpe:2.3:a:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*",
        text="A flaw in Apache Tomcat lets a remote user read files.",
    )
    write_nvd(tmp_path, [record])

    found = vendor_products(tmp_path, ["CVE-2025-0003"])

    assert found["CVE-2025-0003"][0] == "Apache Software Foundation / Apache Tomcat"


def test_a_short_product_name_must_match_whole_words(tmp_path):
    # "OS" is inside "host" but is not named in the description
    record = nvd_record(
        "CVE-2025-0004",
        [{"vendor": "Acme", "product": "OS"}],
        cpe="cpe:2.3:a:acme:web_console:1.0:*:*:*:*:*:*:*",
        text="The Web Console lets a remote host run code.",
    )
    write_nvd(tmp_path, [record])

    found = vendor_products(tmp_path, ["CVE-2025-0004"])

    assert found["CVE-2025-0004"][0] == "Acme / Web Console"


def test_when_nothing_is_named_the_first_cna_entry_beats_the_cpe(tmp_path):
    record = nvd_record(
        "CVE-2025-0005",
        [{"vendor": "Microsoft", "product": "Microsoft SharePoint Server 2019"}],
        cpe="cpe:2.3:a:microsoft:sharepoint_server:2019:*:*:*:*:*:*:*",
        text="Code injection in Microsoft Office SharePoint lets an attacker run code.",
    )
    only_cpe = nvd_record(
        "CVE-2025-0006",
        [],
        cpe="cpe:2.3:a:openbsd:openssh:9.7:*:*:*:*:*:*:*",
        text="A race condition in the server lets a remote attacker run code.",
    )
    write_nvd(tmp_path, [record, only_cpe])

    found = vendor_products(tmp_path, ["CVE-2025-0005", "CVE-2025-0006"])

    assert found["CVE-2025-0005"][0] == "Microsoft / Microsoft SharePoint Server 2019"
    assert found["CVE-2025-0006"][0] == "OpenBSD / Openssh"
