"""scripts/fetch_splunk_attack_data.py helpers and scripts/gen_attack_revocations.py."""
import json

import pytest


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("2024-03-01T10:11:12Z", "2024-03-01T10:11:12Z"),
        ("2024-03-01 10:11:12.1234567Z", "2024-03-01T10:11:12.123456Z"),
        ("2024-03-01T12:11:12+02:00", "2024-03-01T10:11:12Z"),
        ("not a date", "2026-01-01T00:00:00Z"),
        (None, "2026-01-01T00:00:00Z"),
    ],
)
def test_normalize_iso_timestamp(splunk_fetch, raw, expected):
    assert splunk_fetch.normalize_iso_timestamp(raw) == expected


def test_convert_cloudtrail_record_direct_and_eventbridge(splunk_fetch):
    rec = {
        "eventID": "ct-1",
        "eventTime": "2024-03-01T10:11:12Z",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "StopLogging",
        "awsRegion": "ap-southeast-1",
        "sourceIPAddress": "198.51.100.214",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci"},
        "requestParameters": {"name": "trail"},
        "errorCode": "AccessDenied",
    }
    evt = splunk_fetch.convert_ct_record(rec, "uid")
    data = evt["payload"]["data"]
    assert evt["event_id"] == "ct-1" and evt["host"] == "aws-ap-southeast-1"
    assert data["event_name"] == "StopLogging" and data["error_code"] == "AccessDenied"
    assert json.loads(data["request_parameters_summary"]) == {"name": "trail"}

    wrapped = splunk_fetch.convert_ct_record({"detail": rec}, "uid")
    assert wrapped["payload"]["data"]["event_name"] == "StopLogging"
    assert splunk_fetch.convert_ct_record({"eventName": "x"}, "uid") is None


def test_request_parameters_are_truncated(splunk_fetch):
    rec = {"eventSource": "s3.amazonaws.com", "eventName": "PutObject", "requestParameters": "x" * 5000}
    summary = splunk_fetch.convert_ct_record(rec, "uid")["payload"]["data"]["request_parameters_summary"]
    assert len(summary) == 1500


def test_iter_json_objects_skips_broken_lines(splunk_fetch):
    text = '{"a": 1}{"b": 2}\nnot json at all\n[1, 2]\n'
    assert list(splunk_fetch.iter_json_objects(text)) == [{"a": 1}, {"b": 2}, [1, 2]]


def test_score_prefers_keyword_order_and_log_source(splunk_fetch):
    keywords = ["comsvcs", "rundll32"]
    sysmon = splunk_fetch.score_blob_for_technique("T1003.001/atomic/windows-sysmon_comsvcs.log", keywords)
    other = splunk_fetch.score_blob_for_technique("T1003.001/atomic/rundll32.txt", keywords)
    assert sysmon > other > 0
    assert splunk_fetch.score_blob_for_technique("unrelated.txt", keywords) == 0


def attack_pattern(stix_id, ext_id, revoked=False):
    return {
        "type": "attack-pattern",
        "id": stix_id,
        "revoked": revoked,
        "external_references": [{"source_name": "mitre-attack", "external_id": ext_id}],
    }


def test_revocation_table_follows_chains_to_current_ids(revocations, tmp_path, monkeypatch):
    bundle = {
        "objects": [
            {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "99.1"},
            attack_pattern("ap--old", "T1562.001", revoked=True),
            attack_pattern("ap--mid", "T1600", revoked=True),
            attack_pattern("ap--new", "T1685"),
            attack_pattern("ap--live", "T1003.001"),
            {"type": "relationship", "id": "relationship--1", "relationship_type": "revoked-by", "source_ref": "ap--old", "target_ref": "ap--mid"},
            {"type": "relationship", "id": "relationship--2", "relationship_type": "revoked-by", "source_ref": "ap--mid", "target_ref": "ap--new"},
        ]
    }
    src = tmp_path / "enterprise-attack.json"
    src.write_text(json.dumps(bundle), encoding="utf-8")
    out = tmp_path / "attack_revocations.rs"
    monkeypatch.setattr(revocations, "OUT_FILE", out)
    monkeypatch.setattr(revocations, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(revocations.sys, "argv", ["gen", str(src)])

    assert revocations.main() == 0
    text = out.read_text(encoding="utf-8")
    assert 'ATTACK_VERSION: &str = "99.1"' in text
    assert '("T1562.001", "T1685"),' in text, "Chuỗi revoke phải đi tới ID hiện hành cuối cùng"
    assert '("T1600", "T1685"),' in text
    assert "T1003.001" not in text, "ID chưa bị revoke không được đưa vào bảng"
    assert text.index('"T1562.001"') < text.index('"T1600"'), "Bảng phải được sắp xếp"
