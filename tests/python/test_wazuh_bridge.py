"""configs/wazuh/custom-eldreda.py: Wazuh alert -> Eldreda OCSF event."""
import pytest


def alert(data, level=12, mitre=None):
    rule = {"level": level, "id": "100601"}
    if mitre is not None:
        rule["mitre"] = {"id": mitre}
    return {"id": "1700000000.1", "rule": rule, "data": data}


@pytest.mark.parametrize(
    "level, expected",
    [(15, "CRITICAL"), (12, "CRITICAL"), (11, "HIGH"), (8, "HIGH"), (5, "MEDIUM"), (3, "LOW")],
)
def test_wazuh_level_maps_to_severity(bridge, level, expected):
    assert bridge.map_level_to_severity(level) == expected


def test_sysmon_process_alert_becomes_sysmon_payload_with_mitre_ids(bridge):
    data = {
        "log_source": "windows_sysmon",
        "event_id": "1",
        "host": "WEB-FIN-01",
        "parent_image": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
        "image": "C:\\Windows\\System32\\rundll32.exe",
        "command_line": "rundll32.exe comsvcs.dll, #24 684 C:\\Windows\\Temp\\d.dmp full",
        "user": "NT AUTHORITY\\SYSTEM",
        "seq_id": "c01-00533",
    }
    evt = bridge.build_ocsf_event(alert(data, mitre=["T1003.001"]))
    assert evt["host"] == "WEB-FIN-01"
    assert evt["severity"] == "CRITICAL"
    assert evt["event_id"] == "wazuh-1700000000.1-c01-00533"
    assert evt["payload"]["source_type"] == "WindowsSysmonProcess"
    assert evt["payload"]["data"]["image"].endswith("rundll32.exe")
    assert evt["siem_mitre_ids"] == ["T1003.001"]


def test_mitre_id_as_string_and_missing_mitre(bridge):
    data = {"log_source": "windows_security", "event_id": 4624, "host": "DC-CORP-01", "logon_type": "3"}
    assert bridge.build_ocsf_event(alert(data, mitre=" T1078 "))["siem_mitre_ids"] == ["T1078"]
    evt = bridge.build_ocsf_event(alert(data))
    assert "siem_mitre_ids" not in evt
    assert evt["payload"]["data"]["logon_type"] == 3


def test_non_numeric_logon_type_becomes_none(bridge):
    data = {"log_source": "windows_security", "event_id": 4625, "host": "DC-CORP-01", "logon_type": "-"}
    assert bridge.build_ocsf_event(alert(data))["payload"]["data"]["logon_type"] is None


def test_waf_alert_parses_status_and_blocked_flag(bridge):
    data = {
        "log_source": "nginx_waf",
        "host": "EDGE-WAF-01",
        "src_ip": "198.51.100.99",
        "http_method": "GET",
        "http_uri": "/?q=%27",
        "http_status": "403",
        "waf_blocked": "True",
    }
    payload = bridge.build_ocsf_event(alert(data, level=7))["payload"]
    assert payload["source_type"] == "WafNginxEvent"
    assert payload["data"]["status"] == 403
    assert payload["data"]["blocked_by_waf"] is True


def test_unknown_log_source_is_not_forwarded(bridge):
    assert bridge.build_ocsf_event(alert({"log_source": "office365"})) is None
    assert bridge.build_ocsf_event(alert({"log_source": "windows_sysmon", "event_id": "11"})) is None
