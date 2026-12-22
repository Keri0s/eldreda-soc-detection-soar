"""Shared helpers: load repo scripts as modules (some file names contain '-')."""
import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def bridge():
    return load_module("custom_eldreda", "configs/wazuh/custom-eldreda.py")


@pytest.fixture(scope="session")
def shipper():
    return load_module("purple_shipper", "scripts/purple_shipper.py")


@pytest.fixture(scope="session")
def splunk_fetch():
    return load_module("fetch_splunk_attack_data", "scripts/fetch_splunk_attack_data.py")


@pytest.fixture(scope="session")
def revocations():
    return load_module("gen_attack_revocations", "scripts/gen_attack_revocations.py")
