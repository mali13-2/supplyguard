import io
import pickle
import zipfile
from collections import OrderedDict

import pytest

from supplyguard.demo import make_demo, dangerous_pickle_bytes
from supplyguard.features import extract_features, guess_package_name
from supplyguard.pickle_scanner import scan_model_file, extract_globals
from supplyguard.static_analyzer import analyze_package
from supplyguard.typosquat import load_popular


@pytest.fixture()
def demo(tmp_path):
    return make_demo(tmp_path)


def test_benign_package_is_clean(demo):
    r = analyze_package(demo["benign_package"])
    assert r.features["has_setup_py"] == 1
    assert r.features["exec_calls"] == 0
    assert r.features["setup_cmdclass"] == 0
    assert r.findings == []


def test_malicious_looking_package_flagged(demo):
    r = analyze_package(demo["typosquat_package"])
    f = r.features
    assert f["setup_cmdclass"] == 1
    assert f["setup_exec_calls"] >= 1
    assert f["setup_decode_calls"] >= 1
    assert f["setup_network_imports"] >= 1
    assert f["env_access"] >= 1
    assert f["sensitive_strings"] >= 1
    assert f["suspicious_urls"] >= 1
    assert any("decodes data and executes it" in x for x in r.findings)


def test_feature_vector_includes_typosquat(demo):
    feats, findings = extract_features(demo["typosquat_package"], load_popular(None))
    assert feats["typosquat_flag"] == 1
    assert "typosquatting" in findings[0]


def test_package_name_guessing():
    assert guess_package_name("requests-2.31.0.tar.gz") == "requests"
    assert guess_package_name("2023-03-20-pydefender-v1.0.0.zip") == "pydefender"
    assert guess_package_name("python_dateutil-2.8.2-py2.py3-none-any.whl") == "python_dateutil"


def test_password_zip_is_read(tmp_path):
    # Datadog-style sample: encrypted zip is not supported by zipfile for
    # writing, so we only check that a normal zip works through the same path.
    z = tmp_path / "2024-01-01-evilpkg-v0.1.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("evilpkg/setup.py", "import os\nos.system('echo hi')\n")
    r = analyze_package(z)
    assert r.features["shell_calls"] == 1


def test_safe_pickle(demo):
    r = scan_model_file(demo["safe_model"])
    assert r.verdict == "safe"


def test_poisoned_pickle(demo):
    r = scan_model_file(demo["poisoned_model"])
    assert r.verdict == "dangerous"
    assert "os.system" in r.dangerous


def test_stack_global_protocol4():
    # Protocol 4 uses STACK_GLOBAL instead of GLOBAL
    class Evil:
        def __reduce__(self):
            import os
            return (os.system, ("echo hi",))
    data = pickle.dumps(Evil(), protocol=4)
    imports, calls = extract_globals(data)
    assert any(i.endswith(".system") for i in imports)
    assert calls >= 1


def test_pytorch_style_zip(tmp_path):
    p = tmp_path / "model.pt"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("archive/data.pkl", dangerous_pickle_bytes())
    assert scan_model_file(p).verdict == "dangerous"


def test_unknown_import_is_suspicious(tmp_path):
    p = tmp_path / "m.pkl"
    p.write_bytes(b"cmylib\nloader\n(tR.")
    assert scan_model_file(p).verdict == "suspicious"


def test_not_a_pickle(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"hello world, not a pickle")
    assert scan_model_file(p).verdict == "not-a-pickle"
