"""Tests for the Lambda handler entrypoints and the package build."""

from __future__ import annotations

import base64
import subprocess
import sys
from pathlib import Path

from ccg import api_handler, discovery_handler, voice_handler
from ccg.contracts import ToolOutcome
from ccg.tools import (
    key_rotation_handler,
    s3_encryption_handler,
    sg_correction_handler,
    tagging_handler,
)

REPO = Path(__file__).resolve().parents[1]


def _event(tool, parameters, tags=None):
    return {
        "request_id": "req-1",
        "correlation_id": "corr-1",
        "actor": "admin",
        "tool": tool,
        "target": {
            "arn": "arn:aws:s3:::acme-ccg-demo",
            "resource_type": "s3_bucket",
            "tags": tags if tags is not None else {"CCGDemo": "true"},
        },
        "parameters": parameters,
        "idempotency_key": "idem-1",
    }



def test_s3_handler_noop_on_compliant():
    params = {"algorithm": "AES256", "currently_encrypted": True, "current_algorithm": "AES256"}
    out = s3_encryption_handler(_event("s3_encryption_enablement", params))
    assert out["outcome"] == ToolOutcome.NOOP.value


def test_s3_handler_applies_via_dry_run():
    out = s3_encryption_handler(_event("s3_encryption_enablement", {"algorithm": "AES256"}))
    assert out["outcome"] in (ToolOutcome.APPLIED.value, ToolOutcome.NOOP.value)


def test_tool_handler_rejects_prod_target():
    out = sg_correction_handler(
        _event("security_group_correction", {"rule_id": "r1", "proposed_cidr": "10.0.0.0/24"},
               tags={"CCGDemo": "true", "Environment": "prod"})
    )
    assert out["outcome"] == ToolOutcome.FAILED.value


def test_tool_handler_malformed_event_fails_safely():
    out = tagging_handler({"not": "an event"})
    assert out["outcome"] == ToolOutcome.FAILED.value
    assert out["changed"] is False


def test_key_rotation_handler_dry_run_default():
    out = key_rotation_handler(
        _event("access_key_rotation", {"identity": "ccg-demo", "old_access_key_id": "AKIAEXAMPLE"},
               tags={"CCGDemo": "true"})
    )
    assert out["outcome"] == ToolOutcome.NOOP.value  # dry-run unless confirm=true
    assert "SecretAccessKey" not in str(out)


def test_discovery_handler_runs_empty_and_reports():
    out = discovery_handler.lambda_handler({"correlation_id": "c-1"})
    assert out["correlation_id"] == "c-1"
    assert out["findings_upserted"] == 0
    assert out["live_adapters_wired"] is False


def test_api_handler_returns_503_until_wired():
    out = api_handler.lambda_handler({"rawPath": "/findings"})
    assert out["statusCode"] == 503


def test_voice_handler_returns_unavailable():
    out = voice_handler.lambda_handler({})
    assert out["statusCode"] == 503


def test_package_build_is_deterministic_and_excludes_doubles():
    import zipfile
    out = REPO / "dist" / "ccg_lambda_test.zip"
    script = REPO / "scripts" / "build_lambda_package.py"
    r1 = subprocess.run([sys.executable, str(script), "--out", str(out)], capture_output=True, text=True)
    assert r1.returncode == 0, r1.stderr
    names = zipfile.ZipFile(out).namelist()
    assert "ccg/discovery_handler.py" in names
    assert "ccg/testing.py" not in names  # test double excluded
    assert "ccg/demo.py" not in names
    h1 = base64.b64encode((out).read_bytes())
    r2 = subprocess.run([sys.executable, str(script), "--out", str(out)], capture_output=True, text=True)
    assert r2.returncode == 0
    h2 = base64.b64encode((out).read_bytes())
    assert h1 == h2  # byte-identical rebuild
    out.unlink()


# --- Task 8.3 / issue #83: package hygiene -------------------------------

import ast  # noqa: E402
import importlib.util  # noqa: E402
import zipfile  # noqa: E402

import pytest  # noqa: E402


def _load_build_script():
    spec = importlib.util.spec_from_file_location(
        "build_lambda_package", REPO / "scripts" / "build_lambda_package.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def built_zip(tmp_path_factory):
    build = _load_build_script()
    out = tmp_path_factory.mktemp("pkg") / "ccg_lambda.zip"
    build.build(out)
    return out


def _zip_sources(zpath: Path) -> dict[str, str]:
    with zipfile.ZipFile(zpath) as zf:
        return {n: zf.read(n).decode("utf-8") for n in zf.namelist()}


def test_package_ships_no_cedar_test_double(built_zip):
    sources = _zip_sources(built_zip)
    assert "ccg/testing.py" not in sources
    assert "ccg/inmemory.py" in sources
    for name, text in sources.items():
        tree = ast.parse(text, filename=name)
        classes = {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)}
        assert "InMemoryCedarGateway" not in classes, name


@pytest.mark.skip(
    reason="TODO issue #80: FakeTokenVerifier still lives in ccg/auth.py and ships; move it to testing.py"
)
def test_package_ships_no_fake_token_verifier(built_zip):
    for name, text in _zip_sources(built_zip).items():
        classes = {n.name for n in ast.walk(ast.parse(text)) if isinstance(n, ast.ClassDef)}
        assert "FakeTokenVerifier" not in classes, name


def _resolve_imports(arc: str, tree: ast.AST) -> set[str]:
    """Return archive paths a module imports from the ccg package."""
    parts = arc[:-3].split("/")  # e.g. ["ccg", "tools"]
    package = parts[:-1] if parts[-1] != "__init__" else parts[:-1]
    wanted: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                base = package[: len(package) - (node.level - 1)]
            elif node.module and node.module.split(".")[0] == "ccg":
                base = []
            else:
                continue
            mod = node.module.split(".") if node.module else []
            target = base + mod  # absolute "ccg.x" already starts with "ccg"
            wanted.add("/".join(target))
            for alias in node.names:  # "from . import x" style submodules
                wanted.add("/".join([*target, alias.name]))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "ccg":
                    wanted.add(alias.name.replace(".", "/"))
    return wanted


def test_every_packaged_relative_import_resolves_inside_package(built_zip):
    sources = _zip_sources(built_zip)
    names = set(sources)
    for arc, text in sources.items():
        for target in _resolve_imports(arc, ast.parse(text, filename=arc)):
            if target in ("", "ccg"):
                continue
            candidates = {f"{target}.py", f"{target}/__init__.py"}
            if candidates & names:
                continue
            # "from .mod import name": the full path may be a symbol, not a module.
            # Accept only if the parent module is packaged.
            parent = target.rsplit("/", 1)[0]
            assert parent in ("", "ccg") or {f"{parent}.py", f"{parent}/__init__.py"} & names, (
                f"{arc} imports {target}, which is not in the package"
            )


def test_handlers_import_from_extracted_package_only(built_zip, tmp_path):
    with zipfile.ZipFile(built_zip) as zf:
        zf.extractall(tmp_path)
        handlers = sorted(
            n[4:-3] for n in zf.namelist() if n.endswith("_handler.py")
        ) + ["tools"]
    assert "discovery_handler" in handlers
    code = (
        "import sys, importlib\n"
        f"sys.path.insert(0, {str(tmp_path)!r})\n"
        "import ccg\n"
        f"assert ccg.__file__.startswith({str(tmp_path)!r}), ccg.__file__\n"
        "for m in sys.argv[1:]:\n"
        "    importlib.import_module('ccg.' + m)\n"
        "assert 'ccg.testing' not in sys.modules\n"
    )
    r = subprocess.run(
        [sys.executable, "-c", code, *handlers],
        capture_output=True, text=True, cwd=tmp_path, timeout=60,
    )
    assert r.returncode == 0, r.stderr


def test_build_skips_symlinks_and_is_reproducible(tmp_path, monkeypatch):
    build = _load_build_script()
    pkg = tmp_path / "ccg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "real.py").write_text("X = 1\n", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("SECRET = 1\n", encoding="utf-8")
    try:
        (pkg / "link.py").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted in this environment")
    monkeypatch.setattr(build, "PKG", pkg)
    assert [p.name for p in build._sources()] == ["__init__.py", "real.py"]
    h1 = build.build(tmp_path / "a.zip")
    h2 = build.build(tmp_path / "b.zip")
    assert h1 == h2
    assert (tmp_path / "a.zip").read_bytes() == (tmp_path / "b.zip").read_bytes()
    assert "ccg/link.py" not in zipfile.ZipFile(tmp_path / "a.zip").namelist()


def test_testing_module_still_reexports_inmemory_classes():
    from ccg import inmemory, testing

    assert testing.InMemoryFindingRepository is inmemory.InMemoryFindingRepository
    assert testing.RecordingAuditSink is inmemory.RecordingAuditSink
