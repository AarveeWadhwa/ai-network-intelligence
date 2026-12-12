from pathlib import Path

from app.agent.config import AgentSettings
from app.agent.fixer import FixGenerator, choose_fixed_version
from app.agent.models import Category, Finding, Severity


def _f(rule, file, line, cat=Category.SAST, **kw):
    return Finding(id=f"F-{rule[:6]}{line}", fingerprint=f"fp{rule}{line}", tool="semgrep", category=cat, rule_id=rule, title=rule,
                   severity=Severity.HIGH, file=file, line_start=line, line_end=line, **kw)


def _gen(tmp_path):
    return FixGenerator(AgentSettings(repo_root=tmp_path, data_dir=tmp_path / "d", gemini_api_key=""), None)


def _fix(tmp_path, code, rule, line):
    (tmp_path / "m.py").write_text(code)
    proposals, skipped = _gen(tmp_path).generate([_f(rule, "m.py", line)], tmp_path)
    return proposals, skipped


def test_yaml_and_hash_and_tls(tmp_path):
    code = "import yaml, hashlib, requests\nyaml.load(s)\nhashlib.md5(b'x')\nrequests.get(u, verify=False)\n"
    (tmp_path / "m.py").write_text(code)
    fs = [_f("x.yaml-unsafe-load", "m.py", 2), _f("x.weak-hash-md5", "m.py", 3), _f("x.tls-verification-disabled", "m.py", 4)]
    proposals, skipped = _gen(tmp_path).generate(fs, tmp_path)
    text = proposals[0].patched_text
    assert "yaml.safe_load(s)" in text and "hashlib.sha256(" in text and "verify=True" in text and not skipped
    assert proposals[0].manual_followups and proposals[0].diff.startswith("--- a/m.py")


def test_sql_injection_fstring_and_concat_become_parameterised(tmp_path):
    code = ('import sqlite3\n\ndef a(c, n):\n    c.execute(f"SELECT * FROM t WHERE n = \'{n}\'")\n\n'
            'def b(c, x, y):\n    c.execute("SELECT * FROM t WHERE x = \'" + x + "\' AND y = \'" + y + "\'")\n')
    (tmp_path / "m.py").write_text(code)
    proposals, _ = _gen(tmp_path).generate([_f("x.sql-injection", "m.py", 4), _f("x.sql-injection", "m.py", 7)], tmp_path)
    text = proposals[0].patched_text
    assert 'c.execute("SELECT * FROM t WHERE n = ?", (n,))' in text
    assert 'c.execute("SELECT * FROM t WHERE x = ? AND y = ?", (x, y))' in text


def test_sql_fix_refused_when_driver_unknown(tmp_path):
    proposals, skipped = _fix(tmp_path, 'def a(c, n):\n    c.execute(f"SELECT {n}")\n', "x.sql-injection", 2)
    assert not proposals and skipped


def test_shell_true_and_os_system_become_argv(tmp_path):
    code = ('import subprocess, os\n\ndef a(h):\n    return subprocess.run("ping -c 1 " + h, shell=True, text=True)\n\n'
            'def b(n):\n    os.system("tar czf /tmp/" + n + ".tgz /var/log")\n')
    (tmp_path / "m.py").write_text(code)
    proposals, _ = _gen(tmp_path).generate([_f("x.subprocess-shell-true", "m.py", 4), _f("x.os-system-dynamic", "m.py", 7)], tmp_path)
    text = proposals[0].patched_text
    assert 'subprocess.run(["ping", "-c", "1", h], text=True)' in text
    assert 'subprocess.run(["tar", "czf", f"/tmp/{n}.tgz", "/var/log"], check=False)' in text


def test_shell_metacharacters_are_not_auto_fixed(tmp_path):
    proposals, skipped = _fix(tmp_path, 'import subprocess\nsubprocess.run("cat " + f + " | grep x", shell=True)\n', "x.subprocess-shell-true", 2)
    assert not proposals and skipped


def test_debug_eval_add_imports_once(tmp_path):
    code = '"""doc"""\nimport flask\n\napp.run(debug=True)\nx = eval(y)\n'
    (tmp_path / "m.py").write_text(code)
    proposals, _ = _gen(tmp_path).generate([_f("x.debug-mode", "m.py", 4), _f("x.eval-dynamic", "m.py", 5)], tmp_path)
    text = proposals[0].patched_text
    assert text.count("import os") == 1 and text.count("import ast") == 1 and "ast.literal_eval(y)" in text


def test_hardcoded_secret_replaced_with_env_lookup_and_followups(tmp_path):
    value = "s3" + "cr3t" + "Val" + "ue99"                # built at runtime: keeps the repo clean for secret scanners
    (tmp_path / "m.py").write_text(f'import sys\nTOKEN = "{value}"\n')
    f = _f("aws-access-token", "m.py", 2, cat=Category.SECRET)
    proposals, _ = _gen(tmp_path).generate([f], tmp_path)
    assert 'TOKEN = os.environ["TOKEN"]' in proposals[0].patched_text and "import os" in proposals[0].patched_text
    assert any("Rotate" in x for x in proposals[0].manual_followups)


def test_requirements_upgrade_chooses_lowest_sufficient_same_major(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3.1\nrequests==2.19.1  # keep\n")
    fs = [_f("CVE-1", "requirements.txt", None, Category.DEPENDENCY, package="PyYAML", installed_version="5.3.1", fixed_version="5.4"),
          _f("CVE-2", "requirements.txt", None, Category.DEPENDENCY, package="requests", installed_version="2.19.1", fixed_version="2.20.0, 3.0.0"),
          _f("CVE-3", "requirements.txt", None, Category.DEPENDENCY, package="requests", installed_version="2.19.1", fixed_version="2.31.0")]
    proposals, _ = _gen(tmp_path).generate(fs, tmp_path)
    text = proposals[0].patched_text
    assert "pyyaml==5.4" in text and "requests==2.31.0  # keep" in text
    assert choose_fixed_version("2.19.1", "2.20.0, 3.0.0") == "2.20.0" and choose_fixed_version("1.0", None) is None


def test_protected_paths_and_traversal_are_refused(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.py").write_text("import yaml\nyaml.load(s)\n")
    fs = [_f("x.yaml-unsafe-load", ".github/workflows/ci.py", 2), _f("x.yaml-unsafe-load", "../outside.py", 2)]
    proposals, skipped = _gen(tmp_path).generate(fs, tmp_path)
    assert not proposals and len(skipped) == 2


def test_invalid_patch_is_discarded(tmp_path):
    (tmp_path / "m.py").write_text("x = (\nyaml.load(s)\n")          # file already invalid -> patch must not be produced
    proposals, _ = _gen(tmp_path).generate([_f("x.yaml-unsafe-load", "m.py", 2)], tmp_path)
    assert not proposals
