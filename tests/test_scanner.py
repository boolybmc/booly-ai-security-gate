import tempfile
import unittest
from pathlib import Path
from scanner import parse_requirements_packages, scan_directory, scan_python_source


class TestBoolySecurityGate(unittest.TestCase):
    def test_detects_command_injection_pickle_yaml_sqli_and_secrets(self) -> None:
        bad = (
            "import os, subprocess, pickle, yaml\n"
            "KEY = 'AKIA' + '1234567890ABCDEF'\n"
            "RAW = 'AKIA1234567890ABCDEF'\n"
            "def f(u, cur):\n"
            "    subprocess.run(u, shell=True)\n"
            "    pickle.loads(u)\n"
            "    yaml.load(u)\n"
            "    cur.execute(f'SELECT * FROM t WHERE id={u}')\n"
            "    return eval(u)\n"
        )
        hits = scan_python_source(bad, "vuln.py")
        cwes = {h["cwe"] for h in hits}
        self.assertTrue({"CWE-78", "CWE-502", "CWE-89", "CWE-94", "CWE-798"}.issubset(cwes))

    def test_clean_code_has_zero_findings(self) -> None:
        good = (
            "import subprocess, yaml, json\n"
            "def safe(arg, cur):\n"
            "    subprocess.run(['echo', arg], shell=False, check=True)\n"
            "    yaml.safe_load('a: 1')\n"
            "    cur.execute('SELECT * FROM t WHERE id=?', (arg,))\n"
            "    return json.loads('{}')\n"
        )
        self.assertEqual(scan_python_source(good, "safe.py"), [])

    def test_directory_and_requirements_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "app.py").write_text("import os\nos.system('ls')\n", encoding="utf-8")
            (p / "requirements.txt").write_text("langchain==0.1.0\n# comment\nfastapi>=0.110\n", encoding="utf-8")
            rep = scan_directory(p, check_osv=False)
            self.assertEqual(rep["files_scanned"], 1)
            self.assertEqual(rep["total_findings"], 1)
            pkgs = dict(parse_requirements_packages(p))
            self.assertEqual(pkgs["langchain"], "0.1.0")
            self.assertIsNone(pkgs["fastapi"])


if __name__ == "__main__":
    unittest.main()
