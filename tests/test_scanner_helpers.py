import tempfile, unittest, zipfile
from pathlib import Path
from scanner import _safe_extract
class ScannerSafetyTests(unittest.TestCase):
    def test_rejects_zip_slip(self):
        with tempfile.TemporaryDirectory() as td:
            z=Path(td)/"bad.zip"
            with zipfile.ZipFile(z,"w") as f: f.writestr("../escape.txt","x")
            with self.assertRaises(ValueError): _safe_extract(z,Path(td)/"out")
if __name__=="__main__": unittest.main()
