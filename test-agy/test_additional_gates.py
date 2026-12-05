import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'source'))
from patcher.agy import patcher

SCREEN = bytes.fromhex('48 85 c0 0f 84 01 02 03 04 48 85 c0 90 0f 85 01 02 03 04')
AUTH = bytes.fromhex('80 78 08 00 74 3b 48 8b 54 24 70 48 89 50 60')
PRINT = bytes.fromhex('48 85 c0 0f 85 01 02 03 04 48 85 c9 0f 84 01 02 03 04 80 79 08 00 0f 85 01 02 03 04')

class AdditionalEligibilityTests(unittest.TestCase):
    def test_existing_arm64_screen_gate_needs_no_x64_signatures(self):
        data = bytes.fromhex('01 00 00 b5 00 00 00 b4 02 20 40 39 02 00 00 37 00 00 00 94')
        with tempfile.NamedTemporaryFile() as f:
            f.write(data); f.flush()
            self.assertEqual(patcher.get_status(f.name)[0], 'unpatched')
            self.assertEqual(len(patcher.gates_for(data)), 1)

    def test_partial_patch_keeps_existing_backup(self):
        data = SCREEN + AUTH + PRINT
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'agy')
            with open(path, 'wb') as f: f.write(data)
            with open(path + '.agybak', 'wb') as f: f.write(b'original backup')
            with patch('patcher.agy.patcher._copy_to_user_bin'):
                patcher.do_patch_agy(path)
            with open(path + '.agybak', 'rb') as f:
                self.assertEqual(f.read(), b'original backup')

    def test_partially_patched_x64_is_not_complete_and_patch_covers_both_gates(self):
        data = SCREEN + b'\x00' * 32 + AUTH + b'\x00' * 32 + PRINT
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'agy')
            with open(path, 'wb') as f: f.write(data)
            self.assertEqual(patcher.get_status(path)[0], 'unpatched')
            with patch('patcher.agy.patcher._copy_to_user_bin'):
                patcher.do_patch_agy(path)
            self.assertEqual(patcher.get_status(path)[0], 'patched')
            with open(path, 'rb') as f: result = f.read()
            self.assertEqual(len(result), len(data))
            self.assertIn(bytes.fromhex('c6 40 08 01 90 90'), result)
            self.assertIn(bytes.fromhex('48 85 c9 90 0f 85'), result)

    def test_incomplete_x64_signature_is_unknown(self):
        with tempfile.NamedTemporaryFile() as f:
            f.write(SCREEN + AUTH); f.flush()
            self.assertEqual(patcher.get_status(f.name)[0], 'unknown')

if __name__ == '__main__': unittest.main()
