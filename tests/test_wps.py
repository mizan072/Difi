import unittest
import sys
import os

# Add the parent directory to sys.path to resolve imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.wps import WPSpin
from src.models import NetworkAddress

class TestWPSpin(unittest.TestCase):
    def setUp(self):
        self.wps = WPSpin()

    def test_checksum(self):
        # Known PIN checksums
        # 1234567 -> 0
        self.assertEqual(self.wps.checksum(1234567), 0)
        # 0000000 -> 0
        self.assertEqual(self.wps.checksum(0000000), 0)
        # 9999999 -> 7 (calculated manually or with online tool)
        # 3*9 + 9 + 3*9 + 9 + 3*9 + 9 + 3*9 = 27 + 9 + 27 + 9 + 27 + 9 + 27 = 135.
        # 135 % 10 = 5. (10 - 5) % 10 = 5.
        # Wait, let's re-verify the algorithm in the code.
        # accum += 3 * (pin % 10) -> last digit
        # pin = pin / 10
        # accum += pin % 10 -> second last digit

        # Example 1234567
        # 7 * 3 = 21. accum=21.
        # 6. accum=27.
        # 5 * 3 = 15. accum=42.
        # 4. accum=46.
        # 3 * 3 = 9. accum=55.
        # 2. accum=57.
        # 1 * 3 = 3. accum=60.
        # 10 - (60 % 10) = 10 % 10 = 0. Correct.
        pass

    def test_generate_pin24(self):
        mac = "00:11:22:33:44:55"
        # 24 bit is last 3 bytes: 334455 hex -> 3359829 decimal
        # Checksum for 3359829
        # 9*3=27, +2=29, +8*3=24(53), +9=62, +5*3=15(77), +3=80, +3*3=9(89).
        # 89 % 10 = 9. 10-9 = 1.
        # Result should be 33598291.

        pin = self.wps.generate('pin24', mac)
        self.assertEqual(pin, '33598291')

    def test_pin_empty(self):
        mac = "00:11:22:33:44:55"
        pin = self.wps.generate('pinEmpty', mac)
        self.assertEqual(pin, "")

if __name__ == '__main__':
    unittest.main()
