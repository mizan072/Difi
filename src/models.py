# -*- coding: utf-8 -*-
"""
This module contains data models used throughout the application.
"""

import time
import collections
import statistics
import hashlib
from datetime import datetime


class NetworkAddress:
    """Represents a MAC address."""
    def __init__(self, mac):
        if isinstance(mac, int):
            self._int_repr = mac
            self._str_repr = self._int2mac(mac)
        elif isinstance(mac, str):
            self._str_repr = mac.replace('-', ':').replace('.', ':').upper()
            self._int_repr = self._mac2int(mac)
        else:
            raise ValueError('MAC address must be string or integer')

    @property
    def string(self):
        """Returns the string representation of the MAC address."""
        return self._str_repr

    @string.setter
    def string(self, value):
        self._str_repr = value
        self._int_repr = self._mac2int(value)

    @property
    def integer(self):
        """Returns the integer representation of the MAC address."""
        return self._int_repr

    @integer.setter
    def integer(self, value):
        self._int_repr = value
        self._str_repr = self._int2mac(value)

    def __int__(self):
        return self.integer

    def __str__(self):
        return self.string

    def __iadd__(self, other):
        self.integer += other
        return self

    def __isub__(self, other):
        self.integer -= other
        return self

    def __eq__(self, other):
        return self.integer == other.integer

    def __ne__(self, other):
        return self.integer != other.integer

    def __lt__(self, other):
        return self.integer < other.integer

    def __gt__(self, other):
        return self.integer > other.integer

    @staticmethod
    def _mac2int(mac):
        return int(mac.replace(':', ''), 16)

    @staticmethod
    def _int2mac(mac):
        mac = hex(mac).split('x')[-1].upper()
        mac = mac.zfill(12)
        mac = ':'.join(mac[i:i+2] for i in range(0, 12, 2))
        return mac

    def __repr__(self):
        return f'NetworkAddress(string={self._str_repr}, integer={self._int_repr})'


class PixiewpsData:
    """Data structure to hold PixieWPS parameters."""
    def __init__(self):
        self.pke = ''
        self.pkr = ''
        self.e_hash1 = ''
        self.e_hash2 = ''
        self.authkey = ''
        self.e_nonce = ''

    def clear(self):
        """Clears all data."""
        self.__init__()

    def got_all(self):
        """Checks if all necessary parameters are present."""
        return (self.pke and self.pkr and self.e_nonce and self.authkey
                and self.e_hash1 and self.e_hash2)

    def get_pixie_cmd(self, full_range=False):
        """Generates the pixiewps command."""
        pixiecmd = (f"pixiewps --pke {self.pke} --pkr {self.pkr} --e-hash1 {self.e_hash1} "
                    f"--e-hash2 {self.e_hash2} --authkey {self.authkey} --e-nonce {self.e_nonce}")
        if full_range:
            pixiecmd += ' --force'
        return pixiecmd


class ConnectionStatus:
    """Tracks the status of the WPS connection."""
    def __init__(self):
        self.status = ''   # Must be WSC_NACK, WPS_FAIL or GOT_PSK
        self.last_m_message = 0
        self.essid = ''
        self.wpa_psk = ''
        self.bssid = ''

    def is_first_half_valid(self):
        """Checks if the first half of the PIN is valid."""
        return self.last_m_message > 5

    def clear(self):
        """Resets the status."""
        self.__init__()


class BruteforceStatus:
    """Tracks the status of a bruteforce attack."""
    def __init__(self):
        self.start_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.mask = ''
        self.last_attempt_time = time.time()   # Last PIN attempt start time
        self.attempts_times = collections.deque(maxlen=15)
        self.total_attempts = 0
        self.successful_attempts = 0
        self.failed_attempts = 0
        self.counter = 0
        self.statistics_period = 5
        self.session_id = hashlib.md5(str(time.time()).encode()).hexdigest()[:8]

    def display_status(self):
        """Displays the current status of the bruteforce attack."""
        if not self.attempts_times:
            return

        average_pin_time = statistics.mean(self.attempts_times)
        if len(self.mask) == 4:
            percentage = int(self.mask) / 11000 * 100
        else:
            try:
                percentage = ((10000 / 11000) + (int(self.mask[4:]) / 11000)) * 100
            except ValueError:
                percentage = 0

        # Enhanced status display
        success_rate = (self.successful_attempts / max(self.total_attempts, 1)) * 100
        start_dt = datetime.strptime(self.start_time, "%Y-%m-%d %H:%M:%S")
        elapsed_time = time.time() - time.mktime(start_dt.timetuple())

        eta = 0
        if percentage > 0:
            eta = (elapsed_time / max(percentage, 1)) * (100 - percentage)

        print(f'[*] Progress: {percentage:.2f}% | Session: {self.session_id}')
        print(f'[*] Speed: {average_pin_time:.2f}s/pin | Success Rate: {success_rate:.1f}%')
        print(f'[*] ETA: {eta/60:.1f} min | Attempts: {self.total_attempts}')

    def register_attempt(self, mask):
        """Registers a new attempt."""
        self.mask = mask
        self.counter += 1
        self.total_attempts += 1
        current_time = time.time()
        self.attempts_times.append(current_time - self.last_attempt_time)
        self.last_attempt_time = current_time
        if self.counter == self.statistics_period:
            self.counter = 0
            self.display_status()

    def clear(self):
        """Resets the status."""
        self.__init__()
