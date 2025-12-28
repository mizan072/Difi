# -*- coding: utf-8 -*-
"""
This module contains utility functions.
"""

import sys
import subprocess
import random


def recvuntil(pipe, what):
    """Reads from pipe until the 'what' string is found."""
    s = ''
    while True:
        inp = pipe.stdout.read(1)
        if inp == '':
            return s
        s += inp
        if what in s:
            return s


def get_hex(line):
    """Extracts hex string from a line."""
    a = line.split(':', 3)
    return a[2].replace(' ', '').upper()


def die(msg):
    """Prints an error message and exits."""
    sys.stderr.write(msg + '\n')
    sys.exit(1)


def iface_up(iface, down=False):
    """Brings a network interface up or down."""
    action = 'down' if down else 'up'
    cmd = f'ip link set {iface} {action}'
    res = subprocess.run(cmd, shell=True, stdout=sys.stdout, stderr=sys.stdout, check=False)
    return res.returncode == 0


def randomize_mac(interface):
    """Randomize MAC address for stealth"""
    try:
        # Generate random MAC address
        mac = [0x00, 0x16, 0x3e,
               random.randint(0x00, 0x7f),
               random.randint(0x00, 0xff),
               random.randint(0x00, 0xff)]
        mac_str = ':'.join(map(lambda x: "%02x" % x, mac))

        # Set the new MAC address
        cmd_down = f'ip link set {interface} down'
        cmd_mac = f'ip link set {interface} address {mac_str}'
        cmd_up = f'ip link set {interface} up'

        subprocess.run(cmd_down, shell=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
        result = subprocess.run(cmd_mac, shell=True, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, check=False)
        subprocess.run(cmd_up, shell=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)

        if result.returncode == 0:
            print(f'[+] MAC address randomized to: {mac_str}')
            return mac_str
        else:
            print('[-] Failed to randomize MAC address')
            return None
    except Exception as e:
        print(f'[-] MAC randomization error: {e}')
        return None


def get_signal_strength(interface, bssid):
    """Get signal strength for a specific BSSID"""
    try:
        cmd = f'iw dev {interface} scan | grep -A 5 -B 5 {bssid}'
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False)

        for line in result.stdout.split('\n'):
            if 'signal:' in line:
                signal = line.split('signal:')[1].split('dBm')[0].strip()
                return int(float(signal))
        return -100  # Default weak signal
    except Exception:
        return -100
