import base64
import json
import re
import time
from pathlib import Path

import requests


class CfEncoder:
    def __init__(self, alphabet):
        self.alphabet = alphabet or "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    @staticmethod
    def _fnv1a(data):
        h = 2166136261
        for b in data:
            h ^= b
            h = (h * 16777619) & 0xFFFFFFFF
        return 2779062077 if h == 0 else h

    @staticmethod
    def _xorshift(x):
        x ^= x << 13
        x &= 0xFFFFFFFF
        x ^= x >> 17
        x ^= x << 5
        return x & 0xFFFFFFFF

    @staticmethod
    def _reverse_bits(value, width):
        out = 0
        for _ in range(width):
            out = (out << 1) | (value & 1)
            value >>= 1
        return out

    def _scramble(self, data):
        key = CfEncoder._fnv1a(self.alphabet.encode())
        table = self.alphabet.encode()
        buf = bytearray(data)
        for i in range(len(buf)):
            key = CfEncoder._xorshift(key)
            buf[i] ^= (key >> 24) & 255
            buf[i] ^= table[i % 64]
        return bytes(buf)

    LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35,
                43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
    LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
                 4, 4, 4, 4, 5, 5, 5, 5, 0]
    DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193,
                 12289, 16385, 24577]
    DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
                  9, 9, 10, 10, 11, 11, 12, 12, 13, 13]

    @classmethod
    def _deflate(cls, data):
        code = [0] * 288
        size = [0] * 288
        for n in range(288):
            if n < 144:
                v, w = 48 + n, 8
            elif n < 256:
                v, w = 400 + n - 144, 9
            elif n < 280:
                v, w = n - 256, 7
            else:
                v, w = n - 88, 8
            code[n] = cls._reverse_bits(v, w)
            size[n] = w

        out = bytearray()
        chunk = 0
        used = 0

        def put(value, width):
            nonlocal chunk, used
            chunk |= value << used
            used += width
            while used >= 8:
                out.append(chunk & 255)
                chunk >>= 8
                used -= 8

        def emit(sym):
            put(code[sym], size[sym])

        def emit_pair(length, dist):
            idx = 0
            for i in range(len(cls.LEN_BASE)):
                if length <= cls.LEN_BASE[i] + (1 << cls.LEN_EXTRA[i]) - 1:
                    idx = i
                    break
            emit(257 + idx)
            if cls.LEN_EXTRA[idx]:
                put(length - cls.LEN_BASE[idx], cls.LEN_EXTRA[idx])
            for i in range(len(cls.DIST_BASE)):
                if dist <= cls.DIST_BASE[i] + (1 << cls.DIST_EXTRA[i]) - 1:
                    put(cls._reverse_bits(i, 5), 5)
                    if cls.DIST_EXTRA[i]:
                        put(dist - cls.DIST_BASE[i], cls.DIST_EXTRA[i])
                    break

        head = [-1] * 8192
        prev = [-1] * 32768

        def hash_at(i):
            return (((data[i] << 5) ^ (data[i + 1] << 2)) ^ data[i + 2]) & 8191

        def insert(i):
            h = hash_at(i)
            old = head[h]
            prev[i & 32767] = old
            head[h] = i
            return old

        put(1, 1)   # final block
        put(1, 2)   # fixed huffman

        n = len(data)
        i = 0
        while i < n:
            best_len = 0
            best_dist = 0
            if i + 3 <= n:
                cand = insert(i)
                tries = 0
                while cand >= 0 and cand < i and i - cand <= 32768 and tries < 2:
                    limit = n - i
                    if limit > 258:
                        limit = 258
                    length = 0
                    while length < limit and data[cand + length] == data[i + length]:
                        length += 1
                    if length > best_len and length > 2:
                        best_len = length
                        best_dist = i - cand
                        if limit == length:
                            tries = 2
                    cand = prev[cand & 32767]
                    tries += 1
            if best_len > 2:
                emit_pair(best_len, best_dist)
                k = 1
                while k < best_len and i + k + 3 <= n:
                    insert(i + k)
                    k += 1
                i += best_len
            else:
                emit(data[i])
                i += 1

        emit(256)   # end of block
        if used > 0:
            out.append(chunk & 255)
        return bytes(out)

    def _base64(self, data):
        out = []
        n = len(data)
        i = 0
        while i + 3 <= n:
            v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2]
            out.append(self.alphabet[(v >> 18) & 63])
            out.append(self.alphabet[(v >> 12) & 63])
            out.append(self.alphabet[(v >> 6) & 63])
            out.append(self.alphabet[v & 63])
            i += 3
        left = n - i
        if left == 1:
            v = data[i] << 16
            out.append(self.alphabet[(v >> 18) & 63])
            out.append(self.alphabet[(v >> 12) & 63])
        elif left == 2:
            v = (data[i] << 16) | (data[i + 1] << 8)
            out.append(self.alphabet[(v >> 18) & 63])
            out.append(self.alphabet[(v >> 12) & 63])
            out.append(self.alphabet[(v >> 6) & 63])
        return "".join(out)

    def pack(self, text):
        raw = b"" if text is None else text.encode()
        body = raw
        compressed = 0
        if len(raw) >= 128:
            packed = CfEncoder._deflate(raw)
            if len(packed) < len(raw):
                body = packed
                compressed = 1
        return self._base64(self._scramble(bytes([253, 1, compressed]) + body))


class CfSolver:
    def __init__(self):
        self.host = "www.coser.wang"
        self.ray = ""
        self.path = ""
        self.cookie = ""
        self.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 Edg/151.0.0.0"
        self.alphabet = ""

    @staticmethod
    def _decode_str(enc, seed):
        raw = base64.b64decode(enc + "=" * (-len(enc) % 4))
        out = []
        key = seed
        i = 0
        while i < len(raw):
            key = ((key << 8) | (key >> 8)) & 0xFFFF
            value = raw[i] ^ (key >> 8)
            i += 1
            if value == 255:
                key = ((key << 8) | (key >> 8)) & 0xFFFF
                value = raw[i] ^ (key >> 8)
                i += 1
                key = ((key << 8) | (key >> 8)) & 0xFFFF
                value |= (raw[i] ^ (key >> 8)) << 8
                i += 1
            out.append(chr(value))
        return "".join(out)

    def fetch(self):
        headers = {
            'User-Agent': self.ua,
            'Accept-Encoding': "gzip, deflate",
            'sec-ch-ua-platform': "\"Windows\"",
            'sec-ch-ua': "\"Not=A?Brand\";v=\"99\", \"Microsoft Edge\";v=\"151\", \"Chromium\";v=\"151\"",
            'sec-ch-ua-mobile': "?0",
            'sec-fetch-site': "same-origin",
            'sec-fetch-mode': "no-cors",
            'sec-fetch-dest': "script",
            'accept-language': "zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6"
        }

        try:
            page = requests.get(
                f"https://{self.host}/",
                headers={
                    'User-Agent': self.ua,
                    'Accept': "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    'accept-language': headers['accept-language']
                },
                timeout=30
            )
            found = re.search(r"orchestrate/chl_page/v1\?ray=([a-f0-9]+)", page.text)
            if not found:
                return
            self.ray = found.group(1)

            resp = requests.get(
                f"https://{self.host}/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray={self.ray}",
                headers=headers,
                timeout=30
            )
            script = resp.text
            if resp.status_code != 200 or not script:
                return

            dec = re.search(
                r"([A-Za-z0-9_$]+)=\(function\([^)]*\)\{var \w+=\{__proto__:null\}.*?atob\([^)]*\),\w+=(\d+),",
                script,
                re.S
            )
            if not dec:
                return
            name, seed = dec.group(1), int(dec.group(2))

            values = [self._decode_str(s, seed) for s in re.findall(rf"{re.escape(name)}\(`([^`]+)`\)", script)]

            table = next((v for v in values if len(v) in (64, 65) and all(c.isalnum() or c in "-$+" for c in v)), None)
            if table:
                self.alphabet = table

            path = next((v for v in values if v.startswith("/jsd/oneshot/")), None)
            if path:
                self.path = path.removeprefix("/jsd/oneshot/").rstrip("/")

        except Exception:
            return

    def solve(self):
        fp_path = Path(__file__).with_name("fingerprint.json")
        with open(fp_path, encoding="utf-8") as f:
            fingerprint = json.load(f)

        payload = {"t": int(time.time()), **fingerprint}
        body = CfEncoder(self.alphabet).pack(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))

        headers = {
            'User-Agent': self.ua,
            'Accept-Encoding': "gzip, deflate",
            'sec-ch-ua-platform': "\"Windows\"",
            'sec-ch-ua': "\"Not=A?Brand\";v=\"99\", \"Microsoft Edge\";v=\"151\", \"Chromium\";v=\"151\"",
            'content-type': "text/plain;charset=UTF-8",
            'sec-ch-ua-mobile': "?0",
            'origin': f"https://{self.host}",
            'sec-fetch-site': "same-origin",
            'sec-fetch-mode': "cors",
            'sec-fetch-dest': "empty",
            'accept-language': "zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6",
            'priority': "u=1, i"
        }

        try:
            resp = requests.post(
                f"https://{self.host}/cdn-cgi/challenge-platform/h/b/jsd/oneshot/{self.path}/{self.ray}",
                data=body,
                headers=headers,
                timeout=30
            )
            self.cookie = resp.cookies.get("cf_clearance", "")
        except Exception:
            self.cookie = ""


def get_token():
    solver = CfSolver()
    solver.fetch()
    solver.solve()
    return solver.cookie
