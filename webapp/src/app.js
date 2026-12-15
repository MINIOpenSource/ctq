  (function() {
    "use strict";

    const HF_MAIN_BASE = "https://huggingface.co/datasets/miniopendata/tls-ct/resolve/main";
    const MAIN_PREFIX = "base/v1";

    const CT_LOGS = __CT_LOGS_JSON__;
    const KNOWN_CAS = __KNOWN_CAS_JSON__;

    const textEncoder = new TextEncoder();
    const textDecoder = new TextDecoder("utf-8", { fatal: false });

    function setLoadingProgress(msg) {
      const el = document.getElementById("loadingStepText");
      if (el) el.textContent = msg;
    }

    function bytesToHex(u8, upper) {
      if (!u8 || !u8.length) return "";
      let s = "";
      for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
      return upper ? s.toUpperCase() : s;
    }

    function hexToBytes(hex) {
      const clean = hex.replace(/[^0-9a-fA-F]/g, "");
      const out = new Uint8Array(clean.length >> 1);
      for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
      return out;
    }

    function md5Bytes(inputBytes) {
      const K = new Uint32Array([
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
      ]);
      const S = [
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
      ];
      const origLen = inputBytes.length;
      const bitLenLo = (origLen << 3) >>> 0;
      const bitLenHi = (origLen >>> 29) >>> 0;
      const padLen = ((56 - ((origLen + 1) & 63)) & 63);
      const total = origLen + 1 + padLen + 8;
      const buf = new Uint8Array(total);
      buf.set(inputBytes);
      buf[origLen] = 0x80;
      const dv = new DataView(buf.buffer);
      dv.setUint32(total - 8, bitLenLo, true);
      dv.setUint32(total - 4, bitLenHi, true);

      let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
      const M = new Uint32Array(16);
      for (let off = 0; off < total; off += 64) {
        for (let j = 0; j < 16; j++) M[j] = dv.getUint32(off + j * 4, true);
        let A = a0, B = b0, C = c0, D = d0;
        for (let i = 0; i < 64; i++) {
          let F, g;
          if (i < 16) { F = (B & C) | ((~B) & D); g = i; }
          else if (i < 32) { F = (D & B) | ((~D) & C); g = (5 * i + 1) & 15; }
          else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) & 15; }
          else { F = C ^ (B | (~D)); g = (7 * i) & 15; }
          const tmp = D; D = C; C = B;
          const sum = (A + F + K[i] + M[g]) >>> 0;
          const rot = ((sum << S[i]) | (sum >>> (32 - S[i]))) >>> 0;
          B = (B + rot) >>> 0; A = tmp;
        }
        a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
      }
      const out = new Uint8Array(16);
      const odv = new DataView(out.buffer);
      odv.setUint32(0, a0, true); odv.setUint32(4, b0, true); odv.setUint32(8, c0, true); odv.setUint32(12, d0, true);
      return out;
    }

    function sha256Sync(asciiBytes) {
      const K = new Uint32Array([
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
      ]);
      const l = asciiBytes.length;
      const bitHi = Math.floor((l * 8) / 0x100000000);
      const bitLo = (l * 8) >>> 0;
      const pad = ((56 - ((l + 1) & 63)) & 63);
      const tot = l + 1 + pad + 8;
      const b = new Uint8Array(tot);
      b.set(asciiBytes);
      b[l] = 0x80;
      const dv = new DataView(b.buffer);
      dv.setUint32(tot - 8, bitHi, false);
      dv.setUint32(tot - 4, bitLo, false);

      let h0=0x6a09e667, h1=0xbb67ae85, h2=0x3c6ef372, h3=0xa54ff53a,
          h4=0x510e527f, h5=0x9b05688c, h6=0x1f83d9ab, h7=0x5be0cd19;
      const W = new Uint32Array(64);
      const rotr = (x, n) => (x >>> n) | (x << (32 - n));
      for (let off = 0; off < tot; off += 64) {
        for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
        for (let i = 16; i < 64; i++) {
          const s0 = rotr(W[i-15], 7) ^ rotr(W[i-15], 18) ^ (W[i-15] >>> 3);
          const s1 = rotr(W[i-2], 17) ^ rotr(W[i-2], 19) ^ (W[i-2] >>> 10);
          W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
        }
        let a=h0, b1=h1, c=h2, d=h3, e=h4, f=h5, g=h6, h=h7;
        for (let i = 0; i < 64; i++) {
          const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
          const ch = (e & f) ^ ((~e) & g);
          const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
          const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
          const maj = (a & b1) ^ (a & c) ^ (b1 & c);
          const temp2 = (S0 + maj) >>> 0;
          h = g; g = f; f = e; e = (d + temp1) >>> 0;
          d = c; c = b1; b1 = a; a = (temp1 + temp2) >>> 0;
        }
        h0=(h0+a)>>>0; h1=(h1+b1)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
        h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
      }
      const out = new Uint8Array(32);
      const odv = new DataView(out.buffer);
      [h0,h1,h2,h3,h4,h5,h6,h7].forEach((v, idx) => odv.setUint32(idx * 4, v, false));
      return out;
    }

    const MASK64 = 0xFFFFFFFFFFFFFFFFn;
    function duckDBHashBytes(u8) {
      const c1 = 0xc6a4a7935bd1e995n;
      const c2 = 0xd6e8feb86659fd93n;
      let h = (0xe17a1465n ^ ((BigInt(u8.length) * c1) & MASK64)) & MASK64;
      const nblocks = Math.floor(u8.length / 8);
      for (let i = 0; i < nblocks; i++) {
        let blk = 0n;
        for (let k = 0; k < 8; k++) blk |= BigInt(u8[i * 8 + k]) << BigInt(8 * k);
        h = ((h ^ blk) * c2) & MASK64;
      }
      const rem = u8.length & 7;
      if (rem > 0) {
        let last = 0n;
        const base = nblocks * 8;
        for (let i = 0; i < rem; i++) last |= BigInt(u8[base + i]) << BigInt(8 * i);
        h = ((h ^ last) * c2) & MASK64;
      }
      h = ((h ^ (h >> 32n)) * c2) & MASK64;
      h = ((h ^ (h >> 32n)) * c2) & MASK64;
      return (h ^ (h >> 32n)) & MASK64;
    }

    const LOG_BY_ID16 = new Map();
    const LOG_BY_PREFIX = new Map();
    CT_LOGS.forEach(entry => {
      const pfx = entry.hex_prefix_8.toLowerCase();
      const lid = Number(duckDBHashBytes(textEncoder.encode(pfx)) % 65535n);
      entry.log_id_16 = lid;
      LOG_BY_ID16.set(lid, entry);
      LOG_BY_PREFIX.set(pfx, entry);

      const trimmed = entry.base_url.replace(/\/+$/, "");
      [entry.base_url, trimmed, trimmed + "/"].forEach(cand => {
        const upfx = bytesToHex(sha256Sync(textEncoder.encode(cand)).subarray(0, 8), false);
        const ulid = Number(duckDBHashBytes(textEncoder.encode(upfx)) % 65535n);
        if (!LOG_BY_PREFIX.has(upfx)) LOG_BY_PREFIX.set(upfx, entry);
        if (!LOG_BY_ID16.has(ulid)) LOG_BY_ID16.set(ulid, entry);
      });
    });

    function lookupCANameByDigestPrefix(hexPfx) {
      if (!hexPfx || hexPfx.length < 8) return "";
      const h = hexPfx.toLowerCase();
      let found = "";
      for (const ca of KNOWN_CAS) {
        if (ca.issuer_sha256.startsWith(h)) {
          if (found) return "";
          found = ca.display_name;
        }
      }
      return found;
    }

    function resolveIssuerInput(raw) {
      const k = raw.trim().toLowerCase();
      for (const ca of KNOWN_CAS) {
        if (ca.alias === k || ca.short === k) return ca.issuer_sha256;
      }
      return k;
    }

    function parseIPv4U32(s) {
      const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
      if (!m) return null;
      const p = [+m[1], +m[2], +m[3], +m[4]];
      if (p.some(v => v < 0 || v > 255)) return null;
      return (((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0);
    }

    function formatIPv4U32(u) {
      return `${(u >>> 24) & 255}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}`;
    }

    function parseIPv6Bytes(raw) {
      let s = raw.trim().toLowerCase();
      if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
      if (!s.includes(":")) return null;
      const dbl = s.indexOf("::");
      if (dbl >= 0 && s.indexOf("::", dbl + 2) >= 0) return null;
      const parsePart = (part) => {
        if (!part) return [];
        const segs = part.split(":");
        const words = [];
        for (let i = 0; i < segs.length; i++) {
          const seg = segs[i];
          if (i === segs.length - 1 && seg.includes(".")) {
            const v4 = parseIPv4U32(seg);
            if (v4 === null) return null;
            words.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
          } else {
            if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
            words.push(parseInt(seg, 16));
          }
        }
        return words;
      };
      let words;
      if (dbl >= 0) {
        const lhs = parsePart(s.slice(0, dbl));
        const rhs = parsePart(s.slice(dbl + 2));
        if (!lhs || !rhs || lhs.length + rhs.length > 8) return null;
        const zeros = new Array(8 - lhs.length - rhs.length).fill(0);
        words = [...lhs, ...zeros, ...rhs];
      } else {
        words = parsePart(s);
        if (!words || words.length !== 8) return null;
      }
      const out = new Uint8Array(16);
      for (let i = 0; i < 8; i++) { out[i * 2] = (words[i] >> 8) & 0xff; out[i * 2 + 1] = words[i] & 0xff; }
      return out;
    }

    function formatIPv6Bytes(b) {
      const w = [];
      for (let i = 0; i < 8; i++) w.push((b[i * 2] << 8) | b[i * 2 + 1]);
      let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
      for (let i = 0; i < 8; i++) {
        if (w[i] === 0) {
          if (curStart < 0) { curStart = i; curLen = 1; } else curLen++;
          if (curLen > bestLen && curLen >= 2) { bestStart = curStart; bestLen = curLen; }
        } else { curStart = -1; curLen = 0; }
      }
      const parts = [];
      for (let i = 0; i < 8; i++) {
        if (bestStart >= 0 && i >= bestStart && i < bestStart + bestLen) {
          if (i === bestStart) parts.push("");
          continue;
        }
        parts.push(w[i].toString(16));
      }
      let res = parts.join(":");
      if (bestStart === 0) res = ":" + res;
      if (bestStart >= 0 && bestStart + bestLen === 8) res = res + ":";
      return res;
    }

    function canonicalizeIP(s) {
      const v4 = parseIPv4U32(s);
      if (v4 !== null) return { ip: formatIPv4U32(v4), isV6: false };
      const v6 = parseIPv6Bytes(s);
      if (v6 !== null) return { ip: formatIPv6Bytes(v6), isV6: true };
      return null;
    }

    function parseCIDRSpec(s) {
      const sl = s.indexOf("/");
      if (sl <= 0) return null;
      const host = s.slice(0, sl).trim();
      const plen = parseInt(s.slice(sl + 1).trim(), 10);
      if (!Number.isFinite(plen) || plen < 0) return null;
      const v4 = parseIPv4U32(host);
      if (v4 !== null && plen <= 32) {
        const mask = plen === 0 ? 0 : ((0xffffffff << (32 - plen)) >>> 0);
        const net = (v4 & mask) >>> 0;
        const pfx = plen >= 24 ? `ip:${(net>>>24)&255}.${(net>>>16)&255}.${(net>>>8)&255}.` :
                    (plen >= 16 ? `ip:${(net>>>24)&255}.${(net>>>16)&255}.` :
                    (plen >= 8 ? `ip:${(net>>>24)&255}.` : "ip:"));
        return { isV6: false, plen, v4Net: net, v4Mask: mask, scanPrefix: pfx };
      }
      const v6 = parseIPv6Bytes(host);
      if (v6 !== null && plen <= 128) {
        const mask = new Uint8Array(16), net = new Uint8Array(16);
        for (let i = 0; i < 16; i++) {
          const bits = Math.max(0, Math.min(8, plen - i * 8));
          mask[i] = bits === 0 ? 0 : ((0xff << (8 - bits)) & 0xff);
          net[i] = v6[i] & mask[i];
        }
        const firstHextet = ((net[0] << 8) | net[1]).toString(16);
        return { isV6: true, plen, v6Net: net, v6Mask: mask, scanPrefix: plen >= 16 ? `ip:${firstHextet}:` : "ip:" };
      }
      return null;
    }

    function matchIPInCIDR(ipRaw, spec) {
      const s = ipRaw.toLowerCase().startsWith("ip:") ? ipRaw.slice(3) : ipRaw;
      if (!spec.isV6) {
        const v4 = parseIPv4U32(s);
        return v4 !== null && ((v4 & spec.v4Mask) >>> 0) === spec.v4Net;
      }
      const v6 = parseIPv6Bytes(s);
      if (!v6) return false;
      for (let i = 0; i < 16; i++) if ((v6[i] & spec.v6Mask[i]) !== spec.v6Net[i]) return false;
      return true;
    }

    function reverseCodepoints(str) {
      return Array.from(str).reverse().join("");
    }

    function cleanDomain(raw) {
      let s = raw.trim().toLowerCase();
      let hadWild = false;
      if (s.startsWith("%.")) { hadWild = true; s = s.slice(2); }
      while (s.startsWith("*.")) { hadWild = true; s = s.slice(2); }
      if (s.endsWith(".")) s = s.slice(0, -1);
      return { clean: s, hadWildcard: hadWild };
    }

    function routeDomain(rawDomain) {
      const { clean, hadWildcard } = cleanDomain(rawDomain);
      const rev = reverseCodepoints(clean);
      const dot1 = rev.indexOf(".");
      let rootKey;
      if (dot1 < 0) rootKey = rev + ".";
      else {
        const dot2 = rev.indexOf(".", dot1 + 1);
        rootKey = dot2 < 0 ? rev : rev.slice(0, dot2);
      }
      const rkBytes = textEncoder.encode(rootKey);
      const md5 = md5Bytes(rkBytes);
      const shardId = md5[0];
      return {
        inputDomain: rawDomain, cleanDomain: clean, hadWildcard, revDomain: rev,
        revPrefixLo: rev + ".", revPrefixHi: rev + "/", rootKey, shardId,
        shardPath: `${MAIN_PREFIX}/data/shard-${String(shardId).padStart(3, "0")}.parquet`
      };
    }

    function nextBytePrefix(u8) {
      const out = new Uint8Array(u8);
      for (let i = out.length - 1; i >= 0; i--) {
        if (out[i] < 0xff) { out[i]++; return out.subarray(0, i + 1); }
      }
      return null;
    }

    function xxh64Bytes(u8) {
      const P1 = 11400714785074694791n, P2 = 14029467366897019727n, P3 = 1609587929392839161n, P4 = 9650029242287828579n, P5 = 2870177450012600261n;
      const rotl64 = (v, r) => (((v << r) & MASK64) | (v >> (64n - r))) & MASK64;
      const round = (acc, inp) => (((rotl64((acc + ((inp * P2) & MASK64)) & MASK64, 31n)) * P1) & MASK64);
      const mergeRound = (acc, val) => (((((acc ^ round(0n, val)) & MASK64) * P1) & MASK64) + P4) & MASK64;
      const readU64LE = (off) => { let v = 0n; for (let k = 0; k < 8; k++) v |= BigInt(u8[off + k]) << BigInt(8 * k); return v; };
      const readU32LE = (off) => (BigInt(u8[off]) | (BigInt(u8[off + 1]) << 8n) | (BigInt(u8[off + 2]) << 16n) | (BigInt(u8[off + 3]) << 24n));

      let p = 0, len = u8.length, h64;
      if (len >= 32) {
        let v1 = (P1 + P2) & MASK64, v2 = P2, v3 = 0n, v4 = (0n - P1) & MASK64;
        const limit = len - 32;
        while (p <= limit) {
          v1 = round(v1, readU64LE(p)); p += 8; v2 = round(v2, readU64LE(p)); p += 8;
          v3 = round(v3, readU64LE(p)); p += 8; v4 = round(v4, readU64LE(p)); p += 8;
        }
        h64 = (rotl64(v1, 1n) + rotl64(v2, 7n) + rotl64(v3, 12n) + rotl64(v4, 18n)) & MASK64;
        h64 = mergeRound(mergeRound(mergeRound(mergeRound(h64, v1), v2), v3), v4);
      } else h64 = P5;
      h64 = (h64 + BigInt(len)) & MASK64;
      while (p + 8 <= len) { h64 = ((rotl64(h64 ^ round(0n, readU64LE(p)), 27n) * P1) + P4) & MASK64; p += 8; }
      if (p + 4 <= len) { h64 = ((rotl64(h64 ^ ((readU32LE(p) * P1) & MASK64), 23n) * P2) + P3) & MASK64; p += 4; }
      while (p < len) { h64 = (rotl64(h64 ^ ((BigInt(u8[p]) * P5) & MASK64), 11n) * P1) & MASK64; p++; }
      h64 = ((h64 ^ (h64 >> 33n)) * P2) & MASK64;
      h64 = ((h64 ^ (h64 >> 29n)) * P3) & MASK64;
      return (h64 ^ (h64 >> 32n)) & MASK64;
    }

    const SBBF_SALT = new Uint32Array([0x47b6137b,0x44974d91,0x8824ad5b,0xa2b7289d,0x705495c7,0x2df1424b,0x9efc4947,0x5c6bfb31]);

    function compareBytes(a, b) {
      const n = Math.min(a.length, b.length);
      for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
      return a.length === b.length ? 0 : (a.length < b.length ? -1 : 1);
    }

    function zoneMapOverlapsRange(stats, loKey, hiKeyExcl, exact) {
      if (!stats || !stats.hasMinMax) return true;
      const minB = stats.min, maxB = stats.max;
      if (exact) {
        if (minB && minB.length && compareBytes(loKey, minB) < 0) return false;
        if (maxB && maxB.length && compareBytes(loKey, maxB) > 0) return false;
        return true;
      }
      if (loKey && loKey.length && maxB && maxB.length && compareBytes(maxB, loKey) < 0) return false;
      if (hiKeyExcl && hiKeyExcl.length && minB && minB.length && compareBytes(minB, hiKeyExcl) >= 0) return false;
      return true;
    }

    function readI64LE(u8, off) {
      const dv = new DataView(u8.buffer, u8.byteOffset + off, 8);
      return Number((BigInt(dv.getInt32(4, true)) << 32n) | BigInt(dv.getUint32(0, true)));
    }

    function zoneMapOverlapsInt64(stats, minVal, hasMin, maxVal, hasMax) {
      if (!stats || !stats.hasMinMax || (!hasMin && !hasMax)) return true;
      if (hasMin && stats.max && stats.max.length === 8 && readI64LE(stats.max, 0) < minVal) return false;
      if (hasMax && stats.min && stats.min.length === 8 && readI64LE(stats.min, 0) > maxVal) return false;
      return true;
    }

    class ThriftReader {
      constructor(u8, pos = 0) { this.buf = u8; this.pos = pos; }
      readByte() { if (this.pos >= this.buf.length) throw new Error("Thrift EOF"); return this.buf[this.pos++]; }
      readVarintBig() {
        let res = 0n, shift = 0n;
        while (true) { const b = this.readByte(); res |= BigInt(b & 0x7f) << shift; if ((b & 0x80) === 0) return res; shift += 7n; }
      }
      readVarintNum() {
        let res = 0, shift = 0;
        while (true) { const b = this.readByte(); res += (b & 0x7f) * Math.pow(2, shift); if ((b & 0x80) === 0) return res; shift += 7; }
      }
      readZigZag32() { const u = this.readVarintNum() >>> 0; return ((u >>> 1) ^ -(u & 1)) | 0; }
      readZigZag64() { const v = this.readVarintBig(); return Number((v >> 1n) ^ ((v & 1n) ? -1n : 0n)); }
      readBytes() { const ln = this.readVarintNum(); const sub = this.buf.subarray(this.pos, this.pos + ln); this.pos += ln; return sub; }
      readString() { return textDecoder.decode(this.readBytes()); }
      readFieldHeader(lastId) {
        const hdr = this.readByte();
        if (hdr === 0) return { stop: true, fid: 0, ttype: 0 };
        const delta = (hdr >> 4) & 0x0f, ttype = hdr & 0x0f;
        return { stop: false, fid: delta === 0 ? this.readZigZag32() : (lastId + delta), ttype };
      }
      readListHeader() {
        const b = this.readByte();
        let sz = (b >> 4) & 0x0f;
        if (sz === 15) sz = this.readVarintNum();
        return { count: sz, elemType: b & 0x0f };
      }
      skipValue(ttype) {
        if (ttype === 1 || ttype === 2) return;
        if (ttype === 3) { this.pos += 1; return; }
        if (ttype === 4 || ttype === 5 || ttype === 6) { this.readVarintBig(); return; }
        if (ttype === 7) { this.pos += 8; return; }
        if (ttype === 8) { const ln = this.readVarintNum(); this.pos += ln; return; }
        if (ttype === 9 || ttype === 10) { const { count, elemType } = this.readListHeader(); for (let i = 0; i < count; i++) this.skipValue(elemType); return; }
        if (ttype === 11) {
          const cnt = this.readVarintNum(); if (cnt === 0) return;
          const kv = this.readByte(), kt = (kv >> 4) & 0x0f, vt = kv & 0x0f;
          for (let i = 0; i < cnt; i++) { this.skipValue(kt); this.skipValue(vt); }
          return;
        }
        if (ttype === 12) {
          let last = 0;
          while (true) { const { stop, fid, ttype: ft } = this.readFieldHeader(last); if (stop) return; last = fid; this.skipValue(ft); }
        }
        if (ttype === 13) { this.pos += 16; return; }
        throw new Error("Thrift type " + ttype);
      }
    }

    function parseStatistics(tr) {
      let last = 0, minV = null, maxV = null, minDep = null, maxDep = null;
      while (true) {
        const { stop, fid, ttype } = tr.readFieldHeader(last);
        if (stop) break;
        last = fid;
        if (fid === 1 && ttype === 8) maxDep = tr.readBytes();
        else if (fid === 2 && ttype === 8) minDep = tr.readBytes();
        else if (fid === 5 && ttype === 8) maxV = tr.readBytes();
        else if (fid === 6 && ttype === 8) minV = tr.readBytes();
        else tr.skipValue(ttype);
      }
      const effMin = (minV && minV.length) ? minV : minDep;
      const effMax = (maxV && maxV.length) ? maxV : maxDep;
      return { min: effMin, max: effMax, hasMinMax: Boolean((effMin && effMin.length) || (effMax && effMax.length)) };
    }

    function parseColumnChunk(tr) {
      let last = 0;
      const cc = { codec: 0, numValues: 0, totalUncompressedSize: 0, totalCompressedSize: 0, dataPageOffset: 0, dictionaryPageOffset: 0, hasDict: false, bloomFilterOffset: 0, stats: { hasMinMax: false } };
      while (true) {
        const { stop, fid, ttype } = tr.readFieldHeader(last);
        if (stop) break;
        last = fid;
        if (fid === 3 && ttype === 12) {
          let mLast = 0;
          while (true) {
            const mh = tr.readFieldHeader(mLast);
            if (mh.stop) break;
            mLast = mh.fid;
            if (mh.fid === 4 && mh.ttype === 5) cc.codec = tr.readZigZag32();
            else if (mh.fid === 5 && mh.ttype === 6) cc.numValues = tr.readZigZag64();
            else if (mh.fid === 6 && mh.ttype === 6) cc.totalUncompressedSize = tr.readZigZag64();
            else if (mh.fid === 7 && mh.ttype === 6) cc.totalCompressedSize = tr.readZigZag64();
            else if (mh.fid === 9 && mh.ttype === 6) cc.dataPageOffset = tr.readZigZag64();
            else if (mh.fid === 11 && mh.ttype === 6) { cc.dictionaryPageOffset = tr.readZigZag64(); cc.hasDict = true; }
            else if (mh.fid === 12 && mh.ttype === 12) cc.stats = parseStatistics(tr);
            else if (mh.fid === 14 && mh.ttype === 6) cc.bloomFilterOffset = tr.readZigZag64();
            else tr.skipValue(mh.ttype);
          }
        } else tr.skipValue(ttype);
      }
      return cc;
    }

    function parseFileMetaData(u8) {
      const tr = new ThriftReader(u8, 0);
      let last = 0, numRows = 0;
      const schema = [], rowGroups = [];
      while (true) {
        const { stop, fid, ttype } = tr.readFieldHeader(last);
        if (stop) break;
        last = fid;
        if (fid === 2 && ttype === 9) {
          const { count } = tr.readListHeader();
          for (let i = 0; i < count; i++) {
            let sLast = 0;
            const se = { type: -1, hasType: false, typeLength: 0, repType: 0, hasRep: false, name: "", numChildren: 0 };
            while (true) {
              const sh = tr.readFieldHeader(sLast);
              if (sh.stop) break;
              sLast = sh.fid;
              if (sh.fid === 1 && sh.ttype === 5) { se.type = tr.readZigZag32(); se.hasType = true; }
              else if (sh.fid === 2 && sh.ttype === 5) se.typeLength = tr.readZigZag32();
              else if (sh.fid === 3 && sh.ttype === 5) { se.repType = tr.readZigZag32(); se.hasRep = true; }
              else if (sh.fid === 4 && sh.ttype === 8) se.name = tr.readString();
              else if (sh.fid === 5 && sh.ttype === 5) se.numChildren = tr.readZigZag32();
              else tr.skipValue(sh.ttype);
            }
            schema.push(se);
          }
        } else if (fid === 3 && ttype === 6) numRows = tr.readZigZag64();
        else if (fid === 4 && ttype === 9) {
          const { count } = tr.readListHeader();
          for (let i = 0; i < count; i++) {
            let rLast = 0;
            const rg = { columns: [], numRows: 0 };
            while (true) {
              const rh = tr.readFieldHeader(rLast);
              if (rh.stop) break;
              rLast = rh.fid;
              if (rh.fid === 1 && rh.ttype === 9) {
                const cl = tr.readListHeader();
                for (let c = 0; c < cl.count; c++) rg.columns.push(parseColumnChunk(tr));
              } else if (rh.fid === 3 && rh.ttype === 6) rg.numRows = tr.readZigZag64();
              else tr.skipValue(rh.ttype);
            }
            rowGroups.push(rg);
          }
        } else tr.skipValue(ttype);
      }

      const leaves = [], leafByPath = {};
      if (schema.length > 0) {
        let cursor = 1;
        const walk = (count, pathParts, def, rep, repAtDef) => {
          for (let i = 0; i < count && cursor < schema.length; i++) {
            const el = schema[cursor++];
            let d = def, r = rep, rad = repAtDef;
            if (el.hasRep) {
              if (el.repType === 1) d++;
              else if (el.repType === 2) { d++; r++; if (rad === 0) rad = d; }
            }
            const nextParts = pathParts.concat([el.name]);
            if (!el.hasType && el.numChildren > 0) walk(el.numChildren, nextParts, d, r, rad);
            else {
              const idx = leaves.length, p = nextParts.join(".");
              leaves.push({ index: idx, path: p, physType: el.type, typeLength: el.typeLength, maxDef: d, maxRep: r, repeatedAtDef: rad });
              leafByPath[p] = idx;
              leafByPath[el.name] = idx;
            }
          }
        };
        walk(schema[0].numChildren, [], 0, 0, 0);
      }
      return { numRows, rowGroups, leaves, leafByPath };
    }

    function parsePageHeader(u8, offset) {
      const tr = new ThriftReader(u8, offset);
      let last = 0;
      const ph = { type: 0, uncompSize: 0, compSize: 0, numValues: 0, encoding: 0, dictNumValues: 0, isV2: false, v2DefLen: 0, v2RepLen: 0, v2IsCompressed: true };
      while (true) {
        const { stop, fid, ttype } = tr.readFieldHeader(last);
        if (stop) break;
        last = fid;
        if (fid === 1 && ttype === 5) ph.type = tr.readZigZag32();
        else if (fid === 2 && ttype === 5) ph.uncompSize = tr.readZigZag32();
        else if (fid === 3 && ttype === 5) ph.compSize = tr.readZigZag32();
        else if (fid === 5 && ttype === 12) {
          let dLast = 0;
          while (true) {
            const dh = tr.readFieldHeader(dLast); if (dh.stop) break; dLast = dh.fid;
            if (dh.fid === 1 && dh.ttype === 5) ph.numValues = tr.readZigZag32();
            else if (dh.fid === 2 && dh.ttype === 5) ph.encoding = tr.readZigZag32();
            else tr.skipValue(dh.ttype);
          }
        } else if (fid === 7 && ttype === 12) {
          let kLast = 0;
          while (true) {
            const kh = tr.readFieldHeader(kLast); if (kh.stop) break; kLast = kh.fid;
            if (kh.fid === 1 && kh.ttype === 5) ph.dictNumValues = tr.readZigZag32();
            else tr.skipValue(kh.ttype);
          }
        } else if (fid === 8 && ttype === 12) {
          ph.isV2 = true;
          let vLast = 0;
          while (true) {
            const vh = tr.readFieldHeader(vLast); if (vh.stop) break; vLast = vh.fid;
            if (vh.fid === 1 && vh.ttype === 5) ph.numValues = tr.readZigZag32();
            else if (vh.fid === 4 && vh.ttype === 5) ph.encoding = tr.readZigZag32();
            else if (vh.fid === 5 && vh.ttype === 5) ph.v2DefLen = tr.readZigZag32();
            else if (vh.fid === 6 && vh.ttype === 5) ph.v2RepLen = tr.readZigZag32();
            else if (vh.fid === 7 && (vh.ttype === 1 || vh.ttype === 2)) ph.v2IsCompressed = (vh.ttype === 1);
            else tr.skipValue(vh.ttype);
          }
        } else tr.skipValue(ttype);
      }
      return { ph, headerLen: tr.pos - offset };
    }

    function bitLen32(n) { return n <= 0 ? 0 : 32 - Math.clz32(n); }

    function decodeRLEBitPacked(u8, bitWidth, count) {
      const out = new Uint32Array(count);
      if (count === 0 || bitWidth === 0) return out;
      let pos = 0, produced = 0;
      const byteWidth = (bitWidth + 7) >> 3;
      const mask = bitWidth === 32 ? 0xFFFFFFFF : ((1 << bitWidth) - 1);
      while (produced < count && pos < u8.length) {
        let hdr = 0, shift = 0;
        while (true) { const b = u8[pos++]; hdr |= (b & 0x7f) << shift; if ((b & 0x80) === 0) break; shift += 7; }
        if ((hdr & 1) === 0) {
          const runLen = hdr >>> 1;
          let val = 0;
          for (let b = 0; b < byteWidth; b++) val |= (u8[pos + b] << (8 * b));
          pos += byteWidth;
          const end = Math.min(count, produced + runLen);
          out.fill(val >>> 0, produced, end);
          produced = end;
        } else {
          const numGroups = hdr >>> 1, totalVals = numGroups * 8;
          const avail = Math.min(numGroups * bitWidth, u8.length - pos);
          const base = pos; pos += avail;
          const toRead = Math.min(totalVals, count - produced);
          let bitPos = 0;
          for (let v = 0; v < toRead; v++) {
            const bIdx = base + (bitPos >> 3), bOff = bitPos & 7;
            const lo = (u8[bIdx] || 0) | ((u8[bIdx + 1] || 0) << 8) | ((u8[bIdx + 2] || 0) << 16) | ((u8[bIdx + 3] || 0) << 24);
            let shifted = lo >>> bOff;
            if (bOff + bitWidth > 32) shifted |= ((u8[bIdx + 4] || 0) << (32 - bOff));
            out[produced++] = (shifted & mask) >>> 0;
            bitPos += bitWidth;
          }
        }
      }
      return out;
    }

    function decompressPage(codec, slice) {
      if (codec === 0) return slice;
      if (codec === 6) {
        return zstdDecompress(slice);
      }
      throw new Error("Unsupported codec: " + codec);
    }

    function decodeColumnChunk(leaf, cc, raw, numRows, keepRows = null) {
      const isList = leaf.maxRep > 0;
      let dictVals = null;
      const cv = {
        leaf,
        nulls: (!isList && leaf.maxDef > 0 && !keepRows) ? new Uint8Array(numRows) : null,
        sparse: (!isList && keepRows) ? new Map() : null,
        vals: (!isList && !keepRows) ? new Array(numRows) : null,
        listVals: isList ? [] : null
      };
      let pos = 0, totalValsSeen = 0, scalarRow = 0, curListRow = -1;

      const decodePlainItems = (buf, cnt) => {
        const arr = new Array(cnt);
        let p = 0;
        if (leaf.physType === 6) {
          const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
          for (let i = 0; i < cnt; i++) { const ln = dv.getUint32(p, true); p += 4; arr[i] = buf.subarray(p, p + ln); p += ln; }
        } else if (leaf.physType === 7) {
          const fl = leaf.typeLength;
          for (let i = 0; i < cnt; i++) { arr[i] = buf.subarray(p, p + fl); p += fl; }
        } else if (leaf.physType === 2) {
          for (let i = 0; i < cnt; i++) { arr[i] = readI64LE(buf, p); p += 8; }
        } else if (leaf.physType === 1) {
          const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
          for (let i = 0; i < cnt; i++) { arr[i] = dv.getInt32(p, true); p += 4; }
        } else if (leaf.physType === 0) {
          for (let i = 0; i < cnt; i++) arr[i] = ((buf[i >> 3] >> (i & 7)) & 1) === 1;
        }
        return arr;
      };

      while (pos < raw.length && totalValsSeen < cc.numValues) {
        const { ph, headerLen } = parsePageHeader(raw, pos);
        pos += headerLen;
        const payload = raw.subarray(pos, pos + ph.compSize);
        pos += ph.compSize;

        if (ph.type === 2) {
          dictVals = decodePlainItems(decompressPage(cc.codec, payload), ph.dictNumValues);
          continue;
        }
        if (ph.type !== 0 && ph.type !== 3) continue;

        const nVals = ph.numValues;
        totalValsSeen += nVals;

        let repLevels = null, defLevels = null, valBuf = null;
        if (!ph.isV2) {
          const uncomp = decompressPage(cc.codec, payload);
          const dv = new DataView(uncomp.buffer, uncomp.byteOffset, uncomp.byteLength);
          let p = 0;
          if (leaf.maxRep > 0) { const rLen = dv.getUint32(p, true); p += 4; repLevels = decodeRLEBitPacked(uncomp.subarray(p, p + rLen), bitLen32(leaf.maxRep), nVals); p += rLen; }
          if (leaf.maxDef > 0) { const dLen = dv.getUint32(p, true); p += 4; defLevels = decodeRLEBitPacked(uncomp.subarray(p, p + dLen), bitLen32(leaf.maxDef), nVals); p += dLen; }
          valBuf = uncomp.subarray(p);
        } else {
          const rLen = ph.v2RepLen, dLen = ph.v2DefLen;
          if (leaf.maxRep > 0 && rLen > 0) repLevels = decodeRLEBitPacked(payload.subarray(0, rLen), bitLen32(leaf.maxRep), nVals);
          if (leaf.maxDef > 0 && dLen > 0) defLevels = decodeRLEBitPacked(payload.subarray(rLen, rLen + dLen), bitLen32(leaf.maxDef), nVals);
          const rem = payload.subarray(rLen + dLen);
          valBuf = (ph.v2IsCompressed && cc.codec !== 0 && rem.length > 0) ? decompressPage(cc.codec, rem) : rem;
        }

        let nonNullCount = nVals;
        const maxDef = leaf.maxDef;
        if (maxDef > 0) {
          nonNullCount = 0;
          for (let i = 0; i < nVals; i++) if (defLevels[i] === maxDef) nonNullCount++;
        }

        let pageItems = null;
        if (nonNullCount > 0) {
          if (ph.encoding === 2 || ph.encoding === 8) {
            const idxs = decodeRLEBitPacked(valBuf.subarray(1), valBuf[0], nonNullCount);
            pageItems = new Array(nonNullCount);
            for (let i = 0; i < nonNullCount; i++) pageItems[i] = dictVals[idxs[i]];
          } else if (ph.encoding === 0) pageItems = decodePlainItems(valBuf, nonNullCount);
          else if (ph.encoding === 3 && leaf.physType === 0) {
            const bSrc = (!ph.isV2 && valBuf.length >= 4) ? valBuf.subarray(4) : valBuf;
            const u32s = decodeRLEBitPacked(bSrc, 1, nonNullCount);
            pageItems = new Array(nonNullCount);
            for (let i = 0; i < nonNullCount; i++) pageItems[i] = u32s[i] !== 0;
          } else throw new Error(`Unsupported encoding ${ph.encoding}`);
        }

        let valIdx = 0;
        if (!isList) {
          for (let i = 0; i < nVals; i++) {
            const present = (maxDef === 0) || (defLevels[i] === maxDef);
            const v = present ? pageItems[valIdx++] : null;
            if (keepRows) { if (keepRows.has(scalarRow)) cv.sparse.set(scalarRow, v); }
            else { if (cv.nulls && !present) cv.nulls[scalarRow] = 1; cv.vals[scalarRow] = v; }
            scalarRow++;
          }
        } else {
          for (let i = 0; i < nVals; i++) {
            const rl = repLevels ? repLevels[i] : 0;
            const dl = defLevels ? defLevels[i] : maxDef;
            if (rl === 0) { curListRow++; cv.listVals.push([]); }
            if (dl === maxDef) cv.listVals[curListRow].push(pageItems[valIdx++]);
            else if (leaf.repeatedAtDef > 0 && dl >= leaf.repeatedAtDef) cv.listVals[curListRow].push(null);
          }
        }
      }
      return cv;
    }

    function colAt(cv, row) {
      if (!cv) return null;
      if (cv.sparse) return cv.sparse.has(row) ? cv.sparse.get(row) : null;
      if (cv.nulls && cv.nulls[row]) return null;
      return cv.vals ? cv.vals[row] : null;
    }

    function colStrAt(cv, row) {
      const b = colAt(cv, row);
      return b ? textDecoder.decode(b) : "";
    }

    const telemetry = { totalBytes: 0, totalReqs: 0, idbHits: 0 };
    const ramFooterCache = new Map();
    const memFallbackDB = new Map();

    function openFooterDB() {
      return new Promise((resolve) => {
        try {
          if (typeof indexedDB === "undefined") { resolve(null); return; }
          const req = indexedDB.open("ctquery_footers_v011", 1);
          req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains("footers")) db.createObjectStore("footers", { keyPath: "key" });
          };
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => resolve(null);
        } catch (e) { resolve(null); }
      });
    }

    async function idbGetFooter(key) {
      if (memFallbackDB.has(key)) return memFallbackDB.get(key);
      const db = await openFooterDB();
      if (!db) return null;
      return new Promise((resolve) => {
        try {
          const req = db.transaction("footers", "readonly").objectStore("footers").get(key);
          req.onsuccess = () => resolve(req.result || null);
          req.onerror = () => resolve(null);
        } catch (e) { resolve(null); }
      });
    }

    async function idbPutFooter(record) {
      memFallbackDB.set(record.key, record);
      const db = await openFooterDB();
      if (!db) { refreshCacheBadge(); return; }
      await new Promise((resolve) => {
        try {
          const tx = db.transaction("footers", "readwrite");
          tx.objectStore("footers").put(record);
          tx.oncomplete = () => resolve();
          tx.onerror = () => resolve();
        } catch (e) { resolve(); }
      });
      refreshCacheBadge();
    }

    async function idbListFooters() {
      const db = await openFooterDB();
      if (!db) return Array.from(memFallbackDB.values());
      return new Promise((resolve) => {
        try {
          const req = db.transaction("footers", "readonly").objectStore("footers").getAll();
          req.onsuccess = () => resolve(req.result || Array.from(memFallbackDB.values()));
          req.onerror = () => resolve(Array.from(memFallbackDB.values()));
        } catch (e) { resolve(Array.from(memFallbackDB.values())); }
      });
    }

    async function idbClearFooters() {
      ramFooterCache.clear();
      memFallbackDB.clear();
      const db = await openFooterDB();
      if (db) {
        await new Promise((resolve) => {
          try {
            const tx = db.transaction("footers", "readwrite");
            tx.objectStore("footers").clear();
            tx.oncomplete = () => resolve();
            tx.onerror = () => resolve();
          } catch (e) { resolve(); }
        });
      }
      refreshCacheBadge();
    }

    function getSavedHfToken() {
      try { return (localStorage.getItem("ctq_hf_token") || "").trim(); } catch (e) { return ""; }
    }
    function setSavedHfToken(tok) {
      const t = (tok || "").trim();
      try {
        if (t) localStorage.setItem("ctq_hf_token", t);
        else localStorage.removeItem("ctq_hf_token");
      } catch (e) {}
      refreshHfTokenBadge();
    }
    function refreshHfTokenBadge() {
      const el = document.getElementById("hfTokenStatusBadge");
      if (!el) return;
      const t = getSavedHfToken();
      el.textContent = t ? (t.length > 8 ? `${t.slice(0, 4)}****${t.slice(-4)}` : "set") : "not set";
    }

    async function fetchRangeBytes(baseUrl, relPath, rangeHeader) {
      const url = `${baseUrl}/${relPath}`;
      telemetry.totalReqs++;
      const tok = url.startsWith("https://huggingface.co/") ? getSavedHfToken() : "";
      let resp;
      try {
        const hdrs = { "Range": rangeHeader };
        if (tok) hdrs["Authorization"] = `Bearer ${tok}`;
        resp = await fetch(url, { method: "GET", headers: hdrs, mode: "cors" });
      } catch (err) {
        if (tok) {
          try {
            resp = await fetch(url, { method: "GET", headers: { "Range": rangeHeader }, mode: "cors" });
          } catch (err2) {
            throw new Error(`Network error: ${err2.message}`);
          }
        } else {
          throw new Error(`Network error: ${err.message}`);
        }
      }
      if (resp.status === 404) throw new Error(`Not found: ${relPath}`);
      if (resp.status !== 206 && resp.status !== 200) throw new Error(`HTTP ${resp.status}`);
      const u8 = new Uint8Array(await resp.arrayBuffer());
      telemetry.totalBytes += u8.byteLength;
      return { u8, contentRange: resp.headers.get("Content-Range") || "" };
    }

    function parseContentRangeTotal(cr, fallbackLen) {
      const slash = cr.lastIndexOf("/");
      if (slash >= 0) {
        const tot = parseInt(cr.slice(slash + 1), 10);
        if (Number.isFinite(tot) && tot > 0) return tot;
      }
      return fallbackLen;
    }

    async function getParquetFooter(baseUrl, relPath) {
      const cacheKey = `main::${relPath}`;
      if (ramFooterCache.has(cacheKey)) {
        const c = ramFooterCache.get(cacheKey);
        return { meta: c.meta, fileSize: c.fileSize, cacheHit: true, idbHit: false };
      }
      const idbRec = await idbGetFooter(cacheKey);
      if (idbRec && idbRec.footerBytes && idbRec.footerBytes.byteLength > 8) {
        const u8 = idbRec.footerBytes instanceof Uint8Array ? idbRec.footerBytes : new Uint8Array(idbRec.footerBytes);
        const meta = parseFileMetaData(u8);
        ramFooterCache.set(cacheKey, { meta, fileSize: idbRec.fileSize });
        telemetry.idbHits++;
        return { meta, fileSize: idbRec.fileSize, cacheHit: true, idbHit: true };
      }

      setLoadingProgress(`Fetching Parquet footer: ${relPath} ...`);
      const prefetchWin = relPath.includes("/data/shard-") ? 1572864 : 262144;
      const { u8: tail, contentRange } = await fetchRangeBytes(baseUrl, relPath, `bytes=-${prefetchWin}`);
      if (tail.length < 12) throw new Error(`Invalid shard: ${relPath}`);
      const mOff = tail.byteLength - 4;
      if (tail[mOff] !== 0x50 || tail[mOff + 1] !== 0x41 || tail[mOff + 2] !== 0x52 || tail[mOff + 3] !== 0x31) {
        throw new Error(`Invalid Parquet trailer magic: ${relPath}`);
      }
      const dv = new DataView(tail.buffer, tail.byteOffset + tail.byteLength - 8, 4);
      const flen = dv.getUint32(0, true);
      let totalSz = parseContentRangeTotal(contentRange, tail.byteLength);

      let footerBytes;
      if (tail.byteLength >= flen + 8) {
        footerBytes = tail.slice(tail.byteLength - 8 - flen, tail.byteLength - 8);
      } else {
        const { u8: fullTail, contentRange: cr2 } = await fetchRangeBytes(baseUrl, relPath, `bytes=-${flen + 8}`);
        if (fullTail.byteLength < flen + 8) throw new Error(`Truncated Parquet footer: ${relPath}`);
        totalSz = parseContentRangeTotal(cr2 || contentRange, fullTail.byteLength);
        footerBytes = fullTail.slice(fullTail.byteLength - 8 - flen, fullTail.byteLength - 8);
      }

      const meta = parseFileMetaData(footerBytes);
      ramFooterCache.set(cacheKey, { meta, fileSize: totalSz });
      await idbPutFooter({ key: cacheKey, fileSize: totalSz, footerSize: footerBytes.byteLength, footerBytes, cachedAt: Date.now() });
      return { meta, fileSize: totalSz, cacheHit: false, idbHit: false };
    }

    function chunkRange(cc) {
      let start = cc.dataPageOffset;
      if (cc.hasDict && cc.dictionaryPageOffset > 0 && cc.dictionaryPageOffset < start) start = cc.dictionaryPageOffset;
      return { start, len: cc.totalCompressedSize, end: start + cc.totalCompressedSize };
    }

    async function fetchColumnsInRowGroup(baseUrl, relPath, meta, rgIdx, colIndices, keepRows = null) {
      const rg = meta.rowGroups[rgIdx], numRows = rg.numRows;
      const out = new Map();
      const uniqueCols = Array.from(new Set(colIndices.filter(i => i !== undefined && i >= 0)));
      if (!uniqueCols.length || numRows === 0) return out;

      uniqueCols.sort((a, b) => chunkRange(rg.columns[a]).start - chunkRange(rg.columns[b]).start);
      const spans = [];
      for (const ci of uniqueCols) {
        const r = chunkRange(rg.columns[ci]);
        const last = spans[spans.length - 1];
        if (last && r.start >= last.start && (r.start - last.end) <= 131072 && (r.end - last.start) <= 8388608) {
          if (r.end > last.end) last.end = r.end;
          last.cols.push(ci);
        } else spans.push({ start: r.start, end: r.end, cols: [ci] });
      }

      await Promise.all(spans.map(async (sp) => {
        const { u8 } = await fetchRangeBytes(baseUrl, relPath, `bytes=${sp.start}-${sp.end - 1}`);
        for (const ci of sp.cols) {
          const cc = rg.columns[ci], r = chunkRange(cc);
          const rawChunk = u8.subarray(r.start - sp.start, r.start - sp.start + r.len);
          const leaf = meta.leaves[ci];
          out.set(ci, decodeColumnChunk(leaf, cc, rawChunk, numRows, leaf.maxRep === 0 ? keepRows : null));
        }
      }));
      return out;
    }

    async function bloomMightContain(baseUrl, relPath, cc, keyBytes) {
      if (!cc.bloomFilterOffset || cc.bloomFilterOffset <= 0) return true;
      try {
        const { u8: hdr } = await fetchRangeBytes(baseUrl, relPath, `bytes=${cc.bloomFilterOffset}-${cc.bloomFilterOffset + 31}`);
        const tr = new ThriftReader(hdr, 0);
        let last = 0, numBytes = 0;
        while (true) {
          const fh = tr.readFieldHeader(last); if (fh.stop) break; last = fh.fid;
          if (fh.fid === 1 && fh.ttype === 5) numBytes = tr.readZigZag32();
          else tr.skipValue(fh.ttype);
        }
        if (numBytes <= 0 || numBytes > 1048576 || (numBytes & 31) !== 0) return true;
        const dataStart = cc.bloomFilterOffset + tr.pos;
        const h = xxh64Bytes(keyBytes);
        const numBlocks = numBytes >>> 5;
        const blockIdx = Number(((h >> 32n) * BigInt(numBlocks)) >> 32n);
        const blockOff = dataStart + blockIdx * 32;
        const { u8: blk } = await fetchRangeBytes(baseUrl, relPath, `bytes=${blockOff}-${blockOff + 31}`);
        const dv = new DataView(blk.buffer, blk.byteOffset, 32);
        const low32 = Number(h & 0xFFFFFFFFn) >>> 0;
        for (let i = 0; i < 8; i++) {
          const maskBit = 1 << ((Math.imul(low32, SBBF_SALT[i]) >>> 27) & 31);
          if ((dv.getUint32(i * 4, true) & maskBit) === 0) return false;
        }
        return true;
      } catch (e) { return true; }
    }

    function decodeKeyUsageNames(mask) {
      if (!mask) return [];
      const defs = [
        [1, "DigitalSignature"], [2, "ContentCommitment"], [4, "KeyEncipherment"],
        [8, "DataEncipherment"], [16, "KeyAgreement"], [32, "CertSign"],
        [64, "CRLSign"], [128, "EncipherOnly"], [256, "DecipherOnly"]
      ];
      return defs.filter(([bit]) => (mask & bit) !== 0).map(([, name]) => name);
    }

    function enrichSightings(firstTsMs, logIds, entryTypes, leafIdxs, deltas) {
      const n = Math.min(logIds ? logIds.length : 0, entryTypes ? entryTypes.length : 0, leafIdxs ? leafIdxs.length : 0, deltas ? deltas.length : 0);
      const out = [];
      for (let i = 0; i < n; i++) {
        const lid = Number(logIds[i]) & 0xFFFF;
        const le = LOG_BY_ID16.get(lid);
        const dms = Number(deltas[i] || 0);
        const ts = firstTsMs > 0 ? firstTsMs + dms : 0;
        out.push({
          log_id: lid,
          log_operator: le ? le.operator : "Unknown",
          log_name: le ? le.name : `#${lid}`,
          log_protocol: le ? le.protocol : "",
          log_base_url: le ? le.base_url : "",
          cors_direct: le ? Boolean(le.cors_direct) : false,
          entry_type: Number(entryTypes[i] || 0),
          leaf_index: Number(leafIdxs[i] || 0),
          delta_ms: dms,
          timestamp_iso: ts > 0 ? new Date(ts).toISOString().replace("T", " ").replace(".000Z", " UTC") : ""
        });
      }
      return out;
    }

    function makeEmptyCertRecord(shaHex = "") {
      return {
        domain: "", rev_domain: "", cert_sha256: shaHex, cert_serial: "", spki_sha256: "",
        issuer_sha256: "", issuer_known_ca: "", ski: "", aki: "", cert_version: 3,
        issuer_cn: "", issuer_org: "", issuer_ou: "", issuer_country: "",
        subject_cn: "", subject_org: "", subject_ou: "", subject_country: "",
        subject_state: "", subject_locality: "", subject_street_or_postal: "", subject_serial_number: "",
        business_category: "", jurisdiction_info: "",
        not_before_unix: 0, not_after_unix: 0, validity_hours: 0,
        sig_alg: "", pubkey_alg: "", pubkey_bits: 0, pubkey_exponent: null,
        key_usage: 0, key_usage_names: [], ext_key_usage: "",
        is_ca: 0, path_len_constraint: null, validation_level: "", policy_oids: "",
        must_staple: false, ct_poison: false, critical_ext_oids: "",
        aia_ocsp_urls: "", aia_ca_issuers: "", crl_dp_urls: "",
        san_dns_count: 0, san_other_names: "", embedded_sct_count: 0, embedded_sct_logs: [],
        first_log_id_prefix: "", first_ct_timestamp_ms: 0, ct_sightings: []
      };
    }

    function hydrateCertRow(meta, cols, row, fullMode) {
      const L = meta.leafByPath;
      const gStr = (k) => L[k] !== undefined ? colStrAt(cols.get(L[k]), row) : "";
      const gBytes = (k) => L[k] !== undefined ? colAt(cols.get(L[k]), row) : null;
      const gNum = (k) => { if (L[k] === undefined) return 0; const v = colAt(cols.get(L[k]), row); return v === null || v === undefined ? 0 : Number(v); };
      const gBool = (k) => L[k] !== undefined ? Boolean(colAt(cols.get(L[k]), row)) : false;

      const issHex = bytesToHex(gBytes("issuer_sha256"), true);
      const ku = gNum("key_usage");
      const firstTs = gNum("first_ct_timestamp_ms");

      const rec = {
        domain: gStr("domain"), rev_domain: gStr("rev_domain"),
        cert_sha256: bytesToHex(gBytes("cert_sha256"), true),
        cert_serial: bytesToHex(gBytes("cert_serial"), true),
        spki_sha256: bytesToHex(gBytes("spki_sha256"), true),
        issuer_sha256: issHex, issuer_known_ca: lookupCANameByDigestPrefix(issHex),
        ski: bytesToHex(gBytes("ski"), true), aki: bytesToHex(gBytes("aki"), true),
        cert_version: gNum("cert_version"),
        issuer_cn: gStr("issuer_cn"), issuer_org: gStr("issuer_org"), issuer_ou: gStr("issuer_ou"), issuer_country: gStr("issuer_country"),
        subject_cn: gStr("subject_cn"), subject_org: gStr("subject_org"), subject_ou: gStr("subject_ou"), subject_country: gStr("subject_country"),
        subject_state: gStr("subject_state"), subject_locality: gStr("subject_locality"),
        subject_street_or_postal: gStr("subject_street_or_postal"), subject_serial_number: gStr("subject_serial_number"),
        business_category: gStr("business_category"), jurisdiction_info: gStr("jurisdiction_info"),
        not_before_unix: gNum("not_before_unix"), not_after_unix: gNum("not_after_unix"), validity_hours: gNum("validity_hours"),
        sig_alg: gStr("sig_alg"), pubkey_alg: gStr("pubkey_alg"), pubkey_bits: gNum("pubkey_bits"),
        pubkey_exponent: L["pubkey_exponent"] !== undefined ? colAt(cols.get(L["pubkey_exponent"]), row) : null,
        key_usage: ku, key_usage_names: decodeKeyUsageNames(ku), ext_key_usage: gStr("ext_key_usage"),
        is_ca: gNum("is_ca"), path_len_constraint: L["path_len_constraint"] !== undefined ? colAt(cols.get(L["path_len_constraint"]), row) : null,
        validation_level: gStr("validation_level"), policy_oids: gStr("policy_oids"),
        must_staple: gBool("must_staple"), ct_poison: gBool("ct_poison"), critical_ext_oids: gStr("critical_ext_oids"),
        aia_ocsp_urls: gStr("aia_ocsp_urls"), aia_ca_issuers: gStr("aia_ca_issuers"), crl_dp_urls: gStr("crl_dp_urls"),
        san_dns_count: gNum("san_dns_count"), san_other_names: gStr("san_other_names"),
        embedded_sct_count: gNum("embedded_sct_count"), embedded_sct_logs: [],
        first_log_id_prefix: bytesToHex(gBytes("first_log_id_prefix"), false),
        first_ct_timestamp_ms: firstTs, ct_sightings: []
      };

      if (fullMode) {
        const sctCol = cols.get(L["embedded_sct_logs.list.element"]);
        if (sctCol && sctCol.listVals && sctCol.listVals[row]) rec.embedded_sct_logs = sctCol.listVals[row].map(Number);
        const cLog = cols.get(L["ct_sightings.list.element.log_id"]);
        const cEt = cols.get(L["ct_sightings.list.element.entry_type"]);
        const cLf = cols.get(L["ct_sightings.list.element.leaf_index"]);
        const cDl = cols.get(L["ct_sightings.list.element.delta_ms"]);
        if (cLog && cLog.listVals && cLog.listVals[row]) {
          rec.ct_sightings = enrichSightings(firstTs, cLog.listVals[row], cEt && cEt.listVals ? cEt.listVals[row] : [], cLf && cLf.listVals ? cLf.listVals[row] : [], cDl && cDl.listVals ? cDl.listVals[row] : []);
        }
      }
      return rec;
    }

    async function queryMainDomain(rawDomain, opts, tag8Filters = null, fullColumns = false) {
      const t0 = performance.now();
      const startBytes = telemetry.totalBytes, startReqs = telemetry.totalReqs;
      const ri = routeDomain(rawDomain);
      const exact = Boolean(opts.exact) || Boolean(tag8Filters && tag8Filters.length);

      const { meta, fileSize, cacheHit, idbHit } = await getParquetFooter(HF_MAIN_BASE, ri.shardPath);
      const L = meta.leafByPath;
      const revIdx = L["rev_domain"], naIdx = L["not_after_unix"], tsIdx = L["first_ct_timestamp_ms"];

      const loB = textEncoder.encode(ri.revDomain);
      const hiB = textEncoder.encode(ri.revPrefixHi);
      const nowUnix = Math.floor(Date.now() / 1000);
      const limit = opts.limit || 100;

      const stage1Names = ["rev_domain"];
      if (opts.validity !== "all") stage1Names.push("not_after_unix");
      if (opts.entryType !== "all") stage1Names.push("ct_poison");
      if (opts.role !== "all") stage1Names.push("is_ca");
      if (opts.level) stage1Names.push("validation_level");
      if (opts.alg) stage1Names.push("pubkey_alg");
      if (opts.country) stage1Names.push("subject_country");
      if (opts.issuer) stage1Names.push("issuer_cn", "issuer_org", "issuer_sha256");
      if (opts.sinceMs > 0 || opts.untilMs > 0) stage1Names.push("first_ct_timestamp_ms");

      const slimListNames = opts.includeSerial
        ? ["domain","cert_sha256","cert_serial","ct_poison","first_ct_timestamp_ms","pubkey_bits"]
        : ["domain","cert_sha256","issuer_sha256","issuer_cn","issuer_org","subject_cn","subject_org","subject_country","validation_level","not_before_unix","not_after_unix","pubkey_alg","pubkey_bits","is_ca","ct_poison","san_dns_count","san_other_names","first_ct_timestamp_ms"];

      let scannedRGs = 0, prunedRGs = 0;
      const seenCerts = new Set();
      const results = [];

      for (let rgi = 0; rgi < meta.rowGroups.length; rgi++) {
        const rg = meta.rowGroups[rgi];
        if (!zoneMapOverlapsRange(rg.columns[revIdx].stats, loB, hiB, exact) ||
            (opts.validity === "valid" && naIdx !== undefined && !zoneMapOverlapsInt64(rg.columns[naIdx].stats, nowUnix, true, 0, false)) ||
            (opts.validity === "expired" && naIdx !== undefined && !zoneMapOverlapsInt64(rg.columns[naIdx].stats, 0, false, nowUnix - 1, true)) ||
            ((opts.sinceMs > 0 || opts.untilMs > 0) && tsIdx !== undefined && !zoneMapOverlapsInt64(rg.columns[tsIdx].stats, opts.sinceMs, opts.sinceMs > 0, opts.untilMs, opts.untilMs > 0))) {
          prunedRGs++;
          continue;
        }

        if (exact && rg.columns[revIdx].bloomFilterOffset > 0) {
          const might = await bloomMightContain(HF_MAIN_BASE, ri.shardPath, rg.columns[revIdx], loB);
          if (!might) { prunedRGs++; continue; }
        }

        scannedRGs++;
        setLoadingProgress(`Scanning ${ri.shardPath} · Row Group ${rgi + 1}/${meta.rowGroups.length} (${prunedRGs} pruned) ...`);
        const s1Indices = stage1Names.map(n => L[n]).filter(i => i !== undefined);
        const s1Map = await fetchColumnsInRowGroup(HF_MAIN_BASE, ri.shardPath, meta, rgi, s1Indices, null);
        const revCv = s1Map.get(revIdx);
        const exactRawRev = reverseCodepoints(rawDomain.trim().toLowerCase());

        const keepSet = new Set();
        const survivingRows = [];
        for (let row = 0; row < rg.numRows; row++) {
          const rv = colStrAt(revCv, row);
          const domOk = exact
            ? (rv === ri.revDomain || rv === exactRawRev)
            : (rv === ri.revDomain || (rv >= ri.revPrefixLo && rv < ri.revPrefixHi));
          if (!domOk) continue;

          if (opts.validity !== "all" && naIdx !== undefined) {
            const na = Number(colAt(s1Map.get(naIdx), row) || 0);
            if (opts.validity === "valid" && na < nowUnix) continue;
            if (opts.validity === "expired" && na >= nowUnix) continue;
          }
          if (opts.entryType !== "all" && L["ct_poison"] !== undefined) {
            const poison = Boolean(colAt(s1Map.get(L["ct_poison"]), row));
            if (opts.entryType === "final" && poison) continue;
            if (opts.entryType === "precert" && !poison) continue;
          }
          if (opts.role !== "all" && L["is_ca"] !== undefined) {
            const isCa = Number(colAt(s1Map.get(L["is_ca"]), row) || 0);
            if (opts.role === "leaf" && isCa !== 0) continue;
            if (opts.role === "ca" && isCa === 0) continue;
          }
          if (opts.level && L["validation_level"] !== undefined) {
            if (colStrAt(s1Map.get(L["validation_level"]), row).toUpperCase() !== opts.level.toUpperCase()) continue;
          }
          if (opts.alg && L["pubkey_alg"] !== undefined) {
            if (!colStrAt(s1Map.get(L["pubkey_alg"]), row).toUpperCase().startsWith(opts.alg.toUpperCase())) continue;
          }
          if (opts.country && L["subject_country"] !== undefined) {
            if (colStrAt(s1Map.get(L["subject_country"]), row).toUpperCase() !== opts.country.toUpperCase()) continue;
          }
          if (opts.issuer) {
            const qIss = opts.issuer.toLowerCase();
            const cn = L["issuer_cn"] !== undefined ? colStrAt(s1Map.get(L["issuer_cn"]), row).toLowerCase() : "";
            const org = L["issuer_org"] !== undefined ? colStrAt(s1Map.get(L["issuer_org"]), row).toLowerCase() : "";
            const ih = L["issuer_sha256"] !== undefined ? bytesToHex(colAt(s1Map.get(L["issuer_sha256"]), row), false) : "";
            const caNm = lookupCANameByDigestPrefix(ih).toLowerCase();
            if (!cn.includes(qIss) && !org.includes(qIss) && !caNm.includes(qIss)) continue;
          }
          if (opts.sinceMs > 0 || opts.untilMs > 0) {
            const fts = Number(colAt(s1Map.get(tsIdx), row) || 0);
            if (opts.sinceMs > 0 && fts > 0 && fts < opts.sinceMs) continue;
            if (opts.untilMs > 0 && fts > 0 && fts > opts.untilMs) continue;
          }

          keepSet.add(row);
          survivingRows.push(row);
        }

        if (survivingRows.length === 0) continue;

        const stage2Indices = fullColumns
          ? meta.leaves.map((_, idx) => idx).filter(i => !s1Map.has(i))
          : slimListNames.map(n => L[n]).filter(i => i !== undefined && !s1Map.has(i));

        const s2Map = await fetchColumnsInRowGroup(HF_MAIN_BASE, ri.shardPath, meta, rgi, stage2Indices, keepSet);
        for (const [k, v] of s1Map.entries()) s2Map.set(k, v);

        for (const row of survivingRows) {
          const certBytes = colAt(s2Map.get(L["cert_sha256"]), row);
          if (tag8Filters && tag8Filters.length && certBytes) {
            let tagOk = false;
            for (const tf of tag8Filters) {
              if (certBytes.length >= tf.length && compareBytes(certBytes.subarray(0, tf.length), tf) === 0) { tagOk = true; break; }
            }
            if (!tagOk) continue;
          }
          const rec = hydrateCertRow(meta, s2Map, row, fullColumns);
          if (opts.dedup && rec.cert_sha256) {
            if (seenCerts.has(rec.cert_sha256)) continue;
            seenCerts.add(rec.cert_sha256);
          }
          results.push(rec);
          if (results.length >= limit) break;
        }
        if (results.length >= limit) break;
      }

      return {
        records: results,
        meta: {
          targetPath: ri.shardPath, fileSize, totalRGs: meta.rowGroups.length, scannedRGs, prunedRGs,
          matchedRows: results.length, cacheHit, idbHit,
          rangeReqs: telemetry.totalReqs - startReqs, rangeBytes: telemetry.totalBytes - startBytes,
          elapsedMs: performance.now() - t0
        }
      };
    }

    async function enumerateSubdomains(apex, opts) {
      const t0 = performance.now();
      const startBytes = telemetry.totalBytes, startReqs = telemetry.totalReqs;
      const ri = routeDomain(apex);
      const { meta, fileSize, cacheHit, idbHit } = await getParquetFooter(HF_MAIN_BASE, ri.shardPath);
      const L = meta.leafByPath;
      const revIdx = L["rev_domain"], naIdx = L["not_after_unix"];
      const loB = textEncoder.encode(ri.revDomain), hiB = textEncoder.encode(ri.revPrefixHi);
      const nowUnix = Math.floor(Date.now() / 1000);

      const byDom = new Map();
      let scannedRGs = 0, prunedRGs = 0;

      for (let rgi = 0; rgi < meta.rowGroups.length; rgi++) {
        const rg = meta.rowGroups[rgi];
        if (!zoneMapOverlapsRange(rg.columns[revIdx].stats, loB, hiB, false) ||
            (opts.validity === "valid" && naIdx !== undefined && !zoneMapOverlapsInt64(rg.columns[naIdx].stats, nowUnix, true, 0, false))) {
          prunedRGs++;
          continue;
        }

        scannedRGs++;
        setLoadingProgress(`Enumerating subdomains in ${ri.shardPath} · Row Group ${rgi + 1}/${meta.rowGroups.length} ...`);
        const want = [revIdx];
        if (naIdx !== undefined) want.push(naIdx);
        const colMap = await fetchColumnsInRowGroup(HF_MAIN_BASE, ri.shardPath, meta, rgi, want, null);
        const revCv = colMap.get(revIdx), naCv = naIdx !== undefined ? colMap.get(naIdx) : null;

        for (let row = 0; row < rg.numRows; row++) {
          const rv = colStrAt(revCv, row);
          if (!(rv === ri.revDomain || (rv >= ri.revPrefixLo && rv < ri.revPrefixHi))) continue;
          const na = naCv ? Number(colAt(naCv, row) || 0) : 0;
          if (opts.validity === "valid" && na < nowUnix) continue;
          if (opts.validity === "expired" && na >= nowUnix) continue;

          let d = reverseCodepoints(rv);
          if (d.startsWith("*.")) d = d.slice(2);
          if (!d) continue;
          let agg = byDom.get(d);
          if (!agg) { agg = { domain: d, cert_rows: 0, max_not_after_unix: 0 }; byDom.set(d, agg); }
          agg.cert_rows++;
          if (na > agg.max_not_after_unix) agg.max_not_after_unix = na;
        }
      }

      const list = Array.from(byDom.values()).sort((a, b) => {
        if (a.domain === ri.cleanDomain) return -1;
        if (b.domain === ri.cleanDomain) return 1;
        return a.domain.localeCompare(b.domain);
      });
      const limited = list.slice(0, opts.limit || 500);
      return {
        subdomains: limited, totalDistinct: list.length,
        meta: { targetPath: ri.shardPath, fileSize, totalRGs: meta.rowGroups.length, scannedRGs, prunedRGs, matchedRows: limited.length, cacheHit, idbHit, rangeReqs: telemetry.totalReqs - startReqs, rangeBytes: telemetry.totalBytes - startBytes, elapsedMs: performance.now() - t0 }
      };
    }

    async function lookupByCert(hexPrefix, limit = 50) {
      const t0 = performance.now();
      const startBytes = telemetry.totalBytes, startReqs = telemetry.totalReqs;
      const clean = hexPrefix.replace(/[^0-9a-fA-F]/g, "").toLowerCase();
      const nib = parseInt(clean[0], 16);
      const relPath = `${MAIN_PREFIX}/index/by_cert/part-${String(nib).padStart(2, "0")}.parquet`;
      const loB = hexToBytes(clean.length % 2 === 1 ? clean.slice(0, -1) : clean);
      const hiB = nextBytePrefix(loB);
      const exact = clean.length === 64;

      const { meta, fileSize, cacheHit, idbHit } = await getParquetFooter(HF_MAIN_BASE, relPath);
      const L = meta.leafByPath, keyIdx = L["cert_sha256"];
      let scannedRGs = 0, prunedRGs = 0;
      const out = [];

      for (let rgi = 0; rgi < meta.rowGroups.length; rgi++) {
        const rg = meta.rowGroups[rgi];
        if (!zoneMapOverlapsRange(rg.columns[keyIdx].stats, loB, hiB, exact)) { prunedRGs++; continue; }
        scannedRGs++;
        const s1 = await fetchColumnsInRowGroup(HF_MAIN_BASE, relPath, meta, rgi, [keyIdx], null);
        const kCv = s1.get(keyIdx);
        const matched = [];
        for (let row = 0; row < rg.numRows; row++) {
          const b = colAt(kCv, row);
          if (b && bytesToHex(b, false).startsWith(clean)) matched.push(row);
        }
        if (!matched.length) continue;

        const allCols = meta.leaves.map((_, idx) => idx).filter(i => i !== keyIdx);
        const s2 = await fetchColumnsInRowGroup(HF_MAIN_BASE, relPath, meta, rgi, allCols, null);
        s2.set(keyIdx, kCv);

        for (const row of matched) {
          const sha = bytesToHex(colAt(kCv, row), true);
          const pDom = colStrAt(s2.get(L["primary_domain"]), row);
          const exCol = s2.get(L["extra_domains.list.element"]);
          const extras = (exCol && exCol.listVals && exCol.listVals[row]) ? exCol.listVals[row].filter(Boolean).map(b => textDecoder.decode(b)).filter(Boolean) : [];
          const allDoms = [pDom, ...extras.filter(d => d !== pDom)].filter(Boolean);
          const firstTs = Number(colAt(s2.get(L["first_ct_timestamp_ms"]), row) || 0);
          const cLog = s2.get(L["ct_sightings.list.element.log_id"]);
          const cEt = s2.get(L["ct_sightings.list.element.entry_type"]);
          const cLf = s2.get(L["ct_sightings.list.element.leaf_index"]);
          const cDl = s2.get(L["ct_sightings.list.element.delta_ms"]);
          const sights = (cLog && cLog.listVals && cLog.listVals[row]) ? enrichSightings(firstTs, cLog.listVals[row], cEt.listVals[row], cLf.listVals[row], cDl.listVals[row]) : [];
          out.push({
            cert_sha256: sha, primary_domain: pDom, extra_domains: extras,
            all_domains: allDoms,
            san_dns_count: Number(colAt(s2.get(L["san_dns_count"]), row) || allDoms.length),
            first_ct_timestamp_ms: firstTs, ct_sightings: sights
          });
          if (out.length >= limit) break;
        }
        if (out.length >= limit) break;
      }
      return {
        records: out,
        meta: { targetPath: relPath, fileSize, totalRGs: meta.rowGroups.length, scannedRGs, prunedRGs, matchedRows: out.length, cacheHit, idbHit, rangeReqs: telemetry.totalReqs - startReqs, rangeBytes: telemetry.totalBytes - startBytes, elapsedMs: performance.now() - t0 }
      };
    }

    async function lookupHexPointerIndex(indexName, keyColName, hexPrefix, secondarySerialHex = "", limit = 50) {
      const t0 = performance.now();
      const startBytes = telemetry.totalBytes, startReqs = telemetry.totalReqs;
      const resolvedHex = indexName === "by_serial" ? resolveIssuerInput(hexPrefix) : hexPrefix;
      const clean = resolvedHex.replace(/[^0-9a-fA-F]/g, "").toLowerCase();
      if (clean.length < 2) throw new Error("Prefix too short");
      const nib = parseInt(clean[0], 16);
      const relPath = `${MAIN_PREFIX}/index/${indexName}/part-${String(nib).padStart(2, "0")}.parquet`;
      const loB = hexToBytes(clean.length % 2 === 1 ? clean.slice(0, -1) : clean);
      const hiB = nextBytePrefix(loB);

      const { meta, fileSize, cacheHit, idbHit } = await getParquetFooter(HF_MAIN_BASE, relPath);
      const L = meta.leafByPath, keyIdx = L[keyColName];
      const serClean = secondarySerialHex.replace(/[^0-9a-fA-F]/g, "").toLowerCase();
      let scannedRGs = 0, prunedRGs = 0;
      const out = [];

      for (let rgi = 0; rgi < meta.rowGroups.length; rgi++) {
        const rg = meta.rowGroups[rgi];
        if (!zoneMapOverlapsRange(rg.columns[keyIdx].stats, loB, hiB, false)) { prunedRGs++; continue; }
        scannedRGs++;
        const cols = await fetchColumnsInRowGroup(HF_MAIN_BASE, relPath, meta, rgi, meta.leaves.map((_, i) => i), null);
        const kCv = cols.get(keyIdx);
        for (let row = 0; row < rg.numRows; row++) {
          const kb = colAt(kCv, row);
          if (!kb) continue;
          const kh = bytesToHex(kb, false);
          if (!kh.startsWith(clean)) continue;
          let serH = "";
          if (L["cert_serial"] !== undefined) {
            serH = bytesToHex(colAt(cols.get(L["cert_serial"]), row), true);
            if (serClean && !serH.toLowerCase().startsWith(serClean)) continue;
          }
          out.push({
            key_hex: kh.toUpperCase(), cert_serial: serH,
            issuer_known_ca: indexName === "by_serial" ? lookupCANameByDigestPrefix(kh) : "",
            primary_domain: colStrAt(cols.get(L["primary_domain"]), row),
            cert_tag8: bytesToHex(colAt(cols.get(L["cert_tag8"]), row), true)
          });
          if (out.length >= limit) break;
        }
        if (out.length >= limit) break;
      }
      return {
        records: out,
        meta: { targetPath: relPath, fileSize, totalRGs: meta.rowGroups.length, scannedRGs, prunedRGs, matchedRows: out.length, cacheHit, idbHit, rangeReqs: telemetry.totalReqs - startReqs, rangeBytes: telemetry.totalBytes - startBytes, elapsedMs: performance.now() - t0 }
      };
    }

    async function lookupOtherSAN(rawQuery, limit = 50, exactMatch = false) {
      const t0 = performance.now();
      const startBytes = telemetry.totalBytes, startReqs = telemetry.totalReqs;
      let q = rawQuery.trim();
      const ql = q.toLowerCase();
      if (ql.startsWith("ip:")) {
        const rest = q.slice(3).trim();
        const canon = canonicalizeIP(rest);
        q = canon ? ("ip:" + canon.ip) : ("ip:" + rest.toLowerCase());
      } else if (ql.startsWith("uri:") || ql.startsWith("email:")) {
        const idx = q.indexOf(":");
        q = ql.slice(0, idx + 1) + q.slice(idx + 1).trim();
      } else {
        const canon = canonicalizeIP(q);
        if (canon) {
          q = "ip:" + canon.ip;
          exactMatch = true;
        } else if (ql.startsWith("http://") || ql.startsWith("https://")) {
          q = "uri:" + q;
        } else if (q.includes("@")) {
          q = "email:" + ql;
        }
      }

      const relPath = `${MAIN_PREFIX}/index/by_other_san.parquet`;
      const qLower = q.toLowerCase();
      const loB = textEncoder.encode(qLower), hiB = nextBytePrefix(loB);
      const { meta, fileSize, cacheHit, idbHit } = await getParquetFooter(HF_MAIN_BASE, relPath);
      const L = meta.leafByPath, keyIdx = L["san_item"];
      let scannedRGs = 0, prunedRGs = 0;
      const out = [];

      for (let rgi = 0; rgi < meta.rowGroups.length; rgi++) {
        const rg = meta.rowGroups[rgi];
        if (!zoneMapOverlapsRange(rg.columns[keyIdx].stats, loB, hiB, exactMatch)) { prunedRGs++; continue; }
        scannedRGs++;
        const cols = await fetchColumnsInRowGroup(HF_MAIN_BASE, relPath, meta, rgi, meta.leaves.map((_, i) => i), null);
        const sCv = cols.get(keyIdx);
        for (let row = 0; row < rg.numRows; row++) {
          const sv = colStrAt(sCv, row);
          const svl = sv.toLowerCase();
          if (exactMatch ? (svl !== qLower) : (!svl.startsWith(qLower))) continue;
          out.push({
            san_item: sv,
            primary_domain: colStrAt(cols.get(L["primary_domain"]), row),
            cert_tag8: bytesToHex(colAt(cols.get(L["cert_tag8"]), row), true)
          });
          if (out.length >= limit) break;
        }
        if (out.length >= limit) break;
      }
      return {
        records: out,
        meta: { targetPath: relPath, fileSize, totalRGs: meta.rowGroups.length, scannedRGs, prunedRGs, matchedRows: out.length, cacheHit, idbHit, rangeReqs: telemetry.totalReqs - startReqs, rangeBytes: telemetry.totalBytes - startBytes, elapsedMs: performance.now() - t0 }
      };
    }

    async function lookupOrganization(orgQuery, country = "", limit = 50) {
      const t0 = performance.now();
      const startBytes = telemetry.totalBytes, startReqs = telemetry.totalReqs;
      const q = orgQuery.trim();
      const relPath = `${MAIN_PREFIX}/index/by_subject.parquet`;
      const { meta, fileSize, cacheHit, idbHit } = await getParquetFooter(HF_MAIN_BASE, relPath);
      const L = meta.leafByPath, orgIdx = L["subject_org"], ccIdx = L["subject_country"];

      const variants = Array.from(new Set([
        q, q.toUpperCase(), q.toLowerCase(), q.charAt(0).toUpperCase() + q.slice(1).toLowerCase()
      ])).map(s => { const lo = textEncoder.encode(s); return { lo, hi: nextBytePrefix(lo) }; });

      let scannedRGs = 0, prunedRGs = 0;
      const out = [];
      const ql = q.toLowerCase();

      for (let rgi = 0; rgi < meta.rowGroups.length; rgi++) {
        const rg = meta.rowGroups[rgi];
        const st = rg.columns[orgIdx].stats;
        if (!variants.some(v => zoneMapOverlapsRange(st, v.lo, v.hi, false))) { prunedRGs++; continue; }

        scannedRGs++;
        const want = [orgIdx, L["primary_domain"], L["cert_tag8"]];
        if (ccIdx !== undefined) want.push(ccIdx);
        const cols = await fetchColumnsInRowGroup(HF_MAIN_BASE, relPath, meta, rgi, want, null);
        const oCv = cols.get(orgIdx);

        for (let row = 0; row < rg.numRows; row++) {
          const ov = colStrAt(oCv, row);
          if (!ov || !ov.toLowerCase().includes(ql)) continue;
          const cc = ccIdx !== undefined ? colStrAt(cols.get(ccIdx), row) : "";
          if (country && cc.toUpperCase() !== country.toUpperCase()) continue;
          out.push({
            subject_org: ov, subject_country: cc,
            primary_domain: colStrAt(cols.get(L["primary_domain"]), row),
            cert_tag8: bytesToHex(colAt(cols.get(L["cert_tag8"]), row), true)
          });
          if (out.length >= limit) break;
        }
        if (out.length >= limit) break;
      }
      return {
        records: out,
        meta: { targetPath: relPath, fileSize, totalRGs: meta.rowGroups.length, scannedRGs, prunedRGs, matchedRows: out.length, cacheHit, idbHit, rangeReqs: telemetry.totalReqs - startReqs, rangeBytes: telemetry.totalBytes - startBytes, elapsedMs: performance.now() - t0 }
      };
    }

    function classifyAutoQuery(raw) {
      const q = raw.trim();
      if (!q) return { kind: "empty", label: "Auto" };
      const ql = q.toLowerCase();
      if (ql.startsWith("org:") || ql.startsWith("o=")) return { kind: "org", val: q.slice(q.indexOf(ql.startsWith("o=") ? "=" : ":") + 1).trim(), label: "Org" };
      if (ql.startsWith("ski:")) return { kind: "ski", val: q.slice(4).trim(), label: "SKI" };
      if (ql.startsWith("sha256:") || ql.startsWith("cert:")) return { kind: "cert", val: q.slice(q.indexOf(":") + 1).trim(), label: "SHA-256" };
      if (ql.startsWith("https://") || ql.startsWith("http://")) {
        try {
          const u = new URL(q);
          const h = u.hostname.replace(/^\[|\]$/g, "");
          const cip = canonicalizeIP(h);
          if (cip) return { kind: "ip", val: cip.ip, label: "IP" };
          return { kind: "domain", val: h, label: "Domain" };
        } catch (e) {}
      }
      if (parseCIDRSpec(q)) return { kind: "cidr", val: q, label: "CIDR" };
      const directIP = canonicalizeIP(ql.startsWith("ip:") ? q.slice(3) : q);
      if (directIP && !ql.startsWith("uri:") && !ql.startsWith("email:")) {
        return { kind: "ip", val: directIP.ip, label: "IP" };
      }
      if (ql.startsWith("uri:") || ql.startsWith("email:") || ql.startsWith("san:")) {
        return { kind: "san", val: ql.startsWith("san:") ? q.slice(4).trim() : q, label: "SAN" };
      }
      if (q.includes("@") && !q.includes(" ")) return { kind: "san", val: "email:" + q, label: "Email" };
      if (q.includes(":") && !q.includes(" ") && !ql.startsWith("http")) {
        const [lhs, rhs] = q.split(":", 2);
        const resLhs = resolveIssuerInput(lhs);
        if (/^[0-9a-fA-F]{8,64}$/.test(resLhs) && /^[0-9a-fA-F]*$/.test(rhs.replace(/[- ]/g, ""))) return { kind: "serial", issuer: resLhs, serial: rhs, label: "Serial" };
      }
      const hexCandidate = q.replace(/^(0x|0X)/, "").replace(/[:\- ]/g, "");
      if (/^[0-9a-fA-F]+$/.test(hexCandidate) && hexCandidate.length >= 8) {
        if (hexCandidate.length === 64) return { kind: "cert", val: hexCandidate, label: "SHA-256" };
        if (hexCandidate.length === 40) return { kind: "ski", val: hexCandidate, label: "SKI" };
        return { kind: "hex_prefix", val: hexCandidate, label: "Hex" };
      }
      const domClean = ql.replace(/^%\./, "").replace(/^\*\./, "");
      if (!q.includes(" ") && domClean.includes(".") && /^[a-z0-9._-]+$/.test(domClean)) return { kind: "domain", val: q, label: "Domain" };
      return { kind: "org", val: q, label: "Org" };
    }

    function derToPEM(derBytes) {
      let bin = "";
      for (let i = 0; i < derBytes.length; i++) bin += String.fromCharCode(derBytes[i]);
      const b64 = btoa(bin);
      const lines = ["-----BEGIN CERTIFICATE-----"];
      for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
      lines.push("-----END CERTIFICATE-----");
      return lines.join("\n");
    }

    function base64ToBytes(b64) {
      const bin = atob(b64);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return u8;
    }

    function formatStaticTilePath(tileIdx, partialWidth = 0) {
      const parts = [];
      let rem = Math.floor(tileIdx);
      do { parts.push(String(rem % 1000).padStart(3, "0")); rem = Math.floor(rem / 1000); } while (rem > 0);
      let s = "tile/data/";
      for (let i = parts.length - 1; i >= 0; i--) { if (i > 0) s += "x"; s += parts[i]; if (i > 0) s += "/"; }
      if (partialWidth > 0 && partialWidth < 256) s += `.p/${partialWidth}`;
      return s;
    }

    async function maybeGunzipBytes(u8) {
      if (u8.length >= 2 && u8[0] === 0x1f && u8[1] === 0x8b && typeof DecompressionStream !== "undefined") {
        const stream = new Blob([u8]).stream().pipeThrough(new DecompressionStream("gzip"));
        return new Uint8Array(await new Response(stream).arrayBuffer());
      }
      return u8;
    }

    const OID_NAMES = {
      "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
      "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber", "2.5.4.15": "businessCategory",
      "1.2.840.113549.1.1.1": "rsaEncryption", "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
      "1.2.840.113549.1.1.12": "sha384WithRSAEncryption", "1.2.840.10045.2.1": "ecPublicKey",
      "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384",
      "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
      "1.3.101.112": "Ed25519",
      "2.5.29.14": "Subject Key Identifier", "2.5.29.15": "Key Usage",
      "2.5.29.17": "Subject Alternative Name", "2.5.29.19": "Basic Constraints",
      "2.5.29.30": "Name Constraints",
      "2.5.29.31": "CRL Distribution Points", "2.5.29.32": "Certificate Policies",
      "2.5.29.35": "Authority Key Identifier", "2.5.29.37": "Extended Key Usage",
      "1.3.6.1.5.5.7.1.1": "Authority Information Access",
      "1.3.6.1.4.1.11129.2.4.2": "Embedded SCT List", "1.3.6.1.4.1.11129.2.4.3": "CT Poison"
    };

    function readASN1(u8, pos = 0) {
      if (pos >= u8.length) throw new Error("ASN.1 EOF");
      const tag = u8[pos++];
      let len = u8[pos++];
      if (len & 0x80) { const nBytes = len & 0x7f; len = 0; for (let i = 0; i < nBytes; i++) len = (len * 256) + u8[pos++]; }
      const start = pos, end = pos + len, children = [];
      if ((tag & 0x20) !== 0) {
        let cPos = start;
        while (cPos < end) { const child = readASN1(u8, cPos); children.push(child); cPos = child.end; }
      }
      return { tag, rawStart: pos - 2, start, len, end, bytes: u8.subarray(start, end), fullBytes: u8.subarray(Math.max(0, start - 6), end), children };
    }

    function decodeRawOID(u8) {
      if (!u8.length) return "";
      const parts = [Math.floor(u8[0] / 40), u8[0] % 40];
      let val = 0;
      for (let i = 1; i < u8.length; i++) { val = (val * 128) + (u8[i] & 0x7f); if ((u8[i] & 0x80) === 0) { parts.push(val); val = 0; } }
      return parts.join(".");
    }

    function decodeOID(u8) {
      const s = decodeRawOID(u8);
      return OID_NAMES[s] || s;
    }

    function parseRDNMap(seqNode) {
      const m = {};
      for (const setNode of seqNode.children) {
        for (const av of setNode.children) {
          if (av.children.length >= 2 && av.children[0].tag === 0x06) {
            const k = decodeOID(av.children[0].bytes);
            const v = textDecoder.decode(av.children[1].bytes);
            m[k] = v;
          }
        }
      }
      return m;
    }

    function decodeRDN(seqNode) {
      const attrs = [];
      for (const setNode of seqNode.children) {
        for (const av of setNode.children) {
          if (av.children.length >= 2 && av.children[0].tag === 0x06) {
            attrs.push(`${decodeOID(av.children[0].bytes)}=${textDecoder.decode(av.children[1].bytes)}`);
          }
        }
      }
      return attrs.join(", ");
    }

    function decodeASN1Time(node) {
      const s = textDecoder.decode(node.bytes);
      if (node.tag === 0x17 && s.length >= 12) {
        const yy = parseInt(s.slice(0, 2), 10);
        return `${yy >= 50 ? 1900 + yy : 2000 + yy}-${s.slice(2,4)}-${s.slice(4,6)} ${s.slice(6,8)}:${s.slice(8,10)}:${s.slice(10,12)} UTC`;
      }
      if (node.tag === 0x18 && s.length >= 14) {
        return `${s.slice(0,4)}-${s.slice(4,6)}-${s.slice(6,8)} ${s.slice(8,10)}:${s.slice(10,12)}:${s.slice(12,14)} UTC`;
      }
      return s;
    }

    function decodeASN1UnixSec(node) {
      const iso = decodeASN1Time(node);
      const ms = Date.parse(iso.replace(" UTC", "Z").replace(" ", "T"));
      return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0;
    }

    function hydrateCertFromDER(rec, der) {
      try {
        rec.cert_sha256 = rec.cert_sha256 || bytesToHex(sha256Sync(der), true);
        const root = readASN1(der, 0), tbs = root.children[0];
        let idx = 0, version = 1;
        if (tbs.children[0].tag === 0xa0) { version = (tbs.children[0].children[0].bytes[0] || 0) + 1; idx = 1; }
        const serialNode = tbs.children[idx++], tbsSigNode = tbs.children[idx++], issuerNode = tbs.children[idx++];
        const validityNode = tbs.children[idx++], subjectNode = tbs.children[idx++], spkiNode = tbs.children[idx++];

        rec.cert_version = version;
        rec.cert_serial = bytesToHex(serialNode.bytes, true);
        rec.sig_alg = tbsSigNode.children[0] ? decodeOID(tbsSigNode.children[0].bytes) : "";

        const issRaw = der.subarray(issuerNode.start - (issuerNode.len >= 128 ? 4 : 2), issuerNode.end);
        const issMap = parseRDNMap(issuerNode);
        rec.issuer_cn = issMap.CN || "";
        rec.issuer_org = issMap.O || "";
        rec.issuer_ou = issMap.OU || "";
        rec.issuer_country = issMap.C || "";
        if (!rec.issuer_sha256) {
          for (const ca of KNOWN_CAS) {
            if (rec.issuer_cn && ca.display_name.toLowerCase().includes(rec.issuer_cn.toLowerCase())) {
              rec.issuer_sha256 = ca.issuer_sha256.toUpperCase();
              rec.issuer_known_ca = ca.display_name;
              break;
            }
          }
          if (!rec.issuer_sha256) rec.issuer_sha256 = bytesToHex(sha256Sync(issRaw), true);
        }

        const subMap = parseRDNMap(subjectNode);
        rec.subject_cn = subMap.CN || "";
        rec.subject_org = subMap.O || "";
        rec.subject_ou = subMap.OU || "";
        rec.subject_country = subMap.C || "";
        rec.subject_state = subMap.ST || "";
        rec.subject_locality = subMap.L || "";

        rec.not_before_unix = validityNode.children[0] ? decodeASN1UnixSec(validityNode.children[0]) : 0;
        rec.not_after_unix = validityNode.children[1] ? decodeASN1UnixSec(validityNode.children[1]) : 0;
        if (rec.not_after_unix > rec.not_before_unix) rec.validity_hours = Math.round((rec.not_after_unix - rec.not_before_unix) / 3600);

        if (spkiNode && spkiNode.children.length >= 2) {
          const oids = spkiNode.children[0].children.filter(c => c.tag === 0x06).map(c => decodeOID(c.bytes));
          if (oids[0] === "rsaEncryption") {
            rec.pubkey_alg = "RSA";
            try {
              const rsSeq = readASN1(spkiNode.children[1].bytes.subarray(1), 0);
              let modB = rsSeq.children[0].bytes;
              while (modB.length > 1 && modB[0] === 0) modB = modB.subarray(1);
              rec.pubkey_bits = modB.length * 8;
            } catch (e) {
              rec.pubkey_bits = Math.max(0, (spkiNode.children[1].len - 15) * 8);
            }
          } else if (oids[0] === "ecPublicKey") {
            rec.pubkey_alg = oids[1] ? `ECDSA-${oids[1]}` : "ECDSA";
            rec.pubkey_bits = oids[1] === "P-384" ? 384 : 256;
          } else {
            rec.pubkey_alg = oids[0] || "";
          }
        }

        const dnsList = [], otherList = [];
        for (let k = idx; k < tbs.children.length; k++) {
          if (tbs.children[k].tag === 0xa3 && tbs.children[k].children[0]) {
            for (const ext of tbs.children[k].children[0].children) {
              if (!ext.children.length) continue;
              const rawOid = decodeRawOID(ext.children[0].bytes);
              const valNode = (ext.children.length >= 3 && ext.children[1].tag === 0x01) ? ext.children[2] : ext.children[1];
              if (!valNode) continue;
              if (rawOid === "1.3.6.1.4.1.11129.2.4.3") rec.ct_poison = true;
              else if (rawOid === "2.5.29.19") {
                const bcSeq = readASN1(valNode.bytes, 0);
                for (const c of bcSeq.children) {
                  if (c.tag === 0x01 && c.bytes[0] !== 0) rec.is_ca = 1;
                  if (c.tag === 0x02 && c.bytes.length > 0) rec.path_len_constraint = c.bytes[0];
                }
              } else if (rawOid === "2.5.29.14") {
                const oct = readASN1(valNode.bytes, 0);
                rec.ski = bytesToHex(oct.bytes, true);
              } else if (rawOid === "2.5.29.35") {
                const akSeq = readASN1(valNode.bytes, 0);
                for (const c of akSeq.children) if (c.tag === 0x80) rec.aki = bytesToHex(c.bytes, true);
              } else if (rawOid === "2.5.29.17") {
                const sanSeq = readASN1(valNode.bytes, 0);
                for (const gn of sanSeq.children) {
                  if (gn.tag === 0x82) dnsList.push(textDecoder.decode(gn.bytes));
                  else if (gn.tag === 0x87 && gn.bytes.length === 4) otherList.push(`ip:${gn.bytes[0]}.${gn.bytes[1]}.${gn.bytes[2]}.${gn.bytes[3]}`);
                  else if (gn.tag === 0x87 && gn.bytes.length === 16) otherList.push(`ip:${formatIPv6Bytes(gn.bytes)}`);
                  else if (gn.tag === 0x86) otherList.push(`uri:${textDecoder.decode(gn.bytes)}`);
                  else if (gn.tag === 0x81) otherList.push(`email:${textDecoder.decode(gn.bytes)}`);
                }
              } else if (rawOid === "2.5.29.30") {
                const ncSeq = readASN1(valNode.bytes, 0);
                for (const sub of ncSeq.children) {
                  if (sub.tag === 0xa0) {
                    for (const gs of sub.children) {
                      for (const gn of gs.children) {
                        if (gn.tag === 0x87 && gn.bytes.length === 8) {
                          const ip = `${gn.bytes[0]}.${gn.bytes[1]}.${gn.bytes[2]}.${gn.bytes[3]}`;
                          let bits = 0;
                          for (let bi = 4; bi < 8; bi++) for (let bit = 7; bit >= 0; bit--) if (gn.bytes[bi] & (1 << bit)) bits++;
                          otherList.push(`nc_ip:${ip}/${bits}`);
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
        if (dnsList.length && !rec.domain) rec.domain = dnsList[0];
        rec.san_dns_count = rec.san_dns_count || dnsList.length;
        if (otherList.length) rec.san_other_names = otherList.join(", ");
        rec._dns_sans = dnsList;
      } catch (e) {}
      return rec;
    }

    function formatColonHex(u8, maxBytes = 64) {
      const n = Math.min(u8.length, maxBytes), arr = [];
      for (let i = 0; i < n; i++) arr.push(u8[i].toString(16).padStart(2, "0"));
      return arr.join(":") + (u8.length > maxBytes ? "…" : "");
    }

    function decodeX509ToOpenSSLText(der) {
      try {
        const root = readASN1(der, 0), tbs = root.children[0], sigValNode = root.children[2];
        let idx = 0, version = 1;
        if (tbs.children[0].tag === 0xa0) { version = (tbs.children[0].children[0].bytes[0] || 0) + 1; idx = 1; }
        const serialNode = tbs.children[idx++], tbsSigNode = tbs.children[idx++], issuerNode = tbs.children[idx++];
        const validityNode = tbs.children[idx++], subjectNode = tbs.children[idx++], spkiNode = tbs.children[idx++];

        const lines = [
          `Version: v${version}`,
          `Serial: ${formatColonHex(serialNode.bytes, 32)}`,
          `Signature: ${tbsSigNode.children[0] ? decodeOID(tbsSigNode.children[0].bytes) : "-"}`,
          `Issuer: ${decodeRDN(issuerNode)}`,
          `Not Before: ${validityNode.children[0] ? decodeASN1Time(validityNode.children[0]) : "-"}`,
          `Not After : ${validityNode.children[1] ? decodeASN1Time(validityNode.children[1]) : "-"}`,
          `Subject: ${decodeRDN(subjectNode)}`
        ];
        if (spkiNode && spkiNode.children.length >= 2) {
          const algStr = spkiNode.children[0].children.map(c => c.tag === 0x06 ? decodeOID(c.bytes) : "").filter(Boolean).join(" / ");
          lines.push(`Public Key: ${algStr}`);
        }
        for (let k = idx; k < tbs.children.length; k++) {
          if (tbs.children[k].tag === 0xa3 && tbs.children[k].children[0]) {
            lines.push("Extensions:");
            for (const ext of tbs.children[k].children[0].children) {
              if (!ext.children.length) continue;
              const oid = decodeOID(ext.children[0].bytes);
              let crit = false, valNode = ext.children[1];
              if (ext.children.length >= 3 && ext.children[1].tag === 0x01) { crit = ext.children[1].bytes[0] !== 0; valNode = ext.children[2]; }
              lines.push(`  ${oid}${crit ? " (critical)" : ""} [${valNode ? valNode.len : 0} B]`);
            }
          }
        }
        if (sigValNode) lines.push(`Signature Bytes (${sigValNode.len - 1} B): ${formatColonHex(sigValNode.bytes.subarray(1), 28)}`);
        return lines.join("\n");
      } catch (e) {
        return `DER (${der.length} B)`;
      }
    }

    async function fetchFromRFC6962Browser(sighting) {
      const base = sighting.log_base_url.replace(/\/+$/, "");
      const url = `${base}/ct/v1/get-entries?start=${sighting.leaf_index}&end=${sighting.leaf_index}`;
      const resp = await fetch(url, { method: "GET", mode: "cors" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const payload = await resp.json();
      if (!payload.entries || !payload.entries.length) throw new Error("Empty entry");
      const leafBytes = base64ToBytes(payload.entries[0].leaf_input);
      const extraBytes = payload.entries[0].extra_data ? base64ToBytes(payload.entries[0].extra_data) : new Uint8Array(0);
      const dv = new DataView(leafBytes.buffer, leafBytes.byteOffset, leafBytes.byteLength);
      const tsMs = dv.getUint32(2, false) * 4294967296 + dv.getUint32(6, false);
      const et = dv.getUint16(10, false);

      const parseChainVec = (vec) => {
        if (vec.length < 3) return [];
        const tot = (vec[0] << 16) | (vec[1] << 8) | vec[2];
        let p = 3, end = Math.min(vec.length, 3 + tot);
        const certs = [];
        while (p + 3 <= end) {
          const cl = (vec[p] << 16) | (vec[p + 1] << 8) | vec[p + 2]; p += 3;
          if (cl <= 0 || p + cl > end) break;
          certs.push(vec.subarray(p, p + cl)); p += cl;
        }
        return certs;
      };

      let certDER, chainDERs;
      if (et === 0) {
        const cLen = (leafBytes[12] << 16) | (leafBytes[13] << 8) | leafBytes[14];
        certDER = leafBytes.subarray(15, 15 + cLen);
        chainDERs = parseChainVec(extraBytes);
      } else if (et === 1) {
        const cLen = (extraBytes[0] << 16) | (extraBytes[1] << 8) | extraBytes[2];
        certDER = extraBytes.subarray(3, 3 + cLen);
        chainDERs = parseChainVec(extraBytes.subarray(3 + cLen));
      } else throw new Error(`Unknown entry type ${et}`);
      return { certDER, chainDERs, tsMs, entryType: et, originUrl: url };
    }

    async function fetchFromStaticCTBrowser(sighting) {
      const base = sighting.log_base_url.replace(/\/+$/, "");
      const tileIdx = Math.floor(sighting.leaf_index / 256);
      const targetInTile = sighting.leaf_index % 256;
      let originUrl = `${base}/${formatStaticTilePath(tileIdx, 0)}`;
      let resp = await fetch(originUrl, { method: "GET", mode: "cors" });
      if (!resp.ok) {
        const cpUrl = base + "/checkpoint";
        const cpResp = await fetch(cpUrl, { method: "GET", mode: "cors" });
        if (cpResp.ok) {
          const cpLines = (await cpResp.text()).split("\n");
          const treeSz = parseInt((cpLines[1] || "").trim(), 10);
          if (Number.isFinite(treeSz) && Math.floor(treeSz / 256) === tileIdx && (treeSz % 256) > targetInTile) {
            originUrl = `${base}/${formatStaticTilePath(tileIdx, treeSz % 256)}`;
            resp = await fetch(originUrl, { method: "GET", mode: "cors" });
          }
        }
      }
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await maybeGunzipBytes(new Uint8Array(await resp.arrayBuffer()));
      const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
      let off = 0;

      for (let idx = 0; idx <= targetInTile; idx++) {
        if (off + 10 > data.length) throw new Error("Truncated tile");
        const tsMs = dv.getUint32(off, false) * 4294967296 + dv.getUint32(off + 4, false);
        const et = dv.getUint16(off + 8, false);
        off += 10;
        let curCert, chainSlice;
        if (et === 0) {
          const cLen = (data[off] << 16) | (data[off + 1] << 8) | data[off + 2]; off += 3;
          curCert = data.subarray(off, off + cLen); off += cLen;
          const extLen = dv.getUint16(off, false); off += 2 + extLen;
          const chLen = dv.getUint16(off, false); off += 2;
          chainSlice = data.subarray(off, off + chLen); off += chLen;
        } else if (et === 1) {
          off += 32;
          const tbsLen = (data[off] << 16) | (data[off + 1] << 8) | data[off + 2]; off += 3 + tbsLen;
          const extLen = dv.getUint16(off, false); off += 2 + extLen;
          const pLen = (data[off] << 16) | (data[off + 1] << 8) | data[off + 2]; off += 3;
          curCert = data.subarray(off, off + pLen); off += pLen;
          const chLen = dv.getUint16(off, false); off += 2;
          chainSlice = data.subarray(off, off + chLen); off += chLen;
        } else throw new Error(`Unknown entry type ${et}`);

        if (idx === targetInTile) {
          const chainDERs = [];
          for (let fp = 0; fp + 32 <= chainSlice.length && chainDERs.length < 4; fp += 32) {
            const fpHex = bytesToHex(chainSlice.subarray(fp, fp + 32), false);
            try {
              const issUrl = base + "/issuer/" + fpHex;
              const ir = await fetch(issUrl, { method: "GET", mode: "cors" });
              if (ir.ok) chainDERs.push(new Uint8Array(await ir.arrayBuffer()));
            } catch (e) {}
          }
          return { certDER: curCert, chainDERs, tsMs, entryType: et, originUrl };
        }
      }
      throw new Error("Entry not found");
    }

    async function fetchOriginFromBrowser(detail, preferredIdx = -1) {
      const t0 = performance.now();
      const sights = detail.cert.ct_sightings || [];
      if (!sights.length) throw new Error("No CT log sightings");

      const order = [], seen = new Set();
      if (preferredIdx >= 0 && preferredIdx < sights.length && sights[preferredIdx].log_base_url) {
        order.push(sights[preferredIdx]); seen.add(preferredIdx);
      }
      sights.forEach((s, i) => { if (!seen.has(i) && s.log_base_url && s.cors_direct) { order.push(s); seen.add(i); } });
      sights.forEach((s, i) => { if (!seen.has(i) && s.log_base_url) { order.push(s); seen.add(i); } });

      const errs = [];
      for (const s of order) {
        try {
          const res = s.log_protocol === "rfc6962" ? await fetchFromRFC6962Browser(s) : await fetchFromStaticCTBrowser(s);
          let gotSHA;
          if (typeof crypto !== "undefined" && crypto.subtle && crypto.subtle.digest) {
            gotSHA = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", res.certDER)), true);
          } else gotSHA = bytesToHex(sha256Sync(res.certDER), true);
          const wantSHA = (detail.cert.cert_sha256 || "").toUpperCase();
          return {
            log_operator: s.log_operator, log_name: s.log_name, log_protocol: s.log_protocol,
            origin_url: res.originUrl, leaf_index: s.leaf_index, entry_type: res.entryType,
            cert_sha256: gotSHA, sha256_verified: !wantSHA || gotSHA === wantSHA,
            der_bytes: res.certDER, chain_ders: res.chainDERs, der_size_bytes: res.certDER.byteLength,
            cert_pem: derToPEM(res.certDER), chain_pem: res.chainDERs.map(derToPEM),
            openssl_text: decodeX509ToOpenSSLText(res.certDER), elapsed_ms: performance.now() - t0
          };
        } catch (err) {
          errs.push(`${s.log_name}: ${err.message}`);
        }
      }
      throw new Error(`Origin fetch failed: ${errs.join(" | ")}`);
    }

    function certMatchesFilterOpts(rec, opts) {
      const nowUnix = Math.floor(Date.now() / 1000);
      if (opts.validity === "valid" && rec.not_after_unix > 0 && rec.not_after_unix < nowUnix) return false;
      if (opts.validity === "expired" && rec.not_after_unix > 0 && rec.not_after_unix >= nowUnix) return false;
      if (opts.entryType === "final" && rec.ct_poison) return false;
      if (opts.entryType === "precert" && !rec.ct_poison) return false;
      if (opts.role === "ca" && !rec.is_ca) return false;
      if (opts.role === "leaf" && rec.is_ca) return false;
      if (opts.level && rec.validation_level && rec.validation_level.toUpperCase() !== opts.level.toUpperCase()) return false;
      if (opts.alg && rec.pubkey_alg && !rec.pubkey_alg.toUpperCase().startsWith(opts.alg.toUpperCase())) return false;
      if (opts.country && rec.subject_country && rec.subject_country.toUpperCase() !== opts.country.toUpperCase()) return false;
      if (opts.issuer) {
        const qi = opts.issuer.toLowerCase();
        const hay = `${rec.issuer_known_ca} ${rec.issuer_cn} ${rec.issuer_org}`.toLowerCase();
        if (hay.trim() && !hay.includes(qi)) return false;
      }
      return true;
    }

    function recordToDisplayItem(r, matchedVia = "") {
      const idn = r.domain || r.subject_cn || matchedVia || "(no DNS SAN)";
      const dispId = (matchedVia && matchedVia !== idn) ? `${matchedVia} -> ${idn}` : idn;
      return {
        cert_sha256: r.cert_sha256,
        cert_tag8: r.cert_sha256 ? r.cert_sha256.slice(0, 16) : "",
        primary_domain: r.domain || "",
        matching_identity: dispId,
        issuer_display: r.issuer_known_ca || r.issuer_cn || r.issuer_org || (r.ct_sightings && r.ct_sightings.length ? `${r.ct_sightings.length} CT logs` : "-"),
        entry_type: r.ct_poison ? "PRE" : "X509",
        is_ca: Boolean(r.is_ca),
        validation_level: r.validation_level || (r.is_ca ? "CA" : ""),
        key_summary: r.pubkey_alg ? (r.pubkey_bits ? `${r.pubkey_alg} (${r.pubkey_bits})` : r.pubkey_alg) : "-",
        logged_at_ms: r.first_ct_timestamp_ms,
        not_after_unix: r.not_after_unix,
        san_dns_count: r.san_dns_count,
        cert: r
      };
    }

    async function resolvePointerBatchForIP(pointers, opts) {
      const byDom = new Map();
      const dnsLess = [];
      for (const p of pointers) {
        if (p.primary_domain) {
          let g = byDom.get(p.primary_domain);
          if (!g) { g = []; byDom.set(p.primary_domain, g); }
          g.push(p);
        } else if (p.cert_tag8) {
          dnsLess.push(p);
        }
      }

      const resolved = [];
      const chainCAs = [];
      const seenSHA = new Set();

      const domEntries = Array.from(byDom.entries()).slice(0, 24);
      await Promise.all(domEntries.map(async ([dom, grp]) => {
        try {
          const tags = grp.filter(x => x.cert_tag8).map(x => hexToBytes(x.cert_tag8));
          const mRes = await queryMainDomain(dom, { validity: "all", entryType: "all", role: "all", exact: true, dedup: true, limit: Math.max(40, grp.length * 4) }, tags, opts.role === "ca");
          for (const rec of mRes.records) {
            const pMatch = grp.find(x => rec.cert_sha256.startsWith(x.cert_tag8));
            resolved.push({ rec, via: pMatch ? pMatch.san_item : "" });
          }
        } catch (e) {}
      }));

      const dnsLessSlice = dnsLess.slice(0, 24);
      await Promise.all(dnsLessSlice.map(async (p) => {
        try {
          const bc = await lookupByCert(p.cert_tag8, 2);
          if (!bc.records.length) return;
          const b0 = bc.records[0];
          const rec = makeEmptyCertRecord(b0.cert_sha256);
          rec.first_ct_timestamp_ms = b0.first_ct_timestamp_ms;
          rec.ct_sightings = b0.ct_sightings;
          rec.san_other_names = p.san_item || "";

          if (b0.ct_sightings.some(s => s.cors_direct)) {
            try {
              const orig = await fetchOriginFromBrowser({ cert: rec }, -1);
              hydrateCertFromDER(rec, orig.der_bytes);
              if (opts.role === "ca" && orig.chain_ders && orig.chain_ders.length) {
                for (const cder of orig.chain_ders) {
                  const caRec = hydrateCertFromDER(makeEmptyCertRecord(""), cder);
                  if (caRec.is_ca) chainCAs.push({ rec: caRec, via: `issuer(${p.san_item || "ip"})` });
                }
              }
            } catch (e) {}
          }
          resolved.push({ rec, via: p.san_item || "" });
        } catch (e) {}
      }));

      if (opts.role === "ca" && resolved.length) {
        const sampleWithSightings = resolved.filter(x => x.rec.ct_sightings && x.rec.ct_sightings.some(s => s.cors_direct)).slice(0, 4);
        await Promise.all(sampleWithSightings.map(async (x) => {
          try {
            const orig = await fetchOriginFromBrowser({ cert: x.rec }, -1);
            if (orig.chain_ders) {
              for (const cder of orig.chain_ders) {
                const caRec = hydrateCertFromDER(makeEmptyCertRecord(""), cder);
                if (caRec.is_ca) chainCAs.push({ rec: caRec, via: `issuer(${x.via || x.rec.domain || "ip"})` });
              }
            }
          } catch (e) {}
        }));
        const akiSet = Array.from(new Set(resolved.map(x => x.rec.aki).filter(a => a && a.length >= 16))).slice(0, 4);
        await Promise.all(akiSet.map(async (akiHex) => {
          try {
            const skiPtrs = await lookupHexPointerIndex("by_ski", "ski", akiHex, "", 4);
            for (const sp of skiPtrs.records) {
              const det = await inspectCertificate(sp.cert_tag8, sp.primary_domain);
              if (det && det.cert && det.cert.is_ca) {
                chainCAs.push({ rec: det.cert, via: `aki:${akiHex.slice(0, 12)}` });
              }
            }
          } catch (e) {}
        }));
      }

      const pool = opts.role === "ca" ? [...resolved, ...chainCAs] : resolved;
      const items = [];
      for (const { rec, via } of pool) {
        if (opts.role === "ca" && !rec.is_ca) continue;
        if (!certMatchesFilterOpts(rec, opts)) continue;
        if (opts.dedup && rec.cert_sha256) {
          if (seenSHA.has(rec.cert_sha256)) continue;
          seenSHA.add(rec.cert_sha256);
        }
        items.push(recordToDisplayItem(rec, via));
        if (items.length >= (opts.limit || 100)) break;
      }
      return items;
    }

    async function runAutoSearch(rawQuery, opts) {
      const cls = classifyAutoQuery(rawQuery);
      if (cls.kind === "domain") {
        const res = await queryMainDomain(cls.val, opts, null, false);
        return {
          detectedKind: "Domain",
          items: res.records.map(r => recordToDisplayItem(r)),
          meta: res.meta
        };
      }
      if (cls.kind === "ip") {
        const scanLim = opts.role === "ca" ? Math.max(opts.limit * 4, 200) : Math.max(opts.limit * 2, 100);
        const [sanRes, domRes] = await Promise.all([
          lookupOtherSAN("ip:" + cls.val, scanLim, true),
          queryMainDomain(cls.val, { ...opts, exact: true }, null, opts.role === "ca").catch(() => ({ records: [] }))
        ]);
        setLoadingProgress(`Hydrating ${sanRes.records.length} IP certificate pointers ...`);
        const resolvedItems = await resolvePointerBatchForIP(sanRes.records, opts);
        const seen = new Set(resolvedItems.map(x => x.cert_sha256).filter(Boolean));
        for (const r of domRes.records) {
          if (!seen.has(r.cert_sha256) && certMatchesFilterOpts(r, opts)) {
            resolvedItems.push(recordToDisplayItem(r, "domain:" + cls.val));
          }
        }
        return { detectedKind: "IP", items: resolvedItems.slice(0, opts.limit), meta: sanRes.meta };
      }
      if (cls.kind === "cidr") {
        const spec = parseCIDRSpec(cls.val);
        const scanLim = opts.role === "ca" ? Math.max(opts.limit * 8, 400) : Math.max(opts.limit * 4, 200);
        const rawRes = await lookupOtherSAN(spec.scanPrefix, scanLim, false);
        const filtered = rawRes.records.filter(r => matchIPInCIDR(r.san_item || "", spec));
        setLoadingProgress(`Hydrating ${filtered.length} CIDR certificate pointers ...`);
        const items = await resolvePointerBatchForIP(filtered, opts);
        return { detectedKind: "CIDR", items, meta: rawRes.meta };
      }
      if (cls.kind === "cert") {
        const res = await lookupByCert(cls.val, opts.limit);
        return {
          detectedKind: "SHA-256",
          items: res.records.map(r => ({
            cert_sha256: r.cert_sha256, cert_tag8: r.cert_sha256.slice(0, 16),
            primary_domain: r.primary_domain,
            matching_identity: r.all_domains.length > 1 ? `${r.all_domains[0]} (+${r.all_domains.length - 1})` : (r.all_domains[0] || "(no DNS SAN)"),
            issuer_display: `${r.ct_sightings.length} CT logs`,
            entry_type: "X509", validation_level: "", key_summary: "-",
            logged_at_ms: r.first_ct_timestamp_ms, not_after_unix: 0, san_dns_count: r.san_dns_count
          })),
          meta: res.meta
        };
      }
      if (cls.kind === "ski") {
        const res = await lookupHexPointerIndex("by_ski", "ski", cls.val, "", opts.limit);
        return {
          detectedKind: "SKI",
          items: res.records.map(r => ({
            cert_sha256: "", cert_tag8: r.cert_tag8, primary_domain: r.primary_domain,
            matching_identity: r.primary_domain || "(no DNS SAN)", issuer_display: `SKI ${r.key_hex.slice(0, 16)}…`,
            entry_type: "INDEX", validation_level: "", key_summary: "-", logged_at_ms: 0, not_after_unix: 0
          })),
          meta: res.meta
        };
      }
      if (cls.kind === "serial") {
        const res = await lookupHexPointerIndex("by_serial", "issuer_sha256", cls.issuer, cls.serial, opts.limit);
        return {
          detectedKind: "Serial",
          items: res.records.map(r => ({
            cert_sha256: "", cert_tag8: r.cert_tag8, primary_domain: r.primary_domain,
            matching_identity: `${r.primary_domain || "(no DNS SAN)"} (${r.cert_serial.slice(0, 20)})`,
            issuer_display: r.issuer_known_ca || "-",
            entry_type: "INDEX", validation_level: "", key_summary: "-", logged_at_ms: 0, not_after_unix: 0
          })),
          meta: res.meta
        };
      }
      if (cls.kind === "hex_prefix") {
        const [cRes, sRes] = await Promise.all([
          lookupByCert(cls.val, Math.min(opts.limit, 40)),
          lookupHexPointerIndex("by_ski", "ski", cls.val, "", Math.min(opts.limit, 40))
        ]);
        const items = [
          ...cRes.records.map(r => ({
            cert_sha256: r.cert_sha256, cert_tag8: r.cert_sha256.slice(0, 16), primary_domain: r.primary_domain,
            matching_identity: r.primary_domain || "(no DNS SAN)", issuer_display: `${r.san_dns_count} SANs`,
            entry_type: "X509", logged_at_ms: r.first_ct_timestamp_ms, not_after_unix: 0
          })),
          ...sRes.records.map(r => ({
            cert_sha256: "", cert_tag8: r.cert_tag8, primary_domain: r.primary_domain,
            matching_identity: r.primary_domain || "(no DNS SAN)", issuer_display: `SKI ${r.key_hex.slice(0, 16)}…`,
            entry_type: "INDEX", logged_at_ms: 0, not_after_unix: 0
          }))
        ];
        return { detectedKind: "Hex", items, meta: cRes.meta };
      }
      if (cls.kind === "san") {
        const res = await lookupOtherSAN(cls.val, opts.limit, false);
        return {
          detectedKind: "SAN",
          items: res.records.map(r => ({
            cert_sha256: "", cert_tag8: r.cert_tag8, primary_domain: r.primary_domain,
            matching_identity: `${r.san_item} -> ${r.primary_domain || "(no DNS SAN)"}`, issuer_display: "-",
            entry_type: "INDEX", logged_at_ms: 0, not_after_unix: 0
          })),
          meta: res.meta
        };
      }
      const res = await lookupOrganization(cls.val, opts.country, opts.limit);
      return {
        detectedKind: "Org",
        items: res.records.map(r => ({
          cert_sha256: "", cert_tag8: r.cert_tag8, primary_domain: r.primary_domain,
          matching_identity: `${r.subject_org}${r.subject_country ? " [" + r.subject_country + "]" : ""} -> ${r.primary_domain || "(no DNS SAN)"}`,
          issuer_display: "-", entry_type: "INDEX", logged_at_ms: 0, not_after_unix: 0
        })),
        meta: res.meta
      };
    }

    async function inspectCertificate(shaOrTagHex, primaryDomain, serialFilterHex = "") {
      const cleanHex = (shaOrTagHex || "").replace(/[^0-9a-fA-F]/g, "").toUpperCase();
      let dom = (primaryDomain || "").trim();
      let byCert = null;
      let bcMeta = null;

      let byCertPromise = cleanHex.length >= 16 ? lookupByCert(cleanHex, 5).catch(() => null) : null;
      if (!dom && byCertPromise) {
        const bcRes = await byCertPromise;
        if (bcRes && bcRes.records.length > 0) {
          byCert = bcRes.records[0];
          bcMeta = bcRes.meta;
          dom = byCert.primary_domain || "";
        }
      }

      /* Pure-IP & DNS-less CA certificates have empty primary_domain in by_cert */
      if (!dom) {
        if (!byCert) throw new Error("Certificate not found in index");
        const rec = makeEmptyCertRecord(byCert.cert_sha256);
        rec.first_ct_timestamp_ms = byCert.first_ct_timestamp_ms;
        rec.ct_sightings = byCert.ct_sightings;
        let autoOrigin = null;
        if (byCert.ct_sightings && byCert.ct_sightings.length) {
          try {
            autoOrigin = await fetchOriginFromBrowser({ cert: rec }, -1);
            hydrateCertFromDER(rec, autoOrigin.der_bytes);
          } catch (e) {}
        }
        return {
          cert: rec,
          primary_domain: rec.domain || "",
          all_domains: (rec._dns_sans && rec._dns_sans.length) ? rec._dns_sans : byCert.all_domains,
          paired_final_sha256: "",
          paired_precert_sha256: "",
          auto_origin: autoOrigin,
          meta: bcMeta
        };
      }

      const tagBytes = cleanHex.length >= 8 ? [hexToBytes(cleanHex.slice(0, Math.min(cleanHex.length, 64)))] : null;
      const mainRes = await queryMainDomain(dom, { validity: "all", entryType: "all", role: "all", exact: true, dedup: false, limit: 80 }, tagBytes, true);

      if (!byCert && byCertPromise) {
        const bcRes = await byCertPromise;
        if (bcRes && bcRes.records.length > 0) byCert = bcRes.records[0];
      }

      let targetCert = null;
      for (const r of mainRes.records) {
        if (cleanHex && r.cert_sha256.startsWith(cleanHex)) { targetCert = r; break; }
        if (serialFilterHex && r.cert_serial === serialFilterHex.toUpperCase()) { targetCert = r; break; }
      }
      if (!targetCert && mainRes.records.length > 0) targetCert = mainRes.records[0];
      if (!targetCert) throw new Error("Certificate not found");

      if (!byCert && targetCert.cert_sha256) {
        const bcRes = await lookupByCert(targetCert.cert_sha256, 3).catch(() => null);
        if (bcRes && bcRes.records.length > 0) byCert = bcRes.records[0];
      }
      if (byCert && (!targetCert.ct_sightings || !targetCert.ct_sightings.length) && byCert.ct_sightings.length) {
        targetCert.ct_sightings = byCert.ct_sightings;
      }

      let pairedFinalSHA = "", pairedPrecertSHA = "";
      if (targetCert.cert_serial) {
        const sibRes = await queryMainDomain(dom, { validity: "all", entryType: "all", role: "all", exact: true, dedup: false, includeSerial: true, limit: 120 }, null, false).catch(() => null);
        if (sibRes) {
          for (const r of sibRes.records) {
            if (r.cert_serial === targetCert.cert_serial && r.cert_sha256 !== targetCert.cert_sha256) {
              if (targetCert.ct_poison && !r.ct_poison && !pairedFinalSHA) pairedFinalSHA = r.cert_sha256;
              if (!targetCert.ct_poison && r.ct_poison && !pairedPrecertSHA) pairedPrecertSHA = r.cert_sha256;
            }
          }
        }
      }

      return {
        cert: targetCert,
        primary_domain: byCert ? byCert.primary_domain : targetCert.domain,
        all_domains: byCert && byCert.all_domains.length ? byCert.all_domains : (targetCert.domain ? [targetCert.domain] : []),
        paired_final_sha256: pairedFinalSHA,
        paired_precert_sha256: pairedPrecertSHA,
        meta: mainRes.meta
      };
    }

    const state = {
      navMode: "auto",
      activeView: "search",
      lastExportData: null,
      lastExportKind: "",
      currentDetail: null,
      currentOrigin: null
    };

    function esc(s) {
      if (s === null || s === undefined) return "";
      return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    }

    function formatBytes(b) {
      if (!b || b <= 0) return "0 B";
      if (b < 1024) return b + " B";
      if (b < 1048576) return (b / 1024).toFixed(1) + " KiB";
      if (b < 1073741824) return (b / 1048576).toFixed(2) + " MiB";
      return (b / 1073741824).toFixed(2) + " GiB";
    }

    function formatUnixDate(sec) {
      if (!sec || sec <= 0) return "-";
      return new Date(sec * 1000).toISOString().slice(0, 10);
    }

    function formatUnixFull(sec) {
      if (!sec || sec <= 0) return "-";
      return new Date(sec * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
    }

    function showToast(msg) {
      const el = document.getElementById("toastBox");
      el.textContent = msg;
      el.classList.remove("hidden");
      clearTimeout(showToast._timer);
      showToast._timer = setTimeout(() => el.classList.add("hidden"), 2400);
    }

    function showError(msg) {
      document.getElementById("errorBannerText").textContent = msg;
      document.getElementById("errorBanner").classList.remove("hidden");
    }

    function hideError() {
      document.getElementById("errorBanner").classList.add("hidden");
    }

    function setLoading(on) {
      if (on) setLoadingProgress("Querying...");
      document.getElementById("loadingBox").classList.toggle("hidden", !on);
    }

    function copyTextSafe(txt, label = "text") {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(txt).then(() => showToast(`Copied ${label}`)).catch(() => fallbackCopy(txt, label));
          return;
        }
      } catch (e) {}
      fallbackCopy(txt, label);
    }

    function fallbackCopy(txt, label) {
      try {
        const ta = document.createElement("textarea");
        ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0";
        document.body.appendChild(ta); ta.select(); document.execCommand("copy"); document.body.removeChild(ta);
        showToast(`Copied ${label}`);
      } catch (e) { showToast("Copy failed"); }
    }

    function downloadBlob(content, filename, mime = "text/plain;charset=utf-8") {
      const u = URL.createObjectURL(new Blob([content], { type: mime }));
      const a = document.createElement("a");
      a.href = u; a.download = filename; document.body.appendChild(a); a.click(); document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(u), 1000);
    }

    function switchMainView(viewName) {
      state.activeView = viewName;
      ["viewSearch", "viewCertDetail", "viewCertFull", "viewRegistry", "viewCache"].forEach(id => {
        document.getElementById(id).classList.add("hidden");
      });
      if (viewName === "search") document.getElementById("viewSearch").classList.remove("hidden");
      else if (viewName === "cert") document.getElementById("viewCertDetail").classList.remove("hidden");
      else if (viewName === "cert_full") document.getElementById("viewCertFull").classList.remove("hidden");
      else if (viewName === "registry") { document.getElementById("viewRegistry").classList.remove("hidden"); renderRegistryTables(); }
      else if (viewName === "cache") { document.getElementById("viewCache").classList.remove("hidden"); renderCacheView(); }
      window.scrollTo(0, 0);
    }

    function updateNavTabStyles() {
      document.querySelectorAll(".nav-tab").forEach(btn => {
        btn.classList.toggle("active", btn.getAttribute("data-nav") === state.navMode);
      });
    }

    function readFilterOptions() {
      const sinceVal = document.getElementById("fltSince").value;
      const untilVal = document.getElementById("fltUntil").value;
      return {
        validity: document.getElementById("fltValidity").value,
        entryType: document.getElementById("fltEntryType").value,
        role: document.getElementById("fltRole").value,
        level: document.getElementById("fltLevel").value,
        alg: document.getElementById("fltAlg").value,
        limit: parseInt(document.getElementById("fltLimit").value, 10) || 100,
        issuer: document.getElementById("fltIssuer").value.trim(),
        country: document.getElementById("fltCountry").value.trim(),
        sinceMs: sinceVal ? Date.parse(sinceVal + "T00:00:00Z") : 0,
        untilMs: untilVal ? Date.parse(untilVal + "T23:59:59Z") : 0,
        dedup: document.getElementById("fltDedup").checked,
        exact: document.getElementById("fltExact").checked
      };
    }

    function updateActiveFilterBadge() {
      const f = readFilterOptions();
      let c = 0;
      if (f.validity !== "all") c++;
      if (f.entryType !== "all") c++;
      if (f.role !== "all") c++;
      if (f.level) c++;
      if (f.alg) c++;
      if (f.issuer) c++;
      if (f.country) c++;
      if (f.sinceMs > 0) c++;
      if (f.untilMs > 0) c++;
      if (f.dedup) c++;
      if (f.exact) c++;
      document.getElementById("activeFilterCount").textContent = String(c);
    }

    function renderQueryMeta(qm, countLabel, kindLabel = "") {
      const parts = [`${countLabel} results`];
      if (kindLabel) parts.push(kindLabel);
      if (qm) {
        if (qm.targetPath) parts.push(qm.targetPath);
        if (qm.totalRGs > 0) parts.push(`RGs ${qm.scannedRGs}/${qm.totalRGs} (${qm.prunedRGs || 0} pruned)`);
        if (qm.rangeReqs !== undefined) parts.push(`${qm.rangeReqs} reqs (${formatBytes(qm.rangeBytes || 0)})`);
        if (qm.elapsedMs !== undefined) parts.push(`${qm.elapsedMs.toFixed(0)} ms`);
      }
      document.getElementById("queryMetaSummary").textContent = parts.join(" | ");
      document.getElementById("queryMetaBar").classList.remove("hidden");
    }

    function renderAutoResults(res) {
      state.lastExportData = res.items;
      state.lastExportKind = "certs";
      renderQueryMeta(res.meta, res.items.length, res.detectedKind);

      const thead = document.getElementById("resultsThead");
      const tbody = document.getElementById("resultsTbody");
      thead.innerHTML = `<tr><th>Logged</th><th>Type</th><th>Identity</th><th>Issuer</th><th>Key</th><th>Expires</th><th>SHA-256</th></tr>`;

      if (!res.items.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="muted">No matching records</td></tr>`;
      } else {
        const nowSec = Math.floor(Date.now() / 1000);
        tbody.innerHTML = res.items.map((it, idx) => {
          const loggedStr = it.logged_at_ms > 0 ? new Date(it.logged_at_ms).toISOString().slice(0, 16).replace("T", " ") : "-";
          const typeStr = (it.entry_type === "PRE" ? "Precert" : (it.entry_type === "X509" ? "Final" : "Index")) + (it.is_ca ? " CA" : "") + (it.validation_level && it.validation_level !== "CA" ? " " + it.validation_level : "");
          const expClass = it.not_after_unix > 0 ? (it.not_after_unix >= nowSec ? "ok" : "err") : "muted";
          const hashDisp = (it.cert_sha256 || it.cert_tag8 || "").slice(0, 16);
          return `
            <tr data-cert-idx="${idx}" class="cert-row clickable">
              <td class="txt-sm nowrap">${esc(loggedStr)}</td>
              <td class="nowrap">${esc(typeStr)}</td>
              <td class="txt-sm break">${esc(it.matching_identity)}</td>
              <td>${esc(it.issuer_display)}</td>
              <td class="txt-sm nowrap">${esc(it.key_summary || "-")}</td>
              <td class="txt-sm nowrap ${expClass}">${formatUnixDate(it.not_after_unix)}</td>
              <td class="txt-sm nowrap">${esc(hashDisp)}</td>
            </tr>
          `;
        }).join("");
      }

      document.getElementById("landingOverview").classList.add("hidden");
      document.getElementById("resultsContainer").classList.remove("hidden");

      tbody.querySelectorAll(".cert-row").forEach(tr => {
        tr.addEventListener("click", () => {
          const item = res.items[parseInt(tr.getAttribute("data-cert-idx"), 10)];
          openCertificatePage(item.cert_sha256 || item.cert_tag8, item.primary_domain, "");
        });
      });
    }

    function renderSubdomainResults(res) {
      state.lastExportData = res.subdomains;
      state.lastExportKind = "subdomains";
      renderQueryMeta(res.meta, res.totalDistinct, "Subdomains");

      const thead = document.getElementById("resultsThead");
      const tbody = document.getElementById("resultsTbody");
      thead.innerHTML = `<tr><th>#</th><th>Subdomain</th><th class="right">Rows</th><th>Latest Expiry</th></tr>`;
      const nowSec = Math.floor(Date.now() / 1000);
      if (!res.subdomains.length) {
        tbody.innerHTML = `<tr><td colspan="4" class="muted">No matching records</td></tr>`;
      } else {
        tbody.innerHTML = res.subdomains.map((s, idx) => `
          <tr data-sub="${esc(s.domain)}" class="sub-row clickable">
            <td class="txt-sm muted">${idx + 1}</td>
            <td class="txt-sm">${esc(s.domain)}</td>
            <td class="txt-sm right">${s.cert_rows}</td>
            <td class="txt-sm ${s.max_not_after_unix >= nowSec ? "ok" : "muted"}">${formatUnixDate(s.max_not_after_unix)}</td>
          </tr>
        `).join("");
      }
      document.getElementById("landingOverview").classList.add("hidden");
      document.getElementById("resultsContainer").classList.remove("hidden");

      tbody.querySelectorAll(".sub-row").forEach(tr => {
        tr.addEventListener("click", () => {
          const dom = tr.getAttribute("data-sub");
          state.navMode = "auto";
          updateNavTabStyles();
          document.getElementById("fltExact").checked = true;
          updateActiveFilterBadge();
          document.getElementById("queryInput").value = dom;
          executeSearch();
        });
      });
    }

    async function openCertificatePage(shaOrTagHex, primaryDomain, serialFilterHex = "") {
      hideError();
      state.currentOrigin = null;
      switchMainView("cert");
      document.getElementById("certVisualBody").innerHTML = "";
      document.getElementById("certTopActions").innerHTML = "";
      document.getElementById("certDetailLoading").classList.remove("hidden");

      try {
        state.currentDetail = await inspectCertificate(shaOrTagHex, primaryDomain, serialFilterHex);
        if (state.currentDetail && state.currentDetail.auto_origin) {
          state.currentOrigin = state.currentDetail.auto_origin;
        }
        document.getElementById("certDetailLoading").classList.add("hidden");
        renderVisualCertificateDetail();
      } catch (err) {
        document.getElementById("certDetailLoading").classList.add("hidden");
        showError(err.message);
      }
    }

    function renderVisualCertificateDetail() {
      const det = state.currentDetail;
      if (!det) return;
      const c = det.cert, orig = state.currentOrigin;

      let pairedBtn = "";
      if (det.paired_final_sha256) {
        pairedBtn = `<button id="jumpPairedFinalBtn" type="button">Paired Final</button>`;
      } else if (det.paired_precert_sha256) {
        pairedBtn = `<button id="jumpPairedPrecertBtn" type="button">Paired Precert</button>`;
      }

      document.getElementById("certTopActions").innerHTML = `
        ${pairedBtn}
        <button id="fetchOriginPrimaryBtn" type="button">${orig ? "Refetch Origin" : "Fetch Origin PEM"}</button>
        <button id="openFull49Btn" type="button">All Fields</button>
        <a href="https://crt.sh/?q=${encodeURIComponent(c.cert_sha256)}" target="_blank" rel="noopener noreferrer">crt.sh</a>
      `;

      const nowSec = Math.floor(Date.now() / 1000);
      const isExpired = c.not_after_unix > 0 && nowSec > c.not_after_unix;
      const daysDelta = c.not_after_unix > 0 ? Math.round(Math.abs(c.not_after_unix - nowSec) / 86400) : 0;
      const validText = c.not_after_unix > 0 ? (isExpired ? `Expired (${daysDelta}d ago)` : `Valid (${daysDelta}d left)`) : "-";

      let originHtml = "";
      if (orig) {
        originHtml = `
          <div class="box">
            <div class="row between" style="margin-bottom:6px;">
              <div>
                <strong>Origin Certificate</strong>
                <span class="txt-sm ${orig.sha256_verified ? "ok" : "err"}" style="margin-left:8px;">${orig.sha256_verified ? "SHA-256 VERIFIED" : "SHA-256 MISMATCH"}</span>
                <span class="txt-sm muted" style="margin-left:8px;">${esc(orig.log_operator)} / ${esc(orig.log_name)} #${orig.leaf_index} (${orig.der_size_bytes} B)</span>
              </div>
              <div class="row">
                <button id="copyOriginPemBtn" type="button">Copy PEM</button>
                <button id="dlOriginPemBtn" type="button">Download PEM</button>
                <button id="dlOriginDerBtn" type="button">Download DER</button>
              </div>
            </div>
            <div class="grid g2">
              <div><div class="muted" style="font-size:12px;">Decoded X.509</div><pre class="txt-sm">${esc(orig.openssl_text)}</pre></div>
              <div><div class="muted" style="font-size:12px;">PEM (${1 + orig.chain_pem.length})</div><pre class="txt-sm">${esc([orig.cert_pem, ...orig.chain_pem].join("\n"))}</pre></div>
            </div>
          </div>
        `;
      }

      const kuText = (c.key_usage_names && c.key_usage_names.length) ? c.key_usage_names.join(", ") : "-";

      const sightingsRows = (c.ct_sightings && c.ct_sightings.length)
        ? c.ct_sightings.map((s, idx) => `
            <tr>
              <td class="txt-sm">${s.log_id}</td>
              <td>${esc(s.log_operator)}</td>
              <td>${esc(s.log_name)}</td>
              <td class="txt-sm">${s.entry_type === 1 ? "Precert" : "Final"}</td>
              <td class="txt-sm right">${s.leaf_index.toLocaleString()}</td>
              <td class="txt-sm">${esc(s.timestamp_iso || "-")}</td>
              <td class="right"><button type="button" data-sight-idx="${idx}" class="sight-origin-btn">Fetch</button></td>
            </tr>
          `).join("")
        : `<tr><td colspan="7" class="muted">None</td></tr>`;

      const sanChips = det.all_domains.map(d => `
        <button type="button" data-pivot-dom="${esc(d)}" class="san-pivot-chip txt-sm">${esc(d)}</button>
      `).join("");

      document.getElementById("certVisualBody").innerHTML = `
        ${originHtml}
        <div class="box">
          <div class="row between" style="margin-bottom:6px;">
            <h2 class="txt-sm break">${esc(c.subject_cn || det.primary_domain || c.domain || c.cert_sha256.slice(0, 16))}</h2>
            <span class="txt-sm ${isExpired ? "err" : "ok"}">${c.ct_poison ? "Precert" : "Final"}${c.is_ca ? " | CA" : ""} | ${esc(c.validation_level || (c.is_ca ? "CA" : "DV"))} | ${validText}</span>
          </div>
          <div class="row" style="margin-bottom:10px;">
            <span class="txt-sm break">SHA-256: ${esc(c.cert_sha256)}</span>
            <button id="copyCertShaBtn" type="button">Copy</button>
          </div>
          <div class="txt-sm" style="margin-bottom:10px;">
            Not Before: ${formatUnixFull(c.not_before_unix)} &nbsp;|&nbsp;
            Not After: ${formatUnixFull(c.not_after_unix)}
          </div>
          <div class="grid g2">
            <div>
              <h3>Subject</h3>
              <dl class="kv txt-sm">
                <dt>CN</dt><dd>${esc(c.subject_cn || "-")}</dd>
                <dt>Organization</dt><dd>${esc(c.subject_org || "-")}</dd>
                <dt>OU</dt><dd>${esc(c.subject_ou || "-")}</dd>
                <dt>Location</dt><dd>${esc([c.subject_country, c.subject_state, c.subject_locality].filter(Boolean).join(" / ") || "-")}</dd>
                <dt>Category</dt><dd>${esc(c.business_category || "-")}</dd>
                <dt>Serial / Juris.</dt><dd>${esc([c.subject_serial_number, c.jurisdiction_info].filter(Boolean).join(" | ") || "-")}</dd>
              </dl>
            </div>
            <div>
              <h3>Issuer</h3>
              <dl class="kv txt-sm">
                <dt>Known CA</dt><dd>${esc(c.issuer_known_ca || "-")}</dd>
                <dt>CN</dt><dd>${esc(c.issuer_cn || "-")}</dd>
                <dt>Organization</dt><dd>${esc(c.issuer_org || "-")}</dd>
                <dt>Country</dt><dd>${esc(c.issuer_country || "-")}</dd>
                <dt>Cert Serial</dt><dd>${esc(c.cert_serial || "-")}</dd>
                <dt>Issuer SHA-256</dt><dd>${esc(c.issuer_sha256 || "-")}</dd>
              </dl>
            </div>
          </div>
          <h3>Key &amp; Extensions</h3>
          <div class="grid g2">
            <dl class="kv txt-sm">
              <dt>Signature</dt><dd>${esc(c.sig_alg || "-")}</dd>
              <dt>Public Key</dt><dd>${esc(c.pubkey_alg || "-")} ${c.pubkey_bits || ""}</dd>
              <dt>SKI</dt><dd>${esc(c.ski || "-")}</dd>
              <dt>AKI</dt><dd>${esc(c.aki || "-")}</dd>
              <dt>SPKI SHA-256</dt><dd>${esc(c.spki_sha256 || "-")}</dd>
            </dl>
            <dl class="kv txt-sm">
              <dt>Key Usage</dt><dd>${esc(kuText)}</dd>
              <dt>Ext Key Usage</dt><dd>${esc(c.ext_key_usage || "-")}</dd>
              <dt>CA / Must-Staple</dt><dd>${c.is_ca ? "Yes" : "No"}${c.path_len_constraint !== null && c.path_len_constraint !== undefined ? ` (pathLen=${c.path_len_constraint})` : ""} / ${c.must_staple ? "Yes" : "No"}</dd>
              <dt>Policy OIDs</dt><dd>${esc(c.policy_oids || "-")}</dd>
              <dt>AIA / OCSP / CRL</dt><dd>${esc([c.aia_ca_issuers, c.aia_ocsp_urls, c.crl_dp_urls].filter(Boolean).join(" | ") || "-")}</dd>
            </dl>
          </div>
        </div>

        <div class="box">
          <div class="row between">
            <h3>Identities &amp; SANs (${det.all_domains.length} DNS${c.san_other_names ? ` | ${esc(c.san_other_names)}` : ""})</h3>
            <label class="row" style="font-size:12px;color:#aaaaaa;">Filter <input id="sanFilterInput" type="text" class="txt-sm" style="width:180px;" /></label>
          </div>
          <div id="sanChipBox" class="san-box">${sanChips || "<span class='muted'>No DNS SANs</span>"}</div>
        </div>

        <div class="box">
          <h3>CT Log Sightings (${(c.ct_sightings || []).length})</h3>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>ID</th><th>Operator</th><th>Log</th><th>Type</th><th class="right">Index</th><th>Timestamp</th><th class="right">Origin</th></tr>
              </thead>
              <tbody>${sightingsRows}</tbody>
            </table>
          </div>
        </div>
      `;

      document.getElementById("copyCertShaBtn").addEventListener("click", () => copyTextSafe(c.cert_sha256, "SHA-256"));
      document.getElementById("openFull49Btn").addEventListener("click", () => renderFull49CertificateView());
      document.getElementById("fetchOriginPrimaryBtn").addEventListener("click", () => triggerOriginFetch(-1));

      const jf = document.getElementById("jumpPairedFinalBtn");
      if (jf) jf.addEventListener("click", () => openCertificatePage(det.paired_final_sha256, det.primary_domain));
      const jp = document.getElementById("jumpPairedPrecertBtn");
      if (jp) jp.addEventListener("click", () => openCertificatePage(det.paired_precert_sha256, det.primary_domain));

      if (orig) {
        document.getElementById("copyOriginPemBtn").addEventListener("click", () => copyTextSafe(orig.cert_pem, "PEM"));
        document.getElementById("dlOriginPemBtn").addEventListener("click", () => downloadBlob([orig.cert_pem, ...orig.chain_pem].join("\n"), `${c.cert_sha256.slice(0, 16)}.pem`, "application/x-pem-file"));
        document.getElementById("dlOriginDerBtn").addEventListener("click", () => downloadBlob(orig.der_bytes, `${c.cert_sha256.slice(0, 16)}.der`, "application/pkix-cert"));
      }

      document.getElementById("sanFilterInput").addEventListener("input", (ev) => {
        const kw = ev.target.value.trim().toLowerCase();
        document.querySelectorAll(".san-pivot-chip").forEach(btn => {
          btn.classList.toggle("hidden", Boolean(kw && !btn.getAttribute("data-pivot-dom").toLowerCase().includes(kw)));
        });
      });

      document.querySelectorAll(".san-pivot-chip").forEach(btn => {
        btn.addEventListener("click", () => {
          const dom = btn.getAttribute("data-pivot-dom").replace(/^\*\./, "");
          state.navMode = "auto";
          updateNavTabStyles();
          switchMainView("search");
          document.getElementById("queryInput").value = dom;
          executeSearch();
        });
      });

      document.querySelectorAll(".sight-origin-btn").forEach(btn => {
        btn.addEventListener("click", () => triggerOriginFetch(parseInt(btn.getAttribute("data-sight-idx"), 10)));
      });
    }

    async function triggerOriginFetch(preferredSightIdx) {
      if (!state.currentDetail) return;
      hideError();
      const btn = document.getElementById("fetchOriginPrimaryBtn");
      if (btn) { btn.disabled = true; btn.textContent = "Fetching..."; }
      try {
        state.currentOrigin = await fetchOriginFromBrowser(state.currentDetail, preferredSightIdx);
        hydrateCertFromDER(state.currentDetail.cert, state.currentOrigin.der_bytes);
        showToast("Origin fetched");
        renderVisualCertificateDetail();
      } catch (err) {
        showError(err.message);
        if (btn) { btn.disabled = false; btn.textContent = "Fetch Origin PEM"; }
      }
    }

    function renderFull49CertificateView() {
      const det = state.currentDetail;
      if (!det) return;
      switchMainView("cert_full");
      const c = det.cert;

      document.getElementById("certFullActions").innerHTML = `
        <button id="dlFullCertJsonBtn" type="button">Download JSON</button>
        <a href="https://crt.sh/?q=${encodeURIComponent(c.cert_sha256)}" target="_blank" rel="noopener noreferrer">crt.sh</a>
      `;

      const rowsHtml = Object.entries(c).filter(([k]) => !k.startsWith("_")).map(([k, v], i) => {
        const valStr = (typeof v === "object" && v !== null) ? JSON.stringify(v) : String(v ?? "-");
        return `
          <tr>
            <td class="txt-sm muted">${i + 1}</td>
            <td class="txt-sm nowrap">${esc(k)}</td>
            <td class="txt-sm break">${esc(valStr)}</td>
          </tr>
        `;
      }).join("");

      document.getElementById("certFullBody").innerHTML = `
        <div class="box">
          <h2 class="txt-sm break">All Fields | ${esc(c.cert_sha256)}</h2>
          <div class="table-wrap">
            <table>
              <thead><tr><th>#</th><th>Field</th><th>Value</th></tr></thead>
              <tbody>${rowsHtml}</tbody>
            </table>
          </div>
        </div>
      `;

      document.getElementById("dlFullCertJsonBtn").addEventListener("click", () => {
        downloadBlob(JSON.stringify({ detail: det, origin: state.currentOrigin }, null, 2), `cert-${c.cert_sha256.slice(0, 16)}.json`, "application/json");
      });
    }

    function renderRegistryTables() {
      const kw = (document.getElementById("registryFilterInput").value || "").trim().toLowerCase();
      const caTbody = document.getElementById("caRegistryTbody");
      caTbody.innerHTML = KNOWN_CAS
        .filter(ca => !kw || ca.alias.includes(kw) || ca.display_name.toLowerCase().includes(kw) || ca.issuer_sha256.includes(kw))
        .map(ca => `
          <tr>
            <td>${esc(ca.short)}</td>
            <td>${esc(ca.display_name)}</td>
            <td class="break muted">${esc(ca.issuer_sha256)}</td>
            <td class="right"><button type="button" data-ca-sha="${esc(ca.issuer_sha256)}" class="ca-copy-btn">Copy SHA-256</button></td>
          </tr>
        `).join("");

      caTbody.querySelectorAll(".ca-copy-btn").forEach(btn => {
        btn.addEventListener("click", () => copyTextSafe(btn.getAttribute("data-ca-sha"), "Issuer SHA-256"));
      });

      document.getElementById("logRegistryTbody").innerHTML = CT_LOGS
        .filter(l => !kw || l.operator.toLowerCase().includes(kw) || l.name.toLowerCase().includes(kw) || String(l.log_id_16).includes(kw) || l.hex_prefix_8.includes(kw))
        .map(l => `
          <tr class="${l.excluded ? "muted" : ""}">
            <td class="txt-sm">${l.log_id_16}</td>
            <td>${esc(l.operator)}</td>
            <td>${esc(l.name)}${l.excluded ? " [excluded]" : ""}</td>
            <td class="txt-sm">${esc(l.protocol)}</td>
            <td class="${l.cors_direct ? "ok" : "muted"}">${l.cors_direct ? "Yes" : "No"}</td>
            <td class="txt-sm right">${l.tree_size.toLocaleString()}</td>
            <td class="txt-sm break muted">${esc(l.base_url)}</td>
          </tr>
        `).join("");
    }

    async function refreshCacheBadge() {
      const list = await idbListFooters();
      const el = document.getElementById("navCacheCount");
      if (el) el.textContent = String(list.length);
    }

    async function renderCacheView() {
      const list = await idbListFooters();
      refreshCacheBadge();
      const totFooterBytes = list.reduce((acc, r) => acc + (r.footerSize || 0), 0);
      document.getElementById("cacheSummaryCards").innerHTML = `
        <div class="box"><div class="muted" style="font-size:12px;">Shards</div><div class="stat-num txt-sm">${list.length}</div></div>
        <div class="box"><div class="muted" style="font-size:12px;">Size</div><div class="stat-num txt-sm">${formatBytes(totFooterBytes)}</div></div>
        <div class="box"><div class="muted" style="font-size:12px;">Hits</div><div class="stat-num txt-sm">${telemetry.idbHits}</div></div>
      `;
      const tbody = document.getElementById("cacheTableTbody");
      if (!list.length) {
        tbody.innerHTML = `<tr><td colspan="4" class="muted">Empty</td></tr>`;
      } else {
        tbody.innerHTML = list.sort((a, b) => (b.cachedAt || 0) - (a.cachedAt || 0)).map(r => `
          <tr>
            <td class="break">${esc(r.key)}</td>
            <td class="right muted">${formatBytes(r.fileSize)}</td>
            <td class="right">${formatBytes(r.footerSize)}</td>
            <td class="right muted">${r.cachedAt ? new Date(r.cachedAt).toLocaleTimeString() : "-"}</td>
          </tr>
        `).join("");
      }
    }

    async function executeSearch() {
      const q = document.getElementById("queryInput").value.trim();
      if (!q) { document.getElementById("queryInput").focus(); return; }
      hideError();
      switchMainView("search");
      const opts = readFilterOptions();
      setLoading(true);
      try {
        if (state.navMode === "subs") {
          const res = await enumerateSubdomains(q, opts);
          setLoading(false);
          renderSubdomainResults(res);
        } else {
          state.navMode = "auto";
          updateNavTabStyles();
          const res = await runAutoSearch(q, opts);
          setLoading(false);
          renderAutoResults(res);
        }
      } catch (err) {
        setLoading(false);
        showError(err.message);
      }
    }

    document.getElementById("brandHomeBtn").addEventListener("click", () => {
      state.navMode = "auto";
      updateNavTabStyles();
      switchMainView("search");
    });

    document.querySelectorAll(".nav-tab").forEach(btn => {
      btn.addEventListener("click", () => {
        const m = btn.getAttribute("data-nav");
        state.navMode = m;
        updateNavTabStyles();
        if (m === "registry") switchMainView("registry");
        else if (m === "cache") switchMainView("cache");
        else {
          switchMainView("search");
          if (document.getElementById("queryInput").value.trim()) executeSearch();
        }
      });
    });

    document.getElementById("searchForm").addEventListener("submit", (e) => {
      e.preventDefault();
      executeSearch();
    });

    document.getElementById("queryInput").addEventListener("input", (e) => {
      document.getElementById("detectedKindBadge").textContent = classifyAutoQuery(e.target.value).label;
    });

    document.getElementById("toggleFilterBtn").addEventListener("click", () => {
      document.getElementById("filterDrawer").classList.toggle("hidden");
    });

    ["fltValidity","fltEntryType","fltRole","fltLevel","fltAlg","fltLimit","fltIssuer","fltCountry","fltSince","fltUntil","fltDedup","fltExact"].forEach(id => {
      document.getElementById(id).addEventListener("change", updateActiveFilterBadge);
      document.getElementById(id).addEventListener("input", updateActiveFilterBadge);
    });

    document.getElementById("resetFiltersBtn").addEventListener("click", () => {
      document.getElementById("fltValidity").value = "all";
      document.getElementById("fltEntryType").value = "all";
      document.getElementById("fltRole").value = "all";
      document.getElementById("fltLevel").value = "";
      document.getElementById("fltAlg").value = "";
      document.getElementById("fltLimit").value = "100";
      document.getElementById("fltIssuer").value = "";
      document.getElementById("fltCountry").value = "";
      document.getElementById("fltSince").value = "";
      document.getElementById("fltUntil").value = "";
      document.getElementById("fltDedup").checked = true;
      document.getElementById("fltExact").checked = false;
      updateActiveFilterBadge();
      showToast("Filters reset");
    });

    document.getElementById("closeErrorBtn").addEventListener("click", hideError);
    document.getElementById("backToSearchBtn").addEventListener("click", () => switchMainView("search"));
    document.getElementById("backToVisualCertBtn").addEventListener("click", () => switchMainView("cert"));
    document.getElementById("registryFilterInput").addEventListener("input", renderRegistryTables);
    document.getElementById("refreshCacheViewBtn").addEventListener("click", renderCacheView);
    document.getElementById("clearCacheBtn").addEventListener("click", async () => {
      await idbClearFooters();
      await renderCacheView();
      showToast("Cache cleared");
    });

    document.getElementById("exportJsonBtn").addEventListener("click", () => {
      if (!state.lastExportData) return;
      downloadBlob(JSON.stringify(state.lastExportData, null, 2), `ctquery-${state.lastExportKind}.json`, "application/json");
    });

    document.getElementById("exportCsvBtn").addEventListener("click", () => {
      const rows = state.lastExportData;
      if (!rows || !rows.length) return;
      const keys = Object.keys(rows[0]).filter(k => typeof rows[0][k] !== "object");
      const csvLines = [keys.join(",")];
      for (const r of rows) csvLines.push(keys.map(k => `"${String(r[k] ?? "").replace(/"/g, '""')}"`).join(","));
      downloadBlob(csvLines.join("\n"), `ctquery-${state.lastExportKind}.csv`, "text/csv;charset=utf-8");
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (state.activeView === "cert_full") switchMainView("cert");
        else if (state.activeView === "cert") switchMainView("search");
      } else if (e.key === "/" && document.activeElement !== document.getElementById("queryInput") && state.activeView === "search") {
        e.preventDefault();
        document.getElementById("queryInput").focus();
      }
    });

    window.__CTQ_ENGINE__ = {
      routeDomain, duckDBHashBytes, classifyAutoQuery, runAutoSearch,
      enumerateSubdomains, inspectCertificate, fetchOriginFromBrowser,
      CT_LOGS, KNOWN_CAS
    };

    document.getElementById("saveHfTokenBtn").addEventListener("click", () => {
      const inp = document.getElementById("hfTokenInput");
      setSavedHfToken(inp.value);
      inp.value = "";
      showToast("HF Token saved");
    });
    document.getElementById("clearHfTokenBtn").addEventListener("click", () => {
      setSavedHfToken("");
      document.getElementById("hfTokenInput").value = "";
      showToast("HF Token cleared");
    });
    refreshHfTokenBadge();
    refreshCacheBadge();
    updateActiveFilterBadge();
  })();
