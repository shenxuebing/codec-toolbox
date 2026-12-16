(() => {
  var __defProp = Object.defineProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };

  // dist/sm9/index.js
  var sm9_exports = {};
  __export(sm9_exports, {
    createExchangeInitiator: () => createExchangeInitiator,
    createExchangeResponder: () => createExchangeResponder,
    decrypt: () => decrypt,
    encrypt: () => encrypt,
    ensureLoaded: () => ensureLoaded,
    generateKeyPair: () => generateKeyPair,
    getEncPublicKey: () => getEncPublicKey,
    getSignPublicKey: () => getSignPublicKey,
    getUserPublicKey: () => getUserPublicKey,
    hybridDecrypt: () => hybridDecrypt,
    hybridEncrypt: () => hybridEncrypt,
    kemDecrypt: () => kemDecrypt,
    kemEncrypt: () => kemEncrypt,
    sealedFromObject: () => sealedFromObject,
    sealedToObject: () => sealedToObject,
    sign: () => sign,
    sqrCycSelfTest: () => sqrCycSelfTest,
    verify: () => verify
  });

  // dist/runtime/errors.js
  var SmCryptoError = class extends Error {
    /** 错误名，便于跨语言/跨进程识别错误类型。
     *
     * Error name, so the error kind can be identified across languages/processes.
     */
    name = "SmCryptoError";
    constructor(message, options) {
      super(message);
      if (options?.cause !== void 0) {
        this.cause = options.cause;
      }
    }
  };
  var InvalidKeyError = class extends SmCryptoError {
    name = "InvalidKeyError";
  };
  var CiphertextError = class extends SmCryptoError {
    name = "CiphertextError";
  };
  var InvalidCiphertextError = class extends CiphertextError {
    name = "InvalidCiphertextError";
  };
  var DecryptionError = class extends CiphertextError {
    name = "DecryptionError";
  };

  // dist/runtime/base64.core.js
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function encodeBase64(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i] ?? 0;
      const hasB = i + 1 < bytes.length;
      const hasC = i + 2 < bytes.length;
      const b = hasB ? bytes[i + 1] ?? 0 : 0;
      const c2 = hasC ? bytes[i + 2] ?? 0 : 0;
      const n = a << 16 | b << 8 | c2;
      out += B64.charAt(n >> 18 & 63);
      out += B64.charAt(n >> 12 & 63);
      out += hasB ? B64.charAt(n >> 6 & 63) : "=";
      out += hasC ? B64.charAt(n & 63) : "=";
    }
    return out;
  }
  function decodeBase64(b64, label = "base64") {
    const stripped = b64.replace(/[\t\n\f\r ]/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(stripped)) {
      throw new TypeError(`${label}: invalid base64`);
    }
    const pad = stripped.endsWith("==") ? 2 : stripped.endsWith("=") ? 1 : 0;
    if (pad > 0 && stripped.length % 4 !== 0) {
      throw new TypeError(`${label}: invalid base64 padding`);
    }
    const body = pad > 0 ? stripped.slice(0, -pad) : stripped;
    if (body.length % 4 === 1) {
      throw new TypeError(`${label}: invalid base64 length`);
    }
    const out = new Uint8Array(Math.floor(body.length * 3 / 4));
    let buffer = 0;
    let bits = 0;
    let pos = 0;
    for (let i = 0; i < body.length; i++) {
      const v = B64.indexOf(body.charAt(i));
      if (v < 0)
        throw new TypeError(`${label}: invalid base64 character at index ${i}`);
      buffer = buffer << 6 | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[pos++] = buffer >> bits & 255;
        buffer &= (1 << bits) - 1;
      }
    }
    return out.subarray(0, pos);
  }

  // dist/runtime/convert.js
  function toBytes(input, label) {
    if (input instanceof Uint8Array) {
      return new Uint8Array(input);
    }
    if (typeof input !== "string") {
      throw new TypeError(`toBytes(${label}): expected string or Uint8Array, got ${typeof input}`);
    }
    if (input.length === 0) {
      throw new TypeError(`toBytes(${label}): empty input`);
    }
    if (input.startsWith("-----BEGIN")) {
      return pemToBytes(input, label);
    }
    const asHex = tryParseHex(input);
    if (asHex !== null)
      return asHex;
    return base64ToBytes(input, label);
  }
  function fromBytes(bytes, format = "hex") {
    switch (format) {
      case "hex":
        return bytesToHex(bytes);
      case "base64":
        return bytesToBase64(bytes);
      case "raw":
        return bytesToHex(bytes) === "" ? "" : new TextDecoder().decode(bytes.slice());
      default: {
        const _exhaustive = format;
        throw new TypeError(`fromBytes: unknown format ${String(_exhaustive)}`);
      }
    }
  }
  function bytesToHex(bytes) {
    if (HAS_BUFFER) {
      return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
    }
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      const v = bytes[i] ?? 0;
      out += HEX_CHARS[v >> 4];
      out += HEX_CHARS[v & 15];
    }
    return out;
  }
  function hexToBytes(hex, label = "hex") {
    const parsed = tryParseHex(hex);
    if (parsed !== null)
      return parsed;
    let s = hex;
    if (s.startsWith("0x") || s.startsWith("0X"))
      s = s.slice(2);
    if (s.length === 0)
      throw new TypeError(`hexToBytes(${label}): empty`);
    if (s.length % 2 !== 0) {
      throw new TypeError(`hexToBytes(${label}): odd length ${s.length}`);
    }
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (hexValue(code) < 0) {
        throw new TypeError(`hexToBytes(${label}): invalid hex char at code 0x${code.toString(16)}`);
      }
    }
    throw new TypeError(`hexToBytes(${label}): invalid hex`);
  }
  function bytesToBase64(bytes) {
    if (HAS_BUFFER) {
      return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
    }
    if (HAS_BTOA) {
      let bin = "";
      for (let i = 0; i < bytes.length; i++)
        bin += String.fromCharCode(bytes[i] ?? 0);
      return btoa(bin);
    }
    return encodeBase64(bytes);
  }
  var B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
  function base64ToBytes(b64, label = "base64") {
    if (HAS_BUFFER && B64_RE.test(b64)) {
      const buf = Buffer.from(b64, "base64");
      const out = new Uint8Array(buf.length);
      out.set(buf);
      return out;
    }
    if (HAS_ATOB) {
      const bin = atob(b64);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++)
        out[i] = bin.charCodeAt(i);
      return out;
    }
    return decodeBase64(b64, label);
  }
  function pemToBytes(pem, label = "pem") {
    const lines = pem.split(/\r?\n/);
    const body = [];
    for (const line of lines) {
      if (line.startsWith("-----"))
        continue;
      if (line.trim().length === 0)
        continue;
      body.push(line);
    }
    const joined = body.join("");
    if (joined.length === 0) {
      throw new TypeError(`pemToBytes(${label}): empty body`);
    }
    return base64ToBytes(joined, label);
  }
  var HAS_BUFFER = typeof Buffer !== "undefined" && typeof Buffer.from === "function";
  var HAS_BTOA = typeof btoa === "function";
  var HAS_ATOB = typeof atob === "function";
  var HEX_CHARS = "0123456789abcdef";
  function tryParseHex(s) {
    let t = s;
    if (t.startsWith("0x") || t.startsWith("0X"))
      t = t.slice(2);
    if (t.length === 0 || t.length % 2 !== 0)
      return null;
    if (HAS_BUFFER) {
      const buf = Buffer.from(t, "hex");
      return buf.length * 2 === t.length ? new Uint8Array(buf) : null;
    }
    const out = new Uint8Array(t.length / 2);
    for (let i = 0; i < out.length; i++) {
      const hi = hexValue(t.charCodeAt(i * 2));
      const lo = hexValue(t.charCodeAt(i * 2 + 1));
      if (hi < 0 || lo < 0)
        return null;
      out[i] = hi << 4 | lo;
    }
    return out;
  }
  function hexValue(code) {
    if (code >= 48 && code <= 57)
      return code - 48;
    if (code >= 65 && code <= 70)
      return code - 65 + 10;
    if (code >= 97 && code <= 102)
      return code - 97 + 10;
    return -1;
  }

  // dist/asn1/types.js
  var Asn1Class = {
    Universal: 0,
    Application: 1,
    ContextSpecific: 2,
    Private: 3
  };
  var UniversalTag = {
    EndOfContent: 0,
    Boolean: 1,
    Integer: 2,
    BitString: 3,
    OctetString: 4,
    Null: 5,
    ObjectIdentifier: 6,
    Enumerated: 10,
    Utf8String: 12,
    Sequence: 16,
    Set: 17,
    NumericString: 18,
    PrintableString: 19,
    TeletexString: 20,
    VideotexString: 21,
    Ia5String: 22,
    UtcTime: 23,
    GeneralizedTime: 24,
    UniversalString: 28,
    BmpString: 30
  };
  var Asn1Error = class extends Error {
    name = "Asn1Error";
  };

  // dist/asn1/oid.js
  function encodeOid(oid2) {
    const parts = parseOidComponents(oid2);
    const first = parts[0] * 40n + parts[1];
    const out = encodeBase128(first);
    for (let i = 2; i < parts.length; i++) {
      out.push(...encodeBase128(parts[i]));
    }
    return new Uint8Array(out);
  }
  function parseOidComponents(oid2) {
    if (typeof oid2 !== "string" || oid2.length === 0) {
      throw new Asn1Error(`encodeOid: bad oid "${String(oid2)}"`);
    }
    const raw = oid2.split(".");
    if (raw.length < 2)
      throw new Asn1Error(`encodeOid: bad oid "${oid2}"`);
    const parts = [];
    for (const item of raw) {
      if (!/^(0|[1-9][0-9]*)$/.test(item)) {
        throw new Asn1Error(`encodeOid: bad component "${item}" in "${oid2}"`);
      }
      parts.push(BigInt(item));
    }
    const first = parts[0];
    const second = parts[1];
    if (first > 2n)
      throw new Asn1Error(`encodeOid: first component must be 0..2, got ${first}`);
    if (first < 2n && second > 39n) {
      throw new Asn1Error(`encodeOid: second component must be 0..39 for arc ${first}, got ${second}`);
    }
    return parts;
  }
  function encodeBase128(value) {
    if (value < 0n)
      throw new Asn1Error(`encodeBase128: negative value ${value}`);
    const groups = [];
    let v = value;
    do {
      groups.unshift(Number(v & 0x7fn));
      v >>= 7n;
    } while (v > 0n);
    for (let i = 0; i < groups.length - 1; i++) {
      groups[i] = groups[i] | 128;
    }
    return groups;
  }

  // dist/asn1/decode.js
  var MAX_DEPTH = 64;
  function parseDer(buf) {
    return parseSingle(buf, { allowIndefinite: false, strictLength: true }, "parseDer");
  }
  function parseSingle(buf, opts, where) {
    const reader = new Reader(buf, opts, where);
    const node = reader.readNode(0);
    if (reader.remaining() !== 0) {
      throw new Asn1Error(`${where}: ${reader.remaining()} trailing bytes after root node`);
    }
    return node;
  }
  var Reader = class _Reader {
    buf;
    opts;
    where;
    pos = 0;
    constructor(buf, opts, where) {
      this.buf = buf;
      this.opts = opts;
      this.where = where;
    }
    /**
     * 距输入末尾还剩多少字节。
     *
     * Number of bytes left before the end of the input.
     */
    remaining() {
      return this.buf.length - this.pos;
    }
    /**
     * 读取一个字节，越界则报错。
     *
     * Reads one byte, throwing on out-of-bounds.
     */
    byte() {
      if (this.pos >= this.buf.length) {
        throw new Asn1Error(`${this.where}: truncated at offset ${this.pos}`);
      }
      return this.buf[this.pos++];
    }
    /**
     * 读取一个完整 TLV。
     *
     * Reads one complete TLV.
     */
    readNode(depth) {
      if (depth > MAX_DEPTH) {
        throw new Asn1Error(`${this.where}: nesting deeper than ${MAX_DEPTH}`);
      }
      const start = this.pos;
      const first = this.byte();
      const cls = first >> 6 & 3;
      const constructed = (first & 32) !== 0;
      const tag = (first & 31) === 31 ? this.readHighTag() : first & 31;
      if (cls === Asn1Class.Universal && tag === UniversalTag.EndOfContent && !constructed) {
        const lb2 = this.byte();
        if (lb2 !== 0)
          throw new Asn1Error(`${this.where}: malformed EndOfContent`);
        throw new Asn1Error(`${this.where}: unexpected EndOfContent at offset ${start}`);
      }
      const lb = this.byte();
      let length = 0;
      let indefinite = false;
      if (lb === 128) {
        if (!this.opts.allowIndefinite) {
          throw new Asn1Error(`${this.where}: indefinite-length encoding is not allowed`);
        }
        if (!constructed) {
          throw new Asn1Error(`${this.where}: indefinite length on primitive tag ${tag}`);
        }
        indefinite = true;
      } else if (lb < 128) {
        length = lb;
      } else {
        length = this.readLongLength(lb & 127);
      }
      const contentStart = this.pos;
      if (indefinite) {
        const children = [];
        for (; ; ) {
          if (this.remaining() < 2) {
            throw new Asn1Error(`${this.where}: truncated indefinite-length content`);
          }
          if (this.buf[this.pos] === 0 && this.buf[this.pos + 1] === 0) {
            this.pos += 2;
            break;
          }
          children.push(this.readNode(depth + 1));
        }
        const contentEnd = this.pos - 2;
        const value2 = this.buf.subarray(contentStart, contentEnd);
        return {
          cls,
          tag,
          constructed,
          indefinite,
          length: value2.length,
          value: value2,
          children,
          raw: this.buf.subarray(start, this.pos)
        };
      }
      if (this.pos + length > this.buf.length) {
        throw new Asn1Error(`${this.where}: truncated value, need ${length} bytes at offset ${this.pos}`);
      }
      this.pos += length;
      const value = this.buf.subarray(contentStart, contentStart + length);
      if (constructed) {
        const inner = new _Reader(value, this.opts, this.where);
        const children = [];
        while (inner.remaining() > 0) {
          children.push(inner.readNode(depth + 1));
        }
        return {
          cls,
          tag,
          constructed,
          indefinite,
          length,
          value,
          children,
          raw: this.buf.subarray(start, this.pos)
        };
      }
      return {
        cls,
        tag,
        constructed,
        indefinite,
        length,
        value,
        raw: this.buf.subarray(start, this.pos)
      };
    }
    /**
     * 高 tag number：后续字节 base128。
     *
     * High tag number: subsequent bytes are base128.
     */
    readHighTag() {
      let value = 0;
      let count = 0;
      for (; ; ) {
        const b = this.byte();
        if (count === 0 && b === 128) {
          throw new Asn1Error(`${this.where}: non-minimal high tag number`);
        }
        if (count >= 4) {
          throw new Asn1Error(`${this.where}: tag number too large`);
        }
        value = value * 128 + (b & 127);
        count++;
        if ((b & 128) === 0)
          return value;
      }
    }
    /**
     * 长格式长度（`n` 为 1..4）。
     *
     * Long-form length (`n` is 1..4).
     */
    readLongLength(n) {
      if (n === 0)
        throw new Asn1Error(`${this.where}: reserved length encoding 0x80`);
      if (n > 4)
        throw new Asn1Error(`${this.where}: length of ${n} bytes is not supported`);
      const lengthStart = this.pos;
      let length = 0;
      for (let i = 0; i < n; i++) {
        length = length * 256 + this.byte();
      }
      if (length < 0 || !Number.isSafeInteger(length)) {
        throw new Asn1Error(`${this.where}: length out of range`);
      }
      if (this.opts.strictLength) {
        if (this.buf[lengthStart] === 0) {
          throw new Asn1Error(`${this.where}: non-minimal long-form length (leading zero)`);
        }
        if (length < 128) {
          throw new Asn1Error(`${this.where}: non-minimal long-form length ${length}`);
        }
      }
      return length;
    }
  };

  // dist/asn1/encode.js
  function encode(node) {
    const constructed = node.children !== void 0 ? true : node.constructed;
    const value = constructed ? node.children ? concat(node.children.map((child) => encode(child))) : node.value : node.value;
    const header = concat([encodeTag(node.cls, constructed, node.tag), encodeLength(value.length)]);
    return concat([header, value]);
  }
  function encodeTag(cls, constructed, tag) {
    if (!Number.isInteger(tag) || tag < 0) {
      throw new Asn1Error(`encodeTag: invalid tag ${tag}`);
    }
    const base = cls << 6 | (constructed ? 32 : 0);
    if (tag < 31)
      return new Uint8Array([base | tag]);
    const out = [base | 31];
    let v = tag;
    const groups = [];
    do {
      groups.unshift(v % 128);
      v = Math.floor(v / 128);
    } while (v > 0);
    for (let i = 0; i < groups.length - 1; i++)
      groups[i] = groups[i] | 128;
    out.push(...groups);
    return new Uint8Array(out);
  }
  function encodeLength(length) {
    if (!Number.isInteger(length) || length < 0) {
      throw new Asn1Error(`encodeLength: bad length ${length}`);
    }
    if (length < 128)
      return new Uint8Array([length]);
    const bytes = [];
    let v = length;
    while (v > 0) {
      bytes.unshift(v % 256);
      v = Math.floor(v / 256);
    }
    return new Uint8Array([128 | bytes.length, ...bytes]);
  }
  function seq(children) {
    return makeConstructed(Asn1Class.Universal, UniversalTag.Sequence, children);
  }
  function octetString(bytes) {
    return makePrimitive(UniversalTag.OctetString, bytes);
  }
  function nullValue() {
    return makePrimitive(UniversalTag.Null, new Uint8Array(0));
  }
  function integer(value) {
    const v = typeof value === "number" ? BigInt(value) : value;
    if (typeof v !== "bigint")
      throw new Asn1Error("integer: value must be bigint or number");
    return makePrimitive(UniversalTag.Integer, encodeIntegerValue(v));
  }
  function oid(value) {
    return makePrimitive(UniversalTag.ObjectIdentifier, encodeOid(value));
  }
  function makePrimitive(tag, value) {
    return {
      cls: Asn1Class.Universal,
      tag,
      constructed: false,
      indefinite: false,
      length: value.length,
      value,
      raw: concat([encodeTag(Asn1Class.Universal, false, tag), encodeLength(value.length), value])
    };
  }
  function makeConstructed(cls, tag, children) {
    const value = concat(children.map((child) => encode(child)));
    return {
      cls,
      tag,
      constructed: true,
      indefinite: false,
      length: value.length,
      value,
      children,
      raw: concat([encodeTag(cls, true, tag), encodeLength(value.length), value])
    };
  }
  function encodeIntegerValue(v) {
    if (v === 0n)
      return new Uint8Array([0]);
    if (v > 0n) {
      let n2 = 1;
      while (v >= 1n << BigInt(8 * n2 - 1))
        n2++;
      const out2 = new Uint8Array(n2);
      let x2 = v;
      for (let i = n2 - 1; i >= 0; i--) {
        out2[i] = Number(x2 & 0xffn);
        x2 >>= 8n;
      }
      return out2;
    }
    let n = 1;
    while (v < -(1n << BigInt(8 * n - 1)))
      n++;
    let x = (1n << BigInt(8 * n)) + v;
    const out = new Uint8Array(n);
    for (let i = n - 1; i >= 0; i--) {
      out[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    return out;
  }
  function concat(parts) {
    let total = 0;
    for (const p of parts)
      total += p.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const p of parts) {
      out.set(p, offset);
      offset += p.length;
    }
    return out;
  }

  // dist/pem/pkcs8.js
  function encodePkcs8PrivateKey(algorithmOid, privateKey) {
    const seq2 = seq([
      integer(0),
      seq([oid(algorithmOid), nullValue()]),
      octetString(privateKey)
    ]);
    return derToPem(seq2.raw, "PRIVATE KEY");
  }
  function parsePkcs8PrivateKey(pem) {
    const seq2 = parseDer(pemToDer(pem));
    if (seq2.tag !== 16) {
      throw new InvalidKeyError("parsePkcs8PrivateKey: top-level is not SEQUENCE");
    }
    if (!seq2.children || seq2.children.length < 3) {
      throw new InvalidKeyError("parsePkcs8PrivateKey: PrivateKeyInfo needs at least 3 elements");
    }
    const [version, algId, privateKeyOctets] = seq2.children;
    if (version?.tag !== 2) {
      throw new InvalidKeyError("parsePkcs8PrivateKey: missing version INTEGER");
    }
    if (version.value[0] !== 0) {
      throw new InvalidKeyError(`parsePkcs8PrivateKey: unsupported version ${version.value[0]}`);
    }
    if (!algId?.children || algId.children.length < 1) {
      throw new InvalidKeyError("parsePkcs8PrivateKey: missing AlgorithmIdentifier");
    }
    const oidNode = algId.children[0];
    if (oidNode?.tag !== 6) {
      throw new InvalidKeyError("parsePkcs8PrivateKey: missing algorithm OID");
    }
    if (privateKeyOctets?.tag !== 4) {
      throw new InvalidKeyError("parsePkcs8PrivateKey: missing privateKey OCTET STRING");
    }
    return {
      algorithmOid: decodeOidFromNode(oidNode),
      privateKey: privateKeyOctets.value
    };
  }
  function encodeSpkiPublicKey(algorithmOid, publicKey) {
    const bitStringValue = new Uint8Array(publicKey.length + 1);
    bitStringValue.set(publicKey, 1);
    const seq2 = seq([
      seq([oid(algorithmOid), nullValue()]),
      bitStringNode(bitStringValue)
    ]);
    return derToPem(seq2.raw, "PUBLIC KEY");
  }
  function parseSpkiPublicKey(pem) {
    const seq2 = parseDer(pemToDer(pem));
    if (seq2.tag !== 16) {
      throw new InvalidKeyError("parseSpkiPublicKey: top-level is not SEQUENCE");
    }
    if (!seq2.children || seq2.children.length < 2) {
      throw new InvalidKeyError("parseSpkiPublicKey: SPKI needs at least 2 elements");
    }
    const algId = seq2.children[0];
    const bitString = seq2.children[1];
    if (!algId?.children || algId.children.length < 1) {
      throw new InvalidKeyError("parseSpkiPublicKey: missing AlgorithmIdentifier");
    }
    const oidNode = algId.children[0];
    if (oidNode?.tag !== 6) {
      throw new InvalidKeyError("parseSpkiPublicKey: missing algorithm OID");
    }
    if (bitString?.tag !== 3) {
      throw new InvalidKeyError("parseSpkiPublicKey: missing BIT STRING");
    }
    const inner = bitString.value.subarray(1);
    return {
      algorithmOid: decodeOidFromNode(oidNode),
      publicKey: inner
    };
  }
  function decodeOidFromNode(node) {
    if (node.tag !== 6)
      throw new InvalidKeyError("decodeOidFromNode: not OID");
    const first = node.value[0] ?? 0;
    const a = Math.floor(first / 40);
    const b = first % 40;
    const parts = [a, b];
    let value = 0;
    for (let i = 1; i < node.value.length; i++) {
      const octet = node.value[i] ?? 0;
      value = value << 7 | octet & 127;
      if ((octet & 128) === 0) {
        parts.push(value);
        value = 0;
      }
    }
    if (value !== 0)
      throw new InvalidKeyError("decodeOid: truncated");
    return parts.join(".");
  }
  function pemToDer(pem) {
    const lines = pem.split(/\r?\n/);
    const body = [];
    let hasBegin = false;
    let hasEnd = false;
    for (const line of lines) {
      if (line.startsWith("-----BEGIN")) {
        hasBegin = true;
        continue;
      }
      if (line.startsWith("-----END")) {
        hasEnd = true;
        continue;
      }
      if (line.trim().length > 0)
        body.push(line.trim());
    }
    if (!hasBegin || !hasEnd) {
      throw new InvalidKeyError("pemToDer: missing BEGIN/END markers");
    }
    const b64 = body.join("");
    return base64ToBytes(b64);
  }
  function derToPem(der, kind) {
    const b64 = bytesToBase64(der);
    const lines = [];
    for (let i = 0; i < b64.length; i += 64) {
      lines.push(b64.slice(i, i + 64));
    }
    return `-----BEGIN ${kind}-----
${lines.join("\n")}
-----END ${kind}-----
`;
  }
  function bitStringNode(value) {
    const lengthBytes = encodeLen(value.length);
    const raw = new Uint8Array(1 + lengthBytes.length + value.length);
    raw[0] = 3;
    for (let i = 0; i < lengthBytes.length; i++)
      raw[1 + i] = lengthBytes[i] ?? 0;
    for (let i = 0; i < value.length; i++) {
      raw[1 + lengthBytes.length + i] = value[i] ?? 0;
    }
    return {
      cls: 0,
      tag: 3,
      constructed: false,
      indefinite: false,
      length: value.length,
      value,
      raw
    };
  }
  function encodeLen(n) {
    if (n < 128)
      return new Uint8Array([n]);
    const bytes = [];
    let v = n;
    while (v > 0) {
      bytes.unshift(v & 255);
      v >>= 8;
    }
    return new Uint8Array([128 | bytes.length, ...bytes]);
  }

  // dist/pem/sm9.js
  var SM9_OID = "1.2.156.10197.1.100";
  function encodeSm9PrivateKeyPem(privateKey) {
    return encodePkcs8PrivateKey(SM9_OID, privateKey);
  }
  function parseSm9PrivateKeyPem(pem) {
    const parsed = parsePkcs8PrivateKey(pem);
    if (parsed.algorithmOid !== SM9_OID) {
      throw new InvalidKeyError(`parseSm9PrivateKeyPem: \u7B97\u6CD5 OID ${parsed.algorithmOid} \u4E0D\u662F SM9\uFF08${SM9_OID}\uFF09`);
    }
    return parsed.privateKey;
  }
  function encodeSm9PublicKeyPem(publicKey) {
    return encodeSpkiPublicKey(SM9_OID, publicKey);
  }
  function parseSm9PublicKeyPem(pem) {
    const parsed = parseSpkiPublicKey(pem);
    if (parsed.algorithmOid !== SM9_OID) {
      throw new InvalidKeyError(`parseSm9PublicKeyPem: \u7B97\u6CD5 OID ${parsed.algorithmOid} \u4E0D\u662F SM9\uFF08${SM9_OID}\uFF09`);
    }
    return parsed.publicKey;
  }

  // dist/runtime/loadWasm.core.js
  var WASM_ALGOS = ["sm2", "sm3", "sm4", "sm9", "zuc"];
  function isWasmAlgo(name) {
    return typeof name === "string" && WASM_ALGOS.includes(name);
  }
  function rejectBadName(name) {
    const got = typeof name === "string" ? `"${name}"` : typeof name;
    throw new RangeError(`loadWasm: \u672A\u77E5\u7B97\u6CD5 ${got}\uFF0C\u671F\u671B ${WASM_ALGOS.map((a) => `"${a}"`).join(" | ")}`);
  }
  var ASC_ENV = {
    env: {
      abort: () => {
        throw new Error("wasm: abort");
      },
      trace: () => {
      },
      __assert_fail: () => {
        throw new Error("wasm: assert_fail");
      }
    }
  };
  function instantiateFromBuffer(buf) {
    const mod = new WebAssembly.Module(buf);
    const inst = new WebAssembly.Instance(mod, ASC_ENV);
    const exports = inst.exports;
    const memory = exports.memory ?? new WebAssembly.Memory({ initial: 1 });
    return Object.freeze({ exports, memory });
  }
  var cache = /* @__PURE__ */ new Map();
  function memoizeLoad(name, loader) {
    let p = cache.get(name);
    if (!p) {
      p = loader(name);
      cache.set(name, p);
    }
    return p;
  }

  // dist/runtime/loadWasm.browser.js
  async function fetchWasm(name) {
    const b64 = globalThis["__sm9lib_wasm_b64_" + name];
    if (!b64) throw new Error("loadWasm: wasm base64 \u672A\u5185\u5D4C\uFF0C\u8BF7\u5148\u5F15\u5165 js/vendor/sm9lib.wasm.js");
    const bin = atob(b64);
    const buf = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  }
  function loadWasm(name) {
    if (!isWasmAlgo(name))
      rejectBadName(name);
    return memoizeLoad(name, async (n) => instantiateFromBuffer(await fetchWasm(n)));
  }

  // dist/sm9/core.js
  var N = BigInt("0xb640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25");
  async function ensureLoaded() {
    if (globalThis.__sm9Wasm)
      return;
    const mod = await loadWasm("sm9");
    globalThis.__sm9Wasm = {
      exports: mod.exports,
      memory: mod.memory
    };
  }
  function getModule() {
    const m = globalThis.__sm9Wasm;
    if (!m)
      throw new Error("sm9: \u672A\u521D\u59CB\u5316\uFF0C\u8BF7\u5148 `await ensureLoaded()`\u3002");
    return m;
  }
  function mem() {
    return new Uint8Array(getModule().memory.buffer);
  }

  // dist/runtime/random.core.js
  function scalarBelowFrom(order, randomBytes2) {
    if (order <= 1n)
      throw new RangeError("randomScalarBelow: order must be > 1");
    while (true) {
      const buf = randomBytes2(32);
      let candidate = 0n;
      for (let i = 0; i < 32; i++) {
        candidate = candidate << 8n | BigInt(buf[i] ?? 0);
      }
      if (candidate > 0n && candidate < order)
        return candidate;
    }
  }

  // dist/runtime/random.browser.js
  function resolveHostCrypto() {
    const g = globalThis.crypto;
    if (g && typeof g.getRandomValues === "function")
      return g;
    throw new Error("sm-crypto-wasm: \u5F53\u524D\u73AF\u5883\u6CA1\u6709 WebCrypto\uFF08crypto.getRandomValues\uFF09\u3002\u6D4F\u89C8\u5668\u9700\u8981\u5B89\u5168\u4E0A\u4E0B\u6587\uFF08https \u6216 localhost\uFF09\uFF1B\u82E5\u5DF2\u88AB\u79FB\u9664\u6216\u672A\u63D0\u4F9B\uFF0C\u8BF7\u52FF\u7EE7\u7EED \u2014\u2014 \u672C\u5E93\u4E0D\u4F1A\u7528\u975E\u5BC6\u7801\u5B66\u968F\u673A\u6E90\u4EE3\u66FF\u3002");
  }
  var c = resolveHostCrypto();
  function randomBytes(n) {
    if (!Number.isInteger(n) || n < 0 || n > 65536) {
      throw new RangeError(`randomBytes: length must be integer in [0, 65536], got ${n}`);
    }
    const out = new Uint8Array(n);
    if (n > 0)
      c.getRandomValues(out);
    return out;
  }
  function randomScalarBelow(order) {
    return scalarBelowFrom(order, randomBytes);
  }

  // dist/sm9/input.js
  function toBytes2(input, label) {
    if (input instanceof Uint8Array)
      return new Uint8Array(input);
    if (typeof input !== "string")
      throw new TypeError(`sm9: ${label} \u5FC5\u987B\u662F\u5B57\u7B26\u4E32\u6216 Uint8Array`);
    if (input.startsWith("0x") || /^[0-9a-fA-F]+$/.test(input)) {
      const s = input.startsWith("0x") ? input.slice(2) : input;
      if (s.length % 2 !== 0)
        throw new TypeError(`sm9: ${label} hex \u957F\u5EA6\u5FC5\u987B\u4E3A\u5076\u6570`);
      return hexToBytes(s, label);
    }
    return new TextEncoder().encode(input);
  }
  function masterPrivateBytes(input, label) {
    let bytes;
    if (typeof input === "string" && input.includes("-----BEGIN")) {
      const parsed = parseSm9PrivateKeyPem(input);
      if (parsed.length !== 32) {
        throw new InvalidKeyError(`sm9: ${label} \u4F5C\u4E3A PEM \u4E3B\u79C1\u94A5\u5E94\u4E3A 32 \u5B57\u8282\uFF0C\u5B9E\u9645 ${parsed.length}`);
      }
      bytes = parsed;
    } else {
      const b = toBytes2(input, label);
      if (b.length !== 32) {
        throw new InvalidKeyError(`sm9: ${label} \u5FC5\u987B\u662F 32 \u5B57\u8282\u4E3B\u79C1\u94A5\uFF0C\u5B9E\u9645 ${b.length}`);
      }
      bytes = b;
    }
    const k = BigInt(`0x${bytesToHex(bytes)}`);
    if (k < 1n || k >= N) {
      throw new InvalidKeyError(`sm9: ${label} \u5FC5\u987B\u5728 [1, n\u22121] \u8303\u56F4\u5185\uFF08SM9 \u4E3B\u79C1\u94A5\u6807\u91CF\uFF09`);
    }
    return bytes;
  }
  function masterPublicBytes(input, label) {
    if (typeof input === "string" && input.includes("-----BEGIN")) {
      const pub = parseSm9PublicKeyPem(input);
      if (pub.length !== 64 && pub.length !== 128) {
        throw new InvalidKeyError(`sm9: ${label} \u4F5C\u4E3A PEM \u4E3B\u516C\u94A5\u5FC5\u987B\u662F 64 \u6216 128 \u5B57\u8282\uFF0C\u5B9E\u9645 ${pub.length}`);
      }
      return pub;
    }
    const b = toBytes2(input, label);
    if (b.length !== 64 && b.length !== 128) {
      throw new InvalidKeyError(`sm9: ${label} \u5FC5\u987B\u662F 64\uFF08\u52A0\u5BC6\uFF09\u6216 128\uFF08\u7B7E\u540D\uFF09\u5B57\u8282\u4E3B\u516C\u94A5\uFF0C\u5B9E\u9645 ${b.length}`);
    }
    return b;
  }
  function keyArg(input, publicLen, label) {
    if (typeof input === "string" && input.includes("-----BEGIN")) {
      if (input.includes("BEGIN PUBLIC KEY")) {
        const pub = parseSm9PublicKeyPem(input);
        if (pub.length !== publicLen) {
          throw new InvalidKeyError(`sm9: ${label} \u4F5C\u4E3A PEM \u4E3B\u516C\u94A5\u5E94\u4E3A ${publicLen} \u5B57\u8282\uFF0C\u5B9E\u9645 ${pub.length}`);
        }
        return { kind: "public", bytes: pub };
      }
      return { kind: "secret", bytes: masterPrivateBytes(input, label) };
    }
    const b = toBytes2(input, label);
    if (b.length === 32)
      return { kind: "secret", bytes: b };
    if (b.length === publicLen)
      return { kind: "public", bytes: b };
    throw new InvalidKeyError(`sm9: ${label} \u5FC5\u987B\u662F 32 \u5B57\u8282\u4E3B\u79C1\u94A5\u6216 ${publicLen} \u5B57\u8282\u4E3B\u516C\u94A5\uFF0C\u5B9E\u9645 ${b.length}`);
  }
  function requireLen(b, n, label, kind = "key") {
    if (b.length === n)
      return;
    const msg = `sm9: ${label} \u5FC5\u987B\u662F ${n} \u5B57\u8282\uFF0C\u5B9E\u9645 ${b.length}`;
    if (kind === "cipher")
      throw new InvalidCiphertextError(msg);
    throw new InvalidKeyError(msg);
  }
  function putHex(hex, ptr) {
    mem().set(hexToBytes(hex), ptr);
  }
  function putBytes(b, ptr) {
    mem().set(b, ptr);
  }
  function readHex(ptr, len) {
    return bytesToHex(mem().subarray(ptr, ptr + len));
  }
  function randomRHex() {
    return randomScalarBelow(N).toString(16).padStart(64, "0");
  }

  // dist/sm9/kem.js
  function requireKlen(klen) {
    if (!Number.isInteger(klen) || klen <= 0)
      throw new RangeError("sm9: klen \u5FC5\u987B\u4E3A\u6B63\u6574\u6570");
  }
  function kemEncrypt(ke, id, klen = 32, r) {
    const keB = masterPrivateBytes(ke, "ke");
    const idB = toBytes2(id, "id");
    const rB = r !== void 0 ? toBytes2(r, "r") : toBytes2(randomRHex(), "r");
    requireLen(rB, 32, "r");
    requireKlen(klen);
    const { exports } = getModule();
    const keP = exports.alloc(32);
    const idP = exports.alloc(idB.length);
    const rP = exports.alloc(32);
    const c1P = exports.alloc(65);
    const kP = exports.alloc(klen);
    try {
      putBytes(keB, keP);
      putBytes(idB, idP);
      putBytes(rB, rP);
      const rc = exports.sm9KemEncryptOut(keP, idP, idB.length, rP, klen, c1P, kP);
      if (rc !== 1)
        throw new Error("sm9: kemEncrypt \u5931\u8D25\uFF08K \u5168 0\uFF0C\u9700\u6362\u968F\u673A\u6570\u91CD\u8BD5\uFF09");
      return { key: readHex(kP, klen), encapsulation: readHex(c1P, 65) };
    } finally {
      exports.freeAll();
    }
  }
  function kemEncapsulateWithMasterPublic(masterPublicKey, id, klen = 32, r) {
    const pub = masterPublicBytes(masterPublicKey, "masterPublicKey");
    if (pub.length !== 64) {
      throw new InvalidKeyError(`sm9: masterPublicKey \u5FC5\u987B\u662F 64 \u5B57\u8282\u52A0\u5BC6\u4E3B\u516C\u94A5\uFF0C\u5B9E\u9645 ${pub.length}`);
    }
    const idB = toBytes2(id, "id");
    const rB = r !== void 0 ? toBytes2(r, "r") : toBytes2(randomRHex(), "r");
    requireLen(rB, 32, "r");
    requireKlen(klen);
    const { exports } = getModule();
    const pubP = exports.alloc(64);
    const idP = exports.alloc(idB.length);
    const rP = exports.alloc(32);
    const c1P = exports.alloc(65);
    const kP = exports.alloc(klen);
    try {
      putBytes(pub, pubP);
      putBytes(idB, idP);
      putBytes(rB, rP);
      const rc = exports.sm9KemEncryptPubOut(pubP, idP, idB.length, rP, klen, c1P, kP);
      if (rc !== 1)
        throw new Error("sm9: kemEncapsulate \u5931\u8D25\uFF08K \u5168 0\uFF0C\u9700\u6362\u968F\u673A\u6570\u91CD\u8BD5\uFF09");
      return { key: readHex(kP, klen), encapsulation: readHex(c1P, 65) };
    } finally {
      exports.freeAll();
    }
  }
  function kemDecrypt(ke, id, encapsulation, klen = 32) {
    const keB = masterPrivateBytes(ke, "ke");
    const idB = toBytes2(id, "id");
    const c1B = toBytes2(encapsulation, "encapsulation");
    if (c1B.length !== 65)
      throw new RangeError(`sm9: encapsulation \u5FC5\u987B\u662F 65 \u5B57\u8282\uFF0C\u5B9E\u9645 ${c1B.length}`);
    requireKlen(klen);
    const { exports } = getModule();
    const keP = exports.alloc(32);
    const idP = exports.alloc(idB.length);
    const c1P = exports.alloc(65);
    const kP = exports.alloc(klen);
    try {
      putBytes(keB, keP);
      putBytes(idB, idP);
      putBytes(c1B, c1P);
      const rc = exports.sm9KemDecryptOut(keP, idP, idB.length, c1P, klen, kP);
      if (rc !== 1)
        throw new DecryptionError("sm9: kemDecrypt \u5931\u8D25\uFF08\u5C01\u88C5\u975E\u6CD5 / K \u5168 0\uFF09");
      return readHex(kP, klen);
    } finally {
      exports.freeAll();
    }
  }

  // dist/common/sealed.js
  var SEALED_VERSION = 1;
  var SEALED_IV_LEN = 12;
  var SEALED_TAG_LEN = 16;
  var SEALED_HEADER_LEN = 4;
  var DEM_KEY_LEN = 16;
  function encodeSealed(parts) {
    const { version, klen, encapsulation, iv, tag, ct } = parts;
    if (!Number.isInteger(version) || version < 0 || version > 255) {
      throw new RangeError(`sealed: version \u5FC5\u987B\u662F [0, 255] \u5185\u7684\u6574\u6570\uFF0C\u5B9E\u9645 ${version}`);
    }
    if (!Number.isInteger(klen) || klen <= 0 || klen > 255) {
      throw new RangeError(`sealed: klen \u5FC5\u987B\u662F [1, 255] \u5185\u7684\u6574\u6570\uFF0C\u5B9E\u9645 ${klen}`);
    }
    if (encapsulation.length > 65535) {
      throw new RangeError(`sealed: encapsulation \u4E0D\u80FD\u8D85\u8FC7 65535 \u5B57\u8282\uFF0C\u5B9E\u9645 ${encapsulation.length}`);
    }
    if (iv.length !== SEALED_IV_LEN) {
      throw new RangeError(`sealed: iv \u5FC5\u987B\u662F ${SEALED_IV_LEN} \u5B57\u8282\uFF0C\u5B9E\u9645 ${iv.length}`);
    }
    if (tag.length !== SEALED_TAG_LEN) {
      throw new RangeError(`sealed: tag \u5FC5\u987B\u662F ${SEALED_TAG_LEN} \u5B57\u8282\uFF0C\u5B9E\u9645 ${tag.length}`);
    }
    const out = new Uint8Array(SEALED_HEADER_LEN + encapsulation.length + SEALED_IV_LEN + SEALED_TAG_LEN + ct.length);
    out[0] = version;
    out[1] = klen;
    out[2] = encapsulation.length >>> 8 & 255;
    out[3] = encapsulation.length & 255;
    let off = SEALED_HEADER_LEN;
    out.set(encapsulation, off);
    off += encapsulation.length;
    out.set(iv, off);
    off += SEALED_IV_LEN;
    out.set(tag, off);
    off += SEALED_TAG_LEN;
    out.set(ct, off);
    return out;
  }
  function sealedBytes(sealed) {
    if (typeof sealed === "string" && sealed.length === 0) {
      throw new InvalidCiphertextError("sealed: \u5BC6\u6587\u4E3A\u7A7A");
    }
    if (sealed instanceof Uint8Array && sealed.length === 0) {
      throw new InvalidCiphertextError("sealed: \u5BC6\u6587\u4E3A\u7A7A");
    }
    return toBytes(sealed, "sealed");
  }
  function decodeSealed(sealed) {
    const b = sealedBytes(sealed);
    if (b.length < SEALED_HEADER_LEN) {
      throw new InvalidCiphertextError(`sealed: \u957F\u5EA6\u4E0D\u8DB3\uFF08${b.length} \u5B57\u8282\uFF0C\u81F3\u5C11\u9700\u8981 4 \u5B57\u8282\u5934\u90E8\uFF09`);
    }
    const version = b[0] ?? 0;
    if (version !== SEALED_VERSION) {
      throw new InvalidCiphertextError(`sealed: \u672A\u77E5\u7248\u672C ${version}\uFF08\u5F53\u524D\u652F\u6301 ${SEALED_VERSION}\uFF09`);
    }
    const klen = b[1] ?? 0;
    if (klen === 0) {
      throw new InvalidCiphertextError("sealed: klen \u4E0D\u80FD\u4E3A 0");
    }
    const encapLen = (b[2] ?? 0) << 8 | (b[3] ?? 0);
    const fixed = SEALED_HEADER_LEN + encapLen + SEALED_IV_LEN + SEALED_TAG_LEN;
    if (b.length < fixed) {
      throw new InvalidCiphertextError(`sealed: \u957F\u5EA6\u5B57\u6BB5 encapLen=${encapLen} \u4E0E\u5B9E\u957F ${b.length} \u4E0D\u7B26\uFF08\u81F3\u5C11\u9700\u8981 ${fixed} \u5B57\u8282\uFF09`);
    }
    let off = SEALED_HEADER_LEN;
    const encapsulation = b.slice(off, off + encapLen);
    off += encapLen;
    const iv = b.slice(off, off + SEALED_IV_LEN);
    off += SEALED_IV_LEN;
    const tag = b.slice(off, off + SEALED_TAG_LEN);
    off += SEALED_TAG_LEN;
    const ct = b.slice(off);
    return { version, klen, encapsulation, iv, tag, ct };
  }
  function sealedToObject(sealed) {
    const p = decodeSealed(sealed);
    return {
      v: p.version,
      klen: p.klen,
      encapsulation: bytesToHex(p.encapsulation),
      iv: bytesToHex(p.iv),
      tag: bytesToHex(p.tag),
      ct: bytesToHex(p.ct)
    };
  }
  function sealedFromObject(obj) {
    if (obj === null || typeof obj !== "object") {
      throw new InvalidCiphertextError("sealed: \u5BF9\u8C61\u5F62\u6001\u5FC5\u987B\u662F { v, klen, encapsulation, iv, tag, ct }");
    }
    if (typeof obj.v !== "number" || typeof obj.klen !== "number" || typeof obj.encapsulation !== "string" || typeof obj.iv !== "string" || typeof obj.tag !== "string" || typeof obj.ct !== "string") {
      throw new InvalidCiphertextError("sealed: \u5BF9\u8C61\u5B57\u6BB5\u7C7B\u578B\u5FC5\u987B\u662F { v:number, klen:number, encapsulation/iv/tag/ct:string }");
    }
    if (obj.v !== SEALED_VERSION) {
      throw new InvalidCiphertextError(`sealed: \u672A\u77E5\u7248\u672C ${String(obj.v)}\uFF08\u5F53\u524D\u652F\u6301 ${SEALED_VERSION}\uFF09`);
    }
    if (!Number.isInteger(obj.klen) || obj.klen <= 0 || obj.klen > 255) {
      throw new InvalidCiphertextError(`sealed: klen \u5FC5\u987B\u662F [1, 255] \u5185\u7684\u6574\u6570\uFF0C\u5B9E\u9645 ${String(obj.klen)}`);
    }
    const encapsulation = hexToBytes(obj.encapsulation, "encapsulation");
    const iv = hexToBytes(obj.iv, "iv");
    const tag = hexToBytes(obj.tag, "tag");
    const ct = obj.ct.length === 0 ? new Uint8Array(0) : hexToBytes(obj.ct, "ct");
    if (encapsulation.length === 0) {
      throw new InvalidCiphertextError("sealed: encapsulation \u4E0D\u80FD\u4E3A\u7A7A");
    }
    if (iv.length !== SEALED_IV_LEN) {
      throw new InvalidCiphertextError(`sealed: iv \u5FC5\u987B\u662F ${SEALED_IV_LEN} \u5B57\u8282\uFF0C\u5B9E\u9645 ${iv.length}`);
    }
    if (tag.length !== SEALED_TAG_LEN) {
      throw new InvalidCiphertextError(`sealed: tag \u5FC5\u987B\u662F ${SEALED_TAG_LEN} \u5B57\u8282\uFF0C\u5B9E\u9645 ${tag.length}`);
    }
    return bytesToHex(encodeSealed({ version: obj.v, klen: obj.klen, encapsulation, iv, tag, ct }));
  }

  // dist/common/hybrid.js
  function toMessageBytes(input, label = "message") {
    if (input instanceof Uint8Array)
      return new Uint8Array(input);
    if (typeof input !== "string") {
      throw new TypeError(`hybrid: ${label} \u5FC5\u987B\u662F hex \u5B57\u7B26\u4E32\u6216 Uint8Array`);
    }
    if (input.length === 0) {
      throw new TypeError(`hybrid: ${label} \u4E3A\u7A7A\uFF1B\u7A7A\u6D88\u606F\u8BF7\u4F20 new Uint8Array(0)`);
    }
    return hexToBytes(input, label);
  }
  function resolveIv(iv) {
    const out = iv === void 0 ? randomBytes(SEALED_IV_LEN) : iv instanceof Uint8Array ? new Uint8Array(iv) : hexToBytes(iv, "iv");
    if (out.length !== SEALED_IV_LEN) {
      throw new RangeError(`hybrid: iv \u5FC5\u987B\u662F ${SEALED_IV_LEN} \u5B57\u8282\uFF0C\u5B9E\u9645 ${out.length}`);
    }
    return out;
  }

  // dist/sm4/index.js
  function getModule2() {
    const mod = globalThis.__sm4Wasm;
    if (!mod) {
      throw new Error("sm4: \u672A\u521D\u59CB\u5316\uFF0C\u8BF7\u5148 `await ensureLoaded()`\u3002");
    }
    return mod;
  }
  function optionalBytes(v, label) {
    if (v === void 0)
      return new Uint8Array(0);
    if (v instanceof Uint8Array)
      return new Uint8Array(v);
    if (v.length === 0)
      return new Uint8Array(0);
    return toBytes(v, label);
  }
  function gcmInputs(key, iv, aad) {
    const k = toBytes(key, "key");
    const v = toBytes(iv, "iv");
    const a = optionalBytes(aad, "aad");
    if (k.length !== 16)
      throw new InvalidKeyError("sm4 GCM: key must be 16 bytes");
    if (v.length === 0)
      throw new InvalidKeyError("sm4 GCM: iv \u4E0D\u80FD\u4E3A\u7A7A");
    return { k, v, a };
  }
  function withGcmBuffers(k, v, a, data, fn) {
    const { exports, memory } = getModule2();
    const keyPtr = exports.alloc(16);
    const ivPtr = exports.alloc(v.length === 0 ? 1 : v.length);
    const aadPtr = exports.alloc(a.length === 0 ? 1 : a.length);
    const inPtr = exports.alloc(data.length === 0 ? 1 : data.length);
    const outPtr = exports.alloc(data.length === 0 ? 1 : data.length);
    const tagPtr = exports.alloc(16);
    try {
      const mem2 = new Uint8Array(memory.buffer);
      mem2.set(k, keyPtr);
      mem2.set(v, ivPtr);
      if (a.length !== 0)
        mem2.set(a, aadPtr);
      if (data.length !== 0)
        mem2.set(data, inPtr);
      return fn({ keyPtr, ivPtr, aadPtr, inPtr, outPtr, tagPtr });
    } finally {
      exports.freeAll();
    }
  }
  function encryptGCM(key, iv, msg, aad) {
    const { k, v, a } = gcmInputs(key, iv, aad);
    const m = optionalBytes(msg, "msg");
    return withGcmBuffers(k, v, a, m, (p) => {
      const { exports, memory } = getModule2();
      exports.sm4GcmEncrypt(p.keyPtr, p.ivPtr, v.length, p.aadPtr, a.length, p.inPtr, m.length, p.outPtr, p.tagPtr);
      const mem2 = new Uint8Array(memory.buffer);
      const ct = new Uint8Array(mem2.buffer, p.outPtr, m.length).slice();
      const tag = new Uint8Array(mem2.buffer, p.tagPtr, 16).slice();
      return { ct: fromBytes(ct, "hex"), tag: fromBytes(tag, "hex") };
    });
  }
  function decryptGCM(key, iv, ct, tag, aadOrOptions) {
    const opts = typeof aadOrOptions === "object" && aadOrOptions !== null && !(aadOrOptions instanceof Uint8Array) ? aadOrOptions : { aad: aadOrOptions };
    try {
      return decryptGcmUnsafe(key, iv, ct, tag, opts.aad);
    } catch (err) {
      if (opts.safeMode && err instanceof CiphertextError)
        return null;
      throw err;
    }
  }
  function decryptGcmUnsafe(key, iv, ct, tag, aad) {
    const { k, v, a } = gcmInputs(key, iv, aad);
    const c2 = optionalBytes(ct, "ct");
    const t = toBytes(tag, "tag");
    if (t.length !== 16)
      throw new InvalidCiphertextError("sm4 GCM: tag must be 16 bytes");
    return withGcmBuffers(k, v, a, c2, (p) => {
      const { exports, memory } = getModule2();
      const mem2 = new Uint8Array(memory.buffer);
      mem2.set(t, p.tagPtr);
      const ok = exports.sm4GcmDecrypt(p.keyPtr, p.ivPtr, v.length, p.aadPtr, a.length, p.inPtr, c2.length, p.outPtr, p.tagPtr);
      if (ok !== 0)
        throw new DecryptionError("sm4 GCM: \u8BA4\u8BC1\u6807\u7B7E\u6821\u9A8C\u5931\u8D25");
      const out = new Uint8Array(memory.buffer);
      const pt = new Uint8Array(out.buffer, p.outPtr, c2.length).slice();
      return fromBytes(pt, "hex");
    });
  }

  // dist/sm9/hybrid.js
  function hybridEncrypt(key, id, message, opts = {}) {
    const k = keyArg(key, 64, "key");
    const idB = toBytes2(id, "id");
    const msg = toMessageBytes(message, "message");
    const iv = resolveIv(opts.iv);
    const kem = k.kind === "public" ? kemEncapsulateWithMasterPublic(k.bytes, idB, DEM_KEY_LEN) : kemEncrypt(k.bytes, idB, DEM_KEY_LEN);
    const enc = hexToBytes(kem.encapsulation, "encapsulation");
    const { ct, tag } = encryptGCM(kem.key, iv, msg, enc);
    return bytesToHex(encodeSealed({
      version: SEALED_VERSION,
      klen: DEM_KEY_LEN,
      encapsulation: enc,
      iv,
      tag: hexToBytes(tag, "tag"),
      ct: ct.length === 0 ? new Uint8Array(0) : hexToBytes(ct, "ct")
    }));
  }
  function hybridDecrypt(ke, id, sealed, opts = {}) {
    try {
      const parts = decodeSealed(sealed);
      if (parts.klen !== DEM_KEY_LEN) {
        throw new InvalidCiphertextError(`sm9.hybridDecrypt: sealed.klen=${parts.klen}\uFF0C\u5F53\u524D\u7248\u672C\u53EA\u652F\u6301 ${DEM_KEY_LEN}`);
      }
      if (parts.encapsulation.length !== 65) {
        throw new InvalidCiphertextError(`sm9.hybridDecrypt: encapsulation \u5FC5\u987B\u662F 65 \u5B57\u8282\uFF0C\u5B9E\u9645 ${parts.encapsulation.length}`);
      }
      const key = kemDecrypt(ke, id, parts.encapsulation, parts.klen);
      return decryptGCM(key, parts.iv, parts.ct, parts.tag, { aad: parts.encapsulation });
    } catch (err) {
      if (opts.safeMode && err instanceof CiphertextError)
        return null;
      throw err;
    }
  }

  // dist/sm9/index.js
  async function generateKeyPair(opts) {
    await ensureLoaded();
    const purpose = opts.purpose ?? "sign";
    if (purpose !== "sign" && purpose !== "enc") {
      throw new RangeError(`sm9.generateKeyPair: \u672A\u77E5\u7684 purpose ${String(purpose)}`);
    }
    const idB = toBytes2(opts.id, "id");
    if (idB.length === 0)
      throw new RangeError("sm9.generateKeyPair: \u7528\u6237\u6807\u8BC6\u4E0D\u80FD\u4E3A\u7A7A");
    const masterHex = randomRHex();
    const { exports } = getModule();
    const masterPtr = exports.alloc(32);
    const idPtr = exports.alloc(idB.length);
    const pubPtr = exports.alloc(128);
    const userPtr = exports.alloc(128);
    const userPubPtr = exports.alloc(128);
    try {
      putHex(masterHex, masterPtr);
      putBytes(idB, idPtr);
      let pubLen;
      let userLen;
      if (purpose === "sign") {
        exports.signPubOut(masterPtr, pubPtr);
        exports.signDsOut(masterPtr, idPtr, idB.length, userPtr);
        pubLen = 128;
        userLen = 64;
      } else {
        exports.encPubOut(masterPtr, pubPtr);
        exports.encDeOut(masterPtr, idPtr, idB.length, userPtr);
        pubLen = 64;
        userLen = 128;
      }
      if (purpose === "sign") {
        exports.sm9UserSignPubOut(pubPtr, idPtr, idB.length, userPubPtr);
      } else {
        exports.sm9UserEncPubOut(pubPtr, idPtr, idB.length, userPubPtr);
      }
      const memView = mem();
      return {
        masterPrivatePem: encodeSm9PrivateKeyPem(hexToBytes(masterHex)),
        masterPublicPem: encodeSm9PublicKeyPem(new Uint8Array(memView.buffer, pubPtr, pubLen).slice()),
        userPrivatePem: encodeSm9PrivateKeyPem(new Uint8Array(memView.buffer, userPtr, userLen).slice()),
        userPublicPem: encodeSm9PublicKeyPem(new Uint8Array(memView.buffer, userPubPtr, pubLen).slice())
      };
    } finally {
      exports.freeAll();
    }
  }
  function getSignPublicKey(ks) {
    const k = masterPrivateBytes(ks, "ks");
    const { exports } = getModule();
    const kp = exports.alloc(32);
    const op = exports.alloc(128);
    try {
      putBytes(k, kp);
      exports.signPubOut(kp, op);
      return readHex(op, 128);
    } finally {
      exports.freeAll();
    }
  }
  function getEncPublicKey(ke) {
    const k = masterPrivateBytes(ke, "ke");
    const { exports } = getModule();
    const kp = exports.alloc(32);
    const op = exports.alloc(64);
    try {
      putBytes(k, kp);
      exports.encPubOut(kp, op);
      return readHex(op, 64);
    } finally {
      exports.freeAll();
    }
  }
  function sqrCycSelfTest(seed) {
    const { exports } = getModule();
    return exports.sqrCycSelfTestOut(seed | 0);
  }
  function sign(ks, id, msg, r) {
    const ksB = masterPrivateBytes(ks, "ks");
    const idB = toBytes2(id, "id");
    const msgB = toBytes2(msg, "msg");
    const rB = r !== void 0 ? toBytes2(r, "r") : toBytes2(randomRHex(), "r");
    requireLen(rB, 32, "r");
    const { exports } = getModule();
    const ksP = exports.alloc(32);
    const idP = exports.alloc(idB.length);
    const msgP = exports.alloc(msgB.length);
    const rP = exports.alloc(32);
    const sigP = exports.alloc(96);
    try {
      putBytes(ksB, ksP);
      putBytes(idB, idP);
      putBytes(msgB, msgP);
      putBytes(rB, rP);
      exports.sm9SignOut(ksP, idP, idB.length, msgP, msgB.length, rP, sigP);
      return readHex(sigP, 96);
    } finally {
      exports.freeAll();
    }
  }
  function verify(publicKey, id, msg, sig) {
    const key = keyArg(publicKey, 128, "publicKey");
    const idB = toBytes2(id, "id");
    const msgB = toBytes2(msg, "msg");
    const sigB = toBytes2(sig, "sig");
    requireLen(sigB, 96, "sig", "cipher");
    const { exports } = getModule();
    const idP = exports.alloc(idB.length);
    const msgP = exports.alloc(msgB.length);
    const sigP = exports.alloc(96);
    const keyP = exports.alloc(key.bytes.length);
    try {
      putBytes(idB, idP);
      putBytes(msgB, msgP);
      putBytes(sigB, sigP);
      putBytes(key.bytes, keyP);
      const ok = key.kind === "public" ? exports.sm9VerifyPubOut(keyP, idP, idB.length, msgP, msgB.length, sigP) : exports.sm9VerifyOut(keyP, idP, idB.length, msgP, msgB.length, sigP);
      return ok === 1;
    } finally {
      exports.freeAll();
    }
  }
  function encrypt(publicKey, id, msg, r) {
    const key = keyArg(publicKey, 64, "publicKey");
    const idB = toBytes2(id, "id");
    const msgB = toBytes2(msg, "msg");
    const rB = r !== void 0 ? toBytes2(r, "r") : toBytes2(randomRHex(), "r");
    requireLen(rB, 32, "r");
    const { exports } = getModule();
    const keyP = exports.alloc(key.bytes.length);
    const idP = exports.alloc(idB.length);
    const msgP = exports.alloc(msgB.length);
    const rP = exports.alloc(32);
    const ctCap = 65 + 32 + msgB.length;
    const ctP = exports.alloc(ctCap);
    try {
      putBytes(key.bytes, keyP);
      putBytes(idB, idP);
      putBytes(msgB, msgP);
      putBytes(rB, rP);
      const ctLen = key.kind === "public" ? exports.sm9EncryptPubOut(keyP, idP, idB.length, msgP, msgB.length, rP, ctP, ctCap) : exports.sm9EncryptOut(keyP, idP, idB.length, msgP, msgB.length, rP, ctP, ctCap);
      if (ctLen < 0)
        throw new Error("sm9: encrypt \u5931\u8D25\uFF08\u5BC6\u6587\u7F13\u51B2\u5BB9\u91CF\u4E0D\u8DB3\uFF09");
      return readHex(ctP, ctLen);
    } finally {
      exports.freeAll();
    }
  }
  function getUserPublicKey(masterPublicKey, id) {
    const pub = masterPublicBytes(masterPublicKey, "masterPublicKey");
    const idB = toBytes2(id, "id");
    if (idB.length === 0)
      throw new RangeError("sm9.getUserPublicKey: \u7528\u6237\u6807\u8BC6\u4E0D\u80FD\u4E3A\u7A7A");
    const { exports } = getModule();
    const pubP = exports.alloc(pub.length);
    const idP = exports.alloc(idB.length);
    const userPubPtr = exports.alloc(128);
    try {
      putBytes(pub, pubP);
      putBytes(idB, idP);
      if (pub.length === 128) {
        exports.sm9UserSignPubOut(pubP, idP, idB.length, userPubPtr);
      } else {
        exports.sm9UserEncPubOut(pubP, idP, idB.length, userPubPtr);
      }
      return encodeSm9PublicKeyPem(new Uint8Array(mem().buffer, userPubPtr, pub.length).slice());
    } finally {
      exports.freeAll();
    }
  }
  function decrypt(ke, id, ct, opts = {}) {
    try {
      return decryptUnsafe(ke, id, ct);
    } catch (err) {
      if (opts.safeMode && err instanceof CiphertextError)
        return null;
      throw err;
    }
  }
  function decryptUnsafe(ke, id, ct) {
    const keB = masterPrivateBytes(ke, "ke");
    const idB = toBytes2(id, "id");
    const ctB = toBytes2(ct, "ct");
    if (ctB.length < 97)
      throw new InvalidCiphertextError("sm9: ct \u957F\u5EA6\u5FC5\u987B >= 97 \u5B57\u8282 (C1=65 + C3=32)");
    const { exports } = getModule();
    const keP = exports.alloc(32);
    const idP = exports.alloc(idB.length);
    const ctP = exports.alloc(ctB.length);
    const ptP = exports.alloc(ctB.length);
    try {
      putBytes(keB, keP);
      putBytes(idB, idP);
      putBytes(ctB, ctP);
      const ptLen = exports.sm9DecryptOut(keP, idP, idB.length, ctP, ctB.length, ptP);
      if (ptLen < 0)
        throw new DecryptionError("sm9: decrypt \u5931\u8D25\uFF08C3 HMAC \u6821\u9A8C\u672A\u901A\u8FC7 / \u683C\u5F0F\u9519\u8BEF\uFF09");
      return readHex(ptP, ptLen);
    } finally {
      exports.freeAll();
    }
  }
  function ctEq(a, b) {
    if (a.length !== b.length)
      return false;
    let d = 0;
    for (let i = 0; i < a.length; i++)
      d |= (a[i] ?? 0) ^ (b[i] ?? 0);
    return d === 0;
  }
  function r32(options) {
    const r = options.ephemeral !== void 0 ? toBytes2(options.ephemeral, "ephemeral") : toBytes2(randomRHex(), "r");
    requireLen(r, 32, "ephemeral");
    return r;
  }
  function exchEphemeral(ke, peerId, r) {
    const { exports } = getModule();
    const keP = exports.alloc(32);
    const pidP = exports.alloc(peerId.length);
    const rP = exports.alloc(32);
    const outP = exports.alloc(65);
    try {
      putBytes(ke, keP);
      putBytes(peerId, pidP);
      putBytes(r, rP);
      exports.sm9ExchEphemeralOut(keP, pidP, peerId.length, rP, outP);
      return new Uint8Array(mem().subarray(outP, outP + 65));
    } finally {
      exports.freeAll();
    }
  }
  function exchAll(ke, isInitiator, selfId, peerId, r, selfR, peerR, kLen) {
    if (!Number.isInteger(kLen) || kLen <= 0)
      throw new RangeError("sm9.exch: kLen \u5FC5\u987B\u4E3A\u6B63\u6574\u6570");
    const { exports } = getModule();
    const keP = exports.alloc(32);
    const sidP = exports.alloc(selfId.length);
    const pidP = exports.alloc(peerId.length);
    const rP = exports.alloc(32);
    const srP = exports.alloc(65);
    const prP = exports.alloc(65);
    const saP = exports.alloc(32);
    const sbP = exports.alloc(32);
    const kP = exports.alloc(kLen);
    try {
      putBytes(ke, keP);
      putBytes(selfId, sidP);
      putBytes(peerId, pidP);
      putBytes(r, rP);
      putBytes(selfR, srP);
      putBytes(peerR, prP);
      const rc = exports.sm9ExchAllOut(keP, isInitiator ? 1 : 0, sidP, selfId.length, pidP, peerId.length, rP, srP, prP, kLen, saP, sbP, kP);
      if (rc !== 1)
        throw new Error("sm9.exch: \u5171\u4EAB\u5BC6\u94A5\u4E3A\u5168 0");
      return { sa: readHex(saP, 32), sb: readHex(sbP, 32), key: readHex(kP, kLen) };
    } finally {
      exports.freeAll();
    }
  }
  function readPoint65(b, label) {
    const p = toBytes2(b, label);
    if (p.length !== 65)
      throw new RangeError(`sm9.exch: ${label} \u5FC5\u987B\u662F 65 \u5B57\u8282\u672A\u538B\u7F29\u70B9`);
    return p;
  }
  async function createExchangeInitiator(ke, selfId, peerId, options = {}) {
    await ensureLoaded();
    const keB = masterPrivateBytes(ke, "ke");
    const selfIdB = toBytes2(selfId, "idSelf");
    const peerIdB = toBytes2(peerId, "idPeer");
    let rA = null;
    let RA = null;
    let cached = null;
    const defaultKL = options.kLen ?? 32;
    return {
      initiate() {
        if (rA !== null)
          throw new Error("sm9.exch: initiate() \u53EA\u80FD\u8C03\u7528\u4E00\u6B21");
        rA = r32(options);
        RA = exchEphemeral(keB, peerIdB, rA);
        return { ephemeral: bytesToHex(RA) };
      },
      confirm(msg) {
        const selfR = rA;
        const selfRA = RA;
        if (selfR === null || selfRA === null)
          throw new Error("sm9.exch: \u9700\u5148\u8C03\u7528 initiate()");
        const RB = readPoint65(msg.ephemeral, "RB");
        const SB = toBytes2(msg.confirm, "SB");
        requireLen(SB, 32, "SB", "cipher");
        const all = exchAll(keB, true, selfIdB, peerIdB, selfR, selfRA, RB, defaultKL);
        if (!ctEq(SB, hexToBytes(all.sb)))
          throw new Error("sm9.exch: \u54CD\u5E94\u65B9\u786E\u8BA4\u503C S_B \u6821\u9A8C\u5931\u8D25");
        cached = { all, kLen: defaultKL };
        return { confirm: all.sa };
      },
      getSharedKey(msg, kLen = defaultKL) {
        const selfR = rA;
        const selfRA = RA;
        if (selfR === null || selfRA === null)
          throw new Error("sm9.exch: \u9700\u5148\u8C03\u7528 initiate()");
        if (cached !== null && cached.kLen === kLen)
          return cached.all.key;
        const RB = readPoint65(msg.ephemeral, "RB");
        return exchAll(keB, true, selfIdB, peerIdB, selfR, selfRA, RB, kLen).key;
      }
    };
  }
  async function createExchangeResponder(ke, selfId, peerId, options = {}) {
    await ensureLoaded();
    const keB = masterPrivateBytes(ke, "ke");
    const selfIdB = toBytes2(selfId, "idSelf");
    const peerIdB = toBytes2(peerId, "idPeer");
    let rB = null;
    let RB = null;
    let RA = null;
    let cached = null;
    const defaultKL = options.kLen ?? 32;
    return {
      respond(msg) {
        if (rB !== null)
          throw new Error("sm9.exch: respond() \u53EA\u80FD\u8C03\u7528\u4E00\u6B21");
        const incomingRA = readPoint65(msg.ephemeral, "RA");
        rB = r32(options);
        RB = exchEphemeral(keB, peerIdB, rB);
        const all = exchAll(keB, false, selfIdB, peerIdB, rB, RB, incomingRA, defaultKL);
        RA = incomingRA;
        cached = { all, kLen: defaultKL };
        return { ephemeral: bytesToHex(RB), confirm: all.sb };
      },
      getSharedKey(msg, kLen = defaultKL) {
        const selfR = rB;
        const selfRB = RB;
        const selfRA = RA;
        if (selfR === null || selfRB === null || selfRA === null)
          throw new Error("sm9.exch: \u9700\u5148\u8C03\u7528 respond()");
        const SA = toBytes2(msg.confirm, "SA");
        requireLen(SA, 32, "SA", "cipher");
        const all = cached !== null && cached.kLen === kLen ? cached.all : exchAll(keB, false, selfIdB, peerIdB, selfR, selfRB, selfRA, kLen);
        if (!ctEq(SA, hexToBytes(all.sa)))
          throw new Error("sm9.exch: \u53D1\u8D77\u65B9\u786E\u8BA4\u503C S_A \u6821\u9A8C\u5931\u8D25");
        return all.key;
      }
    };
  }

  // entry.js
  globalThis.sm9lib = sm9_exports;
})();
