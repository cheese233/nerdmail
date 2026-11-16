// WASI preview1 shim for the nmcore/nmkem command modules.
//
// The modules are WASI preview1 *commands* (a `_start` export), produced by
// wasm_of_ocaml's `--enable wasi` backend.  One WebAssembly.Instance is created
// per call and thrown away; there is no persistent instance and no filesystem
// (see docs/WASI.md §5).  The import list implemented here is exactly the one
// scripts/check-seal-only.sh measures on the artifact:
//
//   wasi_snapshot_preview1.fd_write / fd_read / fd_seek / proc_exit /
//   random_get / args_get / args_sizes_get / environ_get /
//   environ_sizes_get
//
// `random_get` is backed by crypto.getRandomValues, so the ABI's SHAKE-256
// DRBG is seeded from the Worker's CSPRNG.  stdout is captured into memory and
// returned to the caller; stderr is merged into a separate buffer.

const WASI = "wasi_snapshot_preview1";

const EXIT = Symbol("wasi-exit");
const encoder = new TextEncoder();

function head(major, n) {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 256) return Uint8Array.of((major << 5) | 24, n);
  if (n < 65536) return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
  return Uint8Array.of(
    (major << 5) | 26,
    (n >>> 24) & 0xff,
    (n >>> 16) & 0xff,
    (n >>> 8) & 0xff,
    n & 0xff,
  );
}

function concat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Deterministic CBOR request of the command protocol: {op, args:[bstr…]}. */
export function encodeInvoke(op, args) {
  const opBytes = encoder.encode(op);
  const items = [head(4, args.length)];
  for (const a of args) items.push(head(2, a.length), a);
  const argsBytes = concat(items);
  const argsKey = encoder.encode("args");
  const opKey = encoder.encode("op");
  // Canonical map order: the encoded key "op" (0x62…) sorts before "args"
  // (0x64…), so the entries are written op-first.
  return concat([
    head(5, 2),
    head(3, opKey.length),
    opKey,
    head(3, opBytes.length),
    opBytes,
    head(3, argsKey.length),
    argsKey,
    argsBytes,
  ]);
}

/** Minimal deterministic-CBOR decoder for the command response. */
export function decodeCbor(bytes, offset = 0) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = offset;
  const byte = () => dv.getUint8(pos++);
  const head = () => {
    const ib = byte();
    const major = ib >> 5;
    const ai = ib & 31;
    if (ai < 24) return [major, ai];
    if (ai === 24) return [major, byte()];
    if (ai === 25) {
      const v = (byte() << 8) | byte();
      return [major, v];
    }
    if (ai === 26) {
      const v = ((byte() << 24) | (byte() << 16) | (byte() << 8) | byte()) >>> 0;
      return [major, v];
    }
    throw new Error("cbor: unsupported additional info " + ai);
  };
  const value = () => {
    const [major, n] = head();
    if (major === 0) return n;
    if (major === 2) {
      const out = bytes.slice(pos, pos + n);
      pos += n;
      return out;
    }
    if (major === 3) {
      const out = new TextDecoder().decode(bytes.subarray(pos, pos + n));
      pos += n;
      return out;
    }
    if (major === 4) {
      const out = [];
      for (let i = 0; i < n; i++) out.push(value());
      return out;
    }
    if (major === 5) {
      const out = {};
      for (let i = 0; i < n; i++) {
        const k = value();
        out[k] = value();
      }
      return out;
    }
    if (major === 7) {
      if (n === 20) return false;
      if (n === 21) return true;
      if (n === 22) return null;
    }
    throw new Error("cbor: unsupported major " + major);
  };
  const v = value();
  return { value: v, offset: pos };
}

export function decodeResult(bytes) {
  const { value } = decodeCbor(bytes);
  return value;
}

function bytesFromHex(hex) {
  if (hex.length % 2 !== 0) throw new Error("odd hex length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

/**
 * Instantiate the command module once and run it with argv/stdin.
 * Returns { exitCode, stdout (Uint8Array), stdoutText, stderrText }.
 */
export function runCommand(module, argv, stdin = new Uint8Array(0)) {
  let instance = null;
  const stdout = [];
  const stderr = [];
  let exitCode = 0;
  const view = () => new DataView(instance.exports.memory.buffer);
  const mem = () => new Uint8Array(instance.exports.memory.buffer);

  const writev = (fd, iovs, iovsLen, nwritten) => {
    const dv = view();
    const m = mem();
    let written = 0;
    for (let i = 0; i < iovsLen; i++) {
      const ptr = dv.getUint32(iovs + 8 * i, true);
      const len = dv.getUint32(iovs + 8 * i + 4, true);
      const chunk = m.subarray(ptr, ptr + len);
      (fd === 2 ? stderr : stdout).push(chunk.slice());
      written += len;
    }
    dv.setUint32(nwritten, written, true);
    return 0;
  };

  const imports = {
    [WASI]: {
      args_sizes_get(argcPtr, bufSizePtr) {
        const dv = view();
        dv.setUint32(argcPtr, argv.length, true);
        let size = 0;
        for (const a of argv) size += encoder.encode(a).length + 1;
        dv.setUint32(bufSizePtr, size, true);
        return 0;
      },
      args_get(argvPtr, bufPtr) {
        const dv = view();
        const m = mem();
        let p = bufPtr;
        for (let i = 0; i < argv.length; i++) {
          dv.setUint32(argvPtr + 4 * i, p, true);
          const b = encoder.encode(argv[i]);
          m.set(b, p);
          p += b.length;
          m[p++] = 0;
        }
        return 0;
      },
      environ_sizes_get(countPtr, bufSizePtr) {
        const dv = view();
        dv.setUint32(countPtr, 0, true);
        dv.setUint32(bufSizePtr, 0, true);
        return 0;
      },
      environ_get() {
        return 0;
      },
      fd_write: writev,
      fd_read(fd, iovs, iovsLen, nread) {
        const dv = view();
        const m = mem();
        let consumed = 0;
        for (let i = 0; i < iovsLen && consumed < stdin.length; i++) {
          const ptr = dv.getUint32(iovs + 8 * i, true);
          const len = dv.getUint32(iovs + 8 * i + 4, true);
          const take = Math.min(len, stdin.length - consumed);
          m.set(stdin.subarray(consumed, consumed + take), ptr);
          consumed += take;
        }
        dv.setUint32(nread, consumed, true);
        return 0;
      },
      fd_seek(fd, offset, whence, newoffset) {
        // Non-seekable stdout/stdin: report 0 bytes and success; the runtime's
        // buffered channels only probe this for regular files.
        view().setBigUint64(newoffset, 0n, true);
        return 0;
      },
      fd_close() {
        return 0;
      },
      fd_fdstat_get(fd, ptr) {
        const dv = view();
        // filetype 2 = character_device, no flags.
        dv.setUint8(ptr, 2);
        dv.setUint16(ptr + 2, 0, true);
        dv.setBigUint64(ptr + 8, 0n, true);
        dv.setBigUint64(ptr + 16, 0n, true);
        return 0;
      },
      clock_time_get(id, precision, ptr) {
        view().setBigUint64(ptr, BigInt(Date.now()) * 1000000n, true);
        return 0;
      },
      random_get(ptr, len) {
        const m = mem();
        for (let off = 0; off < len; off += 65536) {
          const n = Math.min(65536, len - off);
          crypto.getRandomValues(m.subarray(ptr + off, ptr + off + n));
        }
        return 0;
      },
      proc_exit(code) {
        exitCode = code;
        throw { [EXIT]: true, code };
      },
    },
  };

  instance = new WebAssembly.Instance(module, imports);
  try {
    instance.exports._start();
  } catch (e) {
    if (e && e[EXIT]) {
      exitCode = e.code;
    } else {
      throw e;
    }
  }
  const out = concat(stdout);
  const err = concat(stderr);
  return {
    exitCode,
    stdout: out,
    stderr: err,
    stdoutText: new TextDecoder().decode(out),
    stderrText: new TextDecoder().decode(err),
  };
}

export { bytesFromHex };