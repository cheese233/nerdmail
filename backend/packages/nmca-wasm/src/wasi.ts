import { concatBytes, utf8Decode, utf8Encode } from "@nerdmail/nmproto";

const WASI = "wasi_snapshot_preview1";
const EXIT_SIGNAL = Symbol("wasi-exit");

export interface WasiRunResult {
  readonly exitCode: number;
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
  readonly stdoutText: string;
  readonly stderrText: string;
}

/**
 * Stateless WASI preview1 command runner for nmcore.wasm (WASI.md §3, §5).
 * Creates one fresh WebAssembly.Instance per invocation, implements the exact
 * 10 allow-listed imports, zeroizes linear memory on exit, and discards the instance.
 */
export function runWasiCommand(
  module: WebAssembly.Module,
  argv: readonly string[],
  stdin: Uint8Array = new Uint8Array(0),
): WasiRunResult {
  let instance: WebAssembly.Instance | null = null;
  const stdoutChunks: Uint8Array[] = [];
  const stderrChunks: Uint8Array[] = [];
  let exitCode = 0;

  const memory = (): WebAssembly.Memory => instance!.exports.memory as WebAssembly.Memory;
  const view = (): DataView => new DataView(memory().buffer);
  const mem = (): Uint8Array => new Uint8Array(memory().buffer);

  const writev = (fd: number, iovs: number, iovsLen: number, nwrittenPtr: number): number => {
    const dv = view();
    const m = mem();
    let written = 0;
    for (let i = 0; i < iovsLen; i++) {
      const ptr = dv.getUint32(iovs + 8 * i, true);
      const len = dv.getUint32(iovs + 8 * i + 4, true);
      const chunk = m.subarray(ptr, ptr + len).slice();
      (fd === 2 ? stderrChunks : stdoutChunks).push(chunk);
      written += len;
    }
    dv.setUint32(nwrittenPtr, written, true);
    return 0;
  };

  let stdinOffset = 0;

  const imports: WebAssembly.Imports = {
    [WASI]: {
      args_sizes_get(argcPtr: number, bufSizePtr: number): number {
        const dv = view();
        dv.setUint32(argcPtr, argv.length, true);
        let size = 0;
        for (const a of argv) size += utf8Encode(a).length + 1;
        dv.setUint32(bufSizePtr, size, true);
        return 0;
      },
      args_get(argvPtr: number, bufPtr: number): number {
        const dv = view();
        const m = mem();
        let p = bufPtr;
        for (let i = 0; i < argv.length; i++) {
          dv.setUint32(argvPtr + 4 * i, p, true);
          const encoded = utf8Encode(argv[i]!);
          m.set(encoded, p);
          p += encoded.length;
          m[p++] = 0;
        }
        return 0;
      },
      environ_sizes_get(countPtr: number, bufSizePtr: number): number {
        const dv = view();
        dv.setUint32(countPtr, 0, true);
        dv.setUint32(bufSizePtr, 0, true);
        return 0;
      },
      environ_get(): number {
        return 0;
      },
      fd_write: writev,
      fd_read(_fd: number, iovs: number, iovsLen: number, nreadPtr: number): number {
        const dv = view();
        const m = mem();
        let consumed = 0;
        for (let i = 0; i < iovsLen && stdinOffset < stdin.length; i++) {
          const ptr = dv.getUint32(iovs + 8 * i, true);
          const len = dv.getUint32(iovs + 8 * i + 4, true);
          const take = Math.min(len, stdin.length - stdinOffset);
          m.set(stdin.subarray(stdinOffset, stdinOffset + take), ptr);
          stdinOffset += take;
          consumed += take;
        }
        dv.setUint32(nreadPtr, consumed, true);
        return 0;
      },
      fd_seek(_fd: number, _offset: bigint, _whence: number, newoffsetPtr: number): number {
        view().setBigUint64(newoffsetPtr, 0n, true);
        return 0;
      },
      fd_close(): number {
        return 0;
      },
      fd_fdstat_get(_fd: number, ptr: number): number {
        const dv = view();
        dv.setUint8(ptr, 2);
        dv.setUint16(ptr + 2, 0, true);
        dv.setBigUint64(ptr + 8, 0n, true);
        dv.setBigUint64(ptr + 16, 0n, true);
        return 0;
      },
      clock_time_get(_id: number, _precision: bigint, ptr: number): number {
        view().setBigUint64(ptr, BigInt(Date.now()) * 1_000_000n, true);
        return 0;
      },
      random_get(ptr: number, len: number): number {
        const m = mem();
        for (let off = 0; off < len; off += 65536) {
          const n = Math.min(65536, len - off);
          globalThis.crypto.getRandomValues(m.subarray(ptr + off, ptr + off + n));
        }
        return 0;
      },
      proc_exit(code: number): never {
        exitCode = code;
        throw { [EXIT_SIGNAL]: true, code };
      },
    },
  };

  instance = new WebAssembly.Instance(module, imports);
  try {
    (instance.exports._start as () => void)();
  } catch (err: unknown) {
    if (typeof err === "object" && err !== null && EXIT_SIGNAL in err) {
      exitCode = (err as unknown as { code: number }).code;
    } else {
      throw err;
    }
  } finally {
    // §17: best-effort linear memory zeroization on request completion
    try {
      mem().fill(0);
    } catch {
      // ignore if memory is detached
    }
  }

  const stdout = concatBytes(stdoutChunks);
  const stderr = concatBytes(stderrChunks);
  return {
    exitCode,
    stdout,
    stderr,
    stdoutText: utf8Decode(stdout),
    stderrText: utf8Decode(stderr),
  };
}
