/**
 * pow-rs v2 client solver:
 *  - Primary: ultra-fast ~23 KB Rust WebAssembly midstate SHA-256 solver (`pow_wasm.wasm`)
 *  - Fallback: optimized pure-JS WebCrypto solver (checks raw bytes instead of hex-encoding every iteration)
 */

let wasmInstancePromise = null;

export async function loadWasmSolver(wasmUrl = '/static/pow_wasm.wasm') {
  if (!wasmInstancePromise) {
    wasmInstancePromise = (async () => {
      const resp = await fetch(wasmUrl);
      if (!resp.ok) {
        throw new Error(`Failed to fetch WASM solver: HTTP ${resp.status}`);
      }
      const bytes = await resp.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      return instance.exports;
    })();
  }
  return wasmInstancePromise;
}

/**
 * Solves a v2 challenge using the compiled Rust WASM SHA-256 midstate solver.
 * Runs in chunks of `chunkSize` iterations so the browser UI stays responsive.
 */
export async function solveChallengeWasm(
  data,
  difficultyBits,
  { wasmUrl = '/static/pow_wasm.wasm', chunkSize = 200_000, onProgress } = {},
) {
  const exports = await loadWasmSolver(wasmUrl);
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const dataBytes = encoder.encode(data);

  const mem = new Uint8Array(exports.memory.buffer);
  const dataPtr = exports.get_data_ptr();
  mem.set(dataBytes, dataPtr);

  let start = 0;
  const startedAt = performance.now();

  while (true) {
    const startLo = start >>> 0;
    const startHi = Math.floor(start / 0x100000000) >>> 0;
    const status = exports.solve_chunk(
      dataBytes.length,
      difficultyBits,
      startLo,
      startHi,
      chunkSize,
    );

    if (status === 1) {
      const view = new Uint8Array(exports.memory.buffer);
      const resPtr = exports.get_result_ptr();
      const valLen = exports.get_value_len();
      const hash = decoder.decode(view.subarray(resPtr, resPtr + 64));
      const value = decoder.decode(view.subarray(resPtr + 64, resPtr + 64 + valLen));
      return {
        data,
        value,
        hash,
        iterations: Number(value) + 1,
        elapsedMs: performance.now() - startedAt,
        engine: 'wasm-midstate',
      };
    }
    if (status < 0) {
      throw new Error(`WASM solver returned error code ${status}`);
    }

    start += chunkSize;
    if (onProgress) {
      onProgress(start, performance.now() - startedAt);
    }
    // Yield to browser event loop between chunks
    await new Promise((r) => setTimeout(r, 0));
  }
}

function hasLeadingZeroBits(bytes, bits) {
  const fullBytes = bits >>> 3;
  const remBits = bits & 7;
  for (let i = 0; i < fullBytes; i++) {
    if (bytes[i] !== 0) return false;
  }
  if (remBits === 0) return true;
  const mask = (0xff << (8 - remBits)) & 0xff;
  return (bytes[fullBytes] & mask) === 0;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Pure-JS WebCrypto fallback solver (optimized to check raw digest bytes before hex encoding).
 */
export async function solveChallengeJs(data, difficultyBits, { onProgress } = {}) {
  const encoder = new TextEncoder();
  const startedAt = performance.now();
  let i = 0;

  while (true) {
    const digest = await crypto.subtle.digest('SHA-256', encoder.encode(data + i));
    const bytes = new Uint8Array(digest);
    if (hasLeadingZeroBits(bytes, difficultyBits)) {
      return {
        data,
        value: String(i),
        hash: bytesToHex(bytes),
        iterations: i + 1,
        elapsedMs: performance.now() - startedAt,
        engine: 'js-webcrypto',
      };
    }
    i++;
    if (onProgress && (i & 0x3fff) === 0) {
      onProgress(i, performance.now() - startedAt);
    }
  }
}

/**
 * Auto solver: uses WASM midstate solver when available, seamlessly falling back to WebCrypto JS.
 */
export async function solveChallenge(data, difficultyBits, options = {}) {
  try {
    return await solveChallengeWasm(data, difficultyBits, options);
  } catch (_err) {
    return await solveChallengeJs(data, difficultyBits, options);
  }
}
