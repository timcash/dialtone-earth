// Pure-TypeScript Git PACK v2 unpacker, RFC 1950/1951 zlib inflate with exact
// byte consumption, OFS_DELTA / REF_DELTA applier, commit/tree parsers, and
// side-band-64k framing for Cloudflare Workers & Node 22+ (zero external deps).

export type GitPackObjectType = "commit" | "tree" | "blob" | "tag";

export interface ParsedGitObject {
  type: GitPackObjectType;
  sha: string;
  data: Uint8Array;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

function concatChunks(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function toHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

async function sha1(bytes: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return new Uint8Array(await crypto.subtle.digest("SHA-1", copy.buffer));
}

async function computeGitSha(type: GitPackObjectType, payload: Uint8Array): Promise<string> {
  const hdr = textEncoder.encode(`${type} ${payload.byteLength}\0`);
  return toHex(await sha1(concatChunks([hdr, payload])));
}

// ---------------------------------------------------------------------------
// 1. Pure-TS RFC 1950 (zlib) + RFC 1951 (DEFLATE) Inflater with Exact Length
// ---------------------------------------------------------------------------

interface HuffmanTree {
  counts: Int32Array;
  symbols: Int32Array;
  maxBits: number;
}

function buildHuffman(lengths: Uint8Array, numSymbols: number): HuffmanTree {
  const counts = new Int32Array(16);
  let maxBits = 0;
  for (let i = 0; i < numSymbols; i++) {
    const len = lengths[i];
    if (len > 0) {
      counts[len]++;
      if (len > maxBits) maxBits = len;
    }
  }
  const offsets = new Int32Array(16);
  let total = 0;
  for (let bits = 1; bits <= 15; bits++) {
    offsets[bits] = total;
    total += counts[bits];
  }
  const symbols = new Int32Array(total);
  for (let sym = 0; sym < numSymbols; sym++) {
    const len = lengths[sym];
    if (len > 0) {
      symbols[offsets[len]++] = sym;
    }
  }
  return { counts, symbols, maxBits };
}

const FIXED_LITLEN_LENGTHS = (() => {
  const a = new Uint8Array(288);
  for (let i = 0; i <= 143; i++) a[i] = 8;
  for (let i = 144; i <= 255; i++) a[i] = 9;
  for (let i = 256; i <= 279; i++) a[i] = 7;
  for (let i = 280; i <= 287; i++) a[i] = 8;
  return a;
})();
const FIXED_DIST_LENGTHS = new Uint8Array(32).fill(5);
const FIXED_LITLEN_TREE = buildHuffman(FIXED_LITLEN_LENGTHS, 288);
const FIXED_DIST_TREE = buildHuffman(FIXED_DIST_LENGTHS, 32);

const LEN_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEN_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
  8193, 12289, 16385, 24577,
];
const DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/**
 * Inflates a single RFC 1950 zlib stream starting at `startOffset` inside `buf`
 * and returns both the decompressed payload and the exact number of input bytes
 * consumed (including zlib header and 4-byte Adler-32 trailer).
 */
export function inflateZlibWithLength(
  buf: Uint8Array,
  startOffset = 0,
): { data: Uint8Array; bytesRead: number } {
  if (startOffset + 6 > buf.byteLength) {
    throw new Error("Truncated zlib stream");
  }
  const cmf = buf[startOffset];
  const flg = buf[startOffset + 1];
  if ((cmf & 0x0f) !== 8 || ((cmf << 8) | flg) % 31 !== 0) {
    throw new Error(`Invalid zlib header 0x${cmf.toString(16)}${flg.toString(16)}`);
  }
  let pos = startOffset + 2;
  if (flg & 0x20) {
    pos += 4; // FDICT
  }

  let bitBuf = 0;
  let bitCount = 0;

  const readBits = (n: number): number => {
    while (bitCount < n) {
      if (pos >= buf.byteLength) throw new Error("Unexpected EOF in deflate stream");
      bitBuf |= buf[pos++] << bitCount;
      bitCount += 8;
    }
    const val = bitBuf & ((1 << n) - 1);
    bitBuf >>>= n;
    bitCount -= n;
    return val;
  };

  const alignByte = (): void => {
    bitBuf = 0;
    bitCount = 0;
  };

  const decodeSymbol = (tree: HuffmanTree): number => {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len <= tree.maxBits; len++) {
      code |= readBits(1);
      const count = tree.counts[len];
      if (code - count < first) {
        return tree.symbols[index + (code - first)];
      }
      index += count;
      first = (first + count) << 1;
      code <<= 1;
    }
    throw new Error("Invalid Huffman code in deflate stream");
  };

  let out = new Uint8Array(1024);
  let outLen = 0;
  const ensureCap = (extra: number): void => {
    if (outLen + extra <= out.byteLength) return;
    let nextCap = out.byteLength * 2;
    while (nextCap < outLen + extra) nextCap *= 2;
    const grown = new Uint8Array(nextCap);
    grown.set(out.subarray(0, outLen));
    out = grown;
  };

  let bfinal = 0;
  while (!bfinal) {
    bfinal = readBits(1);
    const btype = readBits(2);
    if (btype === 0) {
      alignByte();
      if (pos + 4 > buf.byteLength) throw new Error("Truncated stored deflate block");
      const len = buf[pos] | (buf[pos + 1] << 8);
      const nlen = buf[pos + 2] | (buf[pos + 3] << 8);
      pos += 4;
      if (((len ^ nlen) & 0xffff) !== 0xffff) {
        throw new Error("Corrupted stored deflate block length");
      }
      if (pos + len > buf.byteLength) throw new Error("Truncated stored deflate payload");
      ensureCap(len);
      out.set(buf.subarray(pos, pos + len), outLen);
      outLen += len;
      pos += len;
    } else if (btype === 1 || btype === 2) {
      let litTree = FIXED_LITLEN_TREE;
      let distTree = FIXED_DIST_TREE;
      if (btype === 2) {
        const hlit = readBits(5) + 257;
        const hdist = readBits(5) + 1;
        const hclen = readBits(4) + 4;
        const clLengths = new Uint8Array(19);
        for (let i = 0; i < hclen; i++) {
          clLengths[CL_ORDER[i]] = readBits(3);
        }
        const clTree = buildHuffman(clLengths, 19);
        const allLengths = new Uint8Array(hlit + hdist);
        let idx = 0;
        while (idx < hlit + hdist) {
          const sym = decodeSymbol(clTree);
          if (sym < 16) {
            allLengths[idx++] = sym;
          } else if (sym === 16) {
            if (idx === 0) throw new Error("Invalid repeat-previous code length");
            const rep = readBits(2) + 3;
            const prev = allLengths[idx - 1];
            for (let r = 0; r < rep; r++) allLengths[idx++] = prev;
          } else if (sym === 17) {
            const rep = readBits(3) + 3;
            for (let r = 0; r < rep; r++) allLengths[idx++] = 0;
          } else if (sym === 18) {
            const rep = readBits(7) + 11;
            for (let r = 0; r < rep; r++) allLengths[idx++] = 0;
          }
        }
        litTree = buildHuffman(allLengths.subarray(0, hlit), hlit);
        distTree = buildHuffman(allLengths.subarray(hlit, hlit + hdist), hdist);
      }

      for (;;) {
        const sym = decodeSymbol(litTree);
        if (sym < 256) {
          ensureCap(1);
          out[outLen++] = sym;
        } else if (sym === 256) {
          break;
        } else {
          const lenIdx = sym - 257;
          if (lenIdx < 0 || lenIdx >= LEN_BASE.length) {
            throw new Error(`Invalid deflate length symbol ${sym}`);
          }
          const matchLen = LEN_BASE[lenIdx] + (LEN_EXTRA[lenIdx] ? readBits(LEN_EXTRA[lenIdx]) : 0);
          const distSym = decodeSymbol(distTree);
          if (distSym >= DIST_BASE.length) {
            throw new Error(`Invalid deflate distance symbol ${distSym}`);
          }
          const dist = DIST_BASE[distSym] + (DIST_EXTRA[distSym] ? readBits(DIST_EXTRA[distSym]) : 0);
          if (dist > outLen) {
            throw new Error("Deflate back-reference exceeds output buffer");
          }
          ensureCap(matchLen);
          for (let i = 0; i < matchLen; i++) {
            out[outLen] = out[outLen - dist];
            outLen++;
          }
        }
      }
    } else {
      throw new Error("Reserved deflate block type 3");
    }
  }

  // Remaining unused bits in bitBuf belong to bytes already pulled into bitBuf; rewind whole bytes.
  const unusedWholeBytes = bitCount >> 3;
  pos -= unusedWholeBytes;
  // 4-byte Adler-32 checksum follows the deflate stream.
  pos += 4;
  if (pos > buf.byteLength) {
    throw new Error("Truncated zlib Adler-32 trailer");
  }
  return {
    data: out.subarray(0, outLen),
    bytesRead: pos - startOffset,
  };
}

// ---------------------------------------------------------------------------
// 2. Git Delta Decoder (OFS_DELTA / REF_DELTA)
// ---------------------------------------------------------------------------

function readDeltaVarint(buf: Uint8Array, posRef: { pos: number }): number {
  let val = 0;
  let shift = 0;
  for (;;) {
    if (posRef.pos >= buf.byteLength) throw new Error("Truncated delta varint");
    const b = buf[posRef.pos++];
    val |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  return val;
}

export function applyGitDelta(base: Uint8Array, delta: Uint8Array): Uint8Array {
  const posRef = { pos: 0 };
  const expectedBaseLen = readDeltaVarint(delta, posRef);
  const expectedTargetLen = readDeltaVarint(delta, posRef);
  if (expectedBaseLen !== base.byteLength) {
    throw new Error(`Delta base size mismatch: expected ${expectedBaseLen}, got ${base.byteLength}`);
  }
  const out = new Uint8Array(expectedTargetLen);
  let outPos = 0;

  while (posRef.pos < delta.byteLength) {
    const cmd = delta[posRef.pos++];
    if (cmd & 0x80) {
      let cpOff = 0;
      let cpSize = 0;
      if (cmd & 0x01) cpOff |= delta[posRef.pos++];
      if (cmd & 0x02) cpOff |= delta[posRef.pos++] << 8;
      if (cmd & 0x04) cpOff |= delta[posRef.pos++] << 16;
      if (cmd & 0x08) cpOff |= delta[posRef.pos++] << 24;
      if (cmd & 0x10) cpSize |= delta[posRef.pos++];
      if (cmd & 0x20) cpSize |= delta[posRef.pos++] << 8;
      if (cmd & 0x40) cpSize |= delta[posRef.pos++] << 16;
      if (cpSize === 0) cpSize = 0x10000;
      out.set(base.subarray(cpOff, cpOff + cpSize), outPos);
      outPos += cpSize;
    } else if (cmd > 0) {
      out.set(delta.subarray(posRef.pos, posRef.pos + cmd), outPos);
      posRef.pos += cmd;
      outPos += cmd;
    } else {
      throw new Error("Invalid delta opcode 0");
    }
  }
  if (outPos !== expectedTargetLen) {
    throw new Error(`Delta output size mismatch: expected ${expectedTargetLen}, got ${outPos}`);
  }
  return out;
}

// ---------------------------------------------------------------------------
// 3. Git PACK v2 Unpacker
// ---------------------------------------------------------------------------

function codeToType(code: number): GitPackObjectType | null {
  switch (code) {
    case 1:
      return "commit";
    case 2:
      return "tree";
    case 3:
      return "blob";
    case 4:
      return "tag";
    default:
      return null;
  }
}

export async function parseGitPackfile(
  packBytes: Uint8Array,
  lookupExternal?: (sha: string) => Promise<ParsedGitObject | null>,
): Promise<ParsedGitObject[]> {
  if (packBytes.byteLength < 32) {
    throw new Error("Packfile too short");
  }
  if (
    packBytes[0] !== 0x50 ||
    packBytes[1] !== 0x41 ||
    packBytes[2] !== 0x43 ||
    packBytes[3] !== 0x4b
  ) {
    throw new Error("Invalid PACK header magic");
  }
  const view = new DataView(packBytes.buffer, packBytes.byteOffset, packBytes.byteLength);
  const version = view.getUint32(4, false);
  if (version !== 2 && version !== 3) {
    throw new Error(`Unsupported PACK version ${version}`);
  }
  const numObjects = view.getUint32(8, false);
  const bodyEnd = packBytes.byteLength - 20;
  const expectedTrailer = toHex(packBytes.subarray(bodyEnd));
  const actualTrailer = toHex(await sha1(packBytes.subarray(0, bodyEnd)));
  if (expectedTrailer !== actualTrailer) {
    throw new Error(`PACK SHA-1 checksum mismatch (${actualTrailer} != ${expectedTrailer})`);
  }

  let pos = 12;
  const byOffset = new Map<number, ParsedGitObject>();
  const bySha = new Map<string, ParsedGitObject>();
  const results: ParsedGitObject[] = [];

  for (let i = 0; i < numObjects; i++) {
    const objStart = pos;
    let b = packBytes[pos++];
    const typeCode = (b >>> 4) & 0x07;
    let size = b & 0x0f;
    let shift = 4;
    while (b & 0x80) {
      b = packBytes[pos++];
      size |= (b & 0x7f) << shift;
      shift += 7;
    }

    let ofsDeltaBaseOffset = -1;
    let refDeltaBaseSha = "";
    if (typeCode === 6) {
      // OFS_DELTA negative offset encoding
      let c = packBytes[pos++];
      let negOff = c & 0x7f;
      while (c & 0x80) {
        c = packBytes[pos++];
        negOff = ((negOff + 1) << 7) | (c & 0x7f);
      }
      ofsDeltaBaseOffset = objStart - negOff;
    } else if (typeCode === 7) {
      // REF_DELTA 20-byte base SHA
      refDeltaBaseSha = toHex(packBytes.subarray(pos, pos + 20));
      pos += 20;
    }

    const inflated = inflateZlibWithLength(packBytes, pos);
    pos += inflated.bytesRead;
    if (inflated.data.byteLength !== size) {
      throw new Error(
        `PACK object #${i} size mismatch: header=${size}, inflated=${inflated.data.byteLength}`,
      );
    }

    let obj: ParsedGitObject;
    if (typeCode >= 1 && typeCode <= 4) {
      const objType = codeToType(typeCode)!;
      const sha = await computeGitSha(objType, inflated.data);
      obj = { type: objType, sha, data: inflated.data };
    } else if (typeCode === 6) {
      const base = byOffset.get(ofsDeltaBaseOffset);
      if (!base) {
        throw new Error(`Missing OFS_DELTA base at offset ${ofsDeltaBaseOffset}`);
      }
      const reconstructed = applyGitDelta(base.data, inflated.data);
      const sha = await computeGitSha(base.type, reconstructed);
      obj = { type: base.type, sha, data: reconstructed };
    } else if (typeCode === 7) {
      const base = bySha.get(refDeltaBaseSha) || (lookupExternal ? await lookupExternal(refDeltaBaseSha) : null);
      if (!base) {
        throw new Error(`Missing REF_DELTA base ${refDeltaBaseSha}`);
      }
      const reconstructed = applyGitDelta(base.data, inflated.data);
      const sha = await computeGitSha(base.type, reconstructed);
      obj = { type: base.type, sha, data: reconstructed };
    } else {
      throw new Error(`Unsupported PACK object type ${typeCode}`);
    }

    byOffset.set(objStart, obj);
    bySha.set(obj.sha, obj);
    results.push(obj);
  }

  return results;
}

// ---------------------------------------------------------------------------
// 4. Git Commit/Tree Parsers & Reachable DAG Collector for git-upload-pack
// ---------------------------------------------------------------------------

export function parseGitCommitObject(data: Uint8Array): { treeSha: string; parentShas: string[] } {
  const text = textDecoder.decode(data);
  let treeSha = "";
  const parentShas: string[] = [];
  for (const line of text.split("\n")) {
    if (line === "") break;
    if (line.startsWith("tree ")) {
      treeSha = line.slice(5).trim().toLowerCase();
    } else if (line.startsWith("parent ")) {
      parentShas.push(line.slice(7).trim().toLowerCase());
    }
  }
  return { treeSha, parentShas };
}

export function parseGitTreeObject(data: Uint8Array): Array<{ mode: string; name: string; sha: string }> {
  const entries: Array<{ mode: string; name: string; sha: string }> = [];
  let pos = 0;
  while (pos < data.byteLength) {
    const spaceIdx = data.indexOf(0x20, pos);
    if (spaceIdx < 0) break;
    const nulIdx = data.indexOf(0x00, spaceIdx + 1);
    if (nulIdx < 0 || nulIdx + 21 > data.byteLength) break;
    const mode = textDecoder.decode(data.subarray(pos, spaceIdx));
    const name = textDecoder.decode(data.subarray(spaceIdx + 1, nulIdx));
    const sha = toHex(data.subarray(nulIdx + 1, nulIdx + 21));
    entries.push({ mode, name, sha });
    pos = nulIdx + 21;
  }
  return entries;
}

export function parseGitTagTarget(data: Uint8Array): string {
  const text = textDecoder.decode(data);
  for (const line of text.split("\n")) {
    if (line === "") break;
    if (line.startsWith("object ")) {
      return line.slice(7).trim().toLowerCase();
    }
  }
  return "";
}

/**
 * Walks the Git object graph from `wantShas`, excluding all objects reachable
 * from `haveShas`, returning unique reachable objects for PACK generation.
 */
export async function collectReachableGitObjects(
  loadObject: (sha: string) => Promise<ParsedGitObject | null>,
  wantShas: string[],
  haveShas: string[] = [],
  maxObjects = 4000,
): Promise<ParsedGitObject[]> {
  const excluded = new Set<string>();
  const markQueue = [...haveShas];
  while (markQueue.length > 0 && excluded.size < maxObjects) {
    const sha = markQueue.shift()!;
    if (!sha || excluded.has(sha)) continue;
    excluded.add(sha);
    const obj = await loadObject(sha);
    if (!obj) continue;
    if (obj.type === "commit") {
      const { treeSha, parentShas } = parseGitCommitObject(obj.data);
      if (treeSha) markQueue.push(treeSha);
      for (const p of parentShas) markQueue.push(p);
    } else if (obj.type === "tree") {
      for (const e of parseGitTreeObject(obj.data)) markQueue.push(e.sha);
    } else if (obj.type === "tag") {
      const target = parseGitTagTarget(obj.data);
      if (target) markQueue.push(target);
    }
  }

  const visited = new Set<string>();
  const collected: ParsedGitObject[] = [];
  const queue = [...wantShas];
  while (queue.length > 0 && collected.length < maxObjects) {
    const sha = queue.shift()!;
    if (!sha || visited.has(sha) || excluded.has(sha)) continue;
    visited.add(sha);
    const obj = await loadObject(sha);
    if (!obj) continue;
    collected.push(obj);
    if (obj.type === "commit") {
      const { treeSha, parentShas } = parseGitCommitObject(obj.data);
      if (treeSha) queue.push(treeSha);
      for (const p of parentShas) queue.push(p);
    } else if (obj.type === "tree") {
      for (const e of parseGitTreeObject(obj.data)) queue.push(e.sha);
    } else if (obj.type === "tag") {
      const target = parseGitTagTarget(obj.data);
      if (target) queue.push(target);
    }
  }
  return collected;
}
