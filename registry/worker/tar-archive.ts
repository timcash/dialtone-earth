/**
 * Zero-dependency POSIX / ustar / PAX / GNU-LongName .tar.gz reader for
 * Cloudflare Workers and Node 22+ using Web Streams DecompressionStream("gzip").
 *
 * Used by registry.ts so GET /api/code/<repo>/tree and GET /api/code/<repo>/file/<path>
 * read directly from the canonical <branch>.tar.gz archive uploaded by `dialtone-earth code push`,
 * eliminating stale overlay drift.
 */

const textDecoder = new TextDecoder("utf-8");

export async function gunzipBytes(input: ArrayBuffer | Uint8Array): Promise<Uint8Array> {
  const src = input instanceof Uint8Array ? input : new Uint8Array(input);
  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  const writePromise = writer
    .write(src as unknown as BufferSource)
    .then(() => writer.close());
  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
    await writePromise;
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function readTarString(buf: Uint8Array, start: number, len: number): string {
  let end = start;
  const max = Math.min(buf.length, start + len);
  while (end < max && buf[end] !== 0) end++;
  return textDecoder.decode(buf.subarray(start, end));
}

function readTarOctal(buf: Uint8Array, start: number, len: number): number {
  // Handle GNU base-256 (binary) size encoding if high bit is set
  if (len > 0 && (buf[start] & 0x80) !== 0) {
    let val = 0;
    for (let i = 1; i < len; i++) {
      val = val * 256 + buf[start + i];
    }
    return val;
  }
  const raw = readTarString(buf, start, len).trim();
  if (!raw) return 0;
  const parsed = Number.parseInt(raw, 8);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

function isZeroBlock(buf: Uint8Array, offset: number): boolean {
  const end = Math.min(buf.length, offset + 512);
  for (let i = offset; i < end; i++) {
    if (buf[i] !== 0) return false;
  }
  return true;
}

function parsePaxHeaders(payload: Uint8Array): Record<string, string> {
  const text = textDecoder.decode(payload);
  const out: Record<string, string> = {};
  let pos = 0;
  while (pos < text.length) {
    const sp = text.indexOf(" ", pos);
    if (sp === -1) break;
    const recLen = Number.parseInt(text.slice(pos, sp), 10);
    if (!Number.isFinite(recLen) || recLen <= 0) break;
    const record = text.slice(sp + 1, pos + recLen);
    const eq = record.indexOf("=");
    if (eq > 0) {
      const key = record.slice(0, eq);
      const val = record.slice(eq + 1).replace(/\n$/, "");
      out[key] = val;
    }
    pos += recLen;
  }
  return out;
}

function normalizeArchivePath(raw: string, rootPrefix?: string): string | null {
  let p = raw.replace(/\\/g, "/").trim();
  while (p.startsWith("./")) p = p.slice(2);
  if (p.startsWith("/")) return null;
  if (rootPrefix) {
    const pref = rootPrefix.endsWith("/") ? rootPrefix : `${rootPrefix}/`;
    if (p.startsWith(pref)) {
      p = p.slice(pref.length);
    }
  }
  if (!p || p.endsWith("/")) return null;
  const segs = p.split("/");
  for (const s of segs) {
    if (!s || s === "." || s === "..") return null;
  }
  return segs.join("/");
}

/**
 * Parses a .tar.gz archive into a Map of relative path -> file bytes.
 * Automatically strips a common `<repo>/` top-level prefix (as produced by `git archive --prefix=<repo>/`).
 */
export async function parseTarGzArchive(
  gzInput: ArrayBuffer | Uint8Array,
  expectedRepoPrefix?: string,
): Promise<Map<string, Uint8Array>> {
  const tar = await gunzipBytes(gzInput);
  const rawEntries: Array<{ rawPath: string; data: Uint8Array }> = [];

  let offset = 0;
  let pendingPaxPath = "";
  let pendingGnuLongName = "";

  while (offset + 512 <= tar.length) {
    if (isZeroBlock(tar, offset)) {
      break;
    }
    const nameField = readTarString(tar, offset, 100);
    const size = readTarOctal(tar, offset + 124, 12);
    const typeFlagByte = tar[offset + 156];
    const typeFlag = typeFlagByte === 0 ? "0" : String.fromCharCode(typeFlagByte);
    const prefixField = readTarString(tar, offset + 345, 155);

    const dataStart = offset + 512;
    const dataEnd = Math.min(tar.length, dataStart + size);
    const paddedSize = Math.ceil(size / 512) * 512;
    offset = dataStart + paddedSize;

    if (typeFlag === "x") {
      // PAX extended header for the next entry
      const pax = parsePaxHeaders(tar.subarray(dataStart, dataEnd));
      if (pax.path) pendingPaxPath = pax.path;
      continue;
    }
    if (typeFlag === "g") {
      // PAX global header (e.g. git archive commit comment) — skip
      continue;
    }
    if (typeFlag === "L") {
      // GNU LongName for the next entry
      pendingGnuLongName = readTarString(tar, dataStart, dataEnd - dataStart);
      continue;
    }

    const fullPath =
      pendingPaxPath ||
      pendingGnuLongName ||
      (prefixField ? `${prefixField}/${nameField}` : nameField);
    pendingPaxPath = "";
    pendingGnuLongName = "";

    // Regular file only ('0' or NUL)
    if (typeFlag === "0") {
      rawEntries.push({
        rawPath: fullPath,
        data: tar.slice(dataStart, dataEnd),
      });
    }
  }

  // Detect common top-level directory prefix (e.g. "<repo>/" or "<repo>-main/")
  let stripPrefix = expectedRepoPrefix ? `${expectedRepoPrefix}/` : "";
  if (rawEntries.length > 0) {
    const firstSlash = rawEntries[0].rawPath.indexOf("/");
    if (firstSlash > 0) {
      const candidate = rawEntries[0].rawPath.slice(0, firstSlash + 1);
      if (rawEntries.every((e) => e.rawPath.startsWith(candidate))) {
        stripPrefix = candidate;
      }
    }
  }

  const files = new Map<string, Uint8Array>();
  for (const entry of rawEntries) {
    const norm = normalizeArchivePath(entry.rawPath, stripPrefix);
    if (norm) {
      files.set(norm, entry.data);
    }
  }
  return files;
}
