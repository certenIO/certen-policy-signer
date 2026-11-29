/**
 * EWA-F175: a receipt log that a PRE-SEQUENCE binary (certen-policy-signer@1ea95e9, tcl/signer:p11) rewrote is refused at load, exactly as before; it is
 * recovered ONLY by the explicit offline `store-repair`, which keeps the original bytes as an evidence copy, keeps every surviving receipt unchanged,
 * marks every foreign row, names every lost seq, and writes a repair record the loader verifies against that evidence. Every other shape is refused by
 * name. And a v2 store makes every pre-v2 binary refuse to start, so the destruction cannot happen again. FICTIONAL rows, temp directories.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FileStore } from '../src/store/store.js';
import { deriveRepairedLog, repairStoreFile, RECEIPTS_MOVED, sha256Hex, STORE_FORMAT, StoreRepairRefused } from '../src/store/receipt-repair.js';
import { parseArgs } from '../src/cli.js';
import type { Receipt } from '../src/types.js';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const tmp = (): string => { const d = mkdtempSync(join(tmpdir(), 'ewa-f175-')); dirs.push(d); return d; };
const H = (s: string): string => sha256Hex(s);
const P11 = 'certen-policy-signer@1ea95e95306b268d0e334ba7489c716ff7a44498';
const SHAPE = (JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', 'ewa-f175-bank-compliance-receipt-shape.json'), 'utf8')) as { seqs: Array<number | null> }).seqs;

/** a FICTIONAL store file whose receipt log has exactly the live shape: the same seq (or none) at every position */
function liveShapeFile(): { path: string; rows: Receipt[] } {
  const rows: Receipt[] = SHAPE.map((seq, i) => (seq === null ? { txHash: H(`foreign-${i}`), reason: `FICTIONAL p11 receipt ${i}` } : { txHash: H(`row-${seq}`), reason: `FICTIONAL receipt ${seq}`, seq, recordedAt: 1_795_900_000_000 + seq }));
  const path = join(tmp(), 'state.json');
  writeFileSync(path, JSON.stringify({ requests: [], receipts: rows, policyRequests: [], policyRequestKeys: [], intake: { prepares: [], proposals: [], submissions: [] } }));
  return { path, rows };
}

const code = (fn: () => unknown): string => { try { fn(); return 'no error'; } catch (e) { return e instanceof StoreRepairRefused ? e.reason : String((e as Error).message); } };

describe('EWA-F175 acceptance: the live bank-compliance shape (99 sequenced, 12 unsequenced, 10 seqs lost)', () => {
  it('is refused at load as an edited trail (unchanged), and store-repair recovers it explicitly and verifiably', async () => {
    const { path, rows } = liveShapeFile();
    expect(SHAPE.length).toBe(111);
    expect(() => new FileStore(path)).toThrow(/receipts with and without a sequence number/);
    const original = readFileSync(path);
    const { evidence, repair } = repairStoreFile(path, P11, () => new Date('2026-11-29T18:30:00Z'));
    // the evidence copy is the original, byte for byte, beside the store
    expect(evidence).toBe(join(path, '..', `state.json.evidence-${sha256Hex(original).slice(0, 16)}`));
    expect(readFileSync(evidence).equals(original)).toBe(true);
    expect(repair).toMatchObject({ kind: 'receipt-log-repair/v1', foreignWriter: P11, evidence: { sha256: sha256Hex(original) }, counts: { rows: 111, sequenced: 99, foreign: 12, lost: 10 }, lostSeqs: [1, 60, 62, 64, 74, 79, 80, 85, 97, 98], foreignSeqs: { from: 110, to: 121 }, lastRepairedSeq: 121 });
    expect(repair.foreignFilePositions).toEqual(SHAPE.flatMap((s, i) => (s === null ? [i] : [])));
    // the repaired store loads; every surviving receipt is unchanged at its own seq; every foreign row is kept and marked
    const s = new FileStore(path);
    for (const r of rows.filter((x) => x.seq !== undefined)) expect(await s.getReceipt(r.txHash)).toEqual(r);
    const f = await s.getReceipt(H('foreign-108'));
    expect(f).toMatchObject({ reason: 'FICTIONAL p11 receipt 108', seq: 110 + repair.foreignFilePositions.indexOf(108), repairedFrom: { unsequenced: true, filePosition: 108, writer: P11 } });
    // the log goes on after the repair, and the repair record and the evidence travel with every write
    await s.saveReceipt({ txHash: H('after'), reason: 'FICTIONAL after the repair' });
    expect((await s.getReceipt(H('after')))?.seq).toBe(122);
    const disk = JSON.parse(readFileSync(path, 'utf8'));
    expect(disk.format).toBe(STORE_FORMAT);
    expect(disk.repair).toEqual(repair);
    expect(disk.receipts).toEqual(RECEIPTS_MOVED);
    const again = new FileStore(path);
    expect((await again.getReceipt(H('after')))?.seq).toBe(122);
    expect(readFileSync(evidence).equals(original)).toBe(true);
  });

  it('the shape is what the pre-sequence store does to a sequenced log: one receipt per key (first position, last value), then its own rows appended', () => {
    // a FICTIONAL sequenced log in which some keys carry two receipts (an expiry after a vote, a retry), as the append-only store writes them
    const log: Receipt[] = [];
    const keys = ['k1', 'k2', 'k3', 'k2', 'k4', 'k3', 'k5'];
    keys.forEach((k, i) => log.push({ txHash: H(k), reason: `r${i + 1}`, seq: i + 1 }));
    // certen-policy-signer@1ea95e9 src/store/store.ts:155 (load) and :88 (saveReceipt), :169 (persist)
    const p11 = new Map<string, Receipt>();
    for (const r of log) p11.set(r.recordId ?? r.txHash, r);
    p11.set(H('k3'), { txHash: H('k3'), reason: 'p11 expired' });
    p11.set(H('k9'), { txHash: H('k9'), reason: 'p11 vote' });
    const written = [...p11.values()];
    expect(written.map((r) => r.seq ?? null)).toEqual([1, 4, null, 5, 7, null]);
    expect(() => new FileStore((() => { const f = join(tmp(), 's.json'); writeFileSync(f, JSON.stringify({ requests: [], receipts: written })); return f; })())).toThrow(/with and without/);
    // the repair names exactly the destroyed receipts: seq 2 (k2 r2, collapsed), 3 and 6 (k3, overwritten by the p11 row)
    expect(deriveRepairedLog(written, P11).facts.lostSeqs).toEqual([2, 3, 6]);
  });
});

describe('EWA-F175 adversarial: every other shape is refused by name', () => {
  const write = (o: unknown): string => { const f = join(tmp(), 'state.json'); writeFileSync(f, JSON.stringify(o)); return f; };
  const repaired = (): { path: string; disk: any } => {
    const { path } = liveShapeFile();
    repairStoreFile(path, P11);
    return { path, disk: JSON.parse(readFileSync(path, 'utf8')) };
  };

  it('store-repair refuses: a duplicate seq, a malformed seq, nothing unsequenced, nothing sequenced, a v2 file, no writer named, an evidence file that is not the store', () => {
    expect(code(() => repairStoreFile(write({ receipts: [{ txHash: H('a'), seq: 1 }, { txHash: H('b'), seq: 1 }, { txHash: H('c') }] }), P11))).toBe('receipt_seq_duplicate');
    expect(code(() => repairStoreFile(write({ receipts: [{ txHash: H('a'), seq: '1' }, { txHash: H('c') }] }), P11))).toBe('receipt_seq_malformed');
    expect(code(() => repairStoreFile(write({ receipts: [{ txHash: H('a'), seq: 0 }, { txHash: H('c') }] }), P11))).toBe('receipt_seq_malformed');
    expect(code(() => repairStoreFile(write({ receipts: [{ txHash: H('a'), seq: 1 }] }), P11))).toBe('repair_not_needed');
    expect(code(() => repairStoreFile(write({ receipts: [{ txHash: H('a') }] }), P11))).toBe('repair_not_needed');
    expect(code(() => repairStoreFile(repaired().path, P11))).toBe('repair_not_needed');
    expect(code(() => repairStoreFile(liveShapeFile().path, ''))).toBe('foreign_writer_missing');
    const { path } = liveShapeFile();
    writeFileSync(join(path, '..', `state.json.evidence-${sha256Hex(readFileSync(path)).slice(0, 16)}`), 'not the store');
    expect(code(() => repairStoreFile(path, P11))).toBe('evidence_conflict');
  });

  it('the loader refuses a repaired log whose evidence is missing or altered, whose record or rows were edited, or that was shortened', () => {
    const variants: Array<[string, (d: any, path: string) => void, RegExp]> = [
      ['evidence missing', (d, p) => rmSync(join(p, '..', d.repair.evidence.file)), /repair_evidence_missing/],
      ['evidence altered', (d, p) => writeFileSync(join(p, '..', d.repair.evidence.file), readFileSync(join(p, '..', d.repair.evidence.file), 'utf8').replace('FICTIONAL receipt 2', 'FICTIONAL receipt X')), /repair_evidence_mismatch/],
      ['a surviving receipt edited', (d) => { d.receiptLog[0].reason = 'edited'; }, /repair_log_mismatch/],
      ['a foreign marker edited', (d) => { d.receiptLog[100].repairedFrom.writer = 'someone else'; }, /repair_log_mismatch/],
      ['a lost seq un-named', (d) => { d.repair.lostSeqs = d.repair.lostSeqs.slice(1); }, /repair_record_mismatch/],
      ['the writer changed in the record', (d) => { d.repair.foreignWriter = 'certen-policy-signer@0000000'; }, /repair_log_mismatch|repair_record_mismatch/],
      ['the log shortened', (d) => { d.receiptLog.pop(); }, /repair_log_shortened/],
      ['a receipt dropped and the rest kept', (d) => { d.receiptLog.splice(5, 1); }, /repair_log_shortened|repair_log_mismatch/],
      ['the evidence named outside the directory', (d) => { d.repair.evidence.file = '../elsewhere.json'; }, /repair_record_malformed/],
      ['a receipts array beside the log', (d) => { d.receipts = []; }, /format_mixed/],
      ['an unknown format', (d) => { d.format = 'certen-signer-store/v9'; }, /format_unknown/],
      ['a non-contiguous append after the repair', (d) => { d.receiptLog.push({ txHash: H('late'), seq: 123 }); }, /not contiguous after the repair/],
    ];
    for (const [name, mutate, want] of variants) {
      const { path, disk } = repaired();
      mutate(disk, path);
      writeFileSync(path, JSON.stringify(disk));
      expect({ name, err: code(() => new FileStore(path)) }).toEqual({ name, err: expect.stringMatching(want) });
    }
  });

  it('a v2 log without a repair record must be contiguous from 1: a gap, a duplicate, a missing seq are refused', () => {
    const v2 = (receiptLog: unknown[]) => write({ format: STORE_FORMAT, requests: [], receiptLog, receipts: RECEIPTS_MOVED });
    expect(code(() => new FileStore(v2([{ txHash: H('a'), seq: 1 }, { txHash: H('b'), seq: 3 }])))).toMatch(/not contiguous/);
    expect(code(() => new FileStore(v2([{ txHash: H('a'), seq: 1 }, { txHash: H('b'), seq: 1 }])))).toMatch(/not contiguous/);
    expect(code(() => new FileStore(v2([{ txHash: H('a') }])))).toMatch(/not contiguous/);
    expect(code(() => new FileStore(write({ format: STORE_FORMAT, requests: [], receipts: RECEIPTS_MOVED })))).toMatch(/receipt_log_unreadable/);
  });
});

describe('EWA-F175 downgrade defence: an older binary refuses a v2 store instead of rewriting its log', () => {
  it('the pre-sequence loader (1ea95e9: for (const r of raw.receipts)) and the v1 sequenced loader (rows.filter) both THROW on a v2 file; this binary reads it', async () => {
    const f = join(tmp(), 'state.json');
    const s = new FileStore(f);
    await s.saveReceipt({ txHash: H('a'), reason: 'one' });
    await s.saveReceipt({ txHash: H('a'), reason: 'two' });
    const raw = JSON.parse(readFileSync(f, 'utf8'));
    expect(raw.format).toBe(STORE_FORMAT);
    expect(raw.receiptLog.map((r: Receipt) => r.seq)).toEqual([1, 2]);
    const preSequence = () => { const m = new Map<string, Receipt>(); for (const r of (raw.receipts ?? []) as Receipt[]) m.set(r.recordId ?? r.txHash, r); return m; };
    expect(preSequence).toThrow(/not iterable/);
    const v1 = () => (raw.receipts as Receipt[]).filter((r) => typeof r.seq === 'number');
    expect(v1).toThrow(/not a function/);
    expect((await new FileStore(f).getReceipts(H('a'))).map((r) => r.reason)).toEqual(['one', 'two']);
  });

  it('a v1 file (receipts array, all sequenced or none) still loads and is written back as v2', async () => {
    const f = join(tmp(), 'state.json');
    writeFileSync(f, JSON.stringify({ requests: [], receipts: [{ txHash: H('a'), seq: 1 }, { txHash: H('b'), seq: 2 }] }));
    const s = new FileStore(f);
    await s.saveReceipt({ txHash: H('c') });
    const disk = JSON.parse(readFileSync(f, 'utf8'));
    expect(disk.format).toBe(STORE_FORMAT);
    expect(disk.receiptLog.map((r: Receipt) => r.seq)).toEqual([1, 2, 3]);
    expect(existsSync(`${f}.tmp`)).toBe(false);
  });
});

describe('EWA-F175 the store-repair command line', () => {
  it('takes exactly --store and --foreign-writer, and refuses anything else by name', () => {
    expect(parseArgs(['store-repair', '--store', '/data/state.json', '--foreign-writer', P11])).toEqual({ mode: 'store-repair', store: '/data/state.json', foreignWriter: P11 });
    expect(parseArgs(['store-repair', '--store', '/data/state.json'])).toMatchObject({ mode: 'error' });
    expect(parseArgs(['store-repair', '--store', '/data/state.json', '--foreign-writer', P11, '--force', 'x'])).toMatchObject({ mode: 'error' });
    expect(parseArgs(['/config/config.yaml'])).toEqual({ mode: 'run', configPath: '/config/config.yaml' });
  });
});
