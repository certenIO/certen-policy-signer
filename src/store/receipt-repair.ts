/**
 * EWA-F175: the receipt log of a store a PRE-SEQUENCE binary rewrote, and its explicit, verifiable repair. FICTIONAL Business Transaction Controls lab.
 *
 * What happened (live, bank-compliance, 2026-11-29 16:14Z): a store of this line (receipts append-only, `seq` contiguous from 1) was opened by
 * certen-policy-signer@1ea95e9 (`tcl/signer:p11`), whose store keeps ONE receipt per key in a Map. Loading the log collapsed every key to one row
 * (the first position, the last value), saving wrote that back: receipts were LOST, eight were overwritten in place by its own unsequenced rows,
 * and four were appended. The loader refuses that file ("receipts with and without a sequence number"), correctly: the trail was edited.
 *
 * This module never makes such a file load. It is used only by the explicit offline command `store-repair`, run by an operator who names the
 * writer of the unsequenced rows, and it writes:
 *   - an EVIDENCE copy of the original file, byte for byte, beside the store (`<name>.evidence-<sha256[:16]>`);
 *   - a recovered store (format v2) whose receipt log is: every surviving sequenced receipt UNCHANGED at its own seq, in seq order; then every
 *     unsequenced (foreign) row in file order, each given the next seq and a `repairedFrom` marker naming the writer and its file position;
 *   - a repair record naming the counts, every LOST seq (a gap the original sequence has and nothing fills), the foreign positions and seqs and the
 *     sha256 of the evidence copy.
 * The loader accepts a gap in the sequence ONLY when the repair record verifies: the evidence copy beside the store has the recorded sha256, and the
 * log is exactly what this module derives from it. Anything else (a duplicate seq, a malformed seq, a mix without a verified repair, a sequence
 * that is not contiguous from 1, a log that differs from its derivation) is refused by name.
 */
import { createHash } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import type { Receipt } from '../types.js';

export const STORE_FORMAT = 'certen-signer-store/v2';
export const REPAIR_KIND = 'receipt-log-repair/v1';
/**
 * The downgrade defence: a v2 file keeps its log in `receiptLog`, and `receipts` is this OBJECT. Every pre-v2 loader iterates `receipts`
 * (`for (const r of raw.receipts)` in the pre-sequence store, `rows.filter` in the v1 sequenced one), so an older binary opening a v2 file throws and
 * refuses to start ("exists but is unreadable ... refusing to start with an empty history") instead of collapsing or rewriting the log.
 */
export const RECEIPTS_MOVED = Object.freeze({ moved: 'receiptLog', format: STORE_FORMAT, note: 'the receipt log is append-only and lives in receiptLog; a store binary that cannot read it must refuse to start (EWA-F175)' });

export interface ReceiptLogRepair {
  kind: typeof REPAIR_KIND;
  at: string;
  /** the writer of the unsequenced rows, as the operator named it (e.g. certen-policy-signer@1ea95e9...) */
  foreignWriter: string;
  evidence: { file: string; sha256: string };
  counts: { rows: number; sequenced: number; foreign: number; lost: number };
  /** every seq from 1 to the highest original seq that no surviving receipt carries: receipts the foreign writer destroyed */
  lostSeqs: number[];
  /** the file positions (0-based) of the unsequenced rows in the evidence copy, in order */
  foreignFilePositions: number[];
  /** the seqs given to the foreign rows: from..to, null when there were none */
  foreignSeqs: { from: number; to: number } | null;
  /** the highest seq the repair wrote; receipts appended after it continue contiguously */
  lastRepairedSeq: number;
}

export class StoreRepairRefused extends Error {
  constructor(readonly reason: string, message: string) { super(`${reason}: ${message}`); this.name = 'StoreRepairRefused'; }
}

export const sha256Hex = (b: Buffer | string): string => createHash('sha256').update(b).digest('hex');
export const evidenceFileName = (storeBase: string, sha: string): string => `${storeBase}.evidence-${sha.slice(0, 16)}`;

const isSeq = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 1;

/** The derivation, deterministic: the evidence rows -> the repaired log and the facts of the repair record. */
export function deriveRepairedLog(rows: readonly Receipt[], foreignWriter: string): { log: Receipt[]; facts: Omit<ReceiptLogRepair, 'kind' | 'at' | 'foreignWriter' | 'evidence'> } {
  if (!Array.isArray(rows)) throw new StoreRepairRefused('receipts_unreadable', 'the evidence file has no receipt array');
  if (!/^\S.{2,199}$/.test(foreignWriter)) throw new StoreRepairRefused('foreign_writer_missing', 'name the writer of the unsequenced rows (3 to 200 characters), e.g. certen-policy-signer@<commit>');
  const sequenced: Array<{ r: Receipt; seq: number }> = [];
  const foreign: Array<{ r: Receipt; pos: number }> = [];
  rows.forEach((r, pos) => {
    const s = (r as { seq?: unknown }).seq;
    if (s === undefined) foreign.push({ r, pos });
    else if (isSeq(s)) sequenced.push({ r, seq: s });
    else throw new StoreRepairRefused('receipt_seq_malformed', `the receipt at file position ${pos} carries seq ${JSON.stringify(s)}, not a whole number from 1`);
  });
  if (foreign.length === 0) throw new StoreRepairRefused('repair_not_needed', 'every receipt carries a seq: the loader judges this file as it is, no repair applies');
  if (sequenced.length === 0) throw new StoreRepairRefused('repair_not_needed', 'no receipt carries a seq: a pre-sequence file, which the loader numbers in file order');
  const seen = new Set<number>();
  for (const { seq } of sequenced) {
    if (seen.has(seq)) throw new StoreRepairRefused('receipt_seq_duplicate', `seq ${seq} appears twice: which one is genuine cannot be told, nothing is repaired`);
    seen.add(seq);
  }
  const ordered = [...sequenced].sort((a, b) => a.seq - b.seq);
  const max = ordered[ordered.length - 1]!.seq;
  const lostSeqs: number[] = [];
  for (let i = 1; i <= max; i++) if (!seen.has(i)) lostSeqs.push(i);
  const log: Receipt[] = ordered.map((x) => x.r);
  foreign.forEach(({ r, pos }, i) => {
    log.push({ ...r, seq: max + 1 + i, repairedFrom: { unsequenced: true, filePosition: pos, writer: foreignWriter } } as Receipt);
  });
  return {
    log,
    facts: {
      counts: { rows: rows.length, sequenced: sequenced.length, foreign: foreign.length, lost: lostSeqs.length },
      lostSeqs,
      foreignFilePositions: foreign.map((f) => f.pos),
      foreignSeqs: { from: max + 1, to: max + foreign.length },
      lastRepairedSeq: max + foreign.length,
    },
  };
}

/**
 * Verify a v2 receipt log on load. Without a repair record the log is contiguous from 1. With one, the evidence bytes (read by the caller from the
 * file the record names, beside the store) must hash to the recorded sha256, the record's facts must equal the derivation, the log's first rows must
 * equal the derived log exactly, and every later row continues contiguously from lastRepairedSeq + 1.
 */
export function verifyReceiptLog(log: unknown, repair: unknown, readEvidence: (file: string) => Buffer | null): Receipt[] {
  if (!Array.isArray(log)) throw new Error('receipt_log_unreadable: receiptLog is not an array');
  const rows = log as Receipt[];
  if (repair === undefined || repair === null) {
    rows.forEach((r, i) => { if ((r as { seq?: unknown }).seq !== i + 1) throw new Error(`receipt sequence is not contiguous (expected ${i + 1}, found ${JSON.stringify((r as { seq?: unknown }).seq)}): a receipt was dropped or duplicated`); });
    return rows;
  }
  const rec = repair as ReceiptLogRepair;
  if (rec.kind !== REPAIR_KIND || typeof rec.evidence?.file !== 'string' || !/^[0-9a-f]{64}$/.test(String(rec.evidence?.sha256)) || /[\\/]/.test(rec.evidence.file)) {
    throw new Error('repair_record_malformed: the repair record names no evidence file beside the store and no sha256');
  }
  const bytes = readEvidence(rec.evidence.file);
  if (bytes === null) throw new Error(`repair_evidence_missing: the evidence copy ${rec.evidence.file} is not beside the store; a repaired log is accepted only against it`);
  if (sha256Hex(bytes) !== rec.evidence.sha256) throw new Error(`repair_evidence_mismatch: ${rec.evidence.file} does not hash to the recorded sha256`);
  let evidenceRows: Receipt[];
  try { evidenceRows = (JSON.parse(bytes.toString('utf8')) as { receipts?: Receipt[] }).receipts as Receipt[]; } catch { throw new Error(`repair_evidence_unreadable: ${rec.evidence.file} is not JSON`); }
  let derived: ReturnType<typeof deriveRepairedLog>;
  try { derived = deriveRepairedLog(evidenceRows, rec.foreignWriter); } catch (e) { throw new Error(`repair_underivable: ${(e as Error).message}`); }
  const facts = { counts: rec.counts, lostSeqs: rec.lostSeqs, foreignFilePositions: rec.foreignFilePositions, foreignSeqs: rec.foreignSeqs, lastRepairedSeq: rec.lastRepairedSeq };
  if (JSON.stringify(facts) !== JSON.stringify(derived.facts)) throw new Error('repair_record_mismatch: the repair record does not state what its evidence derives');
  if (rows.length < derived.log.length) throw new Error(`repair_log_shortened: the log holds ${rows.length} receipts, the repair wrote ${derived.log.length}`);
  derived.log.forEach((want, i) => {
    if (JSON.stringify(rows[i]) !== JSON.stringify(want)) throw new Error(`repair_log_mismatch: receipt ${i} (seq ${JSON.stringify((rows[i] as { seq?: unknown }).seq)}) differs from the one derived from the evidence copy`);
  });
  for (let i = derived.log.length; i < rows.length; i++) {
    const want = rec.lastRepairedSeq + 1 + (i - derived.log.length);
    if ((rows[i] as { seq?: unknown }).seq !== want) throw new Error(`receipt sequence is not contiguous after the repair (expected ${want}, found ${JSON.stringify((rows[i] as { seq?: unknown }).seq)}): a receipt was dropped or duplicated`);
  }
  return rows;
}

/**
 * The explicit offline repair (`certen-policy-signer store-repair --store <path> --foreign-writer <label>`). Run with the signer STOPPED. It keeps the
 * original bytes as the evidence copy beside the store (an existing copy must be byte-identical), then replaces the store atomically with the v2 file
 * carrying the derived log and the repair record. Nothing is removed: every surviving receipt is kept unchanged, every foreign row is kept and marked,
 * every lost seq is named.
 */
export function repairStoreFile(path: string, foreignWriter: string, now: () => Date = () => new Date()): { evidence: string; repair: ReceiptLogRepair } {
  if (!existsSync(path)) throw new StoreRepairRefused('store_missing', `${path} does not exist`);
  const bytes = readFileSync(path);
  let raw: Record<string, unknown>;
  try { raw = JSON.parse(bytes.toString('utf8')) as Record<string, unknown>; } catch { throw new StoreRepairRefused('store_unreadable', `${path} is not JSON`); }
  if (raw['format'] !== undefined) throw new StoreRepairRefused('repair_not_needed', `${path} is already format ${JSON.stringify(raw['format'])}: its log is verified on load`);
  const { log, facts } = deriveRepairedLog(raw['receipts'] as Receipt[], foreignWriter);
  const sha = sha256Hex(bytes);
  const evidence = evidenceFileName(basename(path), sha);
  const evidencePath = join(dirname(path), evidence);
  if (existsSync(evidencePath)) {
    if (sha256Hex(readFileSync(evidencePath)) !== sha) throw new StoreRepairRefused('evidence_conflict', `${evidence} exists and is not the store's bytes: nothing is overwritten`);
  } else {
    writeAtomic(evidencePath, bytes);
  }
  const repair: ReceiptLogRepair = { kind: REPAIR_KIND, at: now().toISOString(), foreignWriter, evidence: { file: evidence, sha256: sha }, ...facts };
  const out: Record<string, unknown> = { format: STORE_FORMAT };
  for (const [k, v] of Object.entries(raw)) {
    if (k === 'receipts') { out['receiptLog'] = log; out['receipts'] = RECEIPTS_MOVED; out['repair'] = repair; } else out[k] = v;
  }
  writeAtomic(path, Buffer.from(JSON.stringify(out), 'utf8'));
  return { evidence: evidencePath, repair };
}

function writeAtomic(path: string, data: Buffer): void {
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, data);
  const fd = openSync(tmp, 'r+');
  try { fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, path);
}
