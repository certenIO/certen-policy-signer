/**
 * Phase 6 fields (contract §1): shape checks only. A request whose Phase 6 facts are malformed is not a
 * request any rule can read, so it is refused like any other malformed request (answered pending).
 * `calldataDecoded` is prose OR the per-leg structured decode.
 */
export function phase6Problems(o: Record<string, unknown>): string[] {
  const problems: string[] = [];
  const cd = o['calldataDecoded'];
  if (cd !== undefined && typeof cd !== 'string') {
    if (!Array.isArray(cd)) problems.push('calldataDecoded must be a string or an array of decoded legs when present');
    else cd.forEach((leg, i) => {
      const l = leg as Record<string, unknown> | null;
      if (l === null || typeof l !== 'object' || Array.isArray(l)) { problems.push(`calldataDecoded[${i}] must be an object`); return; }
      if (typeof l['target'] !== 'string') problems.push(`calldataDecoded[${i}].target must be a string`);
      if (l['chainId'] !== undefined && typeof l['chainId'] !== 'number') problems.push(`calldataDecoded[${i}].chainId must be a number when present`);
      if (l['args'] !== undefined && (typeof l['args'] !== 'object' || l['args'] === null || Array.isArray(l['args']))) {
        problems.push(`calldataDecoded[${i}].args must be an object`);
      }
    });
  }
  for (const f of ['bodyType', 'configVersion'] as const) {
    if (o[f] !== undefined && typeof o[f] !== 'string') problems.push(`${f} must be a string when present`);
  }
  for (const f of ['selfCall', 'targetKnown'] as const) {
    if (o[f] !== undefined && typeof o[f] !== 'boolean') problems.push(`${f} must be a boolean when present`);
  }
  const u = o['unknownTargets'] as { list?: unknown; total?: unknown } | null | undefined;
  if (u !== undefined && !(u !== null && Array.isArray(u.list) && Number.isSafeInteger(u.total) && u.list.every((x: Record<string, unknown> | null) =>
    x !== null && typeof x['address'] === 'string' && typeof x['chainId'] === 'string' && Number.isSafeInteger(x['leg']) && typeof x['role'] === 'string'))) {
    problems.push('unknownTargets must be { list: { address, chainId, leg, role }[], total } when present');
  }
  const h = o['header'];
  if (h !== undefined) {
    if (h === null || typeof h !== 'object' || Array.isArray(h)) problems.push('header must be an object when present');
    else {
      const hh = h as Record<string, unknown>;
      if (typeof hh['principal'] !== 'string') problems.push('header.principal must be a string');
      if (hh['authorities'] !== undefined && !(Array.isArray(hh['authorities']) && hh['authorities'].every((a) => typeof a === 'string'))) {
        problems.push('header.authorities must be an array of strings when present');
      }
      if (hh['expiresAt'] !== undefined && typeof hh['expiresAt'] !== 'string') problems.push('header.expiresAt must be a string when present');
    }
  }
  const a = o['acceptance'];
  if (a !== undefined) {
    const aa = a as Record<string, unknown> | null;
    if (aa === null || typeof aa !== 'object' || typeof aa['instructionHash'] !== 'string' || typeof aa['category'] !== 'string' ||
        typeof aa['firm'] !== 'string' || typeof aa['amount'] !== 'number') {
      problems.push('acceptance must be { instructionHash, category, amount, firm } when present');
    }
  }
  return problems;
}
