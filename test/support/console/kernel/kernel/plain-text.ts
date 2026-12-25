/** Text of a sender, made safe to look at. A file of its own, with no import: the evidence report uses it, and may hold nothing that can write. */
/** Control characters, marks that turn the direction of text, and ones nobody can see. */
const UNSEEN: ReadonlyArray<readonly [number, number]> = [
  [0x00, 0x1f], [0x7f, 0x9f], [0xad, 0xad], [0x61c, 0x61c], [0x180e, 0x180e], [0x200b, 0x200f], [0x2028, 0x202e], [0x2060, 0x206f], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xfff9, 0xfffb], [0xe0000, 0xe0fff],
];
/** What a sender wrote, with every such character as its code. */
export const plainText = (s: string): string => [...s].map((c) => {
  const n = c.codePointAt(0)!;
  return UNSEEN.some(([a, b]) => n >= a && n <= b) ? `[U+${n.toString(16).toUpperCase().padStart(4, '0')}]` : c;
}).join('');
