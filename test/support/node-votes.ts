/**
 * The votes of the books on a transaction's record, as a node states them (`getAuthoritySignatures` at the principal). A small model of Accumulate's executor
 * (accumulate-core v1.4.6.11-40, internal/core/execute/v2/block), written apart from `tallyPage`: `arrived` is in the TRUE order of arrival, whatever the
 * timestamps say, and `readPage` is asked when a vote arrives, so a page that changed between two votes is seen as it was then.
 */
import type { AuthorityVote, AuthorityVotes, ChainSignature } from '../../src/accumulate/client.js';
import type { PageState } from '../../src/ops/rotate.js';

const book = (page: string) => page.toLowerCase().replace(/\/\d+$/, '');
const WIRE = { approve: 'accept', reject: 'reject', abstain: 'abstain' } as const;
type V = AuthorityVote['vote'];

export class NodeVotes {
  readonly votes: AuthorityVote[] = [];
  private active = new Map<string, { version: number; seats: Map<string, V> }>();
  constructor(private readonly readPage: (page: string) => Promise<PageState>) {}

  async arrive(s: ChainSignature): Promise<void> {
    const path = [s.signer!, ...[...s.delegators].reverse()];
    let seat = s.publicKeyHash.toLowerCase();
    let vote: V = WIRE[s.vote ?? 'approve'];
    for (let i = 0; i < path.length; i++) {
      if (path.length === i + 1 && this.votes.some((v) => v.delegators.length === 0 && v.authority === book(path[i]!))) return; // has already voted
      const st = await this.readPage(path[i]!).catch(() => undefined);
      if (!st?.entries.some((e) => (e.keyHash ?? e.delegate ?? '').toLowerCase() === seat)) return;
      const key = path.slice(i).join(' ').toLowerCase();
      const was = this.active.get(key);
      const set = was && was.version === st.version ? was : { version: st.version, seats: new Map<string, V>() };
      this.active.set(key, set);
      set.seats.set(seat, vote);
      const n = (v: V) => [...set.seats.values()].filter((x) => x === v).length;
      const open = st.entries.length - set.seats.size;
      const reject = st.rejectThreshold || st.threshold;
      if (set.seats.size < (st.responseThreshold ?? 0)) return;
      const cast: V | undefined = n('accept') >= st.threshold ? 'accept' : n('reject') >= reject ? 'reject' : n('accept') + open < st.threshold && n('reject') + open < reject ? 'abstain' : undefined;
      if (!cast) return;
      for (const k of [...this.active.keys()]) if (book(k.split(' ')[0]!) === book(path[i]!)) this.active.delete(k);
      this.votes.push({ origin: path[i]!, authority: book(path[i]!), delegators: path.slice(i + 1), vote: cast, historical: false });
      seat = book(path[i]!);
      vote = cast;
    }
  }
  /** What the principal's record shows: its own books' votes and those of delegates, as the reader of the client reports them. */
  read = async (): Promise<AuthorityVotes> => ({ delivered: false, votes: [...this.votes] });
}

/** The same for signatures that are all there already and pages that do not change. */
export async function nodeVotes(arrived: ChainSignature[], readPage: (page: string) => Promise<PageState>): Promise<AuthorityVotes> {
  const node = new NodeVotes(readPage);
  for (const s of arrived) await node.arrive(s);
  return node.read();
}
