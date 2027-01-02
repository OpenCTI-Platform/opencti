import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { announceVia, openHistoryOf, recentVisits, recordVisit, useVisits } from './visitHistory';

const visit = (id: string, path = `/dashboard/id/${id}`) => ({ path, entityId: id });
const names = () => renderHook(() => useVisits()).result.current.map(({ entityId }) => entityId);

let user = 0;
describe('visitHistory', () => {
  beforeEach(() => {
    user += 1;
    openHistoryOf(`user-${user}`);
  });
  afterEach(() => localStorage.clear());

  it('keeps the tabs of one entity as one visit', () => {
    recordVisit(visit('a', '/dashboard/id/a'));
    recordVisit(visit('a', '/dashboard/id/a/knowledge'));
    const [only, ...others] = renderHook(() => useVisits()).result.current;
    expect(others).toHaveLength(0);
    expect(only.path).toBe('/dashboard/id/a/knowledge');
  });

  it('remembers the relationship followed, for the next entity only', () => {
    announceVia('uses');
    recordVisit(visit('a'));
    recordVisit(visit('b'));
    expect(renderHook(() => useVisits()).result.current.map(({ via }) => via)).toEqual(['uses', undefined]);
  });

  it('lists the recent ones newest first, without duplicates', () => {
    ['a', 'b', 'a'].forEach((id) => recordVisit(visit(id)));
    recordVisit({ path: '/dashboard' });
    const { result } = renderHook(() => useVisits());
    expect(recentVisits(result.current).map(({ path }) => path)).toEqual(['/dashboard', '/dashboard/id/a', '/dashboard/id/b']);
  });

  it('stops at 40 visits', () => {
    act(() => {
      Array.from({ length: 50 }, (_, i) => recordVisit(visit(`e${i}`)));
    });
    expect(names()).toHaveLength(40);
    expect(names().at(-1)).toBe('e49');
  });

  it('does not show the history of a user to another one', () => {
    recordVisit(visit('apt28'));
    openHistoryOf('someone-else');
    expect(names()).toEqual([]);
    openHistoryOf(`user-${user}`);
    expect(names()).toEqual(['apt28']);
  });
});
