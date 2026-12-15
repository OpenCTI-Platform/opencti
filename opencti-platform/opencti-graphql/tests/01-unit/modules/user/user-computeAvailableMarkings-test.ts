import { describe, expect, it } from 'vitest';
import { computeAvailableMarkings } from '../../../../src/modules/user/user-domain';

const marking = (id: string, order: number) => ({ id, definition_type: 'TLP', x_opencti_order: order }) as never;

describe('computeAvailableMarkings', () => {
  const allMarkings = [marking('tlp-green', 1), marking('tlp-amber', 2)];

  it('should add the lower markings of the same type', () => {
    expect(computeAvailableMarkings([marking('tlp-amber', 2)], allMarkings).map((m: { id: string }) => m.id)).toEqual(['tlp-amber', 'tlp-green']);
  });

  // A marking of the user that is not among the markings of the platform is a stale reference
  it('should answer an internal error for a marking the platform does not know', async () => {
    await expect(async () => computeAvailableMarkings([marking('tlp-deleted', 3)], allMarkings)).rejects.toMatchObject({
      message: '[ACCESS] USER MARKING INACCESSIBLE',
      extensions: { code: 'INTERNAL_ERROR' },
    });
  });
});
