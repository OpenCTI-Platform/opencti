import { describe, expect, it, vi, beforeEach } from 'vitest';
import type { AuthContext} from '../../../../src/types/user';
import { connectorsFor } from '../../../../src/modules/connector/connector-domain';
import { findConnectors } from '../../../../src/modules/connector/connector-repository';
import { builtInConnectorsRuntime } from '../../../../src/modules/connector/connector-built-in-domain';
import { SYSTEM_USER } from '../../../../src/utils/access';

vi.mock('../../../../src/modules/connector/connector-repository', () => ({
  findConnectors: vi.fn(),
}));

vi.mock('../../../../src/modules/connector/connector-built-in-domain', () => ({
  builtInConnectorsRuntime: vi.fn(),
}));

const context = {} as AuthContext;
const CONNECTOR_TYPE = 'INTERNAL_ENRICHMENT';

describe('connector filtering', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (builtInConnectorsRuntime as any).mockResolvedValue([]);
  });

  it('should allow unrestricted connectors (no groups)', async () => {
    const user = {...SYSTEM_USER};
    (findConnectors as any).mockResolvedValue([
      { id: 'unrestricted', connector_type: CONNECTOR_TYPE, connector_groups: [] },
    ]);

    const result = await connectorsFor(context, user, CONNECTOR_TYPE, null);
    expect(result).toHaveLength(1);
    expect(result[0].id).toBe('unrestricted');
  });

  it('should exclude non-members from restricted connectors', async () => {
    const user = {...SYSTEM_USER};
    // @ts-expect-error group.name is not present on the type, but is included in the group object
    user.groups = [{name: 'Default'}];
    (findConnectors as any).mockResolvedValue([
      { id: 'restricted', connector_type: CONNECTOR_TYPE, connector_groups: ['RestrictedConnectors'] },
    ]);

    const result = await connectorsFor(context, user, CONNECTOR_TYPE, null);
    expect(result).toHaveLength(0);
  });

  it('should allow access through matching group (case-insensitive)', async () => {
    const user = {...SYSTEM_USER};
    // @ts-expect-error group.name is not present on the type, but is included in the group object
    user.groups = [{name: 'RestrictedConnectors'}];
    (findConnectors as any).mockResolvedValue([
      { id: 'restricted', connector_type: CONNECTOR_TYPE, connector_groups: ['restrictedconnectors'] },
    ]);

    const result = await connectorsFor(context, user, CONNECTOR_TYPE, null);
    expect(result).toHaveLength(1);
    expect(result[0].id).toBe('restricted');
  });

  it('should allow access if user has at least one of the required groups', async () => {
    const user = {...SYSTEM_USER};
    // @ts-expect-error group.name is not present on the type, but is included in the group object
    user.groups = [{name: 'RestrictedConnectors'}, {name: 'Default'}];
    (findConnectors as any).mockResolvedValue([
      { id: 'multi-group', connector_type: CONNECTOR_TYPE, connector_groups: ['RestrictedConnectors', 'Administrators'] },
    ]);

    const result = await connectorsFor(context, user, CONNECTOR_TYPE, null);
    expect(result).toHaveLength(1);
    expect(result[0].id).toBe('multi-group');
  });

  it('should exclude restricted connectors if user has no groups', async () => {
    const user = {...SYSTEM_USER};
    (findConnectors as any).mockResolvedValue([
      { id: 'restricted', connector_type: CONNECTOR_TYPE, connector_groups: ['RestrictedConnectors'] },
    ]);

    const result = await connectorsFor(context, user, CONNECTOR_TYPE, null);
    expect(result).toHaveLength(0);
  });
});
