import { describe, expect, it, vi, beforeEach } from 'vitest';
import '../../../src/modules/index';
import {
  exportConfigPresetWorkflow,
  parseWorkflowContent,
  loadScopedWorkflowDefinition,
  findPublishedWorkflows,
  loadWorkflowReferences,
  workflowStatusTemplateIds,
} from '../../../src/modules/workflow/workflow-export';
import type { PublishedWorkflow, StoredWorkflowDefinition } from '../../../src/modules/workflow/workflow-export';
import { StatusScope } from '../../../src/generated/graphql';
import type { AuthContext } from '../../../src/types/user';

vi.mock('../../../src/database/middleware-loader', () => ({
  fullEntitiesList: vi.fn(() => Promise.resolve([])),
  storeLoadById: vi.fn(() => Promise.resolve(undefined)),
  internalFindByIdsMapped: vi.fn(() => Promise.resolve({})),
}));

vi.mock('../../../src/utils/draftContext', () => ({
  bypassDraftContext: vi.fn((ctx) => ctx),
}));

vi.mock('../../../src/modules/workflow/domain/workflow-domain', () => ({
  resolveScopedDefinitionId: vi.fn(() => undefined),
}));

const mockContext = {} as AuthContext;

describe('Workflow export', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe('parseWorkflowContent', () => {
    it('parses valid JSON content', () => {
      const content = JSON.stringify({
        id: 'some-id',
        name: 'Some Name',
        initialState: 'status-template--11111111-1111-4111-8111-111111111111',
        states: [],
        transitions: [],
      });
      const result = parseWorkflowContent(content);
      expect(result).toMatchObject({
        initialState: 'status-template--11111111-1111-4111-8111-111111111111',
        states: [],
        transitions: [],
      });
      expect(result).not.toHaveProperty('id');
      expect(result).not.toHaveProperty('name');
    });

    it('returns undefined for invalid JSON', () => {
      const result = parseWorkflowContent('invalid json {');
      expect(result).toBeUndefined();
    });

    it('returns undefined for non-object JSON', () => {
      const result = parseWorkflowContent('"string"');
      expect(result).toBeUndefined();
    });

    it('returns undefined for null', () => {
      const result = parseWorkflowContent(null as any);
      expect(result).toBeUndefined();
    });

    it('returns undefined for undefined', () => {
      const result = parseWorkflowContent(undefined);
      expect(result).toBeUndefined();
    });

    it('returns undefined for empty string', () => {
      const result = parseWorkflowContent('');
      expect(result).toBeUndefined();
    });

    it('handles content that is already an object', () => {
      const obj = {
        id: 'id-to-remove',
        name: 'name-to-remove',
        initialState: 'initial-state',
        states: [{ statusId: 'status-1' }],
      };
      const result = parseWorkflowContent(obj as any);
      expect(result).toMatchObject({
        initialState: 'initial-state',
        states: [{ statusId: 'status-1' }],
      });
      expect(result).not.toHaveProperty('id');
      expect(result).not.toHaveProperty('name');
    });

    it('returns empty object for objects without required structure', () => {
      const result = parseWorkflowContent('{}');
      expect(result).toEqual({});
    });
  });

  describe('loadScopedWorkflowDefinition', () => {
    it('returns undefined when resolveScopedDefinitionId returns undefined', async () => {
      const result = await loadScopedWorkflowDefinition(mockContext, undefined, StatusScope.Global);
      expect(result).toBeUndefined();
    });

    it('calls storeLoadById when resolveScopedDefinitionId returns an id', async () => {
      const { resolveScopedDefinitionId } = await import('../../../src/modules/workflow/domain/workflow-domain');
      const { storeLoadById } = await import('../../../src/database/middleware-loader');

      (resolveScopedDefinitionId as any).mockReturnValueOnce('definition-id-123');
      (storeLoadById as any).mockResolvedValueOnce({ id: 'def-123', name: 'Test' });

      const result = await loadScopedWorkflowDefinition(mockContext, { target_type: 'Report' } as any, StatusScope.Global);
      expect(result).toMatchObject({ id: 'def-123', name: 'Test' });
      expect(storeLoadById).toHaveBeenCalledWith(expect.anything(), expect.anything(), 'definition-id-123', 'WorkflowDefinition');
    });
  });

  describe('findPublishedWorkflows', () => {
    it('returns empty array when no entity settings exist', async () => {
      const { fullEntitiesList } = await import('../../../src/database/middleware-loader');
      (fullEntitiesList as any).mockResolvedValueOnce([]);

      const result = await findPublishedWorkflows(mockContext);
      expect(result).toEqual([]);
    });

    it('returns workflows with published versions', async () => {
      const { fullEntitiesList, storeLoadById } = await import('../../../src/database/middleware-loader');
      const { resolveScopedDefinitionId } = await import('../../../src/modules/workflow/domain/workflow-domain');

      (fullEntitiesList as any).mockResolvedValueOnce([
        { target_type: 'Report', id: 'setting-1' },
        { target_type: 'Campaign', id: 'setting-2' },
      ]);
      (resolveScopedDefinitionId as any).mockReturnValueOnce('def-1').mockReturnValueOnce('def-2');
      (storeLoadById as any)
        .mockResolvedValueOnce({
          id: 'def-1',
          published_version: { id: 'pub-1', content: JSON.stringify({ initialState: 'st1', states: [], transitions: [] }) },
        })
        .mockResolvedValueOnce({
          id: 'def-2',
          published_version: { id: 'pub-2', content: JSON.stringify({ initialState: 'st2', states: [], transitions: [] }) },
        });

      const result = await findPublishedWorkflows(mockContext);
      expect(result).toHaveLength(2);
      expect(result[0]).toMatchObject({ targetType: 'Campaign' });
      expect(result[1]).toMatchObject({ targetType: 'Report' });
    });

    it('skips workflows without published versions', async () => {
      const { fullEntitiesList, storeLoadById } = await import('../../../src/database/middleware-loader');
      const { resolveScopedDefinitionId } = await import('../../../src/modules/workflow/domain/workflow-domain');

      (fullEntitiesList as any).mockResolvedValueOnce([{ target_type: 'Report', id: 'setting-1' }]);
      (resolveScopedDefinitionId as any).mockReturnValueOnce('def-1');
      (storeLoadById as any).mockResolvedValueOnce({ id: 'def-1', published_version: undefined });

      const result = await findPublishedWorkflows(mockContext);
      expect(result).toHaveLength(0);
    });
  });

  describe('loadWorkflowReferences', () => {
    it('returns empty object for empty ids array', async () => {
      const result = await loadWorkflowReferences(mockContext, []);
      expect(result).toEqual({});
    });

    it('calls internalFindByIdsMapped for non-empty ids', async () => {
      const { internalFindByIdsMapped } = await import('../../../src/database/middleware-loader');
      (internalFindByIdsMapped as any).mockResolvedValueOnce({
        'id-1': { id: 'id-1', name: 'Entity 1', standard_id: 'entity--1' },
      });

      const result = await loadWorkflowReferences(mockContext, ['id-1']);
      expect(result).toMatchObject({
        'id-1': { id: 'id-1', name: 'Entity 1', standard_id: 'entity--1' },
      });
      expect(internalFindByIdsMapped).toHaveBeenCalledWith(
        expect.anything(),
        expect.anything(),
        ['id-1'],
        expect.objectContaining({ baseData: true, baseFields: ['name', 'user_email'] }),
      );
    });

    it('handles entities with user_email instead of name', async () => {
      const { internalFindByIdsMapped } = await import('../../../src/database/middleware-loader');
      (internalFindByIdsMapped as any).mockResolvedValueOnce({
        'user-1': { id: 'user-1', user_email: 'john@example.com', standard_id: 'user--1' },
      });

      const result = await loadWorkflowReferences(mockContext, ['user-1']);
      expect(result).toMatchObject({
        'user-1': { id: 'user-1', user_email: 'john@example.com', standard_id: 'user--1' },
      });
    });
  });

  describe('workflowStatusTemplateIds', () => {
    it('returns array of status template ids from definition', () => {
      const workflow: PublishedWorkflow = {
        targetType: 'Report',
        scope: StatusScope.Global,
        definition: {
          id: 'def-1',
          name: 'Test',
          published_version: {
            id: 'pub-1',
            content: JSON.stringify({
              initialState: 'status-1',
              states: [
                { statusId: 'status-1' },
                { statusId: 'status-2' },
              ],
              transitions: [
                { from: 'status-1', to: 'status-2', event: 'close' },
              ],
            }),
          },
        } as StoredWorkflowDefinition,
      };

      const result = workflowStatusTemplateIds(workflow);
      expect(Array.isArray(result)).toBe(true);
    });

    it('returns empty array when no published version', () => {
      const workflow: PublishedWorkflow = {
        targetType: 'Report',
        scope: StatusScope.Global,
        definition: {
          id: 'def-1',
          name: 'Test',
        } as StoredWorkflowDefinition,
      };

      const result = workflowStatusTemplateIds(workflow);
      expect(result).toEqual([]);
    });

    it('returns empty array when published version content is invalid', () => {
      const workflow: PublishedWorkflow = {
        targetType: 'Report',
        scope: StatusScope.Global,
        definition: {
          id: 'def-1',
          name: 'Test',
          published_version: {
            id: 'pub-1',
            content: 'invalid json',
          },
        } as StoredWorkflowDefinition,
      };

      const result = workflowStatusTemplateIds(workflow);
      expect(result).toEqual([]);
    });
  });

  describe('exportConfigPresetWorkflow', () => {
    it('exports workflow structure with targetType, scope, and name', async () => {
      const workflow: PublishedWorkflow = {
        targetType: 'Report',
        scope: StatusScope.Global,
        definition: {
          id: 'def-1',
          name: 'Test Workflow',
          published_version: {
            id: 'pub-1',
            content: JSON.stringify({
              initialState: 'status-1',
              states: [{ statusId: 'status-1' }],
              transitions: [],
            }),
          },
        } as StoredWorkflowDefinition,
      };

      const result = await exportConfigPresetWorkflow(mockContext, workflow);

      expect(result).toMatchObject({
        target_type: 'Report',
        scope: StatusScope.Global,
        name: 'Test Workflow',
      });
      expect(result.definition).toBeDefined();
      expect(result.references).toBeDefined();
    });

    it('handles workflow without published version by throwing', async () => {
      const workflow: PublishedWorkflow = {
        targetType: 'Report',
        scope: StatusScope.Global,
        definition: {
          id: 'def-1',
          name: 'Test',
        } as StoredWorkflowDefinition,
      };

      await expect(exportConfigPresetWorkflow(mockContext, workflow)).rejects.toThrow();
    });
  });
});
