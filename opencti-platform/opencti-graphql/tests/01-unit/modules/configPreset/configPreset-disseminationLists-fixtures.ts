import type { BasicStoreEntityDisseminationList } from '../../../../src/modules/disseminationList/disseminationList-types';

export const socDisseminationList = {
  id: 'soc-dissemination-list-id',
  internal_id: 'soc-dissemination-list-id',
  standard_id: 'disseminationlist--3f1e2d4c-5b6a-4978-8c9d-0e1f2a3b4c5d',
  entity_type: 'DisseminationList',
  creator_id: ['creator-secret-id'],
  created_at: '2026-01-01T00:00:00.000Z',
  name: 'SOC analysts',
  description: 'Analysts of the security operations center',
  emails: ['analyst.one@example.com', 'analyst.two@example.com'],
} as unknown as BasicStoreEntityDisseminationList;

export const boardDisseminationList = {
  ...socDisseminationList,
  id: 'board-dissemination-list-id',
  internal_id: 'board-dissemination-list-id',
  standard_id: 'disseminationlist--8a7b6c5d-4e3f-4a2b-9c1d-0e9f8a7b6c5d',
  name: 'Executive board',
  description: 'Board members',
  emails: ['ceo@example.com'],
} as unknown as BasicStoreEntityDisseminationList;

export const ALL_DISSEMINATION_LISTS = [socDisseminationList, boardDisseminationList];
