import type { MenuEntry } from '../common/menus/menuEntry';
import { KNOWLEDGE_KNASKIMPORT, KNOWLEDGE_KNUPDATE, KNOWLEDGE } from '../../../utils/hooks/capabilities';

// Pure data (no component import): collected by the pages search through its `*.entries.ts(x)` name.
const menuEntries: MenuEntry[] = [
  {
    path: '/dashboard/data/import/file',
    label: 'Global files',
    keywords: ['Upload', 'Attachment', 'document', 'Ingestion', 'pdf', 'stix', 'JSON'],
    // Same rule as data/import/Root.tsx: draft-only users (KNUPDATE without KNASKIMPORT) only get /draft.
    requiredCapabilities: [KNOWLEDGE_KNASKIMPORT],
  },
  {
    path: '/dashboard/data/import/draft',
    label: 'Drafts',
    keywords: ['Pending', 'approval', 'quarantine', 'Preview', 'Staging', 'sandbox'],
    // KNASKIMPORT or KNUPDATE in main, or any KNOWLEDGE capability in draft (a read-only draft user can list drafts).
    requiredCapabilities: [KNOWLEDGE_KNASKIMPORT, KNOWLEDGE_KNUPDATE],
    capabilitiesInDraft: [KNOWLEDGE],
  },
  {
    path: '/dashboard/data/import/workbench',
    label: 'Analyst workbenches',
    keywords: ['parse', 'extraction', 'iocs', 'triage', 'curation', 'Validate', 'Pending'],
    requiredCapabilities: [KNOWLEDGE_KNASKIMPORT],
  },
];

export default menuEntries;
