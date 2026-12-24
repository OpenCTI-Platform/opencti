import { Icon } from '@filigran/design-system';
import type { MenuEntry } from '../common/menus/menuEntry';
import { KNOWLEDGE_KNHUNT } from '../../../utils/hooks/capabilities';

export const THREAT_HUNTING_FEATURE_FLAG = 'THREAT_HUNTING';

export const threatHunting: MenuEntry = {
  path: '/dashboard/hunts',
  label: 'Threat hunting',
  icon: <Icon name="locate-fixed" size={16} />,
  keywords: ['hunt', 'hunting', 'siem', 'edr', 'elastic', 'telemetry', 'search'],
  requiredCapabilities: [KNOWLEDGE_KNHUNT],
  featureFlag: THREAT_HUNTING_FEATURE_FLAG,
};

// Pure data (no component import): collected by the left bar and the pages search through its `*.entries.ts(x)` name.
const menuEntries: MenuEntry[] = [threatHunting];

export default menuEntries;
