import { useContext } from 'react';
import { UserContext } from '../../utils/hooks/useAuth';
import platformModuleHelper from '../../utils/platformModulesHelper';

// Columns chosen by the user (Manage columns panel) and saved in a private view of the list.
// Without the feature, the lists behave as before: the Columns submenu, with the configuration kept in the browser.
const useDataTableColumnsEnabled = (): boolean => {
  const { settings } = useContext(UserContext);
  if (!settings) return false;
  return platformModuleHelper(settings).isFeatureEnable('DATATABLE_COLUMNS');
};

export default useDataTableColumnsEnabled;
