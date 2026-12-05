import { logApp } from '../../config/conf';

// Configuration values can be strings (yaml, env vars): keep a strictly positive finite number, else the default
export const resolvePositiveNumberConf = (configKey: string, configuredValue: unknown, defaultValue: number): number => {
  if (configuredValue === undefined || configuredValue === null || configuredValue === '') {
    return defaultValue;
  }
  const value = Number(configuredValue);
  if (!Number.isFinite(value) || value <= 0) {
    logApp.warn(`[DATA_SANITY_MANAGER] Invalid ${configKey} configuration, falling back to default`, {
      configured_value: configuredValue,
      default_value: defaultValue,
    });
    return defaultValue;
  }
  return value;
};
