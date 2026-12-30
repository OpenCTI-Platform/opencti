import { onTestFinished } from 'vitest';
import conf from '../../src/config/conf';

// Keep the default-off behavior for every test that does not explicitly opt in.
export const enableJsonMapperFormulas = () => {
  const key = 'json_mapper:enable_formulas';
  const previous = conf.get(key);
  conf.set(key, true);
  onTestFinished(() => {
    conf.set(key, previous);
  });
};
