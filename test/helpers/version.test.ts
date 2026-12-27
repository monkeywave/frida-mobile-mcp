import { describe, it, expect } from 'vitest';
import { getPackageVersion, readFridaNodeVersion } from '../../src/helpers/version.js';
import { readFridaNodeVersion as fromDoctor } from '../../src/cli/doctor.js';

describe('version helpers', () => {
  it('reads the package and the installed frida-node version', () => {
    expect(getPackageVersion()).toMatch(/^\d+\.\d+\.\d+/);
    expect(readFridaNodeVersion()).toMatch(/^17\./);
  });

  it('is still exported from the doctor module', () => {
    expect(fromDoctor).toBe(readFridaNodeVersion);
  });
});
