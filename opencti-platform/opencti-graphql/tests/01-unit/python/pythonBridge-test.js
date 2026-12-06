import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { expect, it } from 'vitest';
import { checkIndicatorSyntax, checkPythonAvailability, createStixPattern, execChildPython, findVenvPython } from '../../../src/python/pythonBridge';
import { ADMIN_USER, testContext } from '../../utils/testQuery';

it('Check if python is well configured', async () => {
  const check = await checkPythonAvailability(testContext, ADMIN_USER);
  expect(check).not.toBeNull();
  expect(check).toEqual("[text:value = 'test']");
  await expect(execChildPython(testContext, ADMIN_USER, '/missing')).rejects.toThrow('Cannot execute Python with empty script path or name');
  await expect(createStixPattern(testContext, ADMIN_USER, 'fail')).resolves.toEqual(null);
});

it('Check createStixPattern bad pattern', async () => {
  let check = await createStixPattern(testContext, ADMIN_USER, 'TYPE', 'VALUE');
  expect(check).toBeNull();
  check = await createStixPattern(testContext, ADMIN_USER, 'File_shaa256', 'c2d6908fe0d2ad04713');
  expect(check).toBeNull();
  check = await createStixPattern(testContext, ADMIN_USER, 'File_MD5__File_sha256', 'c2d6908fe0d2ad04713__c2d6908fe0d2ad04713');
  expect(check).toBeNull();
});

it('Check createStixPattern hash', async () => {
  const check = await createStixPattern(
    testContext,
    ADMIN_USER,
    'File_sha256',
    'e9b45212395f4c2d6908fe0d2ad04713fae3dee8aaacfd52b3f89de7fdb54b88',
  );
  expect(check).toEqual("[file:hashes.'SHA-256' = 'e9b45212395f4c2d6908fe0d2ad04713fae3dee8aaacfd52b3f89de7fdb54b88']");
});

it('Check stix indicator syntax', async () => {
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'stix', '[ipv4-addr:value = \'195.206.105.217\']');
  expect(check).toEqual({ valid: true });
});

it('Check stix indicator bad pattern', async () => {
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'stix', '5.206.105.217');
  expect(check.valid).toEqual(false);
  expect(check.reason).toContain('missing square brackets');
});

it('Check yara indicator syntax', async () => {
  const correctYaraPattern = `rule CrowdStrike_CSA_240859_02 : av_eliminator 
{
    meta:
        copyright = "(c) 2024 CrowdStrike Inc."
        description = "AvEliminator log strings and constants"
        reports = "CSA-240859"
        version = "202407260716"
        last_modified = "2024-07-26"
        malware_family = "AvEliminator"
    strings:
        $pdb = "A:\\\\Current\\\\AvEleminator\\\\Bin\\\\AVEleminatorDrv.pdb"
        $driver = "\\\\Driver\\\\mselemx" wide
        $log1 = "+++++++++++++++++T E S T++++++++++++++++++"
        $log2 = "[%s] System range start is %p, code mapped at %p\\r\\n"
        $log3 = "[%s] Current Process : %lu (%p) Current Thread : %lu (%p)\\r\\n"
        $log4 = "[%s] KeGetCurrentIrql=%s\\r\\n"
        $log5 = "ObRegisterCallbacks() failed! status: %i"
        $log6 = "Disable_protection"
    condition:
        uint16(0) == 0x5a4d and
        (3 of ($log*) or $pdb or $driver)
}`;
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'yara', correctYaraPattern);
  expect(check).toEqual({ valid: true });
});

it('Check yara indicator bad pattern', async () => {
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'yara', 'rule aa');
  expect(check.valid).toEqual(false);
  expect(check.reason).toMatch(/^SyntaxError: .*syntax error/);
});

it('Check snort indicator bad pattern carries the reason', async () => {
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'snort', 'alert tcp any any -> any any (msg:"x"; sid:1;');
  expect(check.valid).toEqual(false);
  expect(check.reason).toMatch(/^SyntaxError: /);
});

const SIGMA_HASHES_RULE = `title: Known bad hashes
id: 5d4c2a3e-6b1f-4f0e-9c1a-0a2b3c4d5e6f
status: experimental
author: OpenCTI
date: 2026-12-05
tags:
  - attack.execution
logsource:
  category: process_creation
  product: windows
detection:
  selection_sha256:
    Hashes|contains:
      - 'SHA256=e9b45212395f4c2d6908fe0d2ad04713fae3dee8aaacfd52b3f89de7fdb54b88'
  selection_md5:
    Hashes|contains:
      - 'MD5=0123456789abcdef0123456789abcdef'
      - 'MD5=fedcba9876543210fedcba9876543210'
  condition: 1 of selection_*
level: high
`;

it('Check sigma indicator with several hash selections', async () => {
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'sigma', SIGMA_HASHES_RULE);
  expect(check).toEqual({ valid: true });
});

it('Check sigma indicator with an invalid id carries the reason', async () => {
  const rule = SIGMA_HASHES_RULE.replace('id: 5d4c2a3e-6b1f-4f0e-9c1a-0a2b3c4d5e6f', 'id: not-a-uuid');
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'sigma', rule);
  expect(check.valid).toEqual(false);
  expect(check.reason).toEqual('SigmaIdentifierError: Sigma rule identifier must be an UUID');
});

it('Check sigma multi-document collection with action global', async () => {
  const rule = `action: global
title: Global rule
id: 7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d
status: test
detection:
  condition: selection
level: medium
---
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\a.exe'
---
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: '/a'
`;
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'sigma', rule);
  expect(check).toEqual({ valid: true });
});

it('Check unchecked pattern type is valid', async () => {
  const check = await checkIndicatorSyntax(testContext, ADMIN_USER, 'spl', 'index=main');
  expect(check).toEqual({ valid: true });
});

it('Check child python execution ignores a shell set on the object prototype', async () => {
  Object.prototype.shell = '/nonexistent/shell';
  try {
    const result = await execChildPython(
      testContext,
      ADMIN_USER,
      './src/python/runtime',
      'stix2_create_pattern.py',
      ['File_sha256', 'e9b45212395f4c2d6908fe0d2ad04713fae3dee8aaacfd52b3f89de7fdb54b88'],
    );
    expect(result.data).toEqual("[file:hashes.'SHA-256' = 'e9b45212395f4c2d6908fe0d2ad04713fae3dee8aaacfd52b3f89de7fdb54b88']");
  } finally {
    delete Object.prototype.shell;
  }
});

it('Check child python interpreter of the virtual environment', () => {
  const venv = mkdtempSync(path.join(tmpdir(), 'opencti-venv-'));
  try {
    const purelib = path.join(venv, 'lib', 'python3.12', 'site-packages');
    mkdirSync(purelib, { recursive: true });
    // a directory junction on Windows, where a symlink needs a privilege, as link_site_packages.py does
    symlinkSync(purelib, path.join(venv, 'site-packages'), 'junction');
    writeFileSync(path.join(venv, 'pyvenv.cfg'), 'home = /usr/bin\n');
    const python = path.join(venv, 'bin', 'python3');
    expect(findVenvPython(path.join(venv, 'site-packages'), 'linux')).toEqual(python);
    expect(findVenvPython(purelib, 'linux')).toEqual(python);
    expect(findVenvPython(path.join(venv, 'site-packages'), 'win32')).toEqual(path.join(venv, 'Scripts', 'python.exe'));
    expect(findVenvPython(path.join(tmpdir(), 'no-such-venv', 'site-packages'))).toBeUndefined();
    expect(findVenvPython(undefined)).toBeUndefined();
  } finally {
    rmSync(venv, { recursive: true, force: true });
  }
});
