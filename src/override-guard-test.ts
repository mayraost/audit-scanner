// Selbsttest Override-Guard (v1.9.11) — offline. Seit `--include-dev-deps` sieht
// der Scan auch transitive Dev-Deps; ein flaches `overrides`-Feld trifft dort
// jeden Konsumenten, auch die auf einem anderen Major (minimatch 3 vs. 11).
import { filterUnsafeOverrides, type FixFinding } from './fix-pr.js';

const finding = (pkg: string, patched: string): FixFinding => ({
  pkg, version: '0.0.0', patched, ghsas: ['GHSA-test'], severity: 'high',
  manifestEco: 'npm', manifestPath: 'package-lock.json',
});

export function overrideGuardTest(): number {
  const pkg = JSON.stringify({ devDependencies: { eslint: '10.0.0', semver: '7.0.0' } });
  const lock = JSON.stringify({
    packages: {
      'node_modules/minimatch': { version: '3.1.5' },
      'node_modules/eslint/node_modules/minimatch': { version: '11.0.8' },
      'node_modules/brace-expansion': { version: '5.0.1' },
      'node_modules/a/node_modules/brace-expansion': { version: '5.0.2' },
      'node_modules/semver': { version: '7.0.0' },
      'node_modules/a/node_modules/semver': { version: '6.0.0' },
    },
  });
  const { safe, skipped } = filterUnsafeOverrides(
    pkg,
    lock,
    [finding('minimatch', '11.0.10'), finding('brace-expansion', '5.0.6'), finding('semver', '7.7.0')]
  );
  const names = safe.map((f) => f.pkg).sort().join(',');
  const checks: Array<[string, boolean]> = [
    ['mehrere Majors transitiv → kein Override', !safe.some((f) => f.pkg === 'minimatch')],
    ['Hinweis nennt Paket und Majors', /minimatch.*3, 11/.test(skipped.join('\n'))],
    ['ein Major → Override bleibt; direkte Dep bleibt', names === 'brace-expansion,semver'],
    ['ohne Lockfile unverändert', filterUnsafeOverrides(pkg, null, [finding('minimatch', '11.0.10')]).safe.length === 1],
  ];
  let ok = true;
  for (const [name, pass] of checks) {
    process.stdout.write(`${pass ? 'PASS' : 'FAIL'} ${name}\n`);
    ok &&= pass;
  }
  return ok ? 0 : 1;
}
