export type LifecycleScriptName = 'preinstall' | 'install' | 'postinstall';

export type PackageJson = {
  scripts?: Record<string, unknown>;
};

export type LifecycleScript = {
  name: LifecycleScriptName;
  command: string;
};

export function scanLifecycleScripts(packageJson: PackageJson): LifecycleScript[] {
  if (packageJson === null || typeof packageJson !== 'object' || Array.isArray(packageJson) || Object.getPrototypeOf(packageJson) !== Object.prototype) {
    throw new Error('Package JSON must be an ordinary data object.');
  }
  const scriptsDescriptor = Object.getOwnPropertyDescriptor(packageJson, 'scripts');
  if (scriptsDescriptor !== undefined && !('value' in scriptsDescriptor)) throw new Error('Package JSON scripts must be an own data property.');
  const scripts = scriptsDescriptor?.value;
  if (scripts !== undefined && (scripts === null || typeof scripts !== 'object' || Array.isArray(scripts) || Object.getPrototypeOf(scripts) !== Object.prototype)) {
    throw new Error('Package JSON scripts must be an ordinary data object.');
  }
  const lifecycleScriptNames: LifecycleScriptName[] = [
    'preinstall',
    'install',
    'postinstall',
  ];

  return lifecycleScriptNames.flatMap((name) => {
    const descriptor = scripts === undefined ? undefined : Object.getOwnPropertyDescriptor(scripts, name);
    if (descriptor !== undefined && !('value' in descriptor)) throw new Error(`Lifecycle script ${name} must be an own data property.`);
    const command = descriptor?.value;

    if (typeof command !== 'string') {
      return [];
    }

    return [{ name, command }];
  });
}
