export type LifecycleScriptName = 'preinstall' | 'install' | 'postinstall';

export type PackageJson = {
  scripts?: Record<string, unknown>;
};

export type LifecycleScript = {
  name: LifecycleScriptName;
  command: string;
};

export function scanLifecycleScripts(packageJson: PackageJson): LifecycleScript[] {
  const lifecycleScriptNames: LifecycleScriptName[] = [
    'preinstall',
    'install',
    'postinstall',
  ];

  return lifecycleScriptNames.flatMap((name) => {
    const command = packageJson.scripts?.[name];

    if (typeof command !== 'string') {
      return [];
    }

    return [{ name, command }];
  });
}
