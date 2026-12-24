// Client setup instructions for a repository, as shown on its "Set me up"
// tab. The commands follow docs/NATIVE_REGISTRIES.md: Docker, npm, PyPI and
// NuGet are served natively for local repositories, Helm charts through /helm,
// Maven can read from /maven, and every other format through the REST upload API.
//
// Each step has a translation key for its title and a command. <API_KEY>
// stands for the whole API key exactly as shown when it was created: it
// already contains the key ID ("<key_id>:<secret>"), so users must not add
// the key ID again. pip reads credentials from a URL, where the ':' must be
// written as %3A: those commands use <API_KEY_URLENCODED>.

export const API_KEY_PLACEHOLDER = '<API_KEY>';
export const API_KEY_URL_PLACEHOLDER = '<API_KEY_URLENCODED>';

const pipIndexURL = (origin, name) =>
  `${origin.replace('://', `://__token__:${API_KEY_URL_PLACEHOLDER}@`)}/pypi/${name}/simple/`;

export const isRemoteRepository = (repo) => Boolean(repo?.remote_url || repo?.cloud_provider);

// A proxy repository: reads come from a public registry through SecureStor.
export const isProxyRepository = (repo) => Boolean(repo?.remote_url) && !repo?.cloud_provider;

// registryOrigin is where the backend serves registries: the API origin,
// which may differ from the page's origin.
export const registryOrigin = (apiBaseURL, pageHref) => {
  try {
    return new URL(apiBaseURL || '/', pageHref).origin;
  } catch {
    return '';
  }
};

const hostOf = (origin) => origin.replace(/^https?:\/\//, '');

const dockerSteps = (origin, name) => {
  const host = hostOf(origin);
  const image = `${host}/${name}/my-app:1.0.0`;
  return [
    { titleKey: 'login', code: `docker login ${host} -u ci -p '${API_KEY_PLACEHOLDER}'` },
    { titleKey: 'push', code: `docker tag my-app:1.0.0 ${image}\ndocker push ${image}` },
    { titleKey: 'pull', code: `docker pull ${image}` },
  ];
};

const npmSteps = (origin, name) => {
  const registry = `${origin}/npm/${name}/`;
  return [
    {
      titleKey: 'configure',
      code: `npm config set registry ${registry}\nnpm config set //${hostOf(origin)}/npm/${name}/:_authToken '${API_KEY_PLACEHOLDER}'`,
    },
    { titleKey: 'publish', code: 'npm publish' },
    { titleKey: 'install', code: 'npm install my-package' },
  ];
};

const pypiSteps = (origin, name) => [
  {
    titleKey: 'publish',
    code: `twine upload --repository-url ${origin}/pypi/${name}/ \\\n  -u __token__ -p '${API_KEY_PLACEHOLDER}' dist/*`,
  },
  {
    titleKey: 'install',
    code: `pip install --index-url '${pipIndexURL(origin, name)}' my-package`,
  },
];

// dotnet stores the key encrypted only on Windows; elsewhere it must be told
// to keep it in clear text (in the user's NuGet.Config).
const nugetSource = (origin, name) => ({
  titleKey: 'configure',
  code: [
    `dotnet nuget add source ${origin}/nuget/${name}/v3/index.json \\`,
    `  -n securestor-${name} -u ci -p '${API_KEY_PLACEHOLDER}' \\`,
    '  --store-password-in-clear-text',
  ].join('\n'),
});

const nugetSteps = (origin, name) => [
  nugetSource(origin, name),
  {
    titleKey: 'publish',
    code: `dotnet pack -c Release\ndotnet nuget push bin/Release/MyPackage.1.0.0.nupkg -s securestor-${name} -k '${API_KEY_PLACEHOLDER}'`,
  },
  { titleKey: 'install', code: `dotnet add package MyPackage -s securestor-${name}` },
];

const helmSteps = (origin, name) => [
  { titleKey: 'configure', code: `helm repo add ${name} ${origin}/helm/${name} --username ci --password '${API_KEY_PLACEHOLDER}'` },
  { titleKey: 'publish', code: `curl -u 'ci:${API_KEY_PLACEHOLDER}' -F chart=@my-chart-0.1.0.tgz \\\n  ${origin}/helm/${name}/api/charts` },
  { titleKey: 'install', code: `helm repo update\nhelm install my-release ${name}/my-chart` },
];

const restSteps = (origin, repo) => [
  {
    titleKey: 'upload',
    code: [
      `curl -X POST ${origin}/api/v1/artifacts/upload \\`,
      `  -H "Authorization: Bearer ${API_KEY_PLACEHOLDER}" \\`,
      '  -F "file=@my-artifact.bin" \\',
      '  -F "name=my-artifact" \\',
      '  -F "version=1.0.0" \\',
      `  -F "repository_id=${repo.id}"`,
    ].join('\n'),
  },
  {
    titleKey: 'download',
    code: `curl -H "Authorization: Bearer ${API_KEY_PLACEHOLDER}" -OJ \\\n  ${origin}/api/v1/artifacts/<artifact-id>/download`,
  },
];

// Maven reads local repositories by path, so files are uploaded under their
// path in the Maven layout. There is no `mvn deploy` yet.
const mavenSteps = (origin, repo) => [
  {
    titleKey: 'upload',
    code: [
      'for f in core-1.0.0.jar core-1.0.0.pom; do',
      `  curl -X POST ${origin}/api/v1/artifacts/upload \\`,
      `    -H "Authorization: Bearer ${API_KEY_PLACEHOLDER}" \\`,
      '    -F "file=@$f" -F "name=com/acme/core/1.0.0/$f" -F "version=1.0.0" \\',
      `    -F "repository_id=${repo.id}"`,
      'done',
    ].join('\n'),
  },
  {
    titleKey: 'configureMavenServer',
    code: [
      '<!-- ~/.m2/settings.xml -->',
      '<settings>',
      '  <servers>',
      `    <server><id>securestor-${repo.name}</id><username>ci</username><password>${API_KEY_PLACEHOLDER}</password></server>`,
      '  </servers>',
      '</settings>',
    ].join('\n'),
  },
  {
    titleKey: 'configureMavenProject',
    code: [
      '<!-- pom.xml -->',
      '<repositories>',
      `  <repository><id>securestor-${repo.name}</id><url>${origin}/maven/${repo.name}/</url></repository>`,
      '</repositories>',
    ].join('\n'),
  },
];

const NATIVE = { docker: dockerSteps, npm: npmSteps, pypi: pypiSteps, nuget: nugetSteps, helm: helmSteps };

// Pull-only commands for remote (proxy) repositories. Packages come from the
// public registry through SecureStor, which caches, checks and gates them.
const remoteDockerSteps = (origin, name) => {
  const host = hostOf(origin);
  return [
    { titleKey: 'login', code: `docker login ${host} -u ci -p '${API_KEY_PLACEHOLDER}'` },
    // Docker Hub short names ("alpine") mean library/alpine
    { titleKey: 'pull', code: `docker pull ${host}/${name}/alpine:3.20\ndocker pull ${host}/${name}/bitnami/redis:7.4` },
  ];
};

const remoteNpmSteps = (origin, name) => [
  npmSteps(origin, name)[0],
  { titleKey: 'install', code: 'npm install lodash' },
];

const remotePypiSteps = (origin, name) => [
  {
    titleKey: 'configure',
    // For this shell only: pip config set global would redirect every pip
    // install on the machine and store the key in a config file
    code: `export PIP_INDEX_URL='${pipIndexURL(origin, name)}'`,
  },
  { titleKey: 'install', code: 'pip install requests' },
];

const remoteMavenSteps = (origin, name) => [
  {
    titleKey: 'configureMaven',
    code: [
      '<!-- ~/.m2/settings.xml -->',
      '<settings>',
      '  <servers>',
      `    <server><id>securestor-${name}</id><username>ci</username><password>${API_KEY_PLACEHOLDER}</password></server>`,
      '  </servers>',
      '  <mirrors>',
      `    <mirror><id>securestor-${name}</id><mirrorOf>central</mirrorOf><url>${origin}/maven/${name}/</url></mirror>`,
      '  </mirrors>',
      '</settings>',
    ].join('\n'),
  },
  { titleKey: 'install', code: 'mvn dependency:get -Dartifact=org.slf4j:slf4j-api:2.0.13' },
];

const remoteNugetSteps = (origin, name) => [
  nugetSource(origin, name),
  { titleKey: 'install', code: `dotnet add package Newtonsoft.Json -s securestor-${name}` },
];

const REMOTE = {
  docker: remoteDockerSteps,
  npm: remoteNpmSteps,
  pypi: remotePypiSteps,
  maven: remoteMavenSteps,
  nuget: remoteNugetSteps,
};

// buildSetupInstructions returns { kind, steps } where kind is
// "native" (the package manager talks to SecureStor directly), "rest"
// (upload through the API), "proxy" (a remote repository: pull commands,
// packages come from the public registry through SecureStor),
// "proxyUnsupported" (a remote repository of a format SecureStor does not
// proxy: nothing can be pulled through it) or "remote" (cloud storage).
export const buildSetupInstructions = (repo, origin) => {
  if (!repo?.name || !origin) return { kind: 'rest', steps: [] };
  if (isProxyRepository(repo)) {
    const remote = REMOTE[String(repo.type || '').toLowerCase()];
    return remote ? { kind: 'proxy', steps: remote(origin, repo.name) } : { kind: 'proxyUnsupported', steps: [] };
  }
  if (isRemoteRepository(repo)) return { kind: 'remote', steps: [] };
  const native = NATIVE[String(repo.type || '').toLowerCase()];
  if (native) return { kind: 'native', steps: native(origin, repo.name) };
  if (String(repo.type || '').toLowerCase() === 'maven') return { kind: 'rest', steps: mavenSteps(origin, repo) };
  return { kind: 'rest', steps: restSteps(origin, repo) };
};
