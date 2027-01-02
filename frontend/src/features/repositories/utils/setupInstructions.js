// Client setup instructions for a repository, as shown on its "Set me up"
// tab. The commands follow docs/NATIVE_REGISTRIES.md: Docker, npm, PyPI,
// NuGet, Maven, Go, Cargo, APT, RPM, Conan, Hugging Face (models and
// datasets) and Terraform are served natively for local repositories, Helm charts through
// /helm, and every other format through the REST upload API.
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
    { titleKey: 'pushModel', code: `docker model package --gguf "$PWD/model.gguf" --push ${host}/${name}/my-model:1.0.0` },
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

// The id in pom.xml must be the one of the server in settings.xml: Maven looks
// the key up by it.
const mavenSteps = (origin, name) => {
  const repository = `<id>securestor-${name}</id><url>${origin}/maven/${name}/</url>`;
  return [
    {
      titleKey: 'configureMavenServer',
      code: [
        '<!-- ~/.m2/settings.xml -->',
        '<settings>',
        '  <servers>',
        `    <server><id>securestor-${name}</id><username>ci</username><password>${API_KEY_PLACEHOLDER}</password></server>`,
        '  </servers>',
        '</settings>',
      ].join('\n'),
    },
    {
      titleKey: 'configureMavenDeploy',
      code: [
        '<!-- pom.xml -->',
        '<distributionManagement>',
        `  <repository>${repository}</repository>`,
        '</distributionManagement>',
      ].join('\n'),
    },
    { titleKey: 'publish', code: 'mvn deploy' },
    {
      titleKey: 'configureMavenProject',
      code: [
        '<!-- pom.xml -->',
        '<repositories>',
        `  <repository>${repository}</repository>`,
        '</repositories>',
      ].join('\n'),
    },
  ];
};

// The go command cannot publish, so a module zip made by git is uploaded. Only
// the public checksum database must not be asked about private modules:
// GOPRIVATE would also make go bypass this repository. go looks its key up in
// .netrc by host and port.
const goSteps = (origin, name) => [
  {
    titleKey: 'configure',
    code: [
      `echo 'machine ${hostOf(origin)} login ci password ${API_KEY_PLACEHOLDER}' >> ~/.netrc`,
      'chmod 600 ~/.netrc',
      `go env -w GOPROXY='${origin}/go/${name},https://proxy.golang.org,direct'`,
      "go env -w GONOSUMDB='example.com/my-team/*'",
    ].join('\n'),
  },
  {
    titleKey: 'publish',
    code: [
      'MODULE=example.com/my-team/my-module VERSION=v1.0.0',
      'git archive --format=zip --prefix="$MODULE@$VERSION/" -o module.zip "$VERSION"',
      `curl -f -u 'ci:${API_KEY_PLACEHOLDER}' -T module.zip \\\n  "${origin}/go/${name}/$MODULE/@v/$VERSION.zip"`,
    ].join('\n'),
  },
  { titleKey: 'install', code: 'go get example.com/my-team/my-module@v1.0.0' },
];

const cargoSteps = (origin, name) => [
  {
    titleKey: 'configure',
    code: [
      '# ~/.cargo/config.toml',
      `[registries.${name}]`,
      `index = "sparse+${origin}/cargo/${name}/index/"`,
      'credential-provider = "cargo:token"',
    ].join('\n'),
  },
  // Cargo asks for the token, so the key does not end up in the shell history
  { titleKey: 'login', code: `cargo login --registry ${name}` },
  { titleKey: 'publish', code: `cargo publish --registry ${name}` },
  { titleKey: 'install', code: `cargo add my-crate --registry ${name}` },
];

const aptSteps = (origin, name) => [
  {
    titleKey: 'publish',
    // The folders are the suite and the component; curl adds the file name
    code: `curl -f -u 'ci:${API_KEY_PLACEHOLDER}' -T my-package_1.0_amd64.deb \\\n  ${origin}/apt/${name}/pool/stable/main/`,
  },
  {
    titleKey: 'configure',
    code: [
      'sudo install -d -m 0755 /etc/apt/keyrings',
      `curl -fsS -u 'ci:${API_KEY_PLACEHOLDER}' ${origin}/apt/${name}/key.asc \\`,
      `  | sudo tee /etc/apt/keyrings/${name}.asc >/dev/null`,
      '',
      `sudo install -m 0600 /dev/null /etc/apt/auth.conf.d/${name}.conf`,
      `echo 'machine ${hostOf(origin)}/apt/${name} login ci password ${API_KEY_PLACEHOLDER}' \\`,
      `  | sudo tee /etc/apt/auth.conf.d/${name}.conf >/dev/null`,
      '',
      `sudo tee /etc/apt/sources.list.d/${name}.sources >/dev/null <<'EOF'`,
      'Types: deb',
      `URIs: ${origin}/apt/${name}`,
      'Suites: stable',
      'Components: main',
      `Signed-By: /etc/apt/keyrings/${name}.asc`,
      'EOF',
    ].join('\n'),
  },
  { titleKey: 'install', code: 'sudo apt update\nsudo apt install my-package' },
];

const rpmSteps = (origin, name) => [
  {
    titleKey: 'publish',
    // The folder is the channel; curl adds the file name
    code: `curl -f -u 'ci:${API_KEY_PLACEHOLDER}' -T my-package-1.0-1.x86_64.rpm \\\n  ${origin}/rpm/${name}/stable/`,
  },
  {
    titleKey: 'configure',
    code: [
      `curl -fsS -u 'ci:${API_KEY_PLACEHOLDER}' ${origin}/rpm/${name}/key.asc \\`,
      `  | sudo tee /etc/pki/rpm-gpg/${name}.asc >/dev/null`,
      '',
      `sudo install -m 0600 /dev/null /etc/yum.repos.d/${name}.repo`,
      `sudo tee /etc/yum.repos.d/${name}.repo >/dev/null <<'EOF'`,
      `[${name}]`,
      `name=${name}`,
      `baseurl=${origin}/rpm/${name}/stable/`,
      'username=ci',
      `password=${API_KEY_PLACEHOLDER}`,
      'repo_gpgcheck=1',
      `gpgkey=file:///etc/pki/rpm-gpg/${name}.asc`,
      'gpgcheck=0',
      'EOF',
    ].join('\n'),
  },
  { titleKey: 'install', code: 'sudo dnf install my-package' },
];

const conanSteps = (origin, name) => [
  {
    titleKey: 'configure',
    code: `conan remote add ${name} ${origin}/conan/${name}\nconan remote login ${name} ci -p '${API_KEY_PLACEHOLDER}'`,
  },
  { titleKey: 'publish', code: `conan create . --version=1.0.0\nconan upload "my-package/1.0.0" -r ${name} -c` },
  { titleKey: 'install', code: `conan install --requires=my-package/1.0.0 -r ${name}` },
];

// hf can only upload large files to other servers than the Hub without Xet
const hfSteps = (option) => (origin, name) => [
  {
    titleKey: 'configure',
    code: `export HF_ENDPOINT=${origin}/hf/${name}\nexport HF_TOKEN='${API_KEY_PLACEHOLDER}'\nexport HF_HUB_DISABLE_XET=1`,
  },
  { titleKey: 'publish', code: `hf upload my-team/my-${option || 'model'} ./my-folder${option && ` --repo-type ${option}`}` },
  { titleKey: 'install', code: `hf download my-team/my-${option || 'model'}${option && ` --repo-type ${option}`}` },
];

// Terraform looks the token up by host and port. Neither terraform nor tofu can publish.
const terraformSteps = (origin, name) => [
  {
    titleKey: 'configure',
    code: `# ~/.terraformrc or ~/.tofurc\ncredentials "${hostOf(origin)}" {\n  token = "${API_KEY_PLACEHOLDER}"\n}`,
  },
  {
    titleKey: 'publish',
    code: `git archive --format=tar.gz -o module.tar.gz v1.0.0\ncurl -f -u 'ci:${API_KEY_PLACEHOLDER}' -T module.tar.gz \\\n  ${origin}/terraform/${name}/my-module/aws/1.0.0.tar.gz`,
  },
  {
    titleKey: 'install',
    code: `module "my_module" {\n  source  = "${hostOf(origin)}/${name}/my-module/aws"\n  version = "~> 1.0"\n}`,
  },
  {
    titleKey: 'publishProvider',
    code: `for f in dist/terraform-provider-*.zip; do\n  curl -f -u 'ci:${API_KEY_PLACEHOLDER}' -T "$f" ${origin}/terraform/${name}/\ndone`,
  },
  {
    titleKey: 'installProvider',
    code: `terraform {\n  required_providers {\n    acme = {\n      source  = "${hostOf(origin)}/${name}/acme"\n      version = "~> 1.0"\n    }\n  }\n}`,
  },
];

const NATIVE = { docker: dockerSteps, npm: npmSteps, pypi: pypiSteps, nuget: nugetSteps, helm: helmSteps, maven: mavenSteps, go: goSteps, cargo: cargoSteps, apt: aptSteps, rpm: rpmSteps, conan: conanSteps, model: hfSteps(''), dataset: hfSteps('dataset'), terraform: terraformSteps };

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

// Without other addresses: the go command would fetch there what this repository refuses
const remoteGoSteps = (origin, name) => [
  {
    titleKey: 'configure',
    code: [...goSteps(origin, name)[0].code.split('\n').slice(0, 2), `go env -w GOPROXY='${origin}/go/${name}'`].join('\n'),
  },
  { titleKey: 'install', code: 'go get github.com/spf13/cobra@latest' },
];

const remoteCargoSteps = (origin, name) => [
  {
    titleKey: 'configure',
    // Projects stay as they are: what they take from crates.io comes from here
    code: `${cargoSteps(origin, name)[0].code}\n\n[source.crates-io]\nreplace-with = "${name}"`,
  },
  { titleKey: 'login', code: `cargo login --registry ${name}` },
  { titleKey: 'install', code: 'cargo add serde' },
];

const remoteConanSteps = (origin, name) => [
  {
    titleKey: 'configure',
    // Conan asks all its remotes: without the last line it can go around this repository
    code: `${conanSteps(origin, name)[0].code}\nconan remote disable conancenter`,
  },
  { titleKey: 'install', code: `conan install --requires=zlib/1.3.1 -r ${name}` },
];

// The first download waits for the scan, longer than the client does by default
const remoteHfSteps = (option, example) => (origin, name) => [
  { titleKey: 'configure', code: `${hfSteps(option)(origin, name)[0].code}\nexport HF_HUB_DOWNLOAD_TIMEOUT=600` },
  { titleKey: 'install', code: `hf download ${example}${option && ` --repo-type ${option}`}` },
];

// Public addresses have no place for a repository, so the clients are told where the public
// registry is. They send this host's key to the addresses given here only.
const remoteTerraformSteps = (origin, name, source) => {
  const openTofu = source.includes('opentofu');
  const host = openTofu ? 'registry.opentofu.org' : 'registry.terraform.io';
  return [
    {
      titleKey: 'configure',
      code: [
        openTofu ? '# ~/.tofurc' : '# ~/.terraformrc',
        `host "${host}" {`,
        '  services = {',
        `    "modules.v1"   = "${origin}/terraform/${name}/"`,
        `    "providers.v1" = "${origin}/terraform/${name}/-/providers/"`,
        '  }',
        '}',
        `credentials "${host}" {`,
        `  token = "${API_KEY_PLACEHOLDER}"`,
        '}',
      ].join('\n'),
    },
    { titleKey: 'install', code: openTofu ? 'tofu init' : 'terraform init' },
  ];
};

const REMOTE = {
  go: remoteGoSteps,
  cargo: remoteCargoSteps,
  conan: remoteConanSteps,
  terraform: remoteTerraformSteps,
  model: remoteHfSteps('', 'openai-community/gpt2'),
  dataset: remoteHfSteps('dataset', 'stanfordnlp/imdb'),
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
    return remote ? { kind: 'proxy', steps: remote(origin, repo.name, repo.remote_url) } : { kind: 'proxyUnsupported', steps: [] };
  }
  if (isRemoteRepository(repo)) return { kind: 'remote', steps: [] };
  const native = NATIVE[String(repo.type || '').toLowerCase()];
  if (native) {
    const result = { kind: 'native', steps: native(origin, repo.name) };
    // Terraform and OpenTofu refuse a registry such as localhost:8443 before they contact it
    if (native === terraformSteps && !hostOf(origin).includes('.')) result.warning = 'terraformHost';
    return result;
  }
  return { kind: 'rest', steps: restSteps(origin, repo) };
};
