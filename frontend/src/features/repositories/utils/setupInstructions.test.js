import { buildSetupInstructions, registryOrigin, isRemoteRepository } from './setupInstructions';

const origin = 'https://registry.example.com';
const codeOf = (result) => result.steps.map(step => step.code).join('\n');

describe('buildSetupInstructions', () => {
  it('gives Docker login, push and pull against the repository path', () => {
    const result = buildSetupInstructions({ name: 'containers', type: 'docker' }, origin);
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['login', 'push', 'pull', 'pushModel']);
    expect(codeOf(result)).toContain('docker login registry.example.com');
    expect(codeOf(result)).toContain('docker push registry.example.com/containers/my-app:1.0.0');
    expect(codeOf(result)).toContain('--push registry.example.com/containers/my-model:1.0.0');
  });

  it('points npm at /npm/<repo>/ with an auth token for that path', () => {
    const code = codeOf(buildSetupInstructions({ name: 'js', type: 'npm' }, origin));
    expect(code).toContain('npm config set registry https://registry.example.com/npm/js/');
    expect(code).toContain("//registry.example.com/npm/js/:_authToken '<API_KEY>'");
  });

  it('gives twine and pip commands, with the key colon encoded for pip', () => {
    const code = codeOf(buildSetupInstructions({ name: 'py', type: 'pypi' }, origin));
    expect(code).toContain('twine upload --repository-url https://registry.example.com/pypi/py/');
    expect(code).toContain("pip install --index-url 'https://__token__:<API_KEY_URLENCODED>@registry.example.com/pypi/py/simple/'");
    // The key already contains its ID: never ask for the ID and secret separately
    expect(code).not.toContain('<key_id>');
  });

  it('adds the NuGet v3 feed as a dotnet source and pushes with the API key', () => {
    const result = buildSetupInstructions({ name: 'dotnet', type: 'nuget' }, origin);
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'publish', 'install']);
    const code = codeOf(result);
    expect(code).toContain('dotnet nuget add source https://registry.example.com/nuget/dotnet/v3/index.json');
    expect(code).toContain("-n securestor-dotnet -u ci -p '<API_KEY>'");
    expect(code).toContain("dotnet nuget push bin/Release/MyPackage.1.0.0.nupkg -s securestor-dotnet -k '<API_KEY>'");
    expect(code).toContain('dotnet add package MyPackage -s securestor-dotnet');
  });

  it('points the go command at the repository and uploads a zip made by git', () => {
    const result = buildSetupInstructions({ name: 'mods', type: 'go' }, 'https://registry.example.com:8443');
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'publish', 'install']);
    const code = codeOf(result);
    expect(code).toContain('machine registry.example.com:8443 login ci password <API_KEY>');
    expect(code).toContain("GOPROXY='https://registry.example.com:8443/go/mods,https://proxy.golang.org,direct'");
    expect(code).toContain('git archive --format=zip --prefix="$MODULE@$VERSION/"');
    expect(code).toContain('"https://registry.example.com:8443/go/mods/$MODULE/@v/$VERSION.zip"');
    expect(code).not.toContain('GOPRIVATE');
  });

  it('names the Cargo registry after the repository', () => {
    const result = buildSetupInstructions({ name: 'crates', type: 'cargo' }, origin);
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'login', 'publish', 'install']);
    const code = codeOf(result);
    expect(code).toContain('[registries.crates]\nindex = "sparse+https://registry.example.com/cargo/crates/index/"\ncredential-provider = "cargo:token"');
    expect(code).toContain('cargo publish --registry crates');
  });

  it('gives apt the key, the credentials and the source', () => {
    const result = buildSetupInstructions({ name: 'debs', type: 'apt' }, 'https://registry.example.com:8443');
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['publish', 'configure', 'install']);
    const code = codeOf(result);
    expect(code).toContain('  https://registry.example.com:8443/apt/debs/pool/stable/main/');
    expect(code).toContain("echo 'machine registry.example.com:8443/apt/debs login ci password <API_KEY>' \\\n");
    expect(code).toContain('URIs: https://registry.example.com:8443/apt/debs\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/debs.asc\nEOF');
  });

  it('gives dnf the key, the credentials and the channel', () => {
    const result = buildSetupInstructions({ name: 'pkgs', type: 'rpm' }, 'https://registry.example.com:8443');
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['publish', 'configure', 'install']);
    const code = codeOf(result);
    expect(code).toContain('  https://registry.example.com:8443/rpm/pkgs/stable/');
    expect(code).toContain('[pkgs]\nname=pkgs\nbaseurl=https://registry.example.com:8443/rpm/pkgs/stable/\nusername=ci\npassword=<API_KEY>\nrepo_gpgcheck=1\n');
  });

  it('adds the repository as a Conan remote and logs in', () => {
    const result = buildSetupInstructions({ name: 'cpp', type: 'conan' }, 'https://registry.example.com:8443');
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'publish', 'install']);
    const code = codeOf(result);
    expect(code).toContain("conan remote add cpp https://registry.example.com:8443/conan/cpp\nconan remote login cpp ci -p '<API_KEY>'");
    expect(code).toContain('conan upload "my-package/1.0.0" -r cpp -c');
  });

  it('warns when Terraform would refuse the host name', () => {
    const warning = (type, at) => buildSetupInstructions({ name: 'infra', type }, at).warning;
    expect(warning('terraform', 'https://localhost:8443')).toBe('terraformHost');
    expect(warning('terraform', 'https://registry.example.com')).toBeUndefined();
    expect(warning('terraform', 'https://127.0.0.1:8443')).toBeUndefined();
    expect(warning('docker', 'https://localhost:8443')).toBeUndefined();
  });

  it('shows how to publish and use a Terraform provider', () => {
    const code = codeOf(buildSetupInstructions({ name: 'infra', type: 'terraform' }, 'https://registry.example.com:8443'));
    expect(code).toContain(`-T "$f" https://registry.example.com:8443/terraform/infra/\n`);
    expect(code).toContain('source  = "registry.example.com:8443/infra/acme"');
  });

  it('shows the module address, the credentials and the upload for Terraform', () => {
    const result = buildSetupInstructions({ name: 'infra', type: 'terraform' }, 'https://registry.example.com:8443');
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'publish', 'install', 'publishProvider', 'installProvider']);
    const code = codeOf(result);
    expect(code).toContain('credentials "registry.example.com:8443" {\n  token = "<API_KEY>"\n}');
    expect(code).toContain("curl -f -u 'ci:<API_KEY>' -T module.tar.gz \\\n  https://registry.example.com:8443/terraform/infra/my-module/aws/1.0.0.tar.gz");
    expect(code).toContain('source  = "registry.example.com:8443/infra/my-module/aws"');
  });

  it('points the Hugging Face client at model and dataset repositories', () => {
    const models = buildSetupInstructions({ name: 'ml', type: 'model' }, origin);
    expect(models.kind).toBe('native');
    expect(models.steps.map(s => s.titleKey)).toEqual(['configure', 'publish', 'install']);
    expect(codeOf(models)).toContain("export HF_ENDPOINT=https://registry.example.com/hf/ml\nexport HF_TOKEN='<API_KEY>'\nexport HF_HUB_DISABLE_XET=1");
    expect(codeOf(models)).toContain('hf upload my-team/my-model ./my-folder');
    expect(codeOf(models)).not.toContain('--repo-type');
    const data = codeOf(buildSetupInstructions({ name: 'data', type: 'dataset' }, origin));
    expect(data).toContain('hf upload my-team/my-dataset ./my-folder --repo-type dataset');
    expect(data).toContain('hf download my-team/my-dataset --repo-type dataset');
  });

  it('uses the Helm repository and chart upload endpoints', () => {
    const code = codeOf(buildSetupInstructions({ name: 'charts', type: 'helm' }, origin));
    expect(code).toContain('helm repo add charts https://registry.example.com/helm/charts');
    expect(code).toContain('-F chart=@my-chart-0.1.0.tgz');
    expect(code).toContain('https://registry.example.com/helm/charts/api/charts');
  });

  it('falls back to the REST upload API for other formats', () => {
    const result = buildSetupInstructions({ id: 'r-1', name: 'fw', type: 'firmware' }, origin);
    expect(result.kind).toBe('rest');
    expect(codeOf(result)).toContain('-F "repository_id=r-1"');
    expect(codeOf(result)).toContain('https://registry.example.com/api/v1/artifacts/upload');
  });

  it('shows how to deploy to a Maven repository and read from it', () => {
    const result = buildSetupInstructions({ id: 'r-2', name: 'libs', type: 'maven' }, origin);
    expect(result.kind).toBe('native');
    expect(result.steps.map(s => s.titleKey)).toEqual(['configureMavenServer', 'configureMavenDeploy', 'publish', 'configureMavenProject']);
    const code = codeOf(result);
    // Maven finds the key by the repository's id
    expect(code.match(/<id>securestor-libs<\/id>/g)).toHaveLength(3);
    expect(code.match(/<url>https:\/\/registry\.example\.com\/maven\/libs\/<\/url>/g)).toHaveLength(2);
    expect(code).toContain('<distributionManagement>');
    expect(code).toContain('mvn deploy');
  });

  describe('remote repositories', () => {
    const remote = (type, name) => buildSetupInstructions({ name, type, remote_url: 'https://upstream.example' }, origin);

    it('points pip at the repository index, never at twine', () => {
      const result = remote('pypi', 'pypi-remote');
      expect(result.kind).toBe('proxy');
      expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'install']);
      expect(codeOf(result)).toContain("export PIP_INDEX_URL='https://__token__:<API_KEY_URLENCODED>@registry.example.com/pypi/pypi-remote/simple/'");
      // Never change the machine-wide pip configuration
      expect(codeOf(result)).not.toContain('pip config set global');
      expect(codeOf(result)).not.toContain('twine');
    });

    it('adds a remote NuGet feed and installs from nuget.org without pushing', () => {
      const result = remote('nuget', 'nuget-org');
      expect(result.kind).toBe('proxy');
      expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'install']);
      expect(codeOf(result)).toContain('https://registry.example.com/nuget/nuget-org/v3/index.json');
      expect(codeOf(result)).toContain('dotnet add package Newtonsoft.Json -s securestor-nuget-org');
      expect(codeOf(result)).not.toContain('dotnet nuget push');
    });

    it('points npm at the repository and installs without publishing', () => {
      const result = remote('npm', 'npmjs');
      expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'install']);
      expect(codeOf(result)).toContain('npm config set registry https://registry.example.com/npm/npmjs/');
      expect(codeOf(result)).not.toContain('npm publish');
    });

    it('pulls Docker Hub images under the repository path', () => {
      const result = remote('docker', 'hub');
      expect(result.steps.map(s => s.titleKey)).toEqual(['login', 'pull']);
      expect(codeOf(result)).toContain('docker pull registry.example.com/hub/alpine:3.20');
      expect(codeOf(result)).not.toContain('docker push');
    });

    it('mirrors Maven Central to the repository', () => {
      const code = codeOf(remote('maven', 'central'));
      expect(code).toContain('<mirrorOf>central</mirrorOf><url>https://registry.example.com/maven/central/</url>');
      expect(code).toContain('<server><id>securestor-central</id>');
    });

    it('sends the go command here only', () => {
      const result = remote('go', 'go-public');
      expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'install']);
      expect(codeOf(result)).toContain("go env -w GOPROXY='https://registry.example.com/go/go-public'");
      expect(codeOf(result)).toContain('machine registry.example.com login ci');
      expect(codeOf(result)).not.toContain('GONOSUMDB');
    });

    it('replaces crates.io for Cargo', () => {
      const result = remote('cargo', 'crates-public');
      expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'login', 'install']);
      expect(codeOf(result)).toContain('index = "sparse+https://registry.example.com/cargo/crates-public/index/"');
      expect(codeOf(result)).toContain('[source.crates-io]\nreplace-with = "crates-public"');
      expect(codeOf(result)).not.toContain('cargo publish');
    });

    it('sets up Conan without ConanCenter', () => {
      const result = remote('conan', 'cpp-public');
      expect(result.steps.map(s => s.titleKey)).toEqual(['configure', 'install']);
      expect(codeOf(result)).toContain('conan remote add cpp-public https://registry.example.com/conan/cpp-public');
      expect(codeOf(result)).toContain('conan remote disable conancenter');
      expect(codeOf(result)).not.toContain('conan upload');
    });

    it('gives the Hugging Face client time for the scan', () => {
      const code = codeOf(remote('dataset', 'hub-data'));
      expect(code).toContain('export HF_ENDPOINT=https://registry.example.com/hf/hub-data');
      expect(code).toContain('export HF_HUB_DOWNLOAD_TIMEOUT=600');
      expect(code).toContain('hf download stanfordnlp/imdb --repo-type dataset');
      expect(codeOf(remote('model', 'hub'))).not.toContain('--repo-type');
    });

    it('sends Terraform and OpenTofu here for their own public registry', () => {
      const steps = (url) => codeOf(buildSetupInstructions({ name: 'tf', type: 'terraform', remote_url: url }, origin));
      const terraform = steps('https://registry.terraform.io');
      expect(terraform).toContain('host "registry.terraform.io" {');
      expect(terraform).toContain('"providers.v1" = "https://registry.example.com/terraform/tf/-/providers/"');
      expect(terraform).toContain('credentials "registry.terraform.io" {');
      expect(steps('https://registry.opentofu.org')).toContain('host "registry.opentofu.org" {');
      expect(steps('https://registry.opentofu.org')).toContain('tofu init');
    });

    it('says when a remote format cannot be pulled through', () => {
      expect(remote('helm', 'charts')).toEqual({ kind: 'proxyUnsupported', steps: [] });
    });
  });

  it('gives no commands for cloud repositories', () => {
    expect(buildSetupInstructions({ name: 'bucket', type: 'npm', cloud_provider: 's3' }, origin))
      .toEqual({ kind: 'remote', steps: [] });
    expect(isRemoteRepository({ cloud_provider: 's3' })).toBe(true);
  });
});

describe('registryOrigin', () => {
  it('uses the API origin when it is absolute', () => {
    expect(registryOrigin('https://api.example.com/', 'https://app.example.com/x')).toBe('https://api.example.com');
  });

  it('resolves a relative API base against the page', () => {
    expect(registryOrigin('', 'https://app.example.com/repositories')).toBe('https://app.example.com');
  });
});
