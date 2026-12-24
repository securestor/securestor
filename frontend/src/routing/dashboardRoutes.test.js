import { parseDashboardPath, tabPath, repositoryPath, artifactPath } from './dashboardRoutes';

describe('parseDashboardPath', () => {
  it('opens the overview at the root', () => {
    expect(parseDashboardPath('/')).toEqual({ tab: 'overview', repoName: null, artifactId: null });
    expect(parseDashboardPath('')).toEqual({ tab: 'overview', repoName: null, artifactId: null });
  });

  it('maps the first segment to a sidebar screen', () => {
    expect(parseDashboardPath('/security-scan').tab).toBe('security-scan');
    expect(parseDashboardPath('/audit-logs/').tab).toBe('audit-logs');
  });

  it('reads a repository and an artifact under it', () => {
    expect(parseDashboardPath('/repositories/docker-prod')).toEqual({
      tab: 'repositories', repoName: 'docker-prod', artifactId: null,
    });
    expect(parseDashboardPath('/repositories/docker-prod/artifacts/abc-123')).toEqual({
      tab: 'repositories', repoName: 'docker-prod', artifactId: 'abc-123',
    });
  });

  it('reads an artifact reached from the artifacts list', () => {
    expect(parseDashboardPath('/artifacts/abc-123')).toEqual({
      tab: 'artifacts', repoName: null, artifactId: 'abc-123',
    });
    expect(parseDashboardPath('/artifacts')).toEqual({ tab: 'artifacts', repoName: null, artifactId: null });
  });

  it('ignores an incomplete artifact path under a repository', () => {
    expect(parseDashboardPath('/repositories/docker-prod/artifacts').artifactId).toBeNull();
  });

  it('decodes encoded names and survives malformed encoding', () => {
    expect(parseDashboardPath('/repositories/my%20repo').repoName).toBe('my repo');
    expect(parseDashboardPath('/repositories/%E0%A4%A').repoName).toBe('%E0%A4%A');
  });
});

describe('path builders', () => {
  it('build paths that parse back to the same screen', () => {
    expect(tabPath('overview')).toBe('/');
    expect(tabPath('security-scan')).toBe('/security-scan');
    expect(parseDashboardPath(repositoryPath('a/b')).repoName).toBe('a/b');
    expect(parseDashboardPath(artifactPath('id-1', 'npm-local'))).toEqual({
      tab: 'repositories', repoName: 'npm-local', artifactId: 'id-1',
    });
    expect(artifactPath('id-1')).toBe('/artifacts/id-1');
  });
});
