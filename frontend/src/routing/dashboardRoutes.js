// URL scheme for the dashboard. Every screen has its own path so that a
// refresh, the Back button, a bookmark or a link in a ticket opens the same
// screen again:
//
//   /                                          overview
//   /<screen>                                  any sidebar screen, e.g. /security-scan
//   /repositories/<repo>                       one repository's artifacts
//   /repositories/<repo>/artifacts/<id>        one artifact version, reached from its repository
//   /artifacts/<id>                            one artifact version, reached from the artifacts list
//
// Artifacts are addressed by ID, not name and version: container and Maven
// names contain slashes, and the ID is what the API takes.

const DEFAULT_TAB = 'overview';

const segmentsOf = (pathname = '/') =>
  pathname
    .split('/')
    .filter(Boolean)
    .map(segment => {
      try {
        return decodeURIComponent(segment);
      } catch {
        return segment;
      }
    });

export const parseDashboardPath = (pathname) => {
  const [first, second, third, fourth] = segmentsOf(pathname);
  const route = { tab: first || DEFAULT_TAB, repoName: null, artifactId: null };

  if (first === 'repositories' && second) {
    route.repoName = second;
    if (third === 'artifacts' && fourth) {
      route.artifactId = fourth;
    }
  } else if (first === 'artifacts' && second) {
    route.artifactId = second;
  }
  return route;
};

export const tabPath = (tab) =>
  !tab || tab === DEFAULT_TAB ? '/' : `/${encodeURIComponent(tab)}`;

export const repositoryPath = (repoName) =>
  `/repositories/${encodeURIComponent(repoName)}`;

// artifactPath links to an artifact under its repository when the repository
// name is known, so the breadcrumb leads back to it.
export const artifactPath = (artifactId, repoName) =>
  repoName
    ? `${repositoryPath(repoName)}/artifacts/${encodeURIComponent(artifactId)}`
    : `/artifacts/${encodeURIComponent(artifactId)}`;
