import React, { useState, useCallback, useEffect, useMemo, useRef } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { DashboardContext } from './DashboardContext';
import repositoryAPI from '../../services/api/repositoryAPI';
import { parseDashboardPath, tabPath, repositoryPath, artifactPath } from '../../routing/dashboardRoutes';
import logger from '../../utils/logger';

export const DashboardProvider = ({ children }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const [searchTerm, setSearchTerm] = useState('');
  const [repositories, setRepositories] = useState([]);
  const [repositoriesLoading, setRepositoriesLoading] = useState(false);
  const [repositoriesLoaded, setRepositoriesLoaded] = useState(false);
  const [repositoriesError, setRepositoriesError] = useState(null);
  const [isSidebarOpen, setIsSidebarOpen] = useState(false);

  // The URL is the source of truth for which screen, repository and artifact
  // are open; the setters below navigate instead of holding their own state.
  const route = useMemo(() => parseDashboardPath(location.pathname), [location.pathname]);
  const activeTab = route.tab;

  // Fetch repositories from API
  const fetchRepositories = useCallback(async () => {
    try {
      setRepositoriesLoading(true);
      setRepositoriesError(null);
      const data = await repositoryAPI.listRepositories();
      const repos = data.repositories || [];
      setRepositories(repos);
      // Don't show error for empty repositories - it's a valid state for new tenants
      return repos;
    } catch (err) {
      logger.error('Failed to fetch repositories:', err);
      // Only set error for actual errors, not for empty data
      if (err.message && !err.message.includes('404')) {
        setRepositoriesError(err.message);
      } else {
        // For new tenants, just set empty array without error
        setRepositories([]);
      }
      return [];
    } finally {
      setRepositoriesLoading(false);
      setRepositoriesLoaded(true);
    }
  }, []);

  // A link straight to a repository needs the repository list to resolve its
  // name; load it once if no screen has yet.
  const requestedRepositories = useRef(false);
  useEffect(() => {
    if (route.repoName && !repositoriesLoaded && !repositoriesLoading && !requestedRepositories.current) {
      requestedRepositories.current = true;
      fetchRepositories();
    }
  }, [route.repoName, repositoriesLoaded, repositoriesLoading, fetchRepositories]);

  const selectedRepo = useMemo(() => {
    if (!route.repoName) return null;
    return repositories.find(repo => repo.name === route.repoName) || null;
  }, [route.repoName, repositories]);

  // search, such as '?lifecycle=standard', opens one item of the screen.
  const setActiveTab = useCallback((tab, search) => {
    navigate(tabPath(tab) + (typeof search === 'string' ? search : ''));
  }, [navigate]);

  // setSelectedRepo(repo) opens a repository; setSelectedRepo(null) goes back
  // to the repository list, and does nothing when no repository is open.
  const setSelectedRepo = useCallback((repo) => {
    if (repo?.name) {
      navigate(repositoryPath(repo.name));
    } else if (route.repoName) {
      navigate('/repositories');
    }
  }, [navigate, route.repoName]);

  // openArtifact opens an artifact version's page, optionally on one tab
  // (findings, sbom, build or history).
  const openArtifact = useCallback((artifactId, repoName, tab) => {
    if (!artifactId) return;
    const path = artifactPath(artifactId, repoName);
    navigate(tab ? `${path}?tab=${encodeURIComponent(tab)}` : path);
  }, [navigate]);

  // Add a new repository to the list (optimistic update)
  const addRepository = useCallback((repository) => {
    setRepositories(prevRepos => [...prevRepos, repository]);
  }, []);

  // Update a repository in the list
  const updateRepository = useCallback((updatedRepo) => {
    setRepositories(prevRepos =>
      prevRepos.map(repo =>
        repo.id === updatedRepo.id ? { ...repo, ...updatedRepo } : repo
      )
    );
  }, []);

  // Remove a repository from the list
  const removeRepository = useCallback((repositoryId) => {
    setRepositories(prevRepos =>
      prevRepos.filter(repo => repo.id !== repositoryId)
    );
  }, []);

  // Refresh repositories (can be called from anywhere)
  const refreshRepositories = useCallback(async () => {
    await fetchRepositories();
  }, [fetchRepositories]);

  // One value object per change, so consumers do not all re-render on every
  // render of the provider.
  const value = useMemo(() => ({
    activeTab,
    setActiveTab,
    selectedRepo,
    setSelectedRepo,
    // Repository and artifact named by the URL, if any
    selectedRepoName: route.repoName,
    selectedArtifactId: route.artifactId,
    openArtifact,
    searchTerm,
    setSearchTerm,
    // Sidebar state for mobile
    isSidebarOpen,
    setIsSidebarOpen,
    // Repository management
    repositories,
    repositoriesLoading,
    repositoriesLoaded,
    repositoriesError,
    fetchRepositories,
    addRepository,
    updateRepository,
    removeRepository,
    refreshRepositories,
  }), [activeTab, setActiveTab, selectedRepo, setSelectedRepo, route.repoName, route.artifactId, openArtifact,
    searchTerm, isSidebarOpen, repositories, repositoriesLoading, repositoriesLoaded, repositoriesError,
    fetchRepositories, addRepository, updateRepository, removeRepository, refreshRepositories]);

  return (
    <DashboardContext.Provider value={value}>
      {children}
    </DashboardContext.Provider>
  );
};
