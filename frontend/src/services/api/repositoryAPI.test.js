import repositoryAPI from './repositoryAPI';

describe('repositoryAPI.listRepositories', () => {
  afterEach(() => { delete global.fetch; });

  it('shares one request between callers that ask at the same time', async () => {
    let resolve;
    global.fetch = jest.fn(() => new Promise(r => { resolve = r; }));
    const a = repositoryAPI.listRepositories();
    const b = repositoryAPI.listRepositories();
    expect(global.fetch).toHaveBeenCalledTimes(1);
    resolve({ ok: true, json: () => Promise.resolve({ repositories: [{ id: 1 }] }) });
    await expect(a).resolves.toEqual({ repositories: [{ id: 1 }] });
    await expect(b).resolves.toEqual({ repositories: [{ id: 1 }] });

    // a later call is a new request
    global.fetch.mockResolvedValueOnce({ ok: true, json: () => Promise.resolve({ repositories: [] }) });
    await repositoryAPI.listRepositories();
    expect(global.fetch).toHaveBeenCalledTimes(2);
  });

  it('clears the shared request after a failure', async () => {
    global.fetch = jest.fn().mockRejectedValueOnce(new Error('offline'))
      .mockResolvedValueOnce({ ok: true, json: () => Promise.resolve({ repositories: [] }) });
    await expect(repositoryAPI.listRepositories()).rejects.toThrow('offline');
    await expect(repositoryAPI.listRepositories()).resolves.toEqual({ repositories: [] });
  });
});
