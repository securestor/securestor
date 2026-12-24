import { RealtimeService } from './realtimeService';

jest.mock('../constants/apiConfig', () => ({ getAPIBaseURL: () => 'https://registry.example.com' }));

class FakeSocket {
  static instances = [];
  constructor(url, protocols) {
    this.url = url;
    this.protocols = protocols;
    this.readyState = 0;
    this.sent = [];
    FakeSocket.instances.push(this);
  }
  open() { this.readyState = 1; this.onopen && this.onopen(); }
  fail() { this.readyState = 3; this.onerror && this.onerror(new Error('x')); this.onclose && this.onclose(); }
  send(m) { this.sent.push(m); }
  close() { this.readyState = 3; this.onclose && this.onclose(); }
}

const make = () => new RealtimeService({ WebSocketImpl: FakeSocket });

beforeEach(() => {
  FakeSocket.instances = [];
  document.cookie = 'securestor_csrf=c1; path=/';
  jest.useFakeTimers();
});
afterEach(() => {
  jest.useRealTimers();
  document.cookie = 'securestor_csrf=; path=/; max-age=0';
});

describe('RealtimeService', () => {
  it('opens one socket however many subscriptions arrive while it connects', () => {
    const rt = make();
    for (let i = 0; i < 14; i++) rt.subscribe(`event-${i}`, () => {});
    expect(FakeSocket.instances).toHaveLength(1);
    expect(FakeSocket.instances[0].url).toBe('wss://registry.example.com/ws/updates');
    expect(FakeSocket.instances[0].protocols).toEqual(['securestor.v1']);
  });

  it('delivers events and reports the connection', () => {
    const rt = make();
    const status = jest.fn();
    const onUpload = jest.fn();
    rt.subscribe('connection', status);
    rt.subscribe('artifact.uploaded', onUpload);
    const ws = FakeSocket.instances[0];
    ws.open();
    expect(status).toHaveBeenCalledWith({ status: 'connected', type: 'websocket' });
    ws.onmessage({ data: JSON.stringify({ type: 'artifact', event: 'artifact.uploaded', data: { id: 1 } }) });
    expect(onUpload).toHaveBeenCalledWith({ id: 1 });
  });

  it('retries with backoff through one timer, then gives up', () => {
    const rt = make();
    const status = jest.fn();
    rt.subscribe('connection', status);
    FakeSocket.instances[0].fail();
    rt.subscribe('more', () => {}); // a subscription during the wait does not open another socket
    expect(FakeSocket.instances).toHaveLength(1);

    for (let attempt = 1; attempt <= 5; attempt++) {
      jest.advanceTimersByTime(1000 * 2 ** (attempt - 1));
      expect(FakeSocket.instances).toHaveLength(attempt + 1);
      FakeSocket.instances[attempt].fail();
    }
    expect(status).toHaveBeenLastCalledWith(expect.objectContaining({ status: 'failed' }));
    jest.advanceTimersByTime(30000);
    rt.subscribe('later', () => {});
    expect(FakeSocket.instances).toHaveLength(6); // no new attempt within a minute of giving up
  });

  it('does not connect when signed out', () => {
    document.cookie = 'securestor_csrf=; path=/; max-age=0';
    make().subscribe('x', () => {});
    expect(FakeSocket.instances).toHaveLength(0);
  });

  it('disconnect stops reconnecting', () => {
    const rt = make();
    rt.subscribe('x', () => {});
    FakeSocket.instances[0].fail();
    rt.disconnect();
    jest.advanceTimersByTime(60000);
    expect(FakeSocket.instances).toHaveLength(1);
  });
});
