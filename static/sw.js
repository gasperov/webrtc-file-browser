// Streams downloads into the browser's own download manager, for browsers
// without a save dialog (Brave turns it off, Firefox has none). The file never
// sits whole in memory.
//
// The page sends {t: 'download', id, name, size} with a MessagePort, waits for
// 'ready', then opens /download/<id>/<name> in a hidden frame. The fetch below
// answers that with a stream the page fills through the port:
//
//   worker -> page   'ready'           the download can be opened
//                    'more'            room for one more chunk
//                    'cancel'          the download was cancelled in the browser
//   page -> worker   <Uint8Array>      a chunk, only after a 'more'
//                    'end' | 'abort'   the file is complete, or failed
//
// So a slow disk holds the page back, and through its acks the peer too.
// {t: 'ping'} messages only keep this worker alive while downloads wait.
'use strict';

const QUEUE = 1 << 20;        // bytes this worker queues for the download manager
const waiting = new Map();    // id -> Response, until the frame asks for it

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('message', e => {
  const m = e.data;
  if (m?.t !== 'download') return;
  const port = e.ports[0];
  let controller, more = () => {};
  const body = new ReadableStream({
    start(c) { controller = c; },
    // Called while the queue has room: ask the page for a chunk, and wait for it.
    pull() {
      port.postMessage('more');
      return new Promise(resolve => more = resolve);
    },
    cancel() { port.postMessage('cancel'); },
  }, new ByteLengthQueuingStrategy({ highWaterMark: QUEUE }));
  port.onmessage = ({ data }) => {
    try {
      if (data === 'end') controller.close();
      else if (data === 'abort') controller.error(new Error('the download failed'));
      else { controller.enqueue(data); more(); }
    } catch {}   // already closed or cancelled
  };
  // RFC 5987 encoding, so any name survives the header.
  const name = encodeURIComponent(m.name).replace(/['()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  waiting.set(m.id, new Response(body, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(m.size),
      'Content-Disposition': `attachment; filename*=UTF-8''${name}`,
    },
  }));
  port.postMessage('ready');
});

self.addEventListener('fetch', e => {
  const m = new URL(e.request.url).pathname.match(/^\/download\/([0-9a-f]+)\//);
  const res = m && waiting.get(m[1]);
  if (!res) return;   // everything else goes to the network as usual
  waiting.delete(m[1]);
  e.respondWith(res);
});
