// A test peer in headless Chrome (Google's WebRTC library), speaking the same HTTP signaling that `sansrtc-peer` uses:
// it offers VP8 video (to be refused), Opus sound and two data channels, sends a picture 10 times a second and echoes
// text messages.
//
//   PLAYWRIGHT_CORE=/path/to/playwright-core/index.mjs CHROME_PATH=/path/to/chrome node chrome-peer.mjs PORT PICTURE
//
// VIDEO=last puts the video after the sound in the offer; the default puts it first, where BUNDLE is tagged.
import http from 'node:http';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

const { PLAYWRIGHT_CORE, CHROME_PATH, VIDEO = 'first' } = process.env;
const [port, picturePath] = process.argv.slice(2);
if (!PLAYWRIGHT_CORE || !CHROME_PATH || !port || !picturePath) {
  console.error('usage: PLAYWRIGHT_CORE=... CHROME_PATH=... node chrome-peer.mjs PORT PICTURE');
  process.exit(2);
}
const picture = fs.readFileSync(picturePath).toString('base64');
const { chromium } = await import(pathToFileURL(PLAYWRIGHT_CORE));
// Real addresses instead of .local names, so that the test needs no mDNS.
const browser = await chromium.launch({
  executablePath: CHROME_PATH,
  args: ['--disable-features=WebRtcHideLocalIpsWithMdns', '--autoplay-policy=no-user-gesture-required'],
});
const page = await browser.newPage();
await page.setContent('<canvas width="160" height="120"></canvas>');

async function offer({ id, picture, video }) {
  window.peers ??= {};
  const pc = new RTCPeerConnection();
  const canvas = document.querySelector('canvas');
  const audio = new AudioContext();
  const oscillator = audio.createOscillator();
  const destination = audio.createMediaStreamDestination();
  oscillator.connect(destination);
  oscillator.start();
  const videoTrack = canvas.captureStream(10).getVideoTracks()[0];
  const audioTrack = destination.stream.getAudioTracks()[0];
  for (const track of video === 'first' ? [videoTrack, audioTrack] : [audioTrack, videoTrack]) pc.addTrack(track);
  const paint = setInterval(() => canvas.getContext('2d').fillRect(Math.random() * 100, Math.random() * 80, 20, 20), 100);

  const stats = { sent: 0, received: [] };
  const control = pc.createDataChannel('control');
  const pictures = pc.createDataChannel('pictures', { ordered: true });
  const bytes = Uint8Array.from(atob(picture), (c) => c.charCodeAt(0));
  let sender;
  control.onopen = () => control.send(JSON.stringify({ type: 'camera-status', camera: 'chrome' }));
  control.onmessage = (m) => {
    stats.received.push(String(m.data).slice(0, 200));
    control.send(m.data);
  };
  pictures.onopen = () => {
    sender = setInterval(() => {
      if (pictures.readyState !== 'open') return clearInterval(sender);
      pictures.send(bytes);
      stats.sent++;
    }, 100);
  };
  window.peers[id] = { pc, stats, channels: [control, pictures], paint };

  await pc.setLocalDescription(await pc.createOffer());
  await new Promise((resolve) => {
    if (pc.iceGatheringState === 'complete') return resolve();
    pc.onicegatheringstatechange = () => pc.iceGatheringState === 'complete' && resolve();
    setTimeout(resolve, 2000);
  });
  return { id, sdp: pc.localDescription.sdp };
}

async function stats(id) {
  const peer = window.peers[id];
  let audioReceived = 0;
  let selected;
  (await peer.pc.getStats()).forEach((s) => {
    if (s.type === 'inbound-rtp' && s.kind === 'audio') audioReceived = s.packetsReceived;
    if (s.type === 'transport') selected = s;
  });
  return {
    state: peer.pc.connectionState,
    dtlsState: peer.pc.sctp?.transport.state,
    sctpState: peer.pc.sctp?.state,
    channels: peer.channels.map((c) => c.readyState),
    srtpCipher: selected?.srtpCipher,
    audioReceived,
    ...peer.stats,
  };
}

let last = 0;
http
  .createServer(async (request, response) => {
    const url = new URL(request.url, 'http://localhost');
    const id = url.searchParams.get('id');
    try {
      if (url.pathname === '/offer') {
        return response.end(JSON.stringify(await page.evaluate(offer, { id: String(++last), picture, video: VIDEO })));
      }
      if (url.pathname === '/answer') {
        let sdp = '';
        for await (const chunk of request) sdp += chunk;
        await page.evaluate(({ id, sdp }) => window.peers[id].pc.setRemoteDescription({ type: 'answer', sdp }), { id, sdp });
        return response.end('ok');
      }
      if (url.pathname === '/stats') return response.end(JSON.stringify(await page.evaluate(stats, id)));
      response.writeHead(404).end();
    } catch (error) {
      console.log('error', error.message);
      response.writeHead(500).end(error.message);
    }
  })
  .listen(Number(port), '127.0.0.1', () => console.log('chrome peer on', port));

const stop = async () => {
  await browser.close();
  process.exit(0);
};
process.on('SIGTERM', stop);
setTimeout(stop, 3600_000).unref();
