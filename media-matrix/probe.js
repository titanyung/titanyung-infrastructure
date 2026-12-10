const avc = 'video/mp4; codecs="avc1.42E01E"';
const aac = 'audio/mp4; codecs="mp4a.40.2"';
const systems = {
    widevine: 'com.widevine.alpha',
    playReady: 'com.microsoft.playready',
    playReadyRecommendation: 'com.microsoft.playready.recommendation',
    clearKey: 'org.w3.clearkey'
};

function withTimeout(promise, milliseconds) {
    let timer;
    return Promise.race([
        promise,
        new Promise((_, reject) => { timer = setTimeout(() => reject(new DOMException('Timed out', 'TimeoutError')), milliseconds); })
    ]).finally(() => clearTimeout(timer));
}

async function measureKeySystem(keySystem) {
    let stage = 'request-access';
    try {
        const access = await withTimeout(navigator.requestMediaKeySystemAccess(keySystem, [{
            initDataTypes: ['cenc'],
            audioCapabilities: [{ contentType: aac }],
            videoCapabilities: [{ contentType: avc }],
            distinctiveIdentifier: 'optional',
            persistentState: 'optional',
            sessionTypes: ['temporary']
        }]), 10000);
        stage = 'create-media-keys';
        await withTimeout(access.createMediaKeys(), 8000);
        return { supported: true, mediaKeysCreated: true };
    } catch (error) {
        return { supported: stage !== 'request-access', mediaKeysCreated: false, stage, error: error.name };
    }
}

function waitForFrames(video) {
    return Promise.race([
        new Promise(resolve => {
            const check = () => {
                const quality = video.getVideoPlaybackQuality();
                if (video.currentTime >= 0.6 && quality.totalVideoFrames > quality.droppedVideoFrames) {
                    video.removeEventListener('timeupdate', check);
                    resolve({ played: true, frames: quality.totalVideoFrames - quality.droppedVideoFrames });
                }
            };
            video.addEventListener('timeupdate', check);
        }),
        new Promise((_, reject) => {
            video.addEventListener('error', () => reject(new DOMException(String(video.error?.code), 'MediaError')), { once: true });
        })
    ]);
}

async function playClear() {
    const video = document.querySelector('#clear');
    try {
        video.src = './clear.mp4';
        await withTimeout(video.play(), 5500);
        return await withTimeout(waitForFrames(video), 5500);
    } catch (error) {
        return { played: false, error: error.name, mediaError: video.error?.code ?? null };
    } finally {
        video.pause();
    }
}

async function playWidevine() {
    if (!window.shaka) return { played: false, stage: 'player-load', error: 'ShakaUnavailable' };
    const video = document.querySelector('#protected');
    shaka.polyfill.installAll();
    const player = new shaka.Player();
    let stage = 'attach';
    let licenseRequests = 0;
    let licenseResponses = 0;
    let firstPlayingError = null;
    try {
        await withTimeout(player.attach(video), 5500);
        const network = player.getNetworkingEngine();
        const licenseType = shaka.net.NetworkingEngine.RequestType.LICENSE;
        network.registerRequestFilter(type => { if (type === licenseType) licenseRequests++; });
        network.registerResponseFilter(type => { if (type === licenseType) licenseResponses++; });
        player.addEventListener('error', event => { firstPlayingError ??= event.detail?.code; });
        const retryParameters = { maxAttempts: 1, timeout: 9000, stallTimeout: 8000, connectionTimeout: 6500 };
        player.configure({
            manifest: { retryParameters },
            streaming: { retryParameters },
            preferredVideoCodecs: ['avc1'],
            preferredAudioCodecs: ['mp4a'],
            drm: {
                retryParameters,
                servers: { 'com.widevine.alpha': 'https://proxy.uat.widevine.com/proxy' }
            }
        });
        stage = 'manifest-and-license';
        await withTimeout(player.load('https://storage.googleapis.com/shaka-demo-assets/angel-one-widevine/dash.mpd'), 24000);
        stage = 'decoded-frames';
        await withTimeout(video.play(), 7000);
        const frames = await withTimeout(waitForFrames(video), 7000);
        return { ...frames, keySystem: player.keySystem(), licenseRequests, licenseResponses };
    } catch (error) {
        const [httpOrNetworkError] = Array.isArray(error.data) ? error.data.filter(value => typeof value === 'number') : [];
        return {
            played: false, stage, code: error.code ?? firstPlayingError, error: error.name ?? null,
            httpOrNetworkError, licenseRequests, licenseResponses
        };
    } finally {
        await withTimeout(player.destroy(), 3000).catch(() => {});
    }
}

async function run() {
    const video = document.querySelector('#clear');
    const [keySystems, clear, widevinePlayback] = await Promise.all([
        Promise.all(Object.entries(systems).map(async ([name, key]) => [name, await measureKeySystem(key)])),
        playClear(),
        playWidevine()
    ]);
    return {
        secureContext: window.isSecureContext,
        h264: { element: video.canPlayType(avc), mse: window.MediaSource?.isTypeSupported(avc) ?? false },
        aac: { element: video.canPlayType(aac), mse: window.MediaSource?.isTypeSupported(aac) ?? false },
        keySystems: Object.fromEntries(keySystems),
        clear,
        widevinePlayback
    };
}

window.mediaReport = run()
    .catch(error => ({ fixtureError: error.name }))
    .then(report => { window.mediaResult = report; return report; });
