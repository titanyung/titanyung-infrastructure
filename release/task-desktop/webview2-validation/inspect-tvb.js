(() => {
  const providerPage = location.hostname === 'www.mytvsuper.com' || location.hostname === 'mytvsuper.com';
  const jadePage = providerPage && location.pathname.startsWith('/tc/live/81/');
  const videos = Array.from(document.querySelectorAll('video'));
  const visible = videos.filter(video => video.getBoundingClientRect().width >= 200);
  const status = document.body?.innerText ?? '';
  const error = status.match(/\b(?:DRM_NOT_SUPPORTED|GEO_BLOCKED|GEO_RESTRICTED|OUT_OF_SERVICE_AREA|LOCATION_RESTRICTED)\b/)?.[0] ?? null;
  const regionMessage = /只限(?:於)?香港地區|只可在香港(?:境內)?收看|所在地區(?:暫)?不(?:支援|提供)|only available in Hong Kong|not available in the region you are currently located/i.test(status);
  const playback = jadePage && visible.some(video => video.mediaKeys &&
    video.getVideoPlaybackQuality?.().totalVideoFrames > 150 && !video.paused);
  return {
    playback, error, providerPage, jadePage, regionMessage,
    playerVisible: visible.length > 0,
    mediaError: visible.find(video => video.error)?.error.code ?? null
  };
})();
