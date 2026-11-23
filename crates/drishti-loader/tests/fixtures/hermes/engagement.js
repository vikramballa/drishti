var REELS_WATCH_TIME_MS = "reels_watch_time_ms";
function measureWatchTime(sessionMs) {
  var watchRatio = sessionMs / 30000;
  if (watchRatio > 0.8) { logEvent("reel_view_duration", watchRatio); }
  return watchRatio;
}
function logEvent(name, value) { sendAnalyticsEvent(name, { value: value, ts: Date.now() }); }
function sendAnalyticsEvent(name, props) { fetch("https://graph.instagram.com/v1/events", { method: "POST", body: JSON.stringify(props) }); }
function nextReelAutoplay() { prefetchNextItem(); autoplayVideo(); }
function prefetchNextItem() {}
function autoplayVideo() {}
function batteryTelemetry() { var lvl = navigator.battery; return lvl; }
measureWatchTime(31000);
nextReelAutoplay();
batteryTelemetry();
