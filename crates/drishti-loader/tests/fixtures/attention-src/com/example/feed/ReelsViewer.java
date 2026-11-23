package com.example.feed;

/** Test fixture for Drishti's attention map: a tiny "reels" viewer. */
public class ReelsViewer {
    private long mStartMs;
    private long mWatchTimeMs;
    private int mLoopCount;
    private boolean mAutoplayEnabled = true;
    private final EventLogger mLogger = new EventLogger();

    public void onItemVisible() {
        mStartMs = System.currentTimeMillis();
    }

    public void onItemHidden(long durationMs) {
        long now = System.currentTimeMillis();
        long watched = now - mStartMs;
        mWatchTimeMs += watched;
        if (watched > 3000) {
            mLogger.logEvent("reels_watch_time", watched);
        }
        if (watched * 100 / durationMs > 95) {
            mLoopCount++;
        }
    }

    public boolean shouldAutoplayNext() {
        return mAutoplayEnabled && mLoopCount < 3;
    }

    public void prefetchNextVideo(int index) {
        mLogger.logEvent("prefetch_next_video", index);
    }

    static class EventLogger {
        void logEvent(String name, long value) {
            System.out.println(name + "=" + value);
        }
    }
}
