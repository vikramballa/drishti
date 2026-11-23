// Fixture for drishti-disasm/tests/explain.rs: an idle timer like the
// session logic of messaging apps. Build:
//   clang -arch arm64 -O1 -dynamiclib -o explain-arm64.dylib explain-arm64.c
#include <time.h>

struct Monitor { double last; long sessions; };

int on_event(struct Monitor *m) {
    double now = (double)time(0);
    double idle = now - m->last;
    m->last = now;
    if (idle > 30.0) {
        m->sessions += 1;
        return 1;
    }
    return 0;
}
