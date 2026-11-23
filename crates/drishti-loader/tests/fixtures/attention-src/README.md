`../attention.dex` is `ReelsViewer.java` compiled for Android (test fixture for
the DEX reader and the attention map):

    javac --release 11 -d out com/example/feed/ReelsViewer.java
    $ANDROID_HOME/build-tools/36.0.0/d8 --release --min-api 26 --output . out/com/example/feed/*.class
    mv classes.dex ../attention.dex
